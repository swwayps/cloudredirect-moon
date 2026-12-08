#include "cloud_storage.h"
#include "app_state.h"
#include "file_util.h"
#include "local_storage.h"
#include "local_metadata_store.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

static int g_failures = 0;

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "FAIL: %s\n", message); \
        ++g_failures; \
    } \
} while (0)

namespace {

class FakeProvider final : public ICloudProvider {
public:
    bool coolingDown = false;
    DownloadStatus blobDownloadStatus = DownloadStatus::Missing;
    std::unordered_map<std::string, std::vector<uint8_t>> files;

    const char* Name() const override { return "FakeProvider"; }
    bool Init(const std::string&) override { return true; }
    void Shutdown() override {}
    bool IsAuthenticated() const override { return true; }
    bool IsRateLimitCoolingDown() const override { return coolingDown; }

    bool Upload(const std::string& path, const uint8_t* data, size_t len) override {
        files[path] = std::vector<uint8_t>(data, data + len);
        return true;
    }

    bool Download(const std::string& path, std::vector<uint8_t>& outData) override {
        return DownloadChecked(path, outData) == DownloadStatus::Ok;
    }

    DownloadStatus DownloadChecked(const std::string& path,
                                   std::vector<uint8_t>& outData) override {
        auto it = files.find(path);
        if (it != files.end()) {
            outData = it->second;
            return DownloadStatus::Ok;
        }
        return blobDownloadStatus;
    }

    bool Remove(const std::string& path) override {
        files.erase(path);
        return true;
    }

    ExistsStatus CheckExists(const std::string& path) override {
        if (files.count(path)) return ExistsStatus::Exists;
        return coolingDown ? ExistsStatus::Error : ExistsStatus::Missing;
    }

    std::vector<FileInfo> List(const std::string&) override { return {}; }
};

class DefaultCheckedProvider final : public ICloudProvider {
public:
    bool downloadOk = false;
    bool coolingDown = false;

    const char* Name() const override { return "DefaultChecked"; }
    bool Init(const std::string&) override { return true; }
    void Shutdown() override {}
    bool IsAuthenticated() const override { return true; }
    bool IsRateLimitCoolingDown() const override { return coolingDown; }
    bool Upload(const std::string&, const uint8_t*, size_t) override { return false; }
    bool Download(const std::string&, std::vector<uint8_t>& outData) override {
        if (!downloadOk) return false;
        outData = {'o', 'k'};
        return true;
    }
    bool Remove(const std::string&) override { return false; }
    ExistsStatus CheckExists(const std::string&) override { return ExistsStatus::Missing; }
    std::vector<FileInfo> List(const std::string&) override { return {}; }
};

} // namespace

int main() {
    // 1. Default ICloudProvider::DownloadChecked behavior
    {
        DefaultCheckedProvider p;
        std::vector<uint8_t> out;
        p.downloadOk = true;
        CHECK(p.DownloadChecked("a", out) == ICloudProvider::DownloadStatus::Ok,
              "DownloadChecked returns Ok when Download succeeds");
        p.downloadOk = false;
        p.coolingDown = false;
        CHECK(p.DownloadChecked("a", out) == ICloudProvider::DownloadStatus::Missing,
              "DownloadChecked returns Missing when Download fails outside cooldown");
        p.coolingDown = true;
        CHECK(p.DownloadChecked("a", out) == ICloudProvider::DownloadStatus::Error,
              "DownloadChecked returns Error when Download fails during cooldown");
    }

    // 2. End-to-end RetrieveBlob transientError vs genuine Missing
    const std::string tmpRoot =
        "/tmp/cr_retrieve_blob_test_" + std::to_string(static_cast<long>(getpid())) + "/";
    std::error_code ec;
    std::filesystem::remove_all(tmpRoot, ec);
    std::filesystem::create_directories(tmpRoot + "storage", ec);

    const uint32_t acct = 1052518393;
    const uint32_t app  = 2497920;
    const std::string relFile = "Pontypants/A Difficult Game About Climbing/data1.pain";

    LocalStorage::Init(tmpRoot + "storage");
    LocalMetadataStore::Init(tmpRoot + "storage");
    LocalStorage::InitApp(acct, app);
    LocalMetadataStore::InitApp(acct, app);

    const std::string cloudPayload = "cloud-version-at-cn5";
    const std::string localPayload = "newer-local-unpromoted-version";
    const auto cloudSha = FileUtil::SHA1(
        reinterpret_cast<const uint8_t*>(cloudPayload.data()), cloudPayload.size());

    // Build serialized state.cloudredirect with CN=5 and cloudSha
    CloudStorage::CloudAppState state;
    state.cn = 5;
    CloudStorage::FileEntry fse;
    fse.sha = cloudSha;
    fse.size = cloudPayload.size();
    fse.timestamp = 1790208992;
    state.files[relFile] = fse;
    const std::string stateJson = CloudStorage::SerializeState(state);

    auto providerOwned = std::make_unique<FakeProvider>();
    FakeProvider* provider = providerOwned.get();
    provider->files[std::to_string(acct) + "/" + std::to_string(app) + "/state.cloudredirect"] =
        std::vector<uint8_t>(stateJson.begin(), stateJson.end());

    // Write mismatched local cache file (simulates failed CompleteBatch leaving newer local blob)
    LocalStorage::WriteFileNoIncrement(
        acct, app, relFile,
        reinterpret_cast<const uint8_t*>(localPayload.data()), localPayload.size());

    CloudStorage::Init(tmpRoot, std::move(providerOwned));

    // Case A: Cloud returns transient DownloadStatus::Error (e.g. GDrive HTTP 403 rate limit)
    {
        provider->coolingDown = false;
        provider->blobDownloadStatus = ICloudProvider::DownloadStatus::Error;
        bool found = true;
        bool transientError = false;
        auto data = CloudStorage::RetrieveBlob(acct, app, relFile, &found, {}, &transientError);
        CHECK(!found, "Case A: found=false on transient error with mismatched local cache");
        CHECK(transientError, "Case A: transientError=true on DownloadStatus::Error");
        CHECK(data.empty(), "Case A: returns empty bytes on failure");
    }

    // Case B: Provider is already in rate-limit cooldown
    {
        provider->coolingDown = true;
        provider->blobDownloadStatus = ICloudProvider::DownloadStatus::Missing;
        bool found = true;
        bool transientError = false;
        auto data = CloudStorage::RetrieveBlob(acct, app, relFile, &found, {}, &transientError);
        CHECK(!found, "Case B: found=false during rate-limit cooldown with mismatched local cache");
        CHECK(transientError, "Case B: transientError=true during rate-limit cooldown");
        CHECK(data.empty(), "Case B: returns empty bytes on failure");
    }

    // Case C: Cloud confirms blob is Missing (genuine 404, not cooling down)
    {
        provider->coolingDown = false;
        provider->blobDownloadStatus = ICloudProvider::DownloadStatus::Missing;
        bool found = true;
        bool transientError = true;
        auto data = CloudStorage::RetrieveBlob(acct, app, relFile, &found, {}, &transientError);
        CHECK(!found, "Case C: found=false when cloud confirms Missing");
        CHECK(!transientError, "Case C: transientError=false on confirmed Missing (genuine 404)");
        CHECK(data.empty(), "Case C: returns empty bytes on Missing");
    }

    // Case D: Local cache matches cloud SHA even while cloud is cooling down -> serve cache
    {
        LocalStorage::WriteFileNoIncrement(
            acct, app, relFile,
            reinterpret_cast<const uint8_t*>(cloudPayload.data()), cloudPayload.size());
        provider->coolingDown = true;
        provider->blobDownloadStatus = ICloudProvider::DownloadStatus::Error;
        bool found = false;
        bool transientError = true;
        auto data = CloudStorage::RetrieveBlob(acct, app, relFile, &found, {}, &transientError);
        CHECK(found, "Case D: found=true when local cache matches cloud SHA during cooldown");
        CHECK(!transientError, "Case D: transientError=false when served from matching cache");
        CHECK(data.size() == cloudPayload.size() &&
                  std::memcmp(data.data(), cloudPayload.data(), cloudPayload.size()) == 0,
              "Case D: served bytes match cloud SHA");
    }

    CloudStorage::Shutdown();
    std::filesystem::remove_all(tmpRoot, ec);

    if (g_failures > 0) {
        std::fprintf(stderr, "%d test(s) failed\n", g_failures);
        return 1;
    }
    std::printf("All retrieve_blob_transient_tests passed.\n");
    return 0;
}
