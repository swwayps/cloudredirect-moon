#include "stats_store.h"
#include "metadata_sync.h"
#include <filesystem>
#include <fstream>
#include <cstdio>
#include <cstdlib>

int main() {
    namespace fs = std::filesystem;
    char pattern[] = "/tmp/cr_stats_archive_XXXXXX";
    const char* dir = mkdtemp(pattern);
    if (!dir) return 2;
    const fs::path root(dir);
    int failures = 0;
    auto check = [&](bool ok, const char* label) {
        std::printf("%s: %s\n", ok ? "ok" : "FAIL", label);
        if (!ok) ++failures;
    };
    fs::create_directories(root / "storage/77/0/Playtime");
    std::ofstream(root / "storage/77/0/Playtime/12345.bin")
        << R"({"Playtime":"40","LastPlayed":"1700000000","Playtime2wks":"20"})";
    StatsStore::SetAccountIdProvider([] { return 77; });
    StatsStore::SetNamespacePredicate([](uint32_t) { return true; });
    StatsStore::SetEligibilityPredicate([](uint32_t) { return false; });
    StatsStore::Init(root.string(), (root / "steam").string());
    StatsStore::SeedApps({12345});
    check(fs::exists(root / "stats/77/12345.json"),
          "unknown license does not strand the legacy backup during migration");
    check(StatsStore::GetTrackedApps().empty(), "archived playtime is not delivered to an official game");
    StatsStore::ResetForTesting();
    StatsStore::SetEligibilityPredicate([](uint32_t) { return true; });
    StatsStore::SeedApps({12345});
    check(StatsStore::Snapshot(12345).playtime.minutesForever == 40,
          "legacy history survives process-equivalent cache reset and later eligibility");
    StatsStore::SetEligibilityPredicate([](uint32_t) { return false; });
    check(StatsStore::GetTrackedApps().empty(), "losing eligibility stops delivery without deleting history");
    check(fs::exists(root / "stats/77/12345.json"), "private backup stays on disk");

    // Verify bulk legacy discovery avoids per-app probes and persists one-shot markers.
    StatsStore::ResetForTesting();
    StatsStore::SetAccountIdProvider([] { return 88; });
    StatsStore::SetNamespacePredicate([](uint32_t) { return true; });
    StatsStore::SetEligibilityPredicate([](uint32_t) { return true; });
    int pullLegacyCalls = 0;
    int pullLegacyPtCalls = 0;
    int discoverCalls = 0;
    int listPtCalls = 0;
    bool failDiscovery = true;
    StatsStore::SetCloudProvider(
        [](std::unordered_map<uint32_t, std::string>&) { return true; },
        [](const std::unordered_map<uint32_t, std::string>&) {},
        [&](uint32_t) { ++pullLegacyCalls; return std::string(); },
        [&](uint32_t) { ++pullLegacyPtCalls; return std::string(); });
    StatsStore::SetLegacyDiscoveryProviders(
        [&](std::unordered_map<uint32_t, std::string>& out) {
            ++discoverCalls;
            if (failDiscovery) return false;
            out.clear();
            return true;
        },
        [&](std::vector<uint32_t>& out) {
            ++listPtCalls;
            if (failDiscovery) return false;
            out.clear();
            return true;
        });
    StatsStore::SeedApps({1001, 1002, 1003});
    check(discoverCalls == 1 && listPtCalls == 1, "transient discovery failure invoked bulk probes once");
    check(pullLegacyCalls == 0 && pullLegacyPtCalls == 0, "bulk discovery never falls back to N-app probes");
    check(!fs::exists(root / "stats/88/.legacy_stats_migrated_v1"), "transient stats error does not mark done");
    check(!fs::exists(root / "stats/88/.legacy_pt_cloud_v2_done"), "transient playtime error does not mark done");

    failDiscovery = false;
    StatsStore::SeedApps({1001, 1002, 1003});
    check(discoverCalls == 2 && listPtCalls == 2, "successful retry runs bulk discovery once");
    check(fs::exists(root / "stats/88/.legacy_stats_migrated_v1"), "stats marker persisted after clean discovery");
    check(fs::exists(root / "stats/88/.legacy_pt_cloud_v2_done"), "playtime marker persisted after clean listing");

    StatsStore::SeedApps({1001, 1002, 1003});
    check(discoverCalls == 2 && listPtCalls == 2, "subsequent launches skip completed legacy discovery");
    check(pullLegacyCalls == 0 && pullLegacyPtCalls == 0, "subsequent launches make zero per-app legacy probes");

    StatsStore::ResetForTesting();
    fs::remove_all(root);
    return failures ? 1 : 0;
}
