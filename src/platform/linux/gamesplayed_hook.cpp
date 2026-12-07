#include "gamesplayed_hook.h"
#include "stats_handlers.h"
#include "metadata_sync.h"
#include "live_playtime.h"
#include "log.h"
#include "safe_mem.h"

#include <atomic>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

namespace GamesPlayedHook {

// CProtoBufMsg layout (verified from ctor/init in steamclient.so):
// EMsg (high bit is the send flag, mask it off) and m_pProtoBufBody pointer.
#if defined(__x86_64__)
static constexpr size_t OFF_EMSG = 40; // +0x28
static constexpr size_t OFF_BODY = 56; // +0x38
#else
static constexpr size_t OFF_EMSG = 20; // +0x14
static constexpr size_t OFF_BODY = 32; // +0x20
#endif
static constexpr uint32_t EMSG_MASK = 0x7FFFFFFF;

// CMsgClientGamesPlayed EMsg variants.
static constexpr uint32_t EMSG_GAMES_PLAYED               = 742;
static constexpr uint32_t EMSG_GAMES_PLAYED_NO_DATABLOB   = 715;
static constexpr uint32_t EMSG_GAMES_PLAYED_WITH_DATABLOB = 5410;
// CMsgClientStoreUserStats2 -- sent when a game unlocks an achievement / sets a stat.
static constexpr uint32_t EMSG_STORE_USER_STATS2         = 5466;

// Serialize a protobuf message object to raw bytes; installed by the platform
// layer so this file stays free of the protobuf-helper plumbing.
static SerializeBodyFn g_serializeBody = nullptr;

void SetSerializer(SerializeBodyFn fn) { g_serializeBody = fn; }

static std::atomic<bool> g_installed{false};
static std::atomic<bool> g_shuttingDown{false};
static std::atomic<int>  g_inFlight{0};

// Detour bookkeeping.
static uint8_t* g_funcStart = nullptr;     // resolved CCMInterface::Send entry
static uint8_t* g_hookPoint = nullptr;     // funcStart + PROLOGUE_LEN
static uint8_t  g_savedBytes[16];          // original bytes at the hook point
static size_t   g_savedLen = 0;
static uint8_t* g_trampoline = nullptr;    // executable: hook call + stolen bytes + jmp back

#if defined(__x86_64__)
// x86-64 CCMInterface::Send entry (verified against steamrt64/steamclient.so):
//   +0x00: 53                      push rbx
//   +0x01: 48 89 FB                mov  rbx, rdi
//   +0x04: 48 83 EC 10             sub  rsp, 0x10
//   +0x08: 83 BF 60 01 00 00 04    cmp  dword ptr [rdi+0x160], 4
//   +0x0F: 74 0F                   je   +0x0F
//   +0x11: 31 C0                   xor  eax, eax
//   +0x13: E9 ?? ?? ?? ??          jmp  epilogue
// First 15 bytes are completely position-independent, fitting a 14-byte
// absolute indirect jump (FF 25 00 00 00 00 <u64>) + 1 NOP.
static constexpr size_t PROLOGUE_LEN = 0;
static constexpr size_t STOLEN_LEN   = 15;
static constexpr size_t RESUME_OFF   = 15;

static const uint8_t kSigBytes[] = {
    0x53, 0x48, 0x89, 0xFB, 0x48, 0x83, 0xEC, 0x10,
    0x83, 0xBF, 0x60, 0x01, 0x00, 0x00, 0x04,
    0x74, 0x0F, 0x31, 0xC0, 0xE9
};
static const uint8_t kSigMask[] = {
    1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 0, 0, 1, 1, 1,
    1, 1, 1, 1, 1
};
#else
// 32-bit PIC prologue (push ebp/edi/esi/ebx; call get_pc_thunk; add ebx, delta) is
// position-locked, so we detour AFTER it.
static constexpr size_t PROLOGUE_LEN = 15;  // bytes before the hook point
static constexpr size_t STOLEN_LEN   = 11;  // 3 esp-relative insns (position-independent)
static constexpr size_t RESUME_OFF   = PROLOGUE_LEN + STOLEN_LEN; // +26

static const uint8_t  kSigBytes[] = {
    0x55,0x57,0x56,0x53, 0xE8,0,0,0,0, 0x81,0xC3,0,0,0,0,
    0x83,0xEC,0x1C, 0x8B,0x74,0x24,0x30, 0x8B,0x44,0x24,0x34,
    0x8B,0x96,0,0x04,0x00,0x00
};
static const uint8_t  kSigMask[] = {
    1,1,1,1, 1,0,0,0,0, 1,1,0,0,0,0,
    1,1,1, 1,1,1,1, 1,1,1,1,
    1,1,0,1,1,1
};
#endif
static constexpr size_t kSigLen = sizeof(kSigBytes);

// Hook: runs on Steam's network thread. Pure observer -- never blocks sends.
extern "C" int GamesPlayedHook_OnSend(void* cmInterface, void* msg) {
    (void)cmInterface;
    g_inFlight.fetch_add(1, std::memory_order_acquire);
    if (!g_shuttingDown.load(std::memory_order_acquire) && msg && g_serializeBody &&
        SafeMem::CanRead(msg, OFF_BODY + sizeof(void*))) {
        uint32_t emsg = *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(msg) + OFF_EMSG) & EMSG_MASK;

        bool isGamesPlayed = (emsg == EMSG_GAMES_PLAYED ||
                              emsg == EMSG_GAMES_PLAYED_NO_DATABLOB ||
                              emsg == EMSG_GAMES_PLAYED_WITH_DATABLOB);
        bool isStoreStats = (emsg == EMSG_STORE_USER_STATS2);

        if ((isGamesPlayed && MetadataSync::syncPlaytime.load(std::memory_order_relaxed)) ||
            (isStoreStats && MetadataSync::syncAchievements.load(std::memory_order_relaxed))) {
            void* bodyObj = *reinterpret_cast<void* const*>(
                static_cast<const uint8_t*>(msg) + OFF_BODY);
            if (bodyObj) {
                size_t len = 0;
                const uint8_t* bytes = g_serializeBody(bodyObj, &len);
                if (bytes && len > 0) {
                    if (isGamesPlayed) {
                        LOG("[Stats] GamesPlayed observed (emsg=%u, %zu bytes) -> session tracking",
                            emsg, len);
                        auto ended = StatsHandlers::ObserveGamesPlayed(bytes, len);
                        if (!ended.empty() && LivePlaytime::Ready()) {
                            PB::Writer notice =
                                StatsHandlers::BuildLastPlayedNotificationBody(ended);
                            if (notice.Size() > 0) {
                                LivePlaytime::Queue(notice.Data());
                                LOG("[Stats] Queued live playtime update for %zu local app(s)",
                                    ended.size());
                            }
                        }
                    } else {
                        LOG("[Stats] StoreUserStats2 observed (emsg=%u, %zu bytes) -> capturing unlocks",
                            emsg, len);
                        StatsHandlers::ObserveStoreUserStats(bytes, len);
                    }
                }
            }
        }
    }
    g_inFlight.fetch_sub(1, std::memory_order_release);
    return 0;
}

static bool BuildTrampoline(uint8_t* hookPoint) {
    long pageSize = sysconf(_SC_PAGESIZE);
    g_trampoline = (uint8_t*)mmap(nullptr, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_trampoline == MAP_FAILED) {
        g_trampoline = nullptr;
        LOG("[GamesPlayed] mmap trampoline failed");
        return false;
    }

    uint8_t* p = g_trampoline;
    auto emit = [&](std::initializer_list<uint8_t> bytes) {
        for (uint8_t b : bytes) *p++ = b;
    };

#if defined(__x86_64__)
    auto emit64 = [&](uint64_t v) {
        memcpy(p, &v, 8);
        p += 8;
    };

    // At function entry rsp % 16 == 8. Pushing 9 registers (72 bytes) aligns
    // rsp % 16 == 0 for the SysV AMD64 call to GamesPlayedHook_OnSend(rdi, rsi).
    emit({0x57});             // push rdi
    emit({0x56});             // push rsi
    emit({0x52});             // push rdx
    emit({0x51});             // push rcx
    emit({0x41, 0x50});       // push r8
    emit({0x41, 0x51});       // push r9
    emit({0x41, 0x52});       // push r10
    emit({0x41, 0x53});       // push r11
    emit({0x50});             // push rax
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uintptr_t>(&GamesPlayedHook_OnSend));
    emit({0xFF, 0xD0});       // call rax
    emit({0x58});             // pop rax
    emit({0x41, 0x5B});       // pop r11
    emit({0x41, 0x5A});       // pop r10
    emit({0x41, 0x59});       // pop r9
    emit({0x41, 0x58});       // pop r8
    emit({0x59});             // pop rcx
    emit({0x5A});             // pop rdx
    emit({0x5E});             // pop rsi
    emit({0x5F});             // pop rdi

    // Execute the 15 stolen bytes last so cmp flags flow directly into je at resume.
    memcpy(p, hookPoint, STOLEN_LEN);
    p += STOLEN_LEN;

    // Absolute indirect jump back to resume (works at any 64-bit distance).
    uintptr_t resume = reinterpret_cast<uintptr_t>(hookPoint) + RESUME_OFF;
    emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});
    emit64(resume);
#else
    auto emit32 = [&](uint32_t v) {
        *p++ = v & 0xFF; *p++ = (v >> 8) & 0xFF; *p++ = (v >> 16) & 0xFF; *p++ = (v >> 24) & 0xFF;
    };

    // Stolen bytes first -- they set up esp and load esi=a1, eax=a2.
    memcpy(p, hookPoint, STOLEN_LEN);
    p += STOLEN_LEN;

    emit({0x60});                         // pushad
    emit({0x50});                         // push eax (a2=msg)
    emit({0x56});                         // push esi (a1=cmInterface)
    emit({0xB8}); emit32((uint32_t)(uintptr_t)&GamesPlayedHook_OnSend); // mov eax, OnSend
    emit({0xFF, 0xD0});                   // call eax
    emit({0x83, 0xC4, 0x08});             // add esp, 8
    emit({0x85, 0xC0});                   // test eax, eax
    uint8_t* jnzPatch = p;
    emit({0x75, 0x00});                   // jnz +?? (patched)

    // Pass-through path.
    emit({0x61});                         // popad
    uintptr_t resume = (uintptr_t)(hookPoint - PROLOGUE_LEN) + RESUME_OFF;
    emit({0x68}); emit32((uint32_t)resume); // push resume
    emit({0xC3});                           // ret

    // Block path: skip the original send, return 1.
    uint8_t* blockAddr = p;
    jnzPatch[1] = (uint8_t)(blockAddr - (jnzPatch + 2));
    emit({0x61});                         // popad
    emit({0x83, 0xC4, 0x1C});             // add esp, 1Ch
    emit({0xB8}); emit32(1);              // mov eax, 1
    emit({0x5B});                         // pop ebx
    emit({0x5E});                         // pop esi
    emit({0x5F});                         // pop edi
    emit({0x5D});                         // pop ebp
    emit({0xC3});                         // ret
#endif
    return true;
}

static bool FindBySignature(uintptr_t base, size_t size, uint8_t*& outFuncStart) {
    if (size < kSigLen) return false;
    const uintptr_t endAddr = base + size;
    const size_t step = 0x10000;
    for (uintptr_t chunk = base; chunk < endAddr; chunk += step) {
        size_t chunkLen = (endAddr - chunk > step) ? step : (endAddr - chunk);
        size_t probeLen = (chunk + chunkLen + kSigLen <= endAddr) ? (chunkLen + kSigLen) : chunkLen;
        if (probeLen < kSigLen) continue;
        if (!SafeMem::CanRead(reinterpret_cast<const void*>(chunk), probeLen))
            continue;
        const uint8_t* s = reinterpret_cast<const uint8_t*>(chunk);
        const uint8_t* last = s + probeLen - kSigLen;
        for (; s <= last; ++s) {
            bool match = true;
            for (size_t i = 0; i < kSigLen; ++i) {
                if (kSigMask[i] && s[i] != kSigBytes[i]) { match = false; break; }
            }
            if (match) {
                outFuncStart = const_cast<uint8_t*>(s);
                return true;
            }
        }
    }
    return false;
}

static bool MakeWritable(void* addr, size_t len) {
    long pageSize = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)(pageSize - 1);
    uintptr_t endAddr = (uintptr_t)addr + len;
    size_t pageLen = ((endAddr - page) + (pageSize - 1)) & ~(size_t)(pageSize - 1);
    return mprotect((void*)page, pageLen, PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

bool Install(uintptr_t steamclientBase, size_t steamclientSize) {
    bool expected = false;
    if (!g_installed.compare_exchange_strong(expected, true)) return true;

    uint8_t* funcStart = nullptr;
    if (!FindBySignature(steamclientBase, steamclientSize, funcStart)) {
        LOG("[GamesPlayed] CCMInterface::Send signature not found -- playtime tracking disabled");
        g_installed.store(false);
        return false;
    }
    LOG("[GamesPlayed] CCMInterface::Send found at %p (sc+0x%zx)",
        funcStart, (size_t)((uintptr_t)funcStart - steamclientBase));

    g_funcStart = funcStart;
    g_hookPoint = funcStart + PROLOGUE_LEN;

    if (!BuildTrampoline(g_hookPoint)) {
        g_installed.store(false);
        return false;
    }

    g_savedLen = STOLEN_LEN;
    memcpy(g_savedBytes, g_hookPoint, g_savedLen);

    if (!MakeWritable(g_hookPoint, g_savedLen)) {
        LOG("[GamesPlayed] mprotect RWX failed at hook point");
        g_installed.store(false);
        return false;
    }

#if defined(__x86_64__)
    // 14-byte absolute indirect jump to trampoline + NOP padding.
    static const uint8_t kAbsJmp[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t target = reinterpret_cast<uintptr_t>(g_trampoline);
    memcpy(g_hookPoint, kAbsJmp, 6);
    memcpy(g_hookPoint + 6, &target, 8);
    for (size_t i = 14; i < g_savedLen; ++i) g_hookPoint[i] = 0x90;
#else
    // E9 rel32 jmp to the trampoline; pad remaining stolen bytes with NOP.
    int32_t rel = (int32_t)((uintptr_t)g_trampoline - ((uintptr_t)g_hookPoint + 5));
    g_hookPoint[0] = 0xE9;
    memcpy(g_hookPoint + 1, &rel, 4);
    for (size_t i = 5; i < g_savedLen; ++i) g_hookPoint[i] = 0x90; // nop
#endif

    __builtin___clear_cache((char*)g_hookPoint, (char*)g_hookPoint + g_savedLen);
    LOG("[GamesPlayed] Inline detour installed at %p -> trampoline %p", g_hookPoint, g_trampoline);
    return true;
}

void Remove() {
    if (!g_installed.load(std::memory_order_acquire)) return;
    g_shuttingDown.store(true, std::memory_order_release);

    if (g_hookPoint && MakeWritable(g_hookPoint, g_savedLen)) {
        memcpy(g_hookPoint, g_savedBytes, g_savedLen);
        __builtin___clear_cache((char*)g_hookPoint, (char*)g_hookPoint + g_savedLen);
    }
    for (int i = 0; i < 300 && g_inFlight.load(std::memory_order_acquire) > 0; ++i)
        usleep(10000); // up to 3s

    g_installed.store(false, std::memory_order_release);
}

} // namespace GamesPlayedHook
