#include "live_playtime.h"
#include "stats_eligibility.h"
#include "log.h"
#include "safe_mem.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <queue>
#include <sys/mman.h>
#include <unistd.h>

namespace LivePlaytime {

using WriterFn  = int(*)(void* pUser, void* games, int count);
using MsgCtorFn = void(*)(void* self, int a2, int a3);
using MsgInitFn = void(*)(void* self);
using MsgDtorFn = void(*)(void* self);

static uintptr_t g_base = 0;
static ParseFromArrayFn g_parseFromArray = nullptr;
static MsgCtorFn g_msgCtor = nullptr;
static MsgInitFn g_msgInit = nullptr;
static MsgDtorFn g_msgDtor = nullptr;
static uintptr_t g_respWrapperVt = 0;
static uintptr_t g_respDescriptor = 0;

#if defined(__x86_64__)
// Inner CPlayer_GetLastPlayedTimes_Response (64-bit, verified against steamrt64/steamclient.so):
//   games array ptr @ +0x20 (elements start at arrayBase + 8), count @ +0x18.
// CProtoBufMsg wrapper (sizeof 0x50 = 10 qwords):
//   wrapper[0]=vptr, wrapper[1]=descriptor, wrapper[7] (+0x38)=m_pProtoBufBody.
static constexpr size_t RESP_OFF_GAMES_ARRAY = 32; // +0x20
static constexpr size_t RESP_OFF_GAMES_COUNT = 24; // +0x18
static constexpr size_t RESP_ARRAY_HDR_BYTES = 8;
static constexpr size_t WRAP_INNER_SLOT      = 7;  // +0x38
static constexpr size_t WRAP_WORDS           = 12; // 96 bytes (>= 0x50)
#else
// Inner CPlayer_GetLastPlayedTimes_Response (32-bit): games array ptr @ +20,
// element count @ +12. CProtoBufMsg wrapper: inner body at wrapper[8] (+0x20).
static constexpr size_t RESP_OFF_GAMES_ARRAY = 20;
static constexpr size_t RESP_OFF_GAMES_COUNT = 12;
static constexpr size_t RESP_ARRAY_HDR_BYTES = 4;
static constexpr size_t WRAP_INNER_SLOT      = 8;
static constexpr size_t WRAP_WORDS           = 12;
#endif

// Captured CUser pointer (recorded by the writer-entry detour).
static std::atomic<uintptr_t> g_pUser{0};

#if defined(__x86_64__)
// x86-64 signatures verified unique against steamrt64/steamclient.so:
//
// writer (0x1900ff0): push r15..rbx; sub rsp, 0x38; stack canary; xor eax,eax; test edx,edx; jle near
static const uint8_t kWriterB[] = {
    0x41,0x57, 0x41,0x56, 0x41,0x55, 0x41,0x54, 0x55, 0x53, 0x48,0x83,0xEC,0x38,
    0x64,0x48,0x8B,0x04,0x25,0x28,0x00,0x00,0x00,
    0x48,0x89,0x44,0x24,0x28, 0x31,0xC0, 0x85,0xD2, 0x0F,0x8E
};
static const uint8_t kWriterM[] = {
    1,1, 1,1, 1,1, 1,1, 1, 1, 1,1,1,1,
    1,1,1,1,1,1,1,1,1,
    1,1,1,1,1, 1,1, 1,1, 1,1
};

// msgCtor: 3-arg CProtoBufMsgBase ctor (includes `mov ecx, imm32` for __LINE__
// right after `mov [rdi], rax`, distinguishing it from the 2-arg ctor while
// tolerating line-number shifts across Steam builds).
static const uint8_t kCtorB[] = {
    0x55, 0x66,0x0F,0xEF,0xC0, 0x81,0xCE,0x00,0x00,0x00,0x80,
    0x41,0xB9,0x01,0x00,0x00,0x00, 0x53,
    0x48,0x8D,0x05,0,0,0,0, 0x48,0x89,0xFB, 0x45,0x31,0xC0,
    0x48,0x83,0xEC,0x08, 0x48,0x89,0x07, 0xB9,0,0,0,0
};
static const uint8_t kCtorM[] = {
    1, 1,1,1,1, 1,1,1,1,1,1,
    1,1,1,1,1,1, 1,
    1,1,1,0,0,0,0, 1,1,1, 1,1,1,
    1,1,1,1, 1,1,1, 1,0,0,0,0
};

// msgInit (0x269c020): push rbx; cmp qword [rdi+0x38], 0; mov rbx, rdi; je +0x1c
static const uint8_t kInitB[] = {
    0x53, 0x48,0x83,0x7F,0x38,0x00, 0x48,0x89,0xFB, 0x74,0x1C
};
static const uint8_t kInitM[] = {
    1, 1,1,1,1,1, 1,1,1, 1,1
};

// msgDtor (0x2699550): non-deleting ~CProtoBufMsgBase (first match in .text)
static const uint8_t kDtorB[] = {
    0x55, 0x48,0x8D,0x05,0,0,0,0, 0x53, 0x48,0x89,0xFB, 0x48,0x83,0xEC,0x08,
    0x80,0x7F,0x19,0x00, 0x48,0x89,0x07, 0x75,0x17, 0x48,0x83,0x7B,0x48,0x00,
    0x48,0x8B,0x7F,0x38
};
static const uint8_t kDtorM[] = {
    1, 1,1,1,0,0,0,0, 1, 1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1, 1,1, 1,1,1,1,1,
    1,1,1,1
};

// Detour at writer +0x00: first 14 bytes (push r15..rbx; sub rsp, 0x38) are
// position-independent, matching a 14-byte absolute indirect jump.
static constexpr size_t WRITER_PROLOGUE = 0;
static constexpr size_t WRITER_STOLEN   = 14;
static constexpr size_t WRITER_RESUME   = 14;
#else
// 32-bit signatures
static const uint8_t kWriterB[] = {0xE8,0,0,0,0, 0x05,0,0,0,0, 0x55,0x89,0xE5,0x57,0x56,0x53,0x83,0xEC,0x3C,0x8B,0x4D,0x10,0x89,0x45,0xD0,0x85,0xC9,0x0F,0x8E};
static const uint8_t kWriterM[] = {1,0,0,0,0, 1,0,0,0,0, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1};

static const uint8_t kCtorB[] = {0x57,0x56,0x53,0x8B,0x74,0x24,0x10,0xE8,0,0,0,0,0x81,0xC3,0,0,0,0,0x83,0xEC,0x08,0xC7,0x46,0x04,0,0,0,0};
static const uint8_t kCtorM[] = {1,1,1,1,1,1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,1,1,1,1,0,0,0,0};

static const uint8_t kInitB[] = {0x56,0x53,0xE8,0,0,0,0,0x81,0xC3,0,0,0,0,0x83,0xEC,0x04,0x8B,0x74,0x24,0x10,0x8B,0x46,0x20,0x85,0xC0,0x74,0x22};
static const uint8_t kInitM[] = {1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1};

static const uint8_t kDtorB[] = {0x57,0x56,0xE8,0,0,0,0,0x81,0xC6,0,0,0,0,0x53,0x8B,0x5C,0x24,0x10,0x8B,0x53,0x28};
static const uint8_t kDtorM[] = {1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,1,1,1,1,1,1};

static constexpr size_t WRITER_PROLOGUE = 0x0D;
static constexpr size_t WRITER_STOLEN   = 6;
static constexpr size_t WRITER_RESUME   = WRITER_PROLOGUE + WRITER_STOLEN;
#endif

static void* ScanSigRange(uintptr_t start, size_t probeLen,
                          const uint8_t* b, const uint8_t* m, size_t len) {
    if (probeLen < len) return nullptr;
    const uint8_t* s = reinterpret_cast<const uint8_t*>(start);
    const uint8_t* last = s + probeLen - len;
    for (; s <= last; ++s) {
        bool ok = true;
        for (size_t i = 0; i < len; ++i)
            if (m[i] && s[i] != b[i]) { ok = false; break; }
        if (ok) return const_cast<uint8_t*>(s);
    }
    return nullptr;
}

static void* ScanSig(uintptr_t base, size_t size, const uint8_t* b, const uint8_t* m, size_t len) {
    if (size < len) return nullptr;
    const uintptr_t endAddr = base + size;
    const size_t step = 0x10000;
    const size_t pageStep = 0x1000;
    for (uintptr_t chunk = base; chunk < endAddr; chunk += step) {
        size_t chunkLen = (endAddr - chunk > step) ? step : (endAddr - chunk);
        size_t probeLen = (chunk + chunkLen + len <= endAddr) ? (chunkLen + len) : chunkLen;
        if (probeLen < len) continue;
        if (SafeMem::CanRead(reinterpret_cast<const void*>(chunk), probeLen)) {
            if (void* hit = ScanSigRange(chunk, probeLen, b, m, len))
                return hit;
            continue;
        }
        // Fallback to per-page checks so readable pages before a PROT_NONE gap are still scanned.
        uintptr_t chunkEnd = chunk + chunkLen;
        for (uintptr_t pg = chunk; pg < chunkEnd; pg += pageStep) {
            size_t pgLen = (chunkEnd - pg > pageStep) ? pageStep : (chunkEnd - pg);
            size_t pgProbe = (pg + pgLen + len <= endAddr) ? (pgLen + len) : pgLen;
            if (pgProbe >= len && SafeMem::CanRead(reinterpret_cast<const void*>(pg), pgProbe)) {
                if (void* hit = ScanSigRange(pg, pgProbe, b, m, len))
                    return hit;
            } else if (pgLen >= len && SafeMem::CanRead(reinterpret_cast<const void*>(pg), pgLen)) {
                if (void* hit = ScanSigRange(pg, pgLen, b, m, len))
                    return hit;
            }
        }
    }
    return nullptr;
}

static std::atomic<bool> g_captureInstalled{false};
static uint8_t* g_writerStart = nullptr;
static uint8_t* g_hookPoint = nullptr;
static uint8_t  g_savedBytes[16];
static size_t   g_savedLen = 0;
static uint8_t* g_trampoline = nullptr;

// Recorded on the writer's natural entry (rdi on x64, [ebp+8] on x86).
extern "C" void LivePlaytime_CaptureUser(void* pUser) {
    uintptr_t val = reinterpret_cast<uintptr_t>(pUser);
    if (val && !g_pUser.load(std::memory_order_acquire)) {
        g_pUser.store(val, std::memory_order_release);
        LOG("[Stats] Captured CUser=%p for live playtime updates", pUser);
    }
}

static bool MakeWritable(void* addr, size_t len) {
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)(ps - 1);
    uintptr_t endA = (uintptr_t)addr + len;
    size_t pl = ((endA - page) + (ps - 1)) & ~(size_t)(ps - 1);
    return mprotect((void*)page, pl, PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

static bool BuildTrampoline(uint8_t* hookPoint) {
    long ps = sysconf(_SC_PAGESIZE);
    g_trampoline = (uint8_t*)mmap(nullptr, ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_trampoline == MAP_FAILED) { g_trampoline = nullptr; return false; }

    uint8_t* p = g_trampoline;
    auto emit = [&](std::initializer_list<uint8_t> b) { for (uint8_t x : b) *p++ = x; };

#if defined(__x86_64__)
    auto emit64 = [&](uint64_t v) { memcpy(p, &v, 8); p += 8; };

    // At function entry rsp % 16 == 8. Push 9 regs (72 bytes) -> 16-byte aligned.
    emit({0x57});             // push rdi (a1 = CUser)
    emit({0x56});             // push rsi
    emit({0x52});             // push rdx
    emit({0x51});             // push rcx
    emit({0x41, 0x50});       // push r8
    emit({0x41, 0x51});       // push r9
    emit({0x41, 0x52});       // push r10
    emit({0x41, 0x53});       // push r11
    emit({0x50});             // push rax
    emit({0x48, 0xB8}); emit64(reinterpret_cast<uintptr_t>(&LivePlaytime_CaptureUser));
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

    memcpy(p, hookPoint, WRITER_STOLEN);
    p += WRITER_STOLEN;

    uintptr_t resume = reinterpret_cast<uintptr_t>(g_writerStart) + WRITER_RESUME;
    emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});
    emit64(resume);
#else
    auto emit32 = [&](uint32_t v) { *p++=v&0xFF; *p++=(v>>8)&0xFF; *p++=(v>>16)&0xFF; *p++=(v>>24)&0xFF; };

    memcpy(p, hookPoint, WRITER_STOLEN);
    p += WRITER_STOLEN;

    emit({0x60});                                   // pushad
    emit({0xFF, 0x75, 0x08});                       // push dword [ebp+8]  (CUser)
    emit({0xB8}); emit32((uint32_t)(uintptr_t)&LivePlaytime_CaptureUser);
    emit({0xFF, 0xD0});                             // call eax
    emit({0x83, 0xC4, 0x04});                       // add esp, 4
    emit({0x61});                                   // popad

    uintptr_t resume = (uintptr_t)g_writerStart + WRITER_RESUME;
    emit({0x68}); emit32((uint32_t)resume);         // push resume
    emit({0xC3});                                   // ret
#endif
    return true;
}

// Helper: safely find a pointer-sized word `val` in [base, base+size).
static uintptr_t FindWordInRange(uintptr_t base, uintptr_t rangeStart, size_t rangeLen,
                                 uintptr_t val, uintptr_t skipAddr, bool requireZeroBefore) {
    const size_t ptrSz = sizeof(uintptr_t);
    if (rangeLen < ptrSz) return 0;
    uintptr_t start = (rangeStart + ptrSz - 1) & ~(ptrSz - 1);
    uintptr_t limit = (rangeStart + rangeLen) & ~(ptrSz - 1);
    for (uintptr_t addr = start; addr < limit; addr += ptrSz) {
        if (addr == skipAddr) continue;
        if (*reinterpret_cast<const uintptr_t*>(addr) == val) {
            if (requireZeroBefore) {
                if (addr < base + ptrSz) continue;
                if (!SafeMem::CanRead(reinterpret_cast<const void*>(addr - ptrSz), ptrSz))
                    continue;
                if (*reinterpret_cast<const uintptr_t*>(addr - ptrSz) != 0)
                    continue;
            }
            return addr;
        }
    }
    return 0;
}

static uintptr_t FindWordSafe(uintptr_t base, size_t size, uintptr_t val,
                              uintptr_t skipAddr = 0, bool requireZeroBefore = false) {
    const uintptr_t endAddr = base + size;
    const size_t step = 0x10000;
    const size_t pageStep = 0x1000;
    const size_t ptrSz = sizeof(uintptr_t);

    for (uintptr_t chunk = base; chunk < endAddr; chunk += step) {
        size_t chunkLen = (endAddr - chunk > step) ? step : (endAddr - chunk);
        if (chunkLen < ptrSz) continue;
        if (SafeMem::CanRead(reinterpret_cast<const void*>(chunk), chunkLen)) {
            if (uintptr_t hit = FindWordInRange(base, chunk, chunkLen, val, skipAddr, requireZeroBefore))
                return hit;
            continue;
        }
        uintptr_t chunkEnd = chunk + chunkLen;
        for (uintptr_t pg = chunk; pg < chunkEnd; pg += pageStep) {
            size_t pgLen = (chunkEnd - pg > pageStep) ? pageStep : (chunkEnd - pg);
            if (pgLen < ptrSz || !SafeMem::CanRead(reinterpret_cast<const void*>(pg), pgLen))
                continue;
            if (uintptr_t hit = FindWordInRange(base, pg, pgLen, val, skipAddr, requireZeroBefore))
                return hit;
        }
    }
    return 0;
}

static uintptr_t FindBytesInRange(uintptr_t base, uintptr_t rangeStart, size_t probeLen,
                                  const char* needle, size_t needleLen, bool skipPrecededByI) {
    if (probeLen < needleLen) return 0;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(rangeStart);
    const uint8_t* last = p + probeLen - needleLen;
    while (p <= last) {
        const uint8_t* hit = static_cast<const uint8_t*>(
            memchr(p, needle[0], static_cast<size_t>(last - p) + 1));
        if (!hit) break;
        if (memcmp(hit, needle, needleLen) == 0) {
            if (!skipPrecededByI || hit == reinterpret_cast<const uint8_t*>(base) || *(hit - 1) != 'I')
                return reinterpret_cast<uintptr_t>(hit);
        }
        p = hit + 1;
    }
    return 0;
}

static uintptr_t FindBytesSafe(uintptr_t base, size_t size, const char* needle,
                               size_t needleLen, bool skipPrecededByI = false) {
    const uintptr_t endAddr = base + size;
    const size_t step = 0x10000;
    const size_t pageStep = 0x1000;
    for (uintptr_t chunk = base; chunk < endAddr; chunk += step) {
        size_t chunkLen = (endAddr - chunk > step) ? step : (endAddr - chunk);
        size_t probeLen = (chunk + chunkLen + needleLen <= endAddr) ? (chunkLen + needleLen) : chunkLen;
        if (probeLen < needleLen) continue;
        if (SafeMem::CanRead(reinterpret_cast<const void*>(chunk), probeLen)) {
            if (uintptr_t hit = FindBytesInRange(base, chunk, probeLen, needle, needleLen, skipPrecededByI))
                return hit;
            continue;
        }
        uintptr_t chunkEnd = chunk + chunkLen;
        for (uintptr_t pg = chunk; pg < chunkEnd; pg += pageStep) {
            size_t pgLen = (chunkEnd - pg > pageStep) ? pageStep : (chunkEnd - pg);
            size_t pgProbe = (pg + pgLen + needleLen <= endAddr) ? (pgLen + needleLen) : pgLen;
            if (pgProbe >= needleLen && SafeMem::CanRead(reinterpret_cast<const void*>(pg), pgProbe)) {
                if (uintptr_t hit = FindBytesInRange(base, pg, pgProbe, needle, needleLen, skipPrecededByI))
                    return hit;
            } else if (pgLen >= needleLen && SafeMem::CanRead(reinterpret_cast<const void*>(pg), pgLen)) {
                if (uintptr_t hit = FindBytesInRange(base, pg, pgLen, needle, needleLen, skipPrecededByI))
                    return hit;
            }
        }
    }
    return 0;
}

// Resolve vtable and descriptor from RTTI (survives Steam updates on both x86 and x64).
static bool ResolveVtableAndDescriptor(uintptr_t base, size_t size) {
    constexpr size_t ptrSz = sizeof(uintptr_t);

    static const char kRttiName[] = "12CProtoBufMsgI35CPlayer_GetLastPlayedTimes_ResponseE";
    uintptr_t nameAddr = FindBytesSafe(base, size, kRttiName, sizeof(kRttiName) - 1);
    if (!nameAddr) {
        LOG("[Stats] LivePlaytime: RTTI name string not found");
        return false;
    }

    uintptr_t nameField = FindWordSafe(base, size, nameAddr);
    if (!nameField || nameField < base + ptrSz) {
        LOG("[Stats] LivePlaytime: typeinfo not found for RTTI name at %p", (void*)nameAddr);
        return false;
    }
    uintptr_t tiAddr = nameField - ptrSz;

    uintptr_t tiField = FindWordSafe(base, size, tiAddr, 0, true);
    if (!tiField) {
        LOG("[Stats] LivePlaytime: vtable not found for typeinfo at %p", (void*)tiAddr);
        return false;
    }
    uintptr_t vptr = tiField + ptrSz;
    g_respWrapperVt = vptr;
    LOG("[Stats] LivePlaytime: RTTI-resolved vptr=%p (typeinfo=%p)", (void*)vptr, (void*)tiAddr);

    static const char kRawRttiName[] = "35CPlayer_GetLastPlayedTimes_Response";
    uintptr_t rawNameAddr = FindBytesSafe(base, size, kRawRttiName, sizeof(kRawRttiName) - 1, true);
    if (!rawNameAddr) {
        LOG("[Stats] LivePlaytime: raw Response RTTI name not found");
        return false;
    }

    uintptr_t rawNameField = FindWordSafe(base, size, rawNameAddr);
    if (!rawNameField || rawNameField < base + ptrSz) {
        LOG("[Stats] LivePlaytime: raw Response typeinfo not found");
        return false;
    }
    uintptr_t rawTiAddr = rawNameField - ptrSz;

    uintptr_t rawTiField = FindWordSafe(base, size, rawTiAddr, 0, true);
    if (!rawTiField) {
        LOG("[Stats] LivePlaytime: raw Response vtable not found");
        return false;
    }
    uintptr_t rawVptr = rawTiField + ptrSz;

    // Default instance / descriptor lives in .data/.bss with its first word == rawVptr.
    uintptr_t descAddr = FindWordSafe(base, size, rawVptr, rawTiField);
    if (!descAddr) {
        LOG("[Stats] LivePlaytime: descriptor pointer not found for raw vptr %p", (void*)rawVptr);
        return false;
    }
    g_respDescriptor = descAddr;
    LOG("[Stats] LivePlaytime: RTTI-resolved descriptor=%p (rawVptr=%p)", (void*)descAddr, (void*)rawVptr);
    return true;
}

bool Resolve(uintptr_t base, size_t size, ParseFromArrayFn parse) {
    g_base = base;
    g_parseFromArray = parse;

    void* writer = ScanSig(base, size, kWriterB, kWriterM, sizeof(kWriterB));
    void* ctor   = ScanSig(base, size, kCtorB,   kCtorM,   sizeof(kCtorB));
    void* init   = ScanSig(base, size, kInitB,   kInitM,   sizeof(kInitB));
    void* dtor   = ScanSig(base, size, kDtorB,   kDtorM,   sizeof(kDtorB));

    if (!writer || !ctor || !init || !dtor) {
        LOG("[Stats] LivePlaytime: signature scan incomplete (writer=%p ctor=%p init=%p dtor=%p) -- live UI updates disabled",
            writer, ctor, init, dtor);
        return false;
    }

    g_writerStart = (uint8_t*)writer;
    g_msgCtor = (MsgCtorFn)ctor;
    g_msgInit = (MsgInitFn)init;
    g_msgDtor = (MsgDtorFn)dtor;

    if (!ResolveVtableAndDescriptor(base, size)) {
        LOG("[Stats] LivePlaytime: vtable/descriptor resolution failed -- live UI updates disabled");
        return false;
    }

    LOG("[Stats] LivePlaytime resolved: writer=%p ctor=%p init=%p dtor=%p",
        writer, ctor, init, dtor);
    return true;
}

bool InstallUserCapture() {
    if (!g_writerStart) return false;
    bool expected = false;
    if (!g_captureInstalled.compare_exchange_strong(expected, true)) return true;

    g_hookPoint = g_writerStart + WRITER_PROLOGUE;
    if (!BuildTrampoline(g_hookPoint)) {
        g_captureInstalled.store(false);
        return false;
    }
    g_savedLen = WRITER_STOLEN;
    memcpy(g_savedBytes, g_hookPoint, g_savedLen);
    if (!MakeWritable(g_hookPoint, g_savedLen)) {
        g_captureInstalled.store(false);
        return false;
    }

#if defined(__x86_64__)
    static const uint8_t kAbsJmp[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t target = reinterpret_cast<uintptr_t>(g_trampoline);
    memcpy(g_hookPoint, kAbsJmp, 6);
    memcpy(g_hookPoint + 6, &target, 8);
    for (size_t i = 14; i < g_savedLen; ++i) g_hookPoint[i] = 0x90;
#else
    int32_t rel = (int32_t)((uintptr_t)g_trampoline - ((uintptr_t)g_hookPoint + 5));
    g_hookPoint[0] = 0xE9;
    memcpy(g_hookPoint + 1, &rel, 4);
    for (size_t i = 5; i < g_savedLen; ++i) g_hookPoint[i] = 0x90;
#endif
    __builtin___clear_cache((char*)g_hookPoint, (char*)g_hookPoint + g_savedLen);
    LOG("[Stats] LivePlaytime CUser-capture detour installed at %p", g_hookPoint);
    return true;
}

void RemoveUserCapture() {
    if (!g_captureInstalled.load(std::memory_order_acquire)) return;
    if (g_hookPoint && MakeWritable(g_hookPoint, g_savedLen)) {
        memcpy(g_hookPoint, g_savedBytes, g_savedLen);
        __builtin___clear_cache((char*)g_hookPoint, (char*)g_hookPoint + g_savedLen);
    }
    g_captureInstalled.store(false, std::memory_order_release);
}

bool Ready() {
    return g_msgCtor && g_msgInit && g_msgDtor && g_parseFromArray &&
           g_pUser.load(std::memory_order_acquire) != 0;
}

void Apply(const std::vector<uint8_t>& respBody) {
    if (respBody.empty() || !Ready()) return;
    const auto eligible = StatsEligibility::FilterLastPlayed(respBody);
    if (eligible.empty()) return;
    void* pUser = reinterpret_cast<void*>(g_pUser.load(std::memory_order_acquire));

    uintptr_t wrapper[WRAP_WORDS] = {0};

    SafeMem::FaultGuard guard;
    if (SAFEMEM_TRY_CALL() != 0) {
        LOG("[Stats] LivePlaytime::Apply crashed in steamclient call -- skipped");
        return;
    }

    g_msgCtor(wrapper, 0, 0);
    wrapper[0] = g_respWrapperVt;
    wrapper[1] = g_respDescriptor;
    g_msgInit(wrapper);

    void* inner = reinterpret_cast<void*>(wrapper[WRAP_INNER_SLOT]);
    if (!inner) {
        SafeMem::FaultGuard::Disarm();
        LOG("[Stats] LivePlaytime::Apply: inner body alloc failed");
        return;
    }

    if (!g_parseFromArray(inner, eligible.data(), (int)eligible.size())) {
        LOG("[Stats] LivePlaytime::Apply: ParseFromArray failed (%zu bytes)", respBody.size());
        g_msgDtor(wrapper);
        SafeMem::FaultGuard::Disarm();
        return;
    }

    uintptr_t arrayBase = *reinterpret_cast<uintptr_t*>(
        static_cast<uint8_t*>(inner) + RESP_OFF_GAMES_ARRAY);
    int count = *reinterpret_cast<int*>(
        static_cast<uint8_t*>(inner) + RESP_OFF_GAMES_COUNT);
    void* games = arrayBase ? reinterpret_cast<void*>(arrayBase + RESP_ARRAY_HDR_BYTES) : nullptr;

    if (games && count > 0) {
        auto writer = reinterpret_cast<WriterFn>(g_writerStart);
        writer(pUser, games, count);
        LOG("[Stats] LivePlaytime::Apply: pushed %d game(s) to live client map", count);
    } else {
        LOG("[Stats] LivePlaytime::Apply: no games parsed (count=%d)", count);
    }

    g_msgDtor(wrapper);
    SafeMem::FaultGuard::Disarm();
}

// ── Net-thread-safe queue ──────────────────────────────────────────────────
static std::queue<std::vector<uint8_t>> g_queue;
static std::mutex g_queueMutex;

void Queue(const std::vector<uint8_t>& respBody) {
    if (respBody.empty()) return;
    std::lock_guard<std::mutex> lock(g_queueMutex);
    g_queue.push(respBody);
}

void DrainOnNetThread() {
    if (!Ready()) return;
    std::vector<std::vector<uint8_t>> batch;
    {
        std::lock_guard<std::mutex> lock(g_queueMutex);
        while (!g_queue.empty()) {
            batch.push_back(std::move(g_queue.front()));
            g_queue.pop();
        }
    }
    for (auto& body : batch)
        Apply(body);
}

} // namespace LivePlaytime
