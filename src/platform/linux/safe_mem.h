#pragma once

#include <cerrno>
#include <csignal>
#include <csetjmp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <sys/uio.h>
#include <unistd.h>

namespace SafeMem {

// Probe readability via writev() into a non-blocking pipe (1 byte per page).
// Unlike /dev/null (whose Linux write_null() returns count without reading user
// memory), pipe writes call copy_from_user() and fail with EFAULT on unmapped
// or PROT_NONE pages without delivering SIGSEGV, while remaining allowed inside
// pressure-vessel / seccomp sandboxes.
inline bool CanRead(const void* addr, size_t len) {
    if (!addr || len == 0) return false;
    const uintptr_t start = reinterpret_cast<uintptr_t>(addr);
    if (len - 1 > UINTPTR_MAX - start) return false;
    const uintptr_t lastByte = start + len - 1;

    static std::mutex s_pipeMutex;
    static int s_pipeFds[2] = {-1, -1};
    static uintptr_t s_pageSize = 4096;
    static std::once_flag s_once;
    std::call_once(s_once, []() {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps > 0 && (ps & (ps - 1)) == 0) {
            s_pageSize = static_cast<uintptr_t>(ps);
        }
        if (pipe2(s_pipeFds, O_CLOEXEC | O_NONBLOCK) != 0) {
            s_pipeFds[0] = -1;
            s_pipeFds[1] = -1;
        }
    });
    if (s_pipeFds[0] < 0 || s_pipeFds[1] < 0) return false;

    const uintptr_t pageMask = ~(s_pageSize - 1);
    const uintptr_t firstPage = start & pageMask;
    const uintptr_t lastPage = lastByte & pageMask;

    std::lock_guard<std::mutex> lock(s_pipeMutex);
    constexpr int kMaxIov = 64;
    struct iovec iov[kMaxIov];
    uint8_t drain[kMaxIov];

    uintptr_t cur = firstPage;
    for (;;) {
        int count = 0;
        bool done = false;
        while (count < kMaxIov) {
            iov[count].iov_base = reinterpret_cast<void*>(cur);
            iov[count].iov_len = 1;
            ++count;
            if (cur == lastPage) {
                done = true;
                break;
            }
            cur += s_pageSize;
        }

        ssize_t written;
        do {
            written = writev(s_pipeFds[1], iov, count);
        } while (written < 0 && errno == EINTR);

        if (written > 0) {
            ssize_t toDrain = written;
            while (toDrain > 0) {
                ssize_t r;
                do {
                    r = read(s_pipeFds[0], drain, static_cast<size_t>(toDrain));
                } while (r < 0 && errno == EINTR);
                if (r <= 0) break;
                toDrain -= r;
            }
        }

        if (written != static_cast<ssize_t>(count)) {
            return false;
        }
        if (done) {
            return true;
        }
    }
}

// Safely copy `len` bytes from `src` into `dst` after probing readability.
inline bool SafeCopy(const void* src, void* dst, size_t len) {
    if (!src || !dst || len == 0) return false;
    if (!CanRead(src, len)) return false;
    std::memcpy(dst, src, len);
    return true;
}

// Thread-safe, ref-counted signal fault guard for foreign calls into
// steamclient.so (protobuf helpers, KV injector, live playtime writer).
//
// Previous per-file guards stored sigjmp_buf and active flags in process-global
// statics with SA_RESETHAND. If any other thread faulted while a guard was
// active, the signal handler executed on that other thread and called
// siglongjmp() targeting the guarded thread's stack -- which glibc's
// __longjmp_chk immediately aborts with __fortify_fail.
//
// Using thread_local jump buffers + a ref-counted process-wide handler that
// chains to the previous sigaction for unguarded threads prevents cross-thread
// or stale-frame siglongjmp completely.
namespace detail {

inline thread_local sigjmp_buf t_jmpBuf;
inline thread_local volatile sig_atomic_t t_active = 0;

inline std::mutex g_sigMutex;
inline int g_refCount = 0;
inline struct sigaction g_prevSegv = {};
inline struct sigaction g_prevBus = {};

inline void FaultSignalHandler(int sig, siginfo_t* info, void* uctx) {
    if (t_active) {
        t_active = 0;
        siglongjmp(t_jmpBuf, sig ? sig : 1);
    }

    // Not an active guarded call on this thread: chain to the previous handler.
    const struct sigaction& prev = (sig == SIGBUS) ? g_prevBus : g_prevSegv;
    if ((prev.sa_flags & SA_SIGINFO) && prev.sa_sigaction) {
        prev.sa_sigaction(sig, info, uctx);
        return;
    }
    if (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN && prev.sa_handler != nullptr) {
        prev.sa_handler(sig);
        return;
    }

    // Restore default disposition and re-raise so the OS/Breakpad handles it.
    struct sigaction dfl = {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, nullptr);
    raise(sig);
}

inline void AcquireHandlers() {
    std::lock_guard<std::mutex> lock(g_sigMutex);
    if (g_refCount == 0) {
        struct sigaction sa = {};
        sa.sa_sigaction = FaultSignalHandler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigaction(SIGSEGV, &sa, &g_prevSegv);
        sigaction(SIGBUS, &sa, &g_prevBus);
    }
    ++g_refCount;
}

inline void ReleaseHandlers() {
    std::lock_guard<std::mutex> lock(g_sigMutex);
    if (g_refCount > 0 && --g_refCount == 0) {
        sigaction(SIGSEGV, &g_prevSegv, nullptr);
        sigaction(SIGBUS, &g_prevBus, nullptr);
    }
}

} // namespace detail

class FaultGuard {
public:
    FaultGuard() : m_wasActive(detail::t_active) {
        detail::AcquireHandlers();
    }
    ~FaultGuard() {
        detail::t_active = m_wasActive;
        detail::ReleaseHandlers();
    }

    FaultGuard(const FaultGuard&) = delete;
    FaultGuard& operator=(const FaultGuard&) = delete;

    // Must be called in the same stack frame as the guarded call, right before
    // invoking the foreign function. Returns 0 normally, or the signal number
    // if a fault was caught on this thread.
    static sigjmp_buf& JmpBuf() { return detail::t_jmpBuf; }
    static void Arm() { detail::t_active = 1; }
    static void Disarm() { detail::t_active = 0; }

private:
    sig_atomic_t m_wasActive;
};

} // namespace SafeMem

// Usage:
//   SafeMem::FaultGuard guard;
//   int sig = SAFEMEM_TRY_CALL();
//   if (sig != 0) { ... handle fault ... }
//   ... foreign call ...
//   SafeMem::FaultGuard::Disarm();
#define SAFEMEM_TRY_CALL() \
    (SafeMem::FaultGuard::Arm(), sigsetjmp(SafeMem::FaultGuard::JmpBuf(), 1))
