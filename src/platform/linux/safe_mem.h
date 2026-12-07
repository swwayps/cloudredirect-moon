#pragma once

#include <cerrno>
#include <csignal>
#include <csetjmp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <unistd.h>

namespace SafeMem {

// Probe readability via write() to /dev/null. The kernel validates the user
// buffer and returns EFAULT without delivering SIGSEGV, and it is allowed
// inside pressure-vessel / seccomp sandboxes where process_vm_readv may not be.
inline bool CanRead(const void* addr, size_t len) {
    if (!addr || len == 0) return false;
    static std::once_flag s_once;
    static int s_devnull = -1;
    std::call_once(s_once, []() {
        s_devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
    });
    if (s_devnull < 0) return false;

    const uint8_t* p = static_cast<const uint8_t*>(addr);
    size_t remaining = len;
    while (remaining > 0) {
        size_t chunk = remaining > 0x100000 ? 0x100000 : remaining;
        ssize_t n;
        do {
            n = write(s_devnull, p, chunk);
        } while (n < 0 && errno == EINTR);
        if (n != static_cast<ssize_t>(chunk))
            return false;
        p += chunk;
        remaining -= chunk;
    }
    return true;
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
