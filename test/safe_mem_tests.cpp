#include "safe_mem.h"

#include <cstdio>
#include <cstdlib>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__);   \
            return 1;                                                      \
        }                                                                  \
    } while (0)

int main() {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));

    CHECK(!SafeMem::CanRead(nullptr, 1), "nullptr must not be readable");

    // 70 pages (>64-page iovec batch) with a PROT_NONE guard page in the middle.
    const size_t totalPages = 70;
    void* mem = mmap(nullptr, totalPages * ps, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED, "mmap succeeded");
    auto* base = static_cast<uint8_t*>(mem);

    CHECK(!SafeMem::CanRead(base, 0), "zero length must return false");
    CHECK(SafeMem::CanRead(base, totalPages * ps), "all 70 readable pages pass across batches");
    CHECK(SafeMem::CanRead(base + 17, 64 * ps + 123), "unaligned multi-batch span passes");

    // Place a PROT_NONE guard page at page 3.
    CHECK(mprotect(base + 3 * ps, ps, PROT_NONE) == 0, "mprotect PROT_NONE succeeded");
    CHECK(!SafeMem::CanRead(base + 3 * ps, 1), "PROT_NONE page rejected");
    CHECK(!SafeMem::CanRead(base, 4 * ps), "span ending on PROT_NONE rejected");
    CHECK(!SafeMem::CanRead(base + 2 * ps + ps - 4, 8), "span crossing into PROT_NONE rejected");
    CHECK(!SafeMem::CanRead(base, totalPages * ps), "70-page span with PROT_NONE rejected");

    // Confirm pipe stayed cleanly drained and subsequent readable probes still work.
    CHECK(SafeMem::CanRead(base, 3 * ps), "prefix before PROT_NONE still readable");
    CHECK(SafeMem::CanRead(base + 4 * ps, (totalPages - 4) * ps), "suffix after PROT_NONE still readable");

    // Unmapped region test.
    void* unmapped = mmap(nullptr, ps, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(unmapped != MAP_FAILED, "mmap for unmap test succeeded");
    CHECK(munmap(unmapped, ps) == 0, "munmap succeeded");
    CHECK(!SafeMem::CanRead(unmapped, 1), "unmapped page rejected");

    // Overflow guard test.
    CHECK(!SafeMem::CanRead(base, SIZE_MAX), "overflowing length rejected");

    munmap(mem, totalPages * ps);
    std::printf("ALL safe_mem_tests PASSED\n");
    return 0;
}
