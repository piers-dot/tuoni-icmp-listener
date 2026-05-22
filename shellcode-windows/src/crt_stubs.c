/*
 * Minimal CRT stubs for freestanding shellcode.
 *
 * GCC sometimes emits calls to memcpy/memset/memmove even with
 * -fno-builtin, because struct copies use these under the hood.
 * Provide minimal implementations so the linker doesn't complain.
 *
 * Also provides __chkstk_ms for functions with >4KB stack frames.
 */

#include <stddef.h>
#include <stdint.h>

void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (n--) {
        if (*pa != *pb) return *pa - *pb;
        pa++; pb++;
    }
    return 0;
}

size_t strlen(const char *s)
{
    size_t len = 0;
    while (*s++) len++;
    return len;
}

/*
 * 64-bit division/modulo helpers for x86 (32-bit).
 *
 * GCC emits calls to __udivdi3 / __umoddi3 when dividing uint64_t
 * on a 32-bit target.  Normally libgcc supplies these, but we have
 * no standard library in freestanding shellcode.
 *
 * Algorithm: bit-by-bit long division (O(64) iterations).
 * Slow but correct, and the divisors we actually use (10000000, 86400, 10)
 * are only hit once at startup, so performance doesn't matter.
 */
#ifndef _WIN64
typedef unsigned long long u64;

u64 __udivdi3(u64 n, u64 d)
{
    if (d == 0) return 0;
    u64 q = 0, r = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) { r -= d; q |= (u64)1 << i; }
    }
    return q;
}

u64 __umoddi3(u64 n, u64 d)
{
    if (d == 0) return 0;
    u64 r = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) r -= d;
    }
    return r;
}

u64 __udivmoddi4(u64 n, u64 d, u64 *rem)
{
    if (d == 0) { if (rem) *rem = 0; return 0; }
    u64 q = 0, r = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) { r -= d; q |= (u64)1 << i; }
    }
    if (rem) *rem = r;
    return q;
}
#endif /* !_WIN64 */

/*
 * __chkstk_ms: Windows stack probing function.
 * Called by GCC when a function allocates >4KB on the stack.
 * The function must touch each page to avoid guard page faults.
 *
 * On entry: rax = total bytes to allocate
 * Must preserve all registers except rax.
 */
#ifdef _WIN64
__attribute__((naked))
void ___chkstk_ms(void)
{
    __asm__ volatile (
        "push   %%rcx\n"
        "push   %%rax\n"
        "cmp    $0x1000, %%rax\n"
        "lea    16(%%rsp), %%rcx\n"  /* rcx = original rsp */
        "jb     2f\n"
        "1:\n"
        "sub    $0x1000, %%rcx\n"
        "test   %%rcx, (%%rcx)\n"    /* touch the page */
        "sub    $0x1000, %%rax\n"
        "cmp    $0x1000, %%rax\n"
        "ja     1b\n"
        "2:\n"
        "sub    %%rax, %%rcx\n"
        "test   %%rcx, (%%rcx)\n"
        "pop    %%rax\n"
        "pop    %%rcx\n"
        "ret\n"
        ::: "memory"
    );
}
#else
__attribute__((naked))
void ___chkstk_ms(void)
{
    __asm__ volatile (
        "push   %%ecx\n"
        "push   %%eax\n"
        "cmp    $0x1000, %%eax\n"
        "lea    12(%%esp), %%ecx\n"
        "jb     2f\n"
        "1:\n"
        "sub    $0x1000, %%ecx\n"
        "test   %%ecx, (%%ecx)\n"
        "sub    $0x1000, %%eax\n"
        "cmp    $0x1000, %%eax\n"
        "ja     1b\n"
        "2:\n"
        "sub    %%eax, %%ecx\n"
        "test   %%ecx, (%%ecx)\n"
        "pop    %%eax\n"
        "pop    %%ecx\n"
        "ret\n"
        ::: "memory"
    );
}
#endif
