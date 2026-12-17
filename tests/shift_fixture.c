#include <stdint.h>
#if defined(_WIN32)
#define DEMO __declspec(dllexport)
#elif defined(PE_FIXTURE)
#define DEMO __attribute__((ms_abi,noinline))
#else
#define DEMO __attribute__((noinline))
#endif

DEMO uint32_t shift_left(uint32_t count,uint32_t x) { return x << (count & 31); }
DEMO uint32_t shift_right(uint32_t count,uint32_t x) { return x >> (count & 31); }
DEMO uint32_t sign_shift(uint32_t count,uint32_t x) { return (uint32_t)((int32_t)x >> (count & 31)); }
DEMO uint64_t shift_wide(uint32_t count,uint64_t x) { return x >> (count & 63); }
DEMO uint64_t sign_wide(uint32_t count,uint64_t x) { return (uint64_t)((int64_t)x >> (count & 63)); }
DEMO uint64_t wide_left(uint32_t count,uint64_t x) { return x << (count & 63); }
DEMO uint32_t constant_step(uint32_t x) { return x >> 1; }
DEMO uint64_t constant_wide(uint64_t x) { return x << 13; }
DEMO uint32_t masks(uint32_t x,uint32_t y) { return (x & 0x7ff1u) | y; }
DEMO uint64_t bit_union(uint64_t x,uint64_t y,uint64_t z) { return (x & y) | z; }
DEMO uint32_t choose_shift(uint32_t count,uint32_t x,uint32_t fallback) {
    uint32_t shifted=x<<(count&31);
    return shifted==0 ? fallback : shifted;
}

#if !defined(_WIN32)
#ifdef PE_FIXTURE
/* Hand-authored benign ABI probes to exercise flags a compiler can optimize
   away in ordinary C. No memory accesses or external calls. */
__asm__(
".globl carry_zero\n"
"carry_zero:\n"
" mov %edx,%eax\n"
" test %r8d,%r8d\n"
" shl %cl,%eax\n"
" cmove %r9d,%eax\n"
" ret\n"
".globl zero_join\n"
"zero_join:\n"
" mov %edx,%eax\n"
" test %r8d,%r8d\n"
" je 1f\n"
" and $7,%eax\n"
" jmp 2f\n"
"1:\n"
" or $0x400,%eax\n"
"2:\n"
" shl %cl,%eax\n"
" cmove %r9d,%eax\n"
" ret\n"
".globl unknown_zero\n"
"unknown_zero:\n"
" mov %edx,%eax\n"
" shl %cl,%eax\n"
" cmove %r8d,%eax\n"
" ret\n"
".globl other_flags\n"
"other_flags:\n"
" mov %edx,%eax\n"
" shl %cl,%eax\n"
" cmp $0,%eax\n"
" cmovl %r9d,%eax\n"
" ret\n"
);
#else
DEMO uint32_t carry_zero(uint32_t count,uint32_t x,uint32_t probe,uint32_t fallback) {
    count &= 31;
    const uint32_t y=x<<count;
    return (count ? y==0 : probe==0) ? fallback : y;
}
DEMO uint32_t zero_join(uint32_t count,uint32_t x,uint32_t probe,uint32_t fallback) {
    count &= 31;
    uint32_t y=probe ? x&7 : x|0x400;
    const uint32_t z=y<<count;
    return (count ? z==0 : y==0) ? fallback : z;
}
#endif
#endif
