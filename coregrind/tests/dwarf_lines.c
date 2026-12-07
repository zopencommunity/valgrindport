/* Regression test for z/OS Program Object embedded DWARF reader (readzos.c):
   - Source file & exact line numbers in executables (default & -O2 -g)
   - Inlined function frames (--read-inline-info=yes)
   - Source file & exact line numbers in -g shared DLLs (B_TEXT + C_CODE64 bias) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int dwarf_dll_bug(int n);

static volatile char *volatile gsink;

static __attribute__((always_inline)) inline void inline_overflow(volatile char *p)
{
    p[16] = 42;   /* line 15: overflow inside inlined function */
}

__attribute__((noinline)) static void outer_caller(int n)
{
    volatile char *q = malloc(n);   /* line 20: allocation site */
    gsink = q;
    inline_overflow(q);             /* line 22: inline call site */
    free((void *)q);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "dll") == 0) {
        int r = dwarf_dll_bug(5);   /* line 29: call into -g DLL */
        printf("dwarf: dll r=%d\n", r);
        return 0;
    }
    outer_caller(argc > 99 ? argc : 16);   /* line 33: call into outer_caller */
    printf("dwarf: inl %p\n", (void *)gsink);
    return 0;
}
