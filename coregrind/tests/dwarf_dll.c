/* Shared DLL compiled with -g to verify z/OS Program Object DWARF line numbers
   when B_TEXT precedes C_CODE64 in a shared library. */
#include <stdlib.h>

__attribute__((visibility("default"), noinline))
int dwarf_dll_bug(int n)
{
    volatile char *p = malloc(8);
    p[8] = (char)n;   /* line 9: 1-byte overflow in DLL */
    free((void *)p);
    return n + 1;
}
