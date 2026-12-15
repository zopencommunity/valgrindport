/* Rewind v0.14 test: real s390x hardware AP (0xFA) S0C7 Data Exception!
   1. Performs a valid COMP-3 packed-decimal addition (+1000 + +250 = +1250).
   2. Clobbers the COMP-3 addend with EBCDIC spaces (0x40404040).
   3. Executes hardware AP -> raises SIGFPE (S0C7 Data Exception).
   Rewind Auto-S0C7 automatically decodes the faulting AP instruction,
   identifies the bad 0x40 sign/digit nibble, and blames clobber_packed_field(). */
#include <stdio.h>
#include <stdint.h>

static volatile unsigned char g_acc[4] = { 0x00, 0x01, 0x00, 0x0C }; /* +1000 */
static volatile unsigned char g_add[4] = { 0x00, 0x00, 0x25, 0x0C }; /* +250  */

__attribute__((noinline))
static void do_packed_add ( volatile unsigned char* dst,
                            volatile unsigned char* src )
{
   __asm__ __volatile__(
      " ap 0(4,%0),0(4,%1)\n"
      :
      : "a"(dst), "a"(src)
      : "memory", "cc"
   );
}

__attribute__((noinline))
static void clobber_packed_field ( void )
{
   g_add[0] = 0x40; /* EBCDIC space */
   g_add[1] = 0x40;
   g_add[2] = 0x40;
   g_add[3] = 0x40;
}

int main ( void )
{
   do_packed_add(g_acc, g_add);
   printf("v14 before S0C7: acc=%02x%02x%02x%02x\n",
          g_acc[0], g_acc[1], g_acc[2], g_acc[3]);
   fflush(stdout);
   clobber_packed_field();
   do_packed_add(g_acc, g_add); /* triggers real hardware S0C7 (SIGFPE) */
   return 0;
}
