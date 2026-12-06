/* Regression test for AMODE-31 execution and 31-bit LE heap (__malloc31):
   1. Allocates a 31-bit block via __malloc31() and frees it via free()
      (verifies 8-byte "HANQ" 31-bit LE heap header recognition).
   2. Enters SAM31, dereferences a 31-bit pointer whose upper 32 bits and
      bit 31 contain non-zero garbage (0x00000050_80000000 | addr31),
      exercises LA, BAKR/MSTA/ESTA/PR, and returns via SAM64. */
#define _ALL_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static uint32_t run_amode31(uint32_t *buf31)
{
   uint64_t dirty = 0x0000005080000000ULL | (uint64_t)(uintptr_t)buf31;
   uint32_t val = 0;
   uint32_t esta_lo = 0;

   /* Store magic in buf31[0] and buf31[1] from 64-bit mode */
   buf31[0] = 0x11223344U;
   buf31[1] = 0x55667788U;

   /* Run in AMODE-31 with dirty high bits + bit 31 set in base register:
      - L  r2, 4(r3)  reads buf31[1] via 31-bit masked effective address
      - LA r3, 0(r3)  masks low 32 bits to 31-bit address
      - BAKR 0, 0 / MSTA r0 / ESTA r0, r14 / PR exercises emulated linkage stack */
   __asm__ __volatile__(
      "   lgr   3,%2\n"
      "   llilf 0,305419896\n"     /* 0x12345678 */
      "   llilf 1,2596069104\n"    /* 0x9abcdef0 */
      "   lghi  14,3\n"            /* ESTA code 3 = modifiable area */
      "   sam31\n"
      "   l     2,4(,3)\n"         /* must mask dirty -> buf31+4 */
      "   la    3,0(,3)\n"         /* must clear bit 31 in low word */
      "   a     2,0(,3)\n"         /* + buf31[0] = 0x6688aacc */
      "   basr  15,0\n"
      "   ahi   15,30\n"            /* 4+4+4+4+4+4+4+2 = 30 -> lands on sam64 */
      "   bakr  15,0\n"            /* stacks sam64 as PR return addr */
      "   msta  0\n"
      "   lghi  0,0\n"
      "   lghi  1,0\n"
      "   esta  0,14\n"            /* extracts mod[0..1] into r0, r1 */
      "   lgr   0,2\n"             /* r0 = sum; r0 and r1 are preserved by PR */
      "   pr\n"
      "   sam64\n"
      "   lr    %0,0\n"
      "   lr    %1,1\n"
      : "=&r"(val), "=&r"(esta_lo)
      : "r"(dirty)
      : "0", "1", "2", "3", "14", "15", "cc", "memory"
   );
   return (esta_lo == 0x9abcdef0U) ? val : 0U;
}

int main(void)
{
   uint32_t *buf31 = (uint32_t *)__malloc31(64);
   uint32_t res;
   if (!buf31 || ((uintptr_t)buf31 >= 0x80000000ULL)) {
      fprintf(stderr, "__malloc31 failed: %p\n", (void *)buf31);
      return 1;
   }
   res = run_amode31(buf31);
   free(buf31);
   printf("amode31: res=0x%08x\n", res);
   return (res == 0x6688aaccU) ? 0 : 2;
}
