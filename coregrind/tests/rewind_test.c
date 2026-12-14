/* Rewind tool test on z/OS:
   - Mutates a global 64-bit target across three distinct functions
     (step_init -> step_update -> step_corrupt) so rewind can trace
     reverse watchpoints, roll memory backward & forward, and walk
     the restored XPLINK-64 DWARF call stack at each past write.
   - Mode "crash": dereferences a corrupted pointer causing SIGSEGV
     so rewind's automatic post-mortem crash report runs.
*/
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

volatile uint64_t rw_target = 0;
volatile uint64_t rw_ebcdic = 0;

__attribute__((noinline))
static void step_init(void)
{
   rw_target = 0x1111111122222222ULL;
   /* "HTTP ABC" in CP1047 EBCDIC */
   rw_ebcdic = 0xC8E3E3D740C1C2C3ULL;
}

__attribute__((noinline))
static void step_update(uint64_t tag)
{
   (void)tag;
   rw_target = 0x3333333344444444ULL;
}

__attribute__((noinline))
static void step_corrupt(void)
{
   rw_target = 0x00000000deadbeefULL;
}

__attribute__((noinline))
static int crash_use(volatile int* p)
{
   return *p;
}

__attribute__((noinline))
static void step_heap(void)
{
   volatile uint64_t* blk = (volatile uint64_t*)malloc(64);
   if (blk) {
      blk[0] = 0xfeedfacecafebeefULL;
      free((void*)blk);
   }
}

int main(int argc, char** argv)
{
   if (argc > 1 && strcmp(argv[1], "addr") == 0) {
      printf("0x%lx\n", (unsigned long)&rw_target);
      return 0;
   }
   printf("target_addr=0x%lx\n", (unsigned long)&rw_target);
   fflush(stdout);
   step_init();
   step_update(0x123456789abcdef0ULL);
   step_heap();
   step_corrupt();
   if (argc > 1 && strcmp(argv[1], "crash") == 0) {
      volatile int* bad = (volatile int*)(uintptr_t)rw_target;
      return crash_use(bad);
   }
   if (argc > 1 && strcmp(argv[1], "nonzero") == 0) {
      return 7;
   }
   return 0;
}
