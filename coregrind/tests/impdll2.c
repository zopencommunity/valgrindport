/* Transitive implicit DLL for coregrind/tests/run.sh:
   stores two heap pointers in its WSA (exported + file-static),
   leaks one block (111 B), and optionally triggers a 1-byte overflow. */
#include <stdlib.h>
#include <string.h>

static void *dll2_static_ptr = NULL;
__attribute__((visibility("default"))) void *dll2_global_ptr = NULL;

__attribute__((visibility("default")))
int dll2_work(int do_overflow)
{
   void *leaked;
   dll2_global_ptr = malloc(777);
   memset(dll2_global_ptr, 0x55, 777);
   dll2_static_ptr = malloc(888);
   memset(dll2_static_ptr, 0x66, 888);
   leaked = malloc(111);
   memset(leaked, 0x77, 111);
   if (do_overflow) {
      char *ov = malloc(16);
      memset(ov, 0x44, 16);
      ov[16] = 1;
      free(ov);
   }
   return ((unsigned char *)dll2_global_ptr)[0];
}
