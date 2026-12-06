/* Direct implicit DLL (which itself implicitly imports libimpdll2.so):
   stores two heap pointers in its WSA, leaks 321 B, and calls dll2_work(). */
#include <stdlib.h>
#include <string.h>

extern int dll2_work(int do_overflow);
static void *dll1_static_ptr = NULL;
__attribute__((visibility("default"))) void *dll1_global_ptr = NULL;

__attribute__((visibility("default")))
int dll1_work(int call_dll2, int do_overflow)
{
   void *leaked;
   int r = 0;
   dll1_global_ptr = malloc(1234);
   memset(dll1_global_ptr, 0x41, 1234);
   dll1_static_ptr = malloc(2345);
   memset(dll1_static_ptr, 0x42, 2345);
   leaked = malloc(321);
   memset(leaked, 0x43, 321);
   if (call_dll2)
      r = dll2_work(do_overflow);
   return r + ((unsigned char *)dll1_global_ptr)[0];
}
