/* Rewind v0.9 test:
   1. Flight-recorder client API (rewind.h): VALGRIND_REWIND_MARK,
      VALGRIND_REWIND_STOP/START, VALGRIND_REWIND_SAVE with %p PID expansion.
   2. Signal-triggered live snapshot (--snapshot-sig=USR2) without stopping.
   3. Multi-write sequence for conditional watchpoint (rw g_counter == 30).
   4. Heap alloc/free lifecycle for ralloc / rfree navigation. */
#define _XOPEN_SOURCE 600
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "rewind.h"

static volatile uint64_t g_counter = 0;
static volatile uint64_t* g_box = NULL;
static volatile sig_atomic_t g_usr2_seen = 0;

static void on_usr2 ( int sig )
{
   (void)sig;
   g_usr2_seen = 1;
}

__attribute__((noinline))
static void bump_counter ( uint64_t v )
{
   g_counter = v;
}

__attribute__((noinline))
static void do_heap_cycle ( void )
{
   uint64_t* p = (uint64_t*)malloc(64);
   if (!p) return;
   g_box = p;
   p[0] = 0x1122334455667788ULL;
   p[0] = 0x99aabbccddeeff00ULL;
   free(p);
}

int main ( void )
{
   unsigned long rc_mark, rc_save;
   struct sigaction sa;

   bump_counter(10);
   bump_counter(20);
   rc_mark = VALGRIND_REWIND_MARK("before_30");
   bump_counter(30);
   bump_counter(40);
   bump_counter(50);

   do_heap_cycle();

   /* Live non-stopping snapshot via client API (with %p expansion) */
   rc_save = VALGRIND_REWIND_SAVE("rw_v9_api.%p.rw");

   /* Continue executing after live snapshot */
   bump_counter(60);

   /* Signal-triggered non-stopping live snapshot (--snapshot-sig=USR2) */
   memset(&sa, 0, sizeof(sa));
   sa.sa_handler = on_usr2;
   sigemptyset(&sa.sa_mask);
   sigaction(SIGUSR2, &sa, NULL);
   raise(SIGUSR2);

   bump_counter(70);
   printf("v9 OK: pid=%d counter=%llu mark=%lu save=%lu usr2=%d\n",
          (int)getpid(), (unsigned long long)g_counter, rc_mark, rc_save,
          (int)g_usr2_seen);
   return 0;
}
