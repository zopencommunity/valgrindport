/* Regression test for Batch 1 DeepSeek review fixes:
   1. H3: realloc() must not stamp a leading redzone into LE's heap header
      or a preceding live block.
   2. C3 + H5: SA_SIGINFO signal handler calling snprintf("%.3f") (31-bit
      LE fp / BAL) and inspecting ucontext_t must preserve the interrupted
      thread's AMODE/linkage state and run with 0 errors.
   3. H4 + H7: per-thread pthread_kill() (__NR_tkill) with monotonic lwpid. */
#define _ALL_SOURCE
#define _XOPEN_SOURCE 600
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t sig_hits = 0;
static volatile sig_atomic_t uc_nonzero = 0;

static void sig_handler(int sig, siginfo_t *si, void *ucp)
{
   char buf[64];
   (void)sig;
   (void)si;
   /* Exercises 31-bit LE fp formatting inside a signal handler */
   snprintf(buf, sizeof(buf), "%.3f", 98.765);
   if (ucp) {
      const unsigned char *p = (const unsigned char *)ucp;
      size_t i;
      for (i = 0; i < sizeof(ucontext_t); i++) {
         if (p[i]) { uc_nonzero = 1; break; }
      }
   }
   if (buf[0] == '9')
      sig_hits++;
}

static void *worker(void *arg)
{
   volatile int *ready = (volatile int *)arg;
   *ready = 1;
   while (!sig_hits)
      usleep(1000);
   return (void *)(long)sig_hits;
}

int main(void)
{
   struct sigaction sa;
   char *ptrs[16];
   int i, sum = 0;
   pthread_t th;
   volatile int ready = 0;
   void *res = NULL;

   /* 1. Adjacent allocations + realloc() growth/shrink */
   for (i = 0; i < 16; i++) {
      ptrs[i] = (char *)malloc(32);
      if (!ptrs[i]) return 1;
      memset(ptrs[i], 'A' + i, 32);
   }
   for (i = 1; i < 16; i += 2) {
      char *q = (char *)realloc(ptrs[i], 128);
      if (!q) return 2;
      ptrs[i] = q;
      memset(ptrs[i] + 32, 'a' + i, 96);
   }
   /* Touch tails of all preceding blocks (would fail if realloc poisoned a_new - 8) */
   for (i = 0; i < 16; i++)
      sum += (unsigned char)ptrs[i][31];
   for (i = 0; i < 16; i++)
      free(ptrs[i]);

   /* 2. SA_SIGINFO handler with fp formatting + per-thread pthread_kill */
   memset(&sa, 0, sizeof(sa));
   sa.sa_sigaction = sig_handler;
   sa.sa_flags = SA_SIGINFO;
   if (sigaction(SIGUSR1, &sa, NULL) != 0) return 3;

   if (pthread_create(&th, NULL, worker, (void *)&ready) != 0) return 4;
   while (!ready)
      usleep(1000);
   if (pthread_kill(th, SIGUSR1) != 0) return 5;
   if (pthread_join(th, &res) != 0) return 6;

   /* Also test self-signal on main thread */
   raise(SIGUSR1);

   printf("realloc_sig: sum=%d hits=%d uc=%d w=%ld\n",
          sum, (int)sig_hits, (int)uc_nonzero, (long)res);
   return (sig_hits >= 2 && uc_nonzero == 1) ? 0 : 7;
}
