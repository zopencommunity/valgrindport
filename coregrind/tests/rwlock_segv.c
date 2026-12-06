/* Regression test for:
   1. Native pthread_rwlock_* and pthread_mutex/cond init/destroy intercepts
      (multithreaded reader/writer contention with 0 errors and 0 leaks).
   2. Real hardware SIGSEGV (S0C4) delivery from translated code into a
      client-installed translated sigaction(SIGSEGV) handler (requires host
      R4 reserved in VEX and real XPLINK frame in DRUN). */
#define _XOPEN_SOURCE 600
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <unistd.h>

static pthread_rwlock_t g_rw;
static pthread_mutex_t  g_mtx;
static pthread_cond_t   g_cnd;
static int g_val = 0;
static int g_ready = 0;

static void *rw_worker(void *arg)
{
   int id = *(int *)arg;
   for (int i = 0; i < 100; i++) {
      pthread_rwlock_wrlock(&g_rw);
      g_val += id;
      pthread_rwlock_unlock(&g_rw);

      pthread_rwlock_rdlock(&g_rw);
      volatile int snap = g_val;
      (void)snap;
      pthread_rwlock_unlock(&g_rw);
   }
   pthread_mutex_lock(&g_mtx);
   g_ready++;
   pthread_cond_signal(&g_cnd);
   pthread_mutex_unlock(&g_mtx);
   return NULL;
}

static void segv_handler(int sig, siginfo_t *si, void *uc)
{
   (void)si;
   (void)uc;
   if (sig == SIGSEGV) {
      const char msg[] = "rwlock_segv: caught SIGSEGV ok\n";
      (void)write(1, msg, sizeof(msg) - 1);
      _exit(0);
   }
   _exit(2);
}

int main(void)
{
   pthread_rwlock_init(&g_rw, NULL);
   pthread_mutex_init(&g_mtx, NULL);
   pthread_cond_init(&g_cnd, NULL);

   if (pthread_rwlock_trywrlock(&g_rw) == 0)
      pthread_rwlock_unlock(&g_rw);
   if (pthread_rwlock_tryrdlock(&g_rw) == 0)
      pthread_rwlock_unlock(&g_rw);

   pthread_t t1, t2;
   int a1 = 1, a2 = 2;
   pthread_create(&t1, NULL, rw_worker, &a1);
   pthread_create(&t2, NULL, rw_worker, &a2);

   pthread_mutex_lock(&g_mtx);
   while (g_ready < 2)
      pthread_cond_wait(&g_cnd, &g_mtx);
   pthread_mutex_unlock(&g_mtx);

   pthread_join(t1, NULL);
   pthread_join(t2, NULL);

   pthread_cond_destroy(&g_cnd);
   pthread_mutex_destroy(&g_mtx);
   pthread_rwlock_destroy(&g_rw);

   printf("rwlock_segv: val=%d\n", g_val);
   fflush(stdout);
   if (g_val != 300) return 1;

   /* Install SIGSEGV handler and trigger a real hardware S0C4 in translated code */
   struct sigaction sa;
   memset(&sa, 0, sizeof(sa));
   sa.sa_sigaction = segv_handler;
   sa.sa_flags = SA_SIGINFO;
   if (sigaction(SIGSEGV, &sa, NULL) != 0) return 3;

   volatile int *bad = (volatile int *)0xdeadbeef0000ULL;
   return *bad;
}
