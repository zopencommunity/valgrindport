/* Rewind v0.8 test:
   1. DWARF struct/pointer/array C expressions (p *p, ptr->next->val, s.f, arr[i])
      and historical-frame locals after rewinding into an already-returned callee.
   2. Full syscall (open + ENOENT, write, read, close, unlink), pthread mutex
      lock/unlock, and delivered SIGUSR1 signal timeline. */
#define _XOPEN_SOURCE 600
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct Node {
   int          id;
   int          val;
   struct Node* next;
   const char*  label;
} Node;

static Node  g_n2 = { 2, 200, NULL, "tail" };
static Node  g_n1 = { 1, 100, &g_n2, "head" };
static Node* g_head = &g_n1;
static int   g_arr[4] = { 10, 20, 30, 40 };
static volatile int g_sink = 0;
static volatile sig_atomic_t g_sig_seen = 0;

static void on_usr1 ( int sig )
{
   (void)sig;
   g_sig_seen = 1;
}

__attribute__((noinline))
static int helper_mutate ( Node* head, int delta )
{
   volatile int local_acc = 777;
   volatile Node* cur = head;
   g_sink += local_acc;
   cur->next->val = 200 + delta;    /* 200 -> 242 */
   local_acc = cur->next->val + 1;  /* 243 */
   g_arr[2] = 333;                  /* 30 -> 333 */
   g_sink += local_acc;
   return local_acc;
}

__attribute__((noinline))
static void exercise_events ( void )
{
   int fd;
   char buf[16];
   pthread_mutex_t mtx;
   struct sigaction sa;
   const char* tmp = "/tmp/rw_v8_io.tmp";

   /* 1. Failing open() -> records path + ret=-1 + errno */
   fd = open("/nonexistent/rewind_v8_missing", O_RDONLY);
   if (fd >= 0) close(fd);

   /* 2. Succeeding open/write/lseek/read/close/unlink */
   fd = open(tmp, O_CREAT | O_RDWR | O_TRUNC, 0644);
   if (fd >= 0) {
      ssize_t nw = write(fd, "HELLO_V8", 8);
      (void)nw;
      (void)lseek(fd, 0, SEEK_SET);
      memset(buf, 0, sizeof(buf));
      (void)read(fd, buf, 8);
      close(fd);
      unlink(tmp);
   }

   /* 3. pthread mutex lock / unlock */
   pthread_mutex_init(&mtx, NULL);
   pthread_mutex_lock(&mtx);
   g_sink += 1;
   pthread_mutex_unlock(&mtx);
   pthread_mutex_destroy(&mtx);

   /* 4. Delivered caught signal (SIGUSR1) */
   memset(&sa, 0, sizeof(sa));
   sa.sa_handler = on_usr1;
   sigemptyset(&sa.sa_mask);
   sigaction(SIGUSR1, &sa, NULL);
   raise(SIGUSR1);
}

int main ( void )
{
   int r = helper_mutate(g_head, 42);
   exercise_events();
   printf("v8 OK: r=%d n2=%d arr2=%d sig=%d\n",
          r, g_head->next->val, g_arr[2], (int)g_sig_seen);
   return 0;
}
