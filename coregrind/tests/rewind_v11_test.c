/* Test program for Rewind v0.11:
   - Multi-process fork() trace tree (--save=rw_v11.%p.rw --compress=yes)
   - Parent and child modify distinct globals; parent waits for child
   - Also exercises ttyname(0) so Memcheck BPX4TTY tracking can be verified
*/
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

volatile long long v11_parent_val = 0;
volatile long long v11_child_val  = 0;

static __attribute__((noinline)) void child_work ( void )
{
   v11_child_val = 0x2222333344445555LL;
}

int main ( void )
{
   pid_t pid;
   int status = 0;
   const char* tt = ttyname(0);
   (void)tt;

   v11_parent_val = 0x1111000011110000LL;
   pid = fork();
   if (pid == 0) {
      child_work();
      return 0;
   }
   if (pid > 0) {
      waitpid(pid, &status, 0);
      printf("v11 OK: parent=%d child=%d status=%d\n",
             (int)getpid(), (int)pid, status);
   }
   return 0;
}
