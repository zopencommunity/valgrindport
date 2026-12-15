/* Test program for Rewind v0.12:
   - Unbounded disk-spilled store recording (--store-log=256 --spill-dir=/tmp):
     writes v12_first, performs 1500 churn stores (6x RAM ring), overwrites v12_first
   - z/OS spawn() + waitpid() tracking
   - fork() + execv() PRE_EXEC automatic snapshot linking (procs / child <pid>)
   - LE CAA ($r12) control-block capture & inspection
*/
#define _OPEN_SYS 1
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

volatile long long v12_first   = 0;
volatile long long v12_preexec = 0;
volatile long long v12_churn[16];

int main ( void )
{
   int i, status = 0;
   const char* argv[] = { "/bin/true", NULL };
   struct inheritance inh = { 0 };
   pid_t sp, fp;

   /* 1. Write initial value, churn >2500 stores (spilling 1024-slot RAM ring), overwrite */
   v12_first = 0x123456789abcdef0LL;
   for (i = 0; i < 2500; i++) {
      v12_churn[i & 15] = (long long)(i + 1) * 0x10001LL;
   }
   v12_first = 0x777788889999aaaaLL;

   /* 2. z/OS native spawn() + waitpid() */
   sp = spawn("/bin/true", 0, NULL, &inh, argv, (const char**)environ);
   if (sp > 0) waitpid(sp, &status, 0);

   /* 3. fork() + execv(): child triggers PRE_EXEC auto-save before /bin/true replaces it */
   fp = fork();
   if (fp == 0) {
      v12_preexec = 0x5555aaaa5555aaaaLL;
      execv("/bin/true", (char* const*)argv);
      _exit(1);
   }
   if (fp > 0) waitpid(fp, &status, 0);

   printf("v12 OK: parent=%d sp=%d fp=%d\n", (int)getpid(), (int)sp, (int)fp);
   return 0;
}
