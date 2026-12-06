/* Regression test for:
   1. fork() + waitpid() under Valgrind on z/OS (BPX4FRK BigLock atfork
      re-init and non-zero VG_(gettid)() after LE post-fork thread re-init).
   2. Floating-point printf("%.3f") exercising ESA/390 BAL (0x45) emulation
      (must stay inside translation and still report leaks/summary) and
      z/OS PSA Page-0 reads (0x21c/0x224/0x4b8) with 0 errors. */
#define _XOPEN_SOURCE 600
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

int main(void)
{
   char buf[64];
   pid_t pid;
   int st = 0;

   /* Exercises LE bfpfmt -> BAL (0x45) + PSA 0x4b8/0x21c/0x224 reads */
   snprintf(buf, sizeof(buf), "%.3f", 123.456);

   pid = fork();
   if (pid < 0) { fprintf(stderr, "fork failed\n"); return 1; }
   if (pid == 0) {
      char *p = malloc(64);
      if (!p) _exit(2);
      p[0] = buf[0];
      free(p);
      _exit(7);
   }
   if (waitpid(pid, &st, 0) != pid) {
      fprintf(stderr, "waitpid failed\n");
      return 3;
   }
   printf("fork_bal: fp=%s child_rc=%d\n", buf, WEXITSTATUS(st));
   return 0;
}
