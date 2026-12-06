/* Regression test for:
   1. LE errno preservation across VG_(zos_readable)/VG_(zos_syscall) during
      readdir() loops (previously failed with EAGAIN = 112 / EDC5112I).
   2. Non-destructive native pre-marking: undefined bytes in a heap block
      passed to a native service must not be overwritten with 0xA5. */
#define _XOPEN_SOURCE 600
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
   /* 1. readdir() loop must never see spurious errno (EAGAIN) */
   DIR *d = opendir(".");
   struct dirent *de;
   int n = 0;
   if (!d) { fprintf(stderr, "opendir failed: %d\n", errno); return 1; }
   for (;;) {
      errno = 0;
      de = readdir(d);
      if (!de) break;
      if (errno != 0) {
         fprintf(stderr, "spurious errno=%d after readdir #%d\n", errno, n);
         closedir(d);
         return 2;
      }
      n++;
   }
   if (errno != 0) {
      fprintf(stderr, "spurious errno=%d at readdir EOF (n=%d)\n", errno, n);
      closedir(d);
      return 3;
   }
   closedir(d);

   /* 2. Non-destructive native snapshot-diff: keep an uninitialized tail
      next to live bytes in the same heap block and invoke a native call */
   {
      struct {
         char path[32];
         struct stat st;
         unsigned char guard[64];
      } *blk = malloc(sizeof(*blk));
      unsigned char before[64];
      int i;
      if (!blk) return 4;
      strcpy(blk->path, ".");
      /* Record exact pre-existing bytes in guard[] without making them
         defined via memcpy from defined memory: initialize every odd byte
         so even bytes remain undefined in Memcheck's shadow! */
      for (i = 0; i < 64; i += 2) {
         blk->guard[i + 1] = (unsigned char)(0x30 + i);
         before[i + 1] = blk->guard[i + 1];
      }
      if (stat(blk->path, &blk->st) != 0) {
         fprintf(stderr, "stat failed: %d\n", errno);
         free(blk);
         return 5;
      }
      /* Verify live bytes were not scribbled and st_size is defined */
      for (i = 0; i < 64; i += 2) {
         if (blk->guard[i + 1] != before[i + 1]) {
            fprintf(stderr, "guard[%d] clobbered: got 0x%02x want 0x%02x\n",
                    i + 1, blk->guard[i + 1], before[i + 1]);
            free(blk);
            return 6;
         }
      }
      if (blk->st.st_mode == 0) {
         fprintf(stderr, "unexpected st_mode=0\n");
         free(blk);
         return 7;
      }
      free(blk);
   }

   printf("errno_snap: ok entries=%d\n", n);
   return 0;
}
