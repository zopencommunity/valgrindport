/* Test program for Rewind v0.10:
   - z/OS BPX4 errno + errno2 (JR reason codes): ENOENT/JRDirNotFound,
     EISDIR/JRDirWriteRequest, EBADF/JRFileNotOpen
   - z/OS file-tagging fcntl (F_SETTAG / F_CONTROL_CVT)
   - z/OS AMODE 64->31->64 transitions (SAM31 / SAM64)
   - LE CEEDUMP export + static --dump round-trip reload
*/
#define _OPEN_SYS_FILE_EXT 1
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile int v10_marker = 0;

static __attribute__((noinline)) void zos_amode_bounce ( void )
{
   v10_marker = 1;
#if defined(__s390x__) || defined(__MVS__)
   __asm__ volatile (" SAM31\n SAM64\n" ::: "memory");
#endif
   v10_marker = 2;
}

int main ( void )
{
   int e1 = 0, e2 = 0, e3 = 0, fd;
   const char* tmp = "/tmp/rw_v10_tag_test.txt";

   /* 1. Trigger failing BPX4 syscalls with distinct z/OS errno2 JR codes */
   if (open("/nonexistent/rw_v10_dir/file", O_RDONLY) < 0) e1 = errno;
   if (open("/tmp", O_WRONLY) < 0)                         e2 = errno;
   if (close(999) < 0)                                     e3 = errno;

   /* 2. z/OS file tagging via fcntl(F_SETTAG / F_CONTROL_CVT) */
   fd = open(tmp, O_CREAT | O_RDWR | O_TRUNC, 0644);
   if (fd >= 0) {
#ifdef F_SETTAG
      struct file_tag ft;
      memset(&ft, 0, sizeof(ft));
      ft.ft_ccsid   = 819;
      ft.ft_txtflag = 1;
      (void)fcntl(fd, F_SETTAG, &ft);
#endif
#ifdef F_CONTROL_CVT
      struct f_cnvrt cv;
      memset(&cv, 0, sizeof(cv));
      cv.cvtcmd = SETCVTON;
      cv.pccsid = 819;
      cv.fccsid = 819;
      (void)fcntl(fd, F_CONTROL_CVT, &cv);
#endif
      (void)write(fd, "ZOS_V10_TAG", 11);
      close(fd);
      unlink(tmp);
   }

   /* 3. z/OS AMODE 64->31->64 switch */
   zos_amode_bounce();

   printf("v10 OK: e1=%d e2=%d e3=%d m=%d\n", e1, e2, e3, v10_marker);
   return 0;
}
