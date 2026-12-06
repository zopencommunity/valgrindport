/* Regression test for:
   1. BPX4RDV/WRV (readv/writev), BPX4RCV/SND (recv/send),
      BPX4RFM/STO (recvfrom/sendto) memory tracking:
      - received buffers & peer sockaddr allocated via malloc() (uninit)
        are marked defined by post_mem_write;
      - passing "uninit" triggers 1 error on send() of an uninitialised buf.
   2. Large XPLINK-64 stack frames (>64 KB STMG-before-AGFI and >512 KB
      AGFI-before-STMG) on both main and worker pthreads: saved registers
      and caller locals must remain defined across calls. */
#define _XOPEN_SOURCE 600
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static volatile int sink_acc;

static void __attribute__((noinline)) touch(const char *p, size_t n)
{
   sink_acc += (unsigned char)p[0] + (unsigned char)p[n - 1];
}

/* ~70 KB frame: clang emits STMG before AGFI R4,-DSA */
static int __attribute__((noinline)) frame_70k(int a, int b, int c, int d)
{
   char buf[70000];
   buf[0] = (char)(a + b);
   buf[35000] = (char)(c + d);
   buf[69999] = (char)(a ^ d);
   touch(buf, sizeof(buf));
   return (unsigned char)buf[0] + (unsigned char)buf[35000]
          + (unsigned char)buf[69999];
}

/* ~600 KB frame: clang emits AGFI R4,-DSA before STMG */
static int __attribute__((noinline)) frame_600k(int a, int b, int c, int d)
{
   char buf[600000];
   buf[0] = (char)(a + c);
   buf[300000] = (char)(b + d);
   buf[599999] = (char)(b ^ c);
   touch(buf, sizeof(buf));
   return (unsigned char)buf[0] + (unsigned char)buf[300000]
          + (unsigned char)buf[599999];
}

static void *worker_fn(void *arg)
{
   int v = *(int *)arg;
   int r1 = frame_70k(v, v + 1, v + 2, v + 3);
   int r2 = frame_600k(v + 4, v + 5, v + 6, v + 7);
   int *out = malloc(sizeof(int));
   if (out) *out = r1 + r2 + v;
   return out;
}

static int test_socket_iov(void)
{
   int sv[2];
   int ok = 1;

   if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;

   /* 1. send / recv into uninitialised malloc buffer */
   {
      const char msg[] = "VALGRIND_RECV_OK";
      char *rbuf = malloc(32);
      ssize_t ns = send(sv[0], msg, 16, 0);
      ssize_t nr = recv(sv[1], rbuf, 32, 0);
      if (ns != 16 || nr != 16 || memcmp(rbuf, msg, 16) != 0) ok = 0;
      free(rbuf);
   }

   /* 2. writev / readv into 2 uninitialised malloc scatter buffers */
   {
      char s1[] = "SCATTER_";
      char s2[] = "GATHER_99";
      struct iovec wi[2] = { { s1, 8 }, { s2, 9 } };
      char *r1 = malloc(8);
      char *r2 = malloc(16);
      struct iovec ri[2] = { { r1, 8 }, { r2, 16 } };
      ssize_t nw = writev(sv[0], wi, 2);
      ssize_t nr = readv(sv[1], ri, 2);
      if (nw != 17 || nr != 17
          || memcmp(r1, "SCATTER_", 8) != 0
          || memcmp(r2, "GATHER_99", 9) != 0)
         ok = 0;
      free(r1);
      free(r2);
   }

   close(sv[0]);
   close(sv[1]);

   /* 3. sendto / recvfrom over loopback UDP into uninitialised buf + sockaddr */
   {
      int s1 = socket(AF_INET, SOCK_DGRAM, 0);
      int s2 = socket(AF_INET, SOCK_DGRAM, 0);
      if (s1 < 0 || s2 < 0) return 0;
      struct sockaddr_in dst;
      memset(&dst, 0, sizeof(dst));
      dst.sin_family = AF_INET;
      dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      dst.sin_port = 0;
      if (bind(s2, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
         close(s1); close(s2); return 0;
      }
      socklen_t dlen = sizeof(dst);
      if (getsockname(s2, (struct sockaddr *)&dst, &dlen) != 0) {
         close(s1); close(s2); return 0;
      }
      const char dmsg[] = "UDP_PAYLOAD";
      char *dbuf = malloc(32);
      struct sockaddr_in *from = malloc(sizeof(*from));
      socklen_t flen = sizeof(*from);
      ssize_t ns = sendto(s1, dmsg, 11, 0, (struct sockaddr *)&dst, sizeof(dst));
      ssize_t nr = recvfrom(s2, dbuf, 32, 0, (struct sockaddr *)from, &flen);
      if (ns != 11 || nr != 11 || memcmp(dbuf, dmsg, 11) != 0
          || from->sin_family != AF_INET || flen < (socklen_t)sizeof(*from))
         ok = 0;
      free(dbuf);
      free(from);
      close(s1);
      close(s2);
   }
   return ok;
}

int main(int argc, char **argv)
{
   if (argc > 1 && strcmp(argv[1], "uninit") == 0) {
      int sv[2];
      if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
         char *u = malloc(16);
         (void)send(sv[0], u, 16, 0);
         free(u);
         close(sv[0]);
         close(sv[1]);
      }
      return 0;
   }

   int io_ok = test_socket_iov();
   int m1 = frame_70k(10, 20, 30, 40);
   int m2 = frame_600k(11, 22, 33, 44);

   int arg = 17;
   pthread_t th;
   void *ret = NULL;
   int th_ok = 0;
   if (pthread_create(&th, NULL, worker_fn, &arg) == 0) {
      pthread_join(th, &ret);
      if (ret) {
         th_ok = (*(int *)ret > 0);
         free(ret);
      }
   }

   printf("io_bigframe: io=%d m=%d th=%d\n", io_ok, m1 + m2, th_ok);
   return (io_ok && m1 > 0 && m2 > 0 && th_ok) ? 0 : 1;
}
