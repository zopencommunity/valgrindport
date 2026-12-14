/* Adversarial regression test for Valgrind Rewind v0.5 on z/OS:
   - heap70k:     70,000 allocs (>64K ring cap) + realloc of block #1 (O(1) HT)
   - quarantine:  rewind across free() + continue + 200 fresh mallocs (no freelist corruption)
   - mprotect_ro: warm page cache -> mprotect(PROT_READ) -> faulting write + rewind (no S0C4)
   - mthread:     2 worker pthreads doing dlsym miss + >4KB pipe read + stores under --fast=yes */
#define _XOPEN_SOURCE 600
#define _ALL_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile uint64_t adv_sink = 0;

__attribute__((noinline))
static void adv_checkpoint ( void )
{
   adv_sink++;
}

static int test_heap70k ( void )
{
   uint64_t* first = (uint64_t*)malloc(64);
   uint64_t* grown;
   int i;
   if (!first) return 11;
   first[0] = 0x1122334455667788ULL;
   first[7] = 0x99aabbccddeeff00ULL;
   for (i = 0; i < 70000; i++) {
      void* tmp = malloc(32);
      if (!tmp) return 12;
      *(volatile uint64_t*)tmp = (uint64_t)i;
      free(tmp);
   }
   grown = (uint64_t*)realloc(first, 256);
   if (!grown) {
      printf("heap70k FAIL: realloc returned NULL\n");
      return 13;
   }
   if (grown[0] != 0x1122334455667788ULL || grown[7] != 0x99aabbccddeeff00ULL) {
      printf("heap70k FAIL: data corrupted 0x%llx 0x%llx\n",
             (unsigned long long)grown[0], (unsigned long long)grown[7]);
      return 14;
   }
   free(grown);
   printf("heap70k OK\n");
   return 0;
}

static int test_quarantine ( void )
{
   uint64_t* p = (uint64_t*)malloc(64);
   void* arr[200];
   int i;
   if (!p) return 21;
   p[0] = 0x1111111122222222ULL;
   p[0] = 0xaabbccdd11223344ULL;
   free(p);
   adv_checkpoint();
   /* After rewind-across-free + continue, hammer the allocator */
   for (i = 0; i < 200; i++) {
      uint64_t* q = (uint64_t*)malloc(64);
      if (!q) return 22;
      q[0] = 0x5500000000000000ULL | (uint64_t)i;
      q[7] = ~q[0];
      arr[i] = q;
   }
   for (i = 0; i < 200; i++) {
      uint64_t* q = (uint64_t*)arr[i];
      if (q[0] != (0x5500000000000000ULL | (uint64_t)i) || q[7] != ~q[0])
         return 23;
      free(q);
   }
   printf("quarantine OK\n");
   return 0;
}

static int test_mprotect_ro ( void )
{
   char path[64];
   unsigned char zeros[4096];
   int fd;
   void* pg;
   volatile uint64_t* q;

   snprintf(path, sizeof(path), "/tmp/rw_mpr_%ld.tmp", (long)getpid());
   fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
   if (fd < 0) return 30;
   unlink(path);
   memset(zeros, 0, sizeof(zeros));
   if (write(fd, zeros, sizeof(zeros)) != (ssize_t)sizeof(zeros)) {
      close(fd);
      return 31;
   }
   pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
   close(fd);
   if (pg == MAP_FAILED) return 31;
   q = (volatile uint64_t*)pg;
   /* Warm writable page cache */
   q[0] = 0xcafebabe12345678ULL;
   /* Now mark read-only; cache must invalidate and rewind must not S0C4 */
   if (mprotect(pg, 4096, PROT_READ) != 0) return 32;
   /* Intentional SIGSEGV writing to PROT_READ page */
   q[0] = 0xdead0000bad00000ULL;
   return 0;
}

typedef struct {
   int      id;
   uint64_t needle;
   void*    sym;
   ssize_t  nread;
} WorkerArg;

static void* adv_worker ( void* arg )
{
   WorkerArg* wa = (WorkerArg*)arg;
   int fds[2];
   unsigned char* wbuf;
   unsigned char* rbuf;
   void* h;

   /* 1. Trigger LE CEE3594I condition unwind on child pthread */
   h = dlopen(NULL, RTLD_LAZY);
   wa->sym = dlsym(h, "vg_zos_child_nonexistent_sym_xyz");

   /* 2. Perform an 8192B pipe read (>4KB old SYS_STAGE_MAX) */
   if (pipe(fds) == 0) {
      wbuf = (unsigned char*)calloc(1, 8192);
      rbuf = (unsigned char*)calloc(1, 8192);
      if (wbuf && rbuf) {
         memcpy(wbuf + 6000, &wa->needle, 8);
         (void)write(fds[1], wbuf, 8192);
         wa->nread = read(fds[0], rbuf, 8192);
         adv_sink ^= *(volatile uint64_t*)(rbuf + 6000);
      }
      free(wbuf);
      free(rbuf);
      close(fds[0]);
      close(fds[1]);
   }
   return (void*)(uintptr_t)(wa->id * 10);
}

static int test_mthread ( void )
{
   pthread_t th[2];
   WorkerArg wa[2];
   void* res[2] = { NULL, NULL };
   int i;

   for (i = 0; i < 2; i++) {
      wa[i].id     = i + 1;
      wa[i].needle = 0x7766554433221100ULL + (uint64_t)(i + 1);
      wa[i].sym    = (void*)1;
      wa[i].nread  = 0;
      if (pthread_create(&th[i], NULL, adv_worker, &wa[i]) != 0)
         return 41;
   }
   for (i = 0; i < 2; i++)
      pthread_join(th[i], &res[i]);

   printf("mthread OK: sym0=%p sym1=%p n0=%ld n1=%ld r0=%ld r1=%ld\n",
          wa[0].sym, wa[1].sym, (long)wa[0].nread, (long)wa[1].nread,
          (long)(uintptr_t)res[0], (long)(uintptr_t)res[1]);
   return (wa[0].sym == NULL && wa[1].sym == NULL
           && wa[0].nread == 8192 && wa[1].nread == 8192
           && (uintptr_t)res[0] == 10 && (uintptr_t)res[1] == 20) ? 0 : 42;
}

int main ( int argc, char** argv )
{
   if (argc < 2) return 1;
   if (strcmp(argv[1], "heap70k") == 0)     return test_heap70k();
   if (strcmp(argv[1], "quarantine") == 0)  return test_quarantine();
   if (strcmp(argv[1], "mprotect_ro") == 0) return test_mprotect_ro();
   if (strcmp(argv[1], "mthread") == 0)     return test_mthread();
   return 2;
}
