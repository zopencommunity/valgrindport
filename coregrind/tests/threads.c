/* Threads under valgrind's own core on z/OS: four threads add to a
   counter under a mutex and wait on a condition; their values come
   back through pthread_join. One planted error: a thread's condition
   on an uninitialised byte. Expected: "total 4000", 1 error. */
#define _UNIX03_THREADS 1
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t c = PTHREAD_COND_INITIALIZER;
static int counter, started;

static void *work(void *arg) {
  long id = (long)arg;
  pthread_mutex_lock(&m);
  started++;
  pthread_cond_broadcast(&c);
  while (started < 4) pthread_cond_wait(&c, &m);
  pthread_mutex_unlock(&m);
  for (int i = 0; i < 1000; i++) {
    pthread_mutex_lock(&m);
    counter++;
    pthread_mutex_unlock(&m);
  }
  if (id == 2) {
    char *u = malloc(1);
    if (*u == 'z') puts("z");   /* the planted error */
    free(u);
  }
  return (void *)(id * 10);
}

int main(void) {
  pthread_t t[4];
  long sum = 0;
  for (long i = 0; i < 4; i++) pthread_create(&t[i], NULL, work, (void *)i);
  for (int i = 0; i < 4; i++) {
    void *v;
    pthread_join(t[i], &v);
    sum += (long)v;
  }
  printf("total %d values %ld\n", counter, sum);
  return 0;
}
