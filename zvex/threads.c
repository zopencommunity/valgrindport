/*
 * threads.c - a program with threads, for zvex PROGRAM: four workers
 * share a counter under a mutex, each allocates and frees, and one has
 * a bug memcheck should see in its thread (a write past a block). A
 * condition variable says when they are done. An ordinary executable.
 */
#define _UNIX03_THREADS 1
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NT 4
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t c = PTHREAD_COND_INITIALIZER;
static long total;
static int finished;

static void *worker(void *arg) {
    long id = (long)arg, sum = 0;
    for (int round = 0; round < 50; round++) {
        long *v = malloc(100 * sizeof(long));
        for (int i = 0; i < 100; i++) v[i] = id * 1000 + i + round;
        if (id == 2 && round == 7) v[100] = 1;   /* the bug: one past the end */
        for (int i = 0; i < 100; i++) sum += v[i];
        free(v);
        pthread_mutex_lock(&m);
        total += 1;
        pthread_mutex_unlock(&m);
    }
    pthread_mutex_lock(&m);
    finished++;
    pthread_cond_signal(&c);
    pthread_mutex_unlock(&m);
    return (void *)sum;
}

int main(void) {
    pthread_t t[NT];
    for (long i = 0; i < NT; i++) pthread_create(&t[i], NULL, worker, (void *)i);
    pthread_mutex_lock(&m);
    while (finished < NT) pthread_cond_wait(&c, &m);
    pthread_mutex_unlock(&m);
    long sums = 0;
    for (int i = 0; i < NT; i++) {
        void *r;
        pthread_join(t[i], &r);
        sums += (long)r;
    }
    printf("threads: %d workers, %ld rounds, sums %ld\n", NT, total, sums);
    return total == NT * 50 ? 0 : 1;
}
