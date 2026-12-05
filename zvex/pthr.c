/*
 * pthr.c - the entry points of LE's base pthread functions, for zvex.
 * zvex.c is built for UNIX03 threads, where some of these names are
 * LE's _03 versions, which call the base ones: zvex replaces the base
 * ones, so it sees calls from either. (Built without _UNIX03_THREADS.)
 */
#define _OPEN_THREADS 1
#include <pthread.h>

void *const zv_pthread_base[] = {
    (void *)pthread_mutex_lock,  (void *)pthread_mutex_unlock, (void *)pthread_mutex_trylock,
    (void *)pthread_cond_wait,   (void *)pthread_cond_timedwait,
    (void *)pthread_cond_signal, (void *)pthread_cond_broadcast, (void *)pthread_join,
};
