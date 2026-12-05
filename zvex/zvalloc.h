/*
 * zvalloc.h - zvex's own storage and output, apart from LE's.
 *
 * zvex and memcheck run inside the guest's own LE environment, and are
 * called in the middle of the guest's code: in translated LE code that
 * holds one of LE's latches (its heap's, once the program has threads;
 * a stream's), a native malloc or fprintf would wait for the latch the
 * same thread holds, for ever. So, as valgrind's core has its own
 * allocator, zvex takes one arena at start-up and serves itself from
 * it, and writes its messages with write().
 */
#ifndef ZVALLOC_H
#define ZVALLOC_H
#include <stddef.h>

int zv_arena_init(size_t bytes);        /* before any guest code runs */
void *zv_alloc(size_t n);
void *zv_calloc(size_t n, size_t m);
void *zv_realloc(void *p, size_t n);
void zv_free(void *p);
char *zv_strdup(const char *s);
void *zv_alloc_perm(size_t n);          /* zeroed, never freed (shadow memory) */
void zv_log_init(void);                 /* zvex's own copy of stderr */
int zv_log_open(const char *path);      /* or a file (--log-file) */
void zv_eprintf(const char *fmt, ...);  /* to it, by write() */

#endif
