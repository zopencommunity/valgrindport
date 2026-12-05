/*
 * bugs.c - a client with the memory errors memcheck finds, one of each
 * kind, for zvex -m --dll ./bugs.so. Each is marked with what memcheck
 * should say.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))

void *volatile sink;   /* (so the compiler keeps a malloc it could drop) */

static NOINLINE int *make(int n) { return malloc(n * sizeof(int)); }

/* Invalid write of size 4: one past the end */
static NOINLINE void overrun(int *a, int n) {
    for (int i = 0; i <= n; i++) a[i] = i;
}

/* Conditional jump ... depends on uninitialised value(s) */
static NOINLINE int uninit_cond(void) {
    int *p = make(4);
    int r = p[2] > 10 ? 1 : 2;
    free(p);
    return r;
}

/* Invalid read of size 4: after free */
static NOINLINE int use_after_free(void) {
    int *p = make(8);
    p[3] = 7;
    free(p);
    return p[3];
}

/* Syscall param write(buf) points to uninitialised byte(s) */
static NOINLINE void write_uninit(void) {
    char *b = malloc(16);
    memcpy(b, "ok ", 3);
    write(1, b, 8);
    write(1, "\n", 1);
    free(b);
}

/* Invalid free() */
static NOINLINE void double_free(void) {
    char *p = malloc(10);
    sink = p;
    free(p);
    free(sink);
}

/* Not freed at exit */
static NOINLINE void leak(void) {
    char *p = malloc(100);
    strcpy(p, "leaked");
    sink = p;
    sink = NULL;
}

/* And none from what is right: read into a heap buffer, realloc, calloc */
static NOINLINE int clean(void) {
    char *b = malloc(64);
    FILE *f = fopen("/etc/profile", "r");
    size_t n = f ? fread(b, 1, 64, f) : 0;
    if (f) fclose(f);
    int s = 0;
    for (size_t i = 0; i < n; i++) s += b[i];
    b = realloc(b, 200);
    int *z = calloc(10, sizeof(int));
    sink = z;
    s += z[9];
    free(z);
    free(b);
    return s != 0;
}

int zvex_main(int argc, char **argv) {
    (void)argc; (void)argv;
    int *a = make(10);
    overrun(a, 10);
    free(a);
    int r = uninit_cond();
    r += use_after_free();
    write_uninit();
    double_free();
    leak();
    r += clean();
    printf("bugs: done (%d)\n", r);
    return 0;
}
