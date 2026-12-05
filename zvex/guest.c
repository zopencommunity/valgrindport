/*
 * guest.c - z/OS code for zvex to run under VEX. Ordinary XPLINK
 * functions as clang compiles them: recursion, loops, calls through a
 * function pointer (a descriptor), floating point, sorting in memory,
 * division, the C library's string functions and, last, printf, which
 * goes into LE and down to z/OS's own services.
 */
#define _ALL_SOURCE 1
#define _UNIX03_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>

#define NOINLINE __attribute__((noinline))

NOINLINE long g_fib(long n) { return n < 2 ? n : g_fib(n - 1) + g_fib(n - 2); }

NOINLINE long g_sumsq(long n) {
    long s = 0;
    for (long i = 0; i < n; i++) s += i * i;
    return s;
}

NOINLINE static long apply(long (*f)(long), long x) { return f(x) + f(x + 1); }
NOINLINE long g_via_ptr(long n) { return apply(g_fib, n); }

NOINLINE long g_harmonic(long n) {
    double d = 0;
    for (long i = 1; i <= n; i++) d += 1.0 / (double)i;
    return (long)(d * 1000000.0);
}

NOINLINE long g_sort(long n) {
    static long a[1000];
    unsigned long x = 12345;
    for (long i = 0; i < n; i++) { x = x * 6364136223846793005UL + 1442695040888963407UL; a[i] = (long)(x >> 33); }
    for (long i = 1; i < n; i++) {   /* insertion sort */
        long v = a[i], j = i - 1;
        while (j >= 0 && a[j] > v) { a[j + 1] = a[j]; j--; }
        a[j + 1] = v;
    }
    long h = 0;
    for (long i = 0; i < n; i++) h = h * 31 + a[i] % 1000;
    return h;
}

NOINLINE long g_divs(long n) {
    long s = 0;
    for (long i = 1; i <= n; i++) s += (n * 7919) / i + (n * 7919) % i - (long)((unsigned long)(-i) / 3);
    return s;
}

NOINLINE long g_strings(long n) {
    char a[128], b[128];
    memset(a, 'x', sizeof(a));
    for (long i = 0; i < n; i++) a[i] = (char)('a' + i);
    a[n] = 0;
    strcpy(b, a);
    strcat(b, "-tail");
    return (long)strlen(b) * 1000 + (strcmp(a, b) < 0) * 100 + (memchr(b, 'k', strlen(b)) != NULL);
}

NOINLINE long g_printf(long n) {
    char buf[64];
    int k = snprintf(buf, sizeof(buf), "n=%ld sq=%ld", n, n * n);
    return k * 1000 + (long)(unsigned char)buf[k - 1];
}

/* A z/OS UNIX service: write() is LE's, and calls BPX1WRT/BPX4WRT */
NOINLINE long g_write(long n) {
    static const char msg[] = "  (written by the guest)\n";
    return (long)write(1, msg, sizeof(msg) - 1) + n;
}

/* Hello world: LE's stdio (its buffer, then its write service) */
NOINLINE long g_hello(long n) {
    int k = printf("  hello from %s, %ld\n", n ? "under VEX" : "natively", n);
    fflush(stdout);
    return k;
}

/* zvex -m runs these once, on /dev/null, to find the stubs LE's read
 * and write call */
NOINLINE long g_probe_read(long fd) {
    char b[1];
    return (long)read((int)fd, b, 1);
}

NOINLINE long g_probe_write(long fd) { return (long)write((int)fd, "x", 1); }

/* zvex runs this to find the service that loads a program by path
 * name (BPX4LOD): LE's dlopen calls it */
NOINLINE long g_probe_dlopen(long path) { return (long)dlopen((const char *)path, RTLD_NOW); }
