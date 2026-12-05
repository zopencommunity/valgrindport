/*
 * zvalloc.c - zvex's own storage and output (zvalloc.h says why).
 * Blocks come in power-of-two classes with a free list each; storage
 * that is never freed (shadow memory) is cut from the arena exactly.
 * zvex calls these only holding its big lock, so they need none of
 * their own.
 */
#define _ALL_SOURCE 1
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "zvalloc.h"

/* zvex's own stderr: the guest's may be closed before it ends (xz
 * closes stderr, then exits), and the summaries come after */
static int log_fd = 2;

/* --log-file=FILE (%p: the process ID) */
int zv_log_open(const char *path) {
    char name[1024];
    size_t o = 0;
    for (const char *p = path; *p && o + 24 < sizeof(name); p++)
        if (p[0] == '%' && p[1] == 'p') {
            o += (size_t)snprintf(name + o, sizeof(name) - o, "%d", (int)getpid());
            p++;
        } else
            name[o++] = *p;
    name[o] = 0;
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int hi = fcntl(fd, F_DUPFD, 500);
    if (hi >= 0) { close(fd); fd = hi; }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    log_fd = fd;
    return 0;
}

void zv_log_init(void) {
    int fd = fcntl(2, F_DUPFD, 500);
    if (fd >= 0) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        log_fd = fd;
    }
}

static char *bump, *end;
static size_t chunk;

typedef struct Hdr {
    size_t cls;          /* the block is 2^cls bytes, header included */
    struct Hdr *next;    /* on its free list */
} Hdr;
#define NCLASS 48
static Hdr *freel[NCLASS];

static int more(size_t n) {
    /* the arena is used up: another chunk, from LE (rare: the one risk
     * of waiting for one of LE's latches left) */
    size_t want = n > chunk ? n : chunk;
    char *c = malloc(want + 16);
    if (!c) return 0;
    bump = (char *)(((size_t)c + 15) & ~(size_t)15);
    end = c + want + 16;
    zv_eprintf("zvex: its arena was used up: %lu MB more (ZVEX_ARENA_MB sets it)\n", (unsigned long)(want >> 20));
    return 1;
}

int zv_arena_init(size_t bytes) {
    chunk = bytes;
    char *c = malloc(bytes + 16);
    if (!c) return -1;
    bump = (char *)(((size_t)c + 15) & ~(size_t)15);
    end = c + bytes + 16;
    return 0;
}

static void *cut(size_t n) {
    n = (n + 15) & ~(size_t)15;
    if (bump + n > end && !more(n)) {
        zv_eprintf("zvex: out of storage\n");
        _exit(2);
    }
    void *p = bump;
    bump += n;
    return p;
}

void *zv_alloc_perm(size_t n) { return memset(cut(n), 0, n); }   /* (fresh storage may not be zero) */

void *zv_alloc(size_t n) {
    size_t need = n + sizeof(Hdr);
    size_t cls = 5;
    while (((size_t)1 << cls) < need) cls++;
    Hdr *h = freel[cls];
    if (h) freel[cls] = h->next;
    else h = cut((size_t)1 << cls);
    h->cls = cls;
    return h + 1;
}

void zv_free(void *p) {
    if (!p) return;
    Hdr *h = (Hdr *)p - 1;
    h->next = freel[h->cls];
    freel[h->cls] = h;
}

void *zv_calloc(size_t n, size_t m) { return memset(zv_alloc(n * m), 0, n * m); }

void *zv_realloc(void *p, size_t n) {
    if (!p) return zv_alloc(n);
    size_t have = ((size_t)1 << ((Hdr *)p - 1)->cls) - sizeof(Hdr);
    if (n <= have) return p;
    void *q = zv_alloc(n);
    memcpy(q, p, have);
    zv_free(p);
    return q;
}

char *zv_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    return memcpy(zv_alloc(n), s, n);
}

void zv_eprintf(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(buf) - 1) n = sizeof(buf) - 1;
    for (int off = 0; n > 0;) {
        ssize_t w = write(log_fd, buf + off, (size_t)n);
        if (w <= 0) break;
        off += (int)w;
        n -= (int)w;
    }
}
