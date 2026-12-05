/*
 * mc.c - memcheck's runtime for zvex (spike)
 *
 * Valgrind's memcheck in two halves: its instrumentation
 * (memcheck/mc_translate.c, unmodified) adds a shadow computation to
 * each block VEX translates, and the helpers it calls are here, in
 * place of mc_main.c and the core they need:
 *
 *   - shadow memory: a V byte (undefined bits) and an A bit (not
 *     addressable) for every byte, in 64 KB pieces made on first use;
 *     memory without one is addressable and defined, so memory
 *     memcheck has not seen (LE's own, the stack, static data) never
 *     gives an error;
 *   - malloc, calloc, realloc and free replaced: blocks with a redzone
 *     after them, uninitialised until written, freed blocks kept unaddressable for
 *     a while (the quarantine);
 *   - the errors memcheck reports, with an XPLINK stack trace and
 *     function names from each function's PPA1;
 *   - the stack: a new frame (XPLINK's R4 moving down) is undefined;
 *   - what native code (callable services, PC, SVC) writes becomes
 *     defined, found with a marker; read and write are also wrapped:
 *     read defines what it read, write checks what it writes.
 *
 * The core's pieces mc_translate.c calls (VG_(printf), XArray, ...)
 * are at the end. Origin tracking (--track-origins) is not done.
 */
#define _ALL_SOURCE 1
#define _UNIX03_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>
#include <unistd.h>
#include <setjmp.h>
#include <signal.h>
#include <pthread.h>

#include "pub_tool_basics.h"
#include "pub_tool_poolalloc.h"
#include "pub_tool_hashtable.h"
#include "pub_tool_libcassert.h"
#include "pub_tool_libcprint.h"
#include "pub_tool_tooliface.h"
#include "pub_tool_machine.h"
#include "pub_tool_xarray.h"
#include "pub_tool_mallocfree.h"
#include "pub_tool_libcbase.h"
#include "libvex_guest_s390x.h"
#include "mc_include.h"
#include "mc.h"
#include "zvalloc.h"

static VexGuestS390XState *G;   /* the guest state; its shadow follows */
static Addr stop_ia;            /* the guest's run is over there */
static Addr stack_lo, stack_hi; /* the guest's stack (the running thread's) */
static struct mc_thread *cur_t;  /* the running thread */
static ULong last_sp;           /* the last frame made: the stack, when R4 is not it */
static int pid;

/* ------------------------------------------------------------------ */
/* Shadow memory                                                       */
/* ------------------------------------------------------------------ */

#define SM_SHIFT 16
#define SM_BYTES (1UL << SM_SHIFT)
typedef struct {
    Addr base;
    UChar v[SM_BYTES];          /* undefined bits */
    UChar na[SM_BYTES / 8];     /* a bit set: not addressable */
} SM;

#define SMT_SIZE (1u << 16)
static SM *smt[SMT_SIZE];
static SM *sm_last;
static unsigned n_sm;

static unsigned sm_hash(Addr b) { return (unsigned)(((b >> SM_SHIFT) * 2654435761u) >> 8) & (SMT_SIZE - 1); }

static Addr sm_miss = 1;   /* the last piece found absent (1: none) */

static SM *sm_find(Addr a) {
    Addr b = a & ~(SM_BYTES - 1);
    if (sm_last && sm_last->base == b) return sm_last;
    if (b == sm_miss) return NULL;
    for (unsigned i = sm_hash(b); smt[i]; i = (i + 1) & (SMT_SIZE - 1))
        if (smt[i]->base == b) return sm_last = smt[i];
    sm_miss = b;
    return NULL;
}

static SM *sm_get(Addr a) {
    SM *s = sm_find(a);
    if (s) return s;
    if (n_sm >= SMT_SIZE / 2) {
        zv_eprintf("zvex memcheck: out of shadow memory\n");
        exit(2);
    }
    s = zv_alloc_perm(sizeof(SM));
    if (!s) {
        zv_eprintf("zvex memcheck: no storage for shadow memory\n");
        exit(2);
    }
    s->base = a & ~(SM_BYTES - 1);
    unsigned i = sm_hash(s->base);
    while (smt[i]) i = (i + 1) & (SMT_SIZE - 1);
    smt[i] = s;
    n_sm++;
    sm_miss = 1;
    return sm_last = s;
}

static inline UWord sm_off(Addr a) { return a & (SM_BYTES - 1); }
static inline int sm_na(const SM *s, Addr a) { UWord o = sm_off(a); return (s->na[o >> 3] >> (o & 7)) & 1; }

enum { ST_DEFINED, ST_UNDEFINED, ST_NOACCESS };

/* Set [a, a+n) to a state; ST_DEFINED where there is no shadow yet is
 * what it already is */
static void set_state(Addr a, SizeT n, int st) {
    while (n) {
        SizeT k = SM_BYTES - sm_off(a);
        if (k > n) k = n;
        SM *s = st == ST_DEFINED ? sm_find(a) : sm_get(a);
        if (s) {
            for (SizeT i = 0; i < k; i++) {
                UWord o = sm_off(a + i);
                s->v[o] = st == ST_UNDEFINED ? 0xFF : 0;
                if (st == ST_NOACCESS) s->na[o >> 3] |= (UChar)(1 << (o & 7));
                else s->na[o >> 3] &= (UChar)~(1 << (o & 7));
            }
        }
        a += k;
        n -= k;
    }
}

/* Copy the V bits of [src, src+n) to dst (realloc) */
static void copy_vbits(Addr src, Addr dst, SizeT n) {
    for (SizeT i = 0; i < n; i++) {
        SM *s = sm_find(src + i);
        UChar v = s ? s->v[sm_off(src + i)] : 0;
        if (v || sm_find(dst + i)) sm_get(dst + i)->v[sm_off(dst + i)] = v;
    }
}

/* First byte of [a, a+n) that is not addressable / not defined, or 0 */
static Addr first_noaccess(Addr a, SizeT n) {
    for (SizeT i = 0; i < n; i++) {
        SM *s = sm_find(a + i);
        if (s && sm_na(s, a + i)) return a + i;
        if (!s) i += SM_BYTES - sm_off(a + i) - 1;
    }
    return 0;
}

static Addr first_undefined(Addr a, SizeT n) {
    for (SizeT i = 0; i < n; i++) {
        SM *s = sm_find(a + i);
        if (s && s->v[sm_off(a + i)]) return a + i;
        if (!s) i += SM_BYTES - sm_off(a + i) - 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Code addresses: function names and stack traces (XPLINK)            */
/* ------------------------------------------------------------------ */

/* An XPLINK function's entry point marker, 16 bytes before its entry:
 * X'00C300C500C500F1', the offset from the marker to the function's
 * PPA1, and its DSA (stack frame) size, low 4 bits flags */
static const UChar epm[8] = { 0x00, 0xC3, 0x00, 0xC5, 0x00, 0xC5, 0x00, 0xF1 };

#define EC_SIZE 4096
static struct { Addr pc, entry; } ecache[EC_SIZE];

static Addr entry_of(Addr pc) {
    unsigned h = (unsigned)(pc >> 1) & (EC_SIZE - 1);
    if (ecache[h].pc == pc) return ecache[h].entry;
    Addr e = 0;
    if (pc && !(pc & 1))
        for (Addr m = pc - 16; m + 64 * 1024 > pc && m > 16; m -= 2)
            if (!memcmp((const void *)m, epm, 8)) { e = m + 16; break; }
    ecache[h].pc = pc;
    ecache[h].entry = e;
    return e;
}

static UInt dsa_size(Addr entry) { return *(const UInt *)(entry - 4) & ~0xFu; }

/* EBCDIC (IBM-1047) identifier characters to ASCII */
static char e2a(UChar c) {
    if (c >= 0x81 && c <= 0x89) return (char)('a' + c - 0x81);
    if (c >= 0x91 && c <= 0x99) return (char)('j' + c - 0x91);
    if (c >= 0xA2 && c <= 0xA9) return (char)('s' + c - 0xA2);
    if (c >= 0xC1 && c <= 0xC9) return (char)('A' + c - 0xC1);
    if (c >= 0xD1 && c <= 0xD9) return (char)('J' + c - 0xD1);
    if (c >= 0xE2 && c <= 0xE9) return (char)('S' + c - 0xE2);
    if (c >= 0xF0 && c <= 0xF9) return (char)('0' + c - 0xF0);
    if (c == 0x6D) return '_';
    if (c == 0x7C) return '@';
    if (c == 0x7B) return '#';
    if (c == 0x5B) return '$';
    return 0;
}

/* The name in a PPA1: a halfword length, then the name, after the
 * fixed part and whatever optional fields its flags add */
static const char *name_of(Addr entry, char *buf, size_t sz) {
    if (!entry) return NULL;
    const UChar *ppa1 = (const UChar *)(entry - 16 + *(const Int *)(entry - 8));
    if (ppa1[1] != 0xCE) return NULL;
    for (int off = 20; off <= 64; off += 2) {
        unsigned len = (unsigned)ppa1[off] << 8 | ppa1[off + 1];
        if (len == 0 || len >= sz || len > 128) continue;
        unsigned i;
        for (i = 0; i < len; i++) {
            char c = e2a(ppa1[off + 2 + i]);
            if (!c) break;
            buf[i] = c;
        }
        if (i == len) {
            buf[len] = 0;
            return buf;
        }
    }
    return NULL;
}

/* The function named name in [lo, hi), by its entry point marker and
 * PPA1, or 0 */
Addr xpl_find_function(Addr lo, Addr hi, const char *name) {
    char nm[132];
    for (Addr m = (lo + 1) & ~(Addr)1; m + 16 < hi; m += 2)
        if (!memcmp((const void *)m, epm, 8)) {
            const char *s = name_of(m + 16, nm, sizeof(nm));
            if (s && !strcmp(s, name)) return m + 16;
        }
    return 0;
}

/* Has the function at entry set up its frame by pc? (STMG of R4's
 * save area first, then R4 moved down) */
static int frame_made(Addr entry, Addr pc) {
    const UChar *p = (const UChar *)entry;
    return p[0] == 0xEB && p[5] == 0x24 && (p[2] >> 4) == 4 && pc >= entry + 10;
}

#define MAX_STACK 12

/* The return addresses up the XPLINK stack. A function with a frame
 * keeps its return address (R7) at SP+2072, and its caller's SP is
 * SP plus its DSA size. at_call: pc is a function's entry, which has
 * not run */
static sigjmp_buf walk_jb;
static void walk_fault(int sig) { (void)sig; siglongjmp(walk_jb, 1); }

static int stack_walk_wrk(Addr pc, ULong sp, ULong r7, int at_call, Addr *out, volatile int *pn);

/* A stack trace reads the guest's memory as a guess at what is there:
 * a fault ends it */
static int stack_walk(Addr pc, ULong sp, ULong r7, int at_call, Addr *out) {
    volatile int n = 0;
    struct sigaction sa, o_segv, o_ill;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = walk_fault;
    sigaction(SIGSEGV, &sa, &o_segv);
    sigaction(SIGILL, &sa, &o_ill);
    if (!sigsetjmp(walk_jb, 1)) stack_walk_wrk(pc, sp, r7, at_call, out, &n);
    sigaction(SIGSEGV, &o_segv, NULL);
    sigaction(SIGILL, &o_ill, NULL);
    return n ? n : (out[0] = pc, 1);
}

static int in_stack(ULong sp) { return sp >= stack_lo && sp + 2080 <= stack_hi && !(sp & 7); }

static int stack_walk_wrk(Addr pc, ULong sp, ULong r7, int at_call, Addr *out, volatile int *pn) {
    int n = 0;
    out[n++] = pc;
    *pn = n;
    Addr f = entry_of(pc);
    Addr ret;
    if (!at_call && f && frame_made(f, pc) && in_stack(sp)) {
        ret = *(const ULong *)(sp + 2072);
        sp += dsa_size(f);
    } else
        ret = r7;
    while (n < MAX_STACK) {
        if (!ret || (ret & 1) || ret == stop_ia || ret + 2 == stop_ia) break;
        out[n++] = ret;
        *pn = n;
        Addr g = entry_of(ret);
        if (!g || !dsa_size(g) || !in_stack(sp)) break;
        Addr next = *(const ULong *)(sp + 2072);
        sp += dsa_size(g);
        ret = next;
    }
    return n;
}

static const char *name_at(Addr pc, Addr *entry, char *nm, size_t sz) {
    volatile const char *s = NULL;
    volatile Addr e = 0;
    struct sigaction sa, o_segv;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = walk_fault;
    sigaction(SIGSEGV, &sa, &o_segv);
    if (!sigsetjmp(walk_jb, 1)) {
        e = entry_of(pc);
        s = name_of(e, nm, sz);
    }
    sigaction(SIGSEGV, &o_segv, NULL);
    *entry = e;
    return (const char *)s;
}

static Addr ent_malloc, ent_calloc, ent_realloc, ent_free;
static Addr ent_setspecific, ent_putenv, ent_setvbuf;

static const char *frame_name(Addr pc, char *buf, size_t sz) {
    Addr e;
    if (pc == ent_malloc) return "malloc";
    if (pc == ent_calloc) return "calloc";
    if (pc == ent_realloc) return "realloc";
    if (pc == ent_free) return "free";
    return name_at(pc, &e, buf, sz);
}

static void print_stack(const Addr *st, int n) {
    for (int i = 0; i < n; i++) {
        char nm[132];
        Addr e;
        const char *s = st[i] == ent_malloc ? (e = st[i], "malloc")
                      : st[i] == ent_calloc ? (e = st[i], "calloc")
                      : st[i] == ent_realloc ? (e = st[i], "realloc")
                      : st[i] == ent_free ? (e = st[i], "free")
                      : name_at(st[i], &e, nm, sizeof(nm));
        if (s) zv_eprintf("==%d==    %s 0x%08lX: %s (+0x%lx)\n", pid, i ? "by" : "at",
                       (unsigned long)st[i], s, (unsigned long)(st[i] - e));
        else zv_eprintf("==%d==    %s 0x%08lX: ???\n", pid, i ? "by" : "at", (unsigned long)st[i]);
    }
}

/* ------------------------------------------------------------------ */
/* The heap                                                            */
/* ------------------------------------------------------------------ */

/* A redzone after each block. Not before: the block is exactly what
 * LE's malloc returned, because LE's own code can free, through an
 * entry point memcheck does not replace, a block it allocated through
 * one it does (fopen's buffer, for one) */
#define RZ 16
#define QUARANTINE (20UL << 20)     /* freed bytes kept unaddressable */

typedef struct Blk {
    struct Blk *next;               /* hash chain */
    struct Blk *qnext;              /* the quarantine, oldest first */
    Addr p;
    SizeT n;
    int freed, an, fn;
    int reach, indirect, reported;   /* the leak search */
    Addr astk[MAX_STACK], fstk[MAX_STACK];
} Blk;

#define BH_SIZE (1u << 16)
static Blk *bh[BH_SIZE];
static Blk *q_head, *q_tail;
static SizeT q_bytes;
static unsigned long n_allocs, n_frees, n_blocks;
static SizeT allocd_bytes;

static unsigned bh_hash(Addr p) { return (unsigned)((p >> 4) * 2654435761u >> 8) & (BH_SIZE - 1); }

static Blk *blk_find(Addr p) {
    for (Blk *b = bh[bh_hash(p)]; b; b = b->next)
        if (b->p == p) return b;
    return NULL;
}

/* The block whose redzones or contents hold a, preferring a live one */
static Blk *blk_near(Addr a) {
    Blk *best = NULL;
    for (unsigned i = 0; i < BH_SIZE; i++)
        for (Blk *b = bh[i]; b; b = b->next)
            if (a + 16 >= b->p && a < b->p + b->n + RZ && (!best || best->freed)) best = b;
    return best;
}

/* The live blocks, sorted by address: which block holds an address */
static Blk **live;
static size_t n_live, cap_live;

static size_t live_index(Addr a) {   /* the first block at or after a */
    size_t lo = 0, hi = n_live;
    while (lo < hi) {
        size_t m = (lo + hi) / 2;
        if (live[m]->p < a) lo = m + 1; else hi = m;
    }
    return lo;
}

static void live_add(Blk *b) {
    if (n_live == cap_live) {
        cap_live = cap_live ? 2 * cap_live : 1024;
        live = zv_realloc(live, cap_live * sizeof(Blk *));
        if (!live) VG_(tool_panic)("no storage for the block index");
    }
    size_t i = live_index(b->p);
    memmove(&live[i + 1], &live[i], (n_live - i) * sizeof(Blk *));
    live[i] = b;
    n_live++;
}

static void live_remove(Blk *b) {
    size_t i = live_index(b->p);
    while (i < n_live && live[i] != b) i++;
    if (i == n_live) return;
    memmove(&live[i], &live[i + 1], (n_live - i - 1) * sizeof(Blk *));
    n_live--;
}

static Blk *live_holding(Addr a) {
    size_t i = live_index(a + 1);
    if (i == 0) return NULL;
    Blk *b = live[i - 1];
    return a < b->p + (b->n ? b->n : 1) ? b : NULL;
}

static void blk_unhash(Blk *b) {
    Blk **pp = &bh[bh_hash(b->p)];
    while (*pp != b) pp = &(*pp)->next;
    *pp = b->next;
}

static UInt ecu_of(const Addr *st, int sn);
static void otag_range(Addr a, SizeT n, UInt t);

/* LE's own malloc and free, with zvex's big lock released: another
 * guest thread may hold LE's heap latch */
static void *le_malloc(size_t n) {
    void *t = zv_release();
    void *p = malloc(n);
    zv_acquire(t);
    return p;
}

static void le_free(void *p) {
    void *t = zv_release();
    free(p);
    zv_acquire(t);
}

static Addr do_malloc(SizeT n, int zero, const Addr *st, int sn) {
    UChar *base = le_malloc(n + RZ);
    if (!base) return 0;
    Addr p = (Addr)base;
    if (zero) {
        memset((void *)p, 0, n);
        set_state(p, n, ST_DEFINED);
    } else {
        set_state(p, n, ST_UNDEFINED);
        if (MC_(clo_mc_level) == 3) otag_range(p, n, ecu_of(st, sn) | MC_OKIND_HEAP);
    }
    set_state(p + n, RZ, ST_NOACCESS);
    Blk *b = zv_calloc(1, sizeof(Blk));
    b->p = p;
    b->n = n;
    b->an = sn;
    memcpy(b->astk, st, sn * sizeof(Addr));
    unsigned h = bh_hash(p);
    b->next = bh[h];
    bh[h] = b;
    live_add(b);
    n_allocs++;
    n_blocks++;
    allocd_bytes += n;
    return p;
}

static void describe(Addr a);
static void error_start(const char *what, const Addr *st, int sn, int *show);

static void do_free(Blk *b, const Addr *st, int sn) {
    b->freed = 1;
    b->fn = sn;
    memcpy(b->fstk, st, sn * sizeof(Addr));
    set_state(b->p, b->n + RZ, ST_NOACCESS);
    live_remove(b);
    n_frees++;
    n_blocks--;
    if (q_tail) q_tail->qnext = b; else q_head = b;
    q_tail = b;
    q_bytes += b->n;
    while (q_bytes > QUARANTINE && q_head) {
        Blk *o = q_head;
        q_head = o->qnext;
        if (!q_head) q_tail = NULL;
        q_bytes -= o->n;
        set_state(o->p, o->n + RZ, ST_DEFINED);
        le_free((void *)o->p);
        blk_unhash(o);
        zv_free(o);
    }
}

/* free(p) for a p this heap did not hand out: LE's own, or an error */
static int bad_free(Addr p, const Addr *st, int sn) {
    Blk *b = blk_near(p);
    if (!b && p) return 0;
    int show;
    error_start("Invalid free() / delete / delete[] / realloc()", st, sn, &show);
    if (show) describe(p);
    return 1;
}

/* The entry points memcheck replaces (ent_malloc...: functions are
 * descriptors, environment and entry) */

static void set_result(ULong r3) {
    G->guest_r3 = r3;
    mc_reg_defined(offsetof(VexGuestS390XState, guest_r3), 8);
    G->guest_IA = G->guest_r7 + 2;   /* XPLINK return */
}

/*
 * Pointers only LE keeps: pthread_setspecific's values, putenv's
 * strings, setvbuf's buffers. They are roots of the leak search (LE's
 * own storage is not searched). The calls run natively, in zvex's own
 * LE environment (the guest's, too).
 */
#define MAX_KEPT 1024
static struct { ULong key; Addr p; } kept[MAX_KEPT];
static int n_kept;

static void keep_pointer(ULong key, Addr p) {
    for (int i = 0; i < n_kept; i++)
        if (key && kept[i].key == key) { kept[i].p = p; return; }
    if (n_kept < MAX_KEPT) { kept[n_kept].key = key; kept[n_kept].p = p; n_kept++; }
}

static int le_keeps(Addr ia) {
    ULong a1 = G->guest_r1, a2 = G->guest_r2, a3 = G->guest_r3;
    if (ia == ent_setspecific) {
        pthread_key_t k;
        memset(&k, 0, sizeof(k));
        memcpy(&k, &a1, sizeof(k) < sizeof(a1) ? sizeof(k) : sizeof(a1));
        set_result((ULong)(long)pthread_setspecific(k, (void *)a2));
        keep_pointer(a1 + 1, a2);
    } else if (ia == ent_putenv) {
        void *t = zv_release();
        int r = putenv((char *)a1);
        zv_acquire(t);
        set_result((ULong)(long)r);
        keep_pointer(0, a1);
    } else if (ia == ent_setvbuf) {
        ULong a4 = *(const ULong *)(G->guest_r4 + 2200);   /* XPLINK: the 4th argument */
        void *t = zv_release();
        int r = setvbuf((FILE *)a1, (char *)a2, (int)a3, (size_t)a4);
        zv_acquire(t);
        set_result((ULong)(long)r);
        if (a2) keep_pointer(0, a2);
    } else
        return 0;
    return 1;
}

int mc_is_intercept(Addr ia) {
    return ia && (ia == ent_malloc || ia == ent_calloc || ia == ent_realloc || ia == ent_free || ia == ent_setspecific ||
                  ia == ent_putenv || ia == ent_setvbuf);
}

int mc_intercept(void) {
    Addr ia = G->guest_IA;
    if (le_keeps(ia)) return 1;
    if (ia != ent_malloc && ia != ent_free && ia != ent_calloc && ia != ent_realloc) return 0;
    Addr st[MAX_STACK];
    int sn = stack_walk(ia, G->guest_r4, G->guest_r7, 1, st);
    ULong a1 = G->guest_r1, a2 = G->guest_r2;
    if (ia == ent_malloc) {
        set_result(do_malloc(a1, 0, st, sn));
    } else if (ia == ent_calloc) {
        set_result(a2 && a1 > (SizeT)-1 / a2 ? 0 : do_malloc(a1 * a2, 1, st, sn));
    } else if (ia == ent_free) {
        if (a1) {
            Blk *b = blk_find(a1);
            if (b && !b->freed) do_free(b, st, sn);
            else if (!bad_free(a1, st, sn)) le_free((void *)a1);   /* LE's own */
        }
        set_result(0);
    } else {   /* realloc */
        if (!a1) {
            set_result(do_malloc(a2, 0, st, sn));
            return 1;
        }
        Blk *b = blk_find(a1);
        if (!b || b->freed) {
            if (bad_free(a1, st, sn)) set_result(0);
            else {   /* LE's own */
                void *t = zv_release();
                void *np = realloc((void *)a1, a2);
                zv_acquire(t);
                set_result((ULong)np);
            }
            return 1;
        }
        Addr p = do_malloc(a2, 0, st, sn);
        if (p) {
            SizeT k = a2 < b->n ? a2 : b->n;
            memcpy((void *)p, (void *)a1, k);
            copy_vbits(a1, p, k);
            do_free(b, st, sn);
        }
        set_result(p);
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

#define ERR_MAX 1000
static struct { const char *what; Addr where; unsigned long count; } errs[ERR_MAX];
static unsigned n_errs;
static unsigned long n_err_total;

/* ------------------------------------------------------------------ */
/* Suppressions                                                        */
/* ------------------------------------------------------------------ */

/*
 * Valgrind's format:
 *   {
 *      name
 *      Memcheck:KIND          Cond, Value1..16, Addr1..16, Param, Free, Leak
 *      PARAM                  (Param only: as "write(buf)")
 *      fun:PATTERN | obj:PATTERN | ...
 *   }
 * A pattern has * and ? wildcards; "..." stands for any number of
 * frames. zvex knows no object names, so obj: matches any frame.
 */
#define MAX_SUPP 512
#define MAX_SUPP_FR 24
static struct supp {
    char *name, *kind, *param;
    int n;
    char *fr[MAX_SUPP_FR];   /* "fun:..", "obj:..", "..." */
    unsigned long count;
} supps[MAX_SUPP];
static int n_supps, gen_supps;
static unsigned long n_suppressed;

static int wild(const char *p, const char *s) {
    if (!*p) return !*s;
    if (*p == '*') return wild(p + 1, s) || (*s && wild(p, s + 1));
    if (*s && (*p == '?' || *p == *s)) return wild(p + 1, s + 1);
    return 0;
}

static char *trim(char *l) {
    while (*l == ' ' || *l == '\t') l++;
    char *e = l + strlen(l);
    while (e > l && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
    return l;
}

static int read_suppressions(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { zv_eprintf("zvex memcheck: cannot read suppressions %s\n", path); return -1; }
    char line[512];
    struct supp *cur = NULL;
    int state = 0;   /* 0 outside, 1 name, 2 kind, 3 frames */
    while (fgets(line, sizeof(line), f)) {
        char *l = trim(line);
        if (!*l || *l == '#') continue;
        if (!strcmp(l, "{")) {
            if (n_supps == MAX_SUPP) break;
            cur = &supps[n_supps];
            memset(cur, 0, sizeof(*cur));
            state = 1;
        } else if (!strcmp(l, "}")) {
            if (cur && cur->kind) n_supps++;
            cur = NULL;
            state = 0;
        } else if (cur && state == 1) {
            cur->name = zv_strdup(l);
            state = 2;
        } else if (cur && state == 2) {
            if (strncmp(l, "Memcheck:", 9)) { cur = NULL; state = 0; continue; }   /* another tool's */
            cur->kind = zv_strdup(l + 9);
            state = 3;
        } else if (cur && state == 3) {
            if (!strcmp(cur->kind, "Param") && !cur->param && strncmp(l, "fun:", 4) && strncmp(l, "obj:", 4) && strcmp(l, "..."))
                cur->param = zv_strdup(l);
            else if (strncmp(l, "match-leak-kinds:", 17) && cur->n < MAX_SUPP_FR)
                cur->fr[cur->n++] = zv_strdup(l);
        }
    }
    fclose(f);
    return 0;
}

static const char *frame_name(Addr pc, char *buf, size_t sz);

static int frames_match(char *const *fr, int nf, const Addr *st, int sn) {
    if (!nf) return 1;
    if (!strcmp(fr[0], "...")) {
        for (int k = 0; k <= sn; k++)
            if (frames_match(fr + 1, nf - 1, st + k, sn - k)) return 1;
        return 0;
    }
    if (!sn) return 0;
    if (!strncmp(fr[0], "obj:", 4)) return frames_match(fr + 1, nf - 1, st + 1, sn - 1);
    char nm[132];
    const char *name = frame_name(st[0], nm, sizeof(nm));
    if (strncmp(fr[0], "fun:", 4) || !wild(fr[0] + 4, name ? name : "???")) return 0;
    return frames_match(fr + 1, nf - 1, st + 1, sn - 1);
}

/* The suppression kind of an error, from what it says ("Addr4", ...),
 * and for a Param error its parameter */
static void kind_of_error(const char *what, char *kind, size_t ksz, char *param, size_t psz) {
    int n = 0;
    const char *sz = strstr(what, "of size ");
    if (sz) n = atoi(sz + 8);
    *param = 0;
    if (!strncmp(what, "Invalid read", 12) || !strncmp(what, "Invalid write", 13)) snprintf(kind, ksz, "Addr%d", n);
    else if (!strncmp(what, "Conditional jump", 16)) snprintf(kind, ksz, "Cond");
    else if (!strncmp(what, "Use of uninitialised value", 26)) {
        if (n) snprintf(kind, ksz, "Value%d", n); else snprintf(kind, ksz, "Value8");
    } else if (!strncmp(what, "Syscall param ", 14)) {
        snprintf(kind, ksz, "Param");
        const char *e = strstr(what, " points");
        snprintf(param, psz, "%.*s", (int)(e ? e - (what + 14) : 0), what + 14);
    } else if (!strncmp(what, "Invalid free", 12)) snprintf(kind, ksz, "Free");
    else snprintf(kind, ksz, "Leak");
}

static struct supp *suppressed(const char *kind, const char *param, const Addr *st, int sn) {
    for (int i = 0; i < n_supps; i++) {
        struct supp *u = &supps[i];
        if (strcmp(u->kind, kind)) continue;
        if (u->param && strcmp(u->param, param)) continue;
        if (frames_match(u->fr, u->n, st, sn)) return u;
    }
    return NULL;
}

static void print_suppression(const char *kind, const char *param, const Addr *st, int sn) {
    zv_eprintf("{\n   <insert_a_suppression_name_here>\n   Memcheck:%s\n", kind);
    if (*param) zv_eprintf("   %s\n", param);
    for (int i = 0; i < sn; i++) {
        char nm[132];
        const char *name = frame_name(st[i], nm, sizeof(nm));
        if (name) zv_eprintf("   fun:%s\n", name); else zv_eprintf("   obj:*\n");
    }
    zv_eprintf("}\n");
}

/* An error at st: is it suppressed? (counted if so) */
static int error_suppressed(const char *what, const Addr *st, int sn) {
    char kind[32], param[96];
    kind_of_error(what, kind, sizeof(kind), param, sizeof(param));
    struct supp *u = suppressed(kind, param, st, sn);
    if (!u) return 0;
    u->count++;
    n_suppressed++;
    return 1;
}

static int leak_mode = 1;      /* --leak-check: 0 no, 1 summary (valgrind's default), 2 full */
static int quiet;              /* -q */
static int error_exitcode;     /* --error-exitcode */

int mc_error_exitcode(void) { return error_exitcode; }
int mc_quiet(void) { return quiet; }

int mc_option(const char *arg) {
    if (!strncmp(arg, "--suppressions=", 15)) return read_suppressions(arg + 15) == 0;
    if (!strcmp(arg, "--leak-check=no")) return !(leak_mode = 0);
    if (!strcmp(arg, "--leak-check=summary")) return leak_mode = 1;
    if (!strcmp(arg, "--leak-check=full") || !strcmp(arg, "--leak-check=yes")) return leak_mode = 2;
    if (!strncmp(arg, "--error-exitcode=", 17)) return (error_exitcode = atoi(arg + 17)), 1;
    if (!strncmp(arg, "--log-file=", 11)) return zv_log_open(arg + 11) == 0;
    if (!strcmp(arg, "-q") || !strcmp(arg, "--quiet")) return quiet = 1;
    if (!strncmp(arg, "--show-leak-kinds=", 18) || !strncmp(arg, "--errors-for-leak-kinds=", 24) ||
        !strcmp(arg, "-v") || !strcmp(arg, "--verbose") || !strncmp(arg, "--num-callers=", 14))
        return 1;   /* (taken; as valgrind's defaults) */
    if (!strcmp(arg, "--gen-suppressions=yes") || !strcmp(arg, "--gen-suppressions=all")) return gen_supps = 1;
    if (!strcmp(arg, "--gen-suppressions=no")) return !(gen_supps = 0);
    if (!strcmp(arg, "--track-origins=yes")) return MC_(clo_mc_level) = 3;
    if (!strcmp(arg, "--track-origins=no")) return (MC_(clo_mc_level) = 2) != 0;
    return 0;
}

/* One error: shown the first time it happens at a place, counted after */
static void error_start(const char *what, const Addr *st, int sn, int *show) {
    if (error_suppressed(what, st, sn)) {
        *show = 0;
        return;
    }
    n_err_total++;
    for (unsigned i = 0; i < n_errs; i++)
        if (errs[i].what == what && errs[i].where == st[0]) {
            errs[i].count++;
            *show = 0;
            return;
        }
    if (n_errs < ERR_MAX) {
        errs[n_errs].what = what;
        errs[n_errs].where = st[0];
        errs[n_errs].count = 1;
        n_errs++;
    }
    *show = 1;
    zv_eprintf("==%d== %s\n", pid, what);
    print_stack(st, sn);
    if (gen_supps) {
        char kind[32], param[96];
        kind_of_error(what, kind, sizeof(kind), param, sizeof(param));
        print_suppression(kind, param, st, sn);
    }
}

static void describe(Addr a) {
    Blk *b = blk_near(a);
    if (!b) {
        zv_eprintf("==%d==  Address 0x%lx is not stack'd, malloc'd or (recently) free'd\n", pid,
                (unsigned long)a);
    } else {
        const char *rel;
        SizeT d;
        if (a < b->p) { rel = "before"; d = b->p - a; }
        else if (a >= b->p + b->n) { rel = "after"; d = a - (b->p + b->n); }
        else { rel = "inside"; d = a - b->p; }
        zv_eprintf("==%d==  Address 0x%lx is %lu bytes %s a block of size %lu %s\n", pid,
                (unsigned long)a, (unsigned long)d, rel, (unsigned long)b->n, b->freed ? "free'd" : "alloc'd");
        if (b->freed) {
            print_stack(b->fstk, b->fn);
            zv_eprintf("==%d==  Block was alloc'd at\n", pid);
        }
        print_stack(b->astk, b->an);
    }
    zv_eprintf("==%d==\n", pid);
}

/* A stack trace without memcheck (zvex alone, at a fault) */
void zv_backtrace(struct mc_thread *t, Addr stop) {
    stop_ia = stop;
    mc_switch(t);
    pid = (int)getpid();
    mc_backtrace();
}

void mc_backtrace(void) {
    Addr st[MAX_STACK];
    print_stack(st, stack_walk(G->guest_IA, G->guest_r4, G->guest_r7, 0, st));
}

static void here(Addr *st, int *sn) { *sn = stack_walk(G->guest_IA, G->guest_r4, G->guest_r7, 0, st); }

static void addr_error(int write, Addr a, int n) {
    static const char *const what[2][5] = {
        { "Invalid read of size 1", "Invalid read of size 2", "Invalid read of size 4", "Invalid read of size 8",
          "Invalid read of size 16" },
        { "Invalid write of size 1", "Invalid write of size 2", "Invalid write of size 4", "Invalid write of size 8",
          "Invalid write of size 16" } };
    int k = n == 1 ? 0 : n == 2 ? 1 : n == 4 ? 2 : n == 8 ? 3 : 4;
    Addr st[MAX_STACK];
    int sn, show;
    here(st, &sn);
    error_start(what[write][k], st, sn, &show);
    if (show) describe(first_noaccess(a, n) ? first_noaccess(a, n) : a);
}

static void describe_origin(UWord otag);

static void value_error_o(const char *what, UWord otag) {
    Addr st[MAX_STACK];
    int sn, show;
    here(st, &sn);
    error_start(what, st, sn, &show);
    if (show) {
        if (MC_(clo_mc_level) == 3) describe_origin(otag);
        zv_eprintf("==%d==\n", pid);
    }
}

static void value_error(const char *what) { value_error_o(what, 0); }

/* ------------------------------------------------------------------ */
/* The helpers the instrumentation calls                               */
/* ------------------------------------------------------------------ */

/* The V bytes of [a, a+n), in memory order. A load from a byte that is
 * not addressable is an error and reads as defined, except an aligned
 * load of 4 or more bytes that is partly addressable (memcheck's
 * --partial-loads-ok=yes, its default): then those bytes are undefined */
/* any byte of [o, o+n) of s not addressable? */
static inline int na_any(const SM *s, UWord o, int n) {
    for (int i = 0; i < n; i++, o++)
        if ((s->na[o >> 3] >> (o & 7)) & 1) return 1;
    return 0;
}

static void loadv(Addr a, int n, UChar *out) {
    if (((a ^ (a + n - 1)) >> SM_SHIFT) == 0) {   /* the usual case: one piece of shadow */
        SM *s = sm_find(a);
        if (!s) {
            memset(out, 0, (size_t)n);
            return;
        }
        UWord o = sm_off(a);
        if (!na_any(s, o, n)) {
            memcpy(out, &s->v[o], (size_t)n);
            return;
        }
    }
    int bad = 0;
    for (int i = 0; i < n; i++) {
        SM *s = sm_find(a + i);
        if (!s) out[i] = 0;
        else if (sm_na(s, a + i)) { out[i] = 0xFF; bad++; }
        else out[i] = s->v[sm_off(a + i)];
    }
    if (!bad) return;
    if (bad < n && n >= 4 && (a % (Addr)n) == 0) return;
    for (int i = 0; i < n; i++) {
        SM *s = sm_find(a + i);
        if (s && sm_na(s, a + i)) out[i] = 0;
    }
    addr_error(0, a, n);
}

static void storev(Addr a, int n, const UChar *v) {
    if (((a ^ (a + n - 1)) >> SM_SHIFT) == 0) {   /* one piece of shadow */
        SM *s = sm_find(a);
        if (!s) {
            int any = 0;
            for (int i = 0; i < n && !any; i++) any = v[i];
            if (!any) return;   /* defined, where all is */
            s = sm_get(a);
        }
        UWord o = sm_off(a);
        if (!na_any(s, o, n)) {
            memcpy(&s->v[o], v, (size_t)n);
            return;
        }
    }
    int bad = 0;
    for (int i = 0; i < n; i++) {
        SM *s = v[i] ? sm_get(a + i) : sm_find(a + i);
        if (!s) continue;
        if (sm_na(s, a + i)) bad++;
        else s->v[sm_off(a + i)] = v[i];
    }
    if (bad) addr_error(1, a, n);
}

static ULong be_get(const UChar *b, int n) {
    ULong r = 0;
    for (int i = 0; i < n; i++) r = r << 8 | b[i];
    return r;
}

static ULong le_get(const UChar *b, int n) {
    ULong r = 0;
    for (int i = n - 1; i >= 0; i--) r = r << 8 | b[i];
    return r;
}

static void be_put(UChar *b, int n, ULong v) {
    for (int i = n - 1; i >= 0; i--, v >>= 8) b[i] = (UChar)v;
}

static void le_put(UChar *b, int n, ULong v) {
    for (int i = 0; i < n; i++, v >>= 8) b[i] = (UChar)v;
}

#define LOADV(name, n, get)            \
    UWord MC_(name)(Addr a) {          \
        UChar b[n];                    \
        loadv(a, n, b);                \
        return (UWord)get(b, n);       \
    }
LOADV(helperc_LOADV32be, 4, be_get)
LOADV(helperc_LOADV32le, 4, le_get)
LOADV(helperc_LOADV16be, 2, be_get)
LOADV(helperc_LOADV16le, 2, le_get)
LOADV(helperc_LOADV8, 1, be_get)

ULong MC_(helperc_LOADV64be)(Addr a) { UChar b[8]; loadv(a, 8, b); return be_get(b, 8); }
ULong MC_(helperc_LOADV64le)(Addr a) { UChar b[8]; loadv(a, 8, b); return le_get(b, 8); }
void MC_(helperc_LOADV128be)(V128 *r, Addr a) { loadv(a, 16, r->w8); }
void MC_(helperc_LOADV128le)(V128 *r, Addr a) { UChar b[16]; loadv(a, 16, b); for (int i = 0; i < 16; i++) r->w8[i] = b[15 - i]; }
void MC_(helperc_LOADV256be)(V256 *r, Addr a) { loadv(a, 32, (UChar *)r); }
void MC_(helperc_LOADV256le)(V256 *r, Addr a) { UChar b[32]; loadv(a, 32, b); for (int i = 0; i < 32; i++) ((UChar *)r)[i] = b[31 - i]; }

#define STOREV(name, n, put, T)        \
    void MC_(name)(Addr a, T v) {      \
        UChar b[n];                    \
        put(b, n, v);                  \
        storev(a, n, b);               \
    }
STOREV(helperc_STOREV64be, 8, be_put, ULong)
STOREV(helperc_STOREV64le, 8, le_put, ULong)
STOREV(helperc_STOREV32be, 4, be_put, UWord)
STOREV(helperc_STOREV32le, 4, le_put, UWord)
STOREV(helperc_STOREV16be, 2, be_put, UWord)
STOREV(helperc_STOREV16le, 2, le_put, UWord)
STOREV(helperc_STOREV8, 1, be_put, UWord)

static const char *const e_cond = "Conditional jump or move depends on uninitialised value(s)";
static const char *const e_val1 = "Use of uninitialised value of size 1";
static const char *const e_val4 = "Use of uninitialised value of size 4";
static const char *const e_val8 = "Use of uninitialised value of size 8";
static const char *const e_valn = "Use of uninitialised value";

void MC_(helperc_value_check0_fail_no_o)(void) { value_error(e_cond); }
void MC_(helperc_value_check1_fail_no_o)(void) { value_error(e_val1); }
void MC_(helperc_value_check4_fail_no_o)(void) { value_error(e_val4); }
void MC_(helperc_value_check8_fail_no_o)(void) { value_error(e_val8); }
void MC_(helperc_value_checkN_fail_no_o)(HWord sz) { (void)sz; value_error(e_valn); }
void MC_(helperc_value_check0_fail_w_o)(UWord o) { value_error_o(e_cond, o); }
void MC_(helperc_value_check1_fail_w_o)(UWord o) { value_error_o(e_val1, o); }
void MC_(helperc_value_check4_fail_w_o)(UWord o) { value_error_o(e_val4, o); }
void MC_(helperc_value_check8_fail_w_o)(UWord o) { value_error_o(e_val8, o); }
void MC_(helperc_value_checkN_fail_w_o)(HWord sz, UWord o) { (void)sz; value_error_o(e_valn, o); }

/* s390 has no stack redzone: these are not called */
void MC_(helperc_MAKE_STACK_UNINIT_w_o)(Addr base, UWord len, Addr nia) { (void)base; (void)len; (void)nia; }
void MC_(helperc_MAKE_STACK_UNINIT_no_o)(Addr base, UWord len) { (void)base; (void)len; }
void MC_(helperc_MAKE_STACK_UNINIT_128_no_o)(Addr base) { (void)base; }

/*
 * Origin tracking (--track-origins=yes: memcheck's level 3). Each
 * 4-byte word of memory has an origin tag: an ECU (a number for a
 * stack trace, a multiple of 4) and a kind (heap or stack). The
 * instrumentation carries tags along with undefined values, and an
 * error says where its undefined value was made.
 */
typedef struct { Addr base; UInt o[SM_BYTES / 4]; } OSM;
#define OSMT_SIZE (1u << 15)
static OSM *osmt[OSMT_SIZE];
static OSM *osm_last;

static OSM *osm_get(Addr a, int make) {
    Addr b = a & ~(SM_BYTES - 1);
    if (osm_last && osm_last->base == b) return osm_last;
    unsigned i = sm_hash(b) & (OSMT_SIZE - 1);
    for (; osmt[i]; i = (i + 1) & (OSMT_SIZE - 1))
        if (osmt[i]->base == b) return osm_last = osmt[i];
    if (!make) return NULL;
    OSM *o = zv_alloc_perm(sizeof(OSM));
    if (!o) VG_(tool_panic)("no storage for origins");
    o->base = b;
    osmt[i] = o;
    return osm_last = o;
}

static UInt otag_get(Addr a) {
    OSM *o = osm_get(a, 0);
    return o ? o->o[sm_off(a) >> 2] : 0;
}

static void otag_set(Addr a, UInt t) {
    OSM *o = osm_get(a, t != 0);
    if (o) o->o[sm_off(a) >> 2] = t;
}

static void otag_range(Addr a, SizeT n, UInt t) {
    for (Addr w = a & ~(Addr)3; w < a + n; w += 4) otag_set(w, t);
}

static UInt omax(UInt x, UInt y) { return x > y ? x : y; }   /* (memcheck's merge_origins) */

UWord MC_(helperc_b_load1)(Addr a) { return otag_get(a); }
UWord MC_(helperc_b_load2)(Addr a) { return omax(otag_get(a), otag_get(a + 1)); }
UWord MC_(helperc_b_load4)(Addr a) { return omax(otag_get(a), otag_get(a + 3)); }
UWord MC_(helperc_b_load8)(Addr a) { return omax(MC_(helperc_b_load4)(a), MC_(helperc_b_load4)(a + 4)); }
UWord MC_(helperc_b_load16)(Addr a) { return omax(MC_(helperc_b_load8)(a), MC_(helperc_b_load8)(a + 8)); }
UWord MC_(helperc_b_load32)(Addr a) { return omax(MC_(helperc_b_load16)(a), MC_(helperc_b_load16)(a + 16)); }
void MC_(helperc_b_store1)(Addr a, UWord d) { otag_set(a, (UInt)d); }
void MC_(helperc_b_store2)(Addr a, UWord d) { otag_range(a, 2, (UInt)d); }
void MC_(helperc_b_store4)(Addr a, UWord d) { otag_range(a, 4, (UInt)d); }
void MC_(helperc_b_store8)(Addr a, UWord d) { otag_range(a, 8, (UInt)d); }
void MC_(helperc_b_store16)(Addr a, UWord d) { otag_range(a, 16, (UInt)d); }
void MC_(helperc_b_store32)(Addr a, UWord d) { otag_range(a, 32, (UInt)d); }

/* ECUs: stack traces by number */
#define ECU_MAX 65536
static struct { int n; Addr st[MAX_STACK]; } ecus[ECU_MAX];
static unsigned n_ecus;

static UInt ecu_of(const Addr *st, int sn) {
    for (unsigned i = n_ecus; i-- > 0 && n_ecus - i < 4096;)   /* (the recent ones) */
        if (ecus[i].n == sn && !memcmp(ecus[i].st, st, sn * sizeof(Addr))) return (i + 1) << 2;
    if (n_ecus == ECU_MAX) return 0;
    ecus[n_ecus].n = sn;
    memcpy(ecus[n_ecus].st, st, sn * sizeof(Addr));
    n_ecus++;
    return n_ecus << 2;
}

static void describe_origin(UWord otag) {
    UInt ecu = (UInt)otag >> 2;
    if (!ecu || ecu > n_ecus) return;
    UInt kind = (UInt)otag & 3;
    zv_eprintf("==%d==  Uninitialised value was created by a %s\n", pid,
            kind == MC_OKIND_HEAP ? "heap allocation" : kind == MC_OKIND_STACK ? "stack allocation" : "client request");
    print_stack(ecus[ecu - 1].st, ecus[ecu - 1].n);
}

Int MC_(clo_mc_level) = 2;   /* 3: --track-origins=yes */
ExpensiveDefinednessChecks MC_(clo_expensive_definedness_checks) = EdcAUTO;

/* ------------------------------------------------------------------ */
/* z/OS callable services                                              */
/* ------------------------------------------------------------------ */

/* The stubs zvex found read and write going through (a translated
 * probe of each, at start-up). Both take, in 64-bit mode, a list of
 * addresses: file descriptor, buffer address, buffer ALET, count,
 * return value, return code, reason code */
static Addr stub_read, stub_write;

void mc_set_service(const char *name, Addr stub) {
    if (!strcmp(name, "read")) stub_read = stub;
    else if (!strcmp(name, "write")) stub_write = stub;
}

static void native_pre(const ULong *regs, Addr plist);
static void native_post(void);
static void check_service(Addr stub, const ULong *regs);

static void service_stack(const ULong *regs, Addr *st, int *sn) {
    /* the caller (LE's read or write) called the stub with OS linkage:
     * R14 is where it goes on, R4 still its XPLINK stack */
    *sn = stack_walk(regs[14], regs[4], regs[7], 0, st);
}

void mc_service_pre(Addr stub, const ULong *regs) {
    check_service(stub, regs);
    native_pre(regs, regs[1]);
}

static void check_service(Addr stub, const ULong *regs) {
    if (stub != stub_read && stub != stub_write) return;
    const ULong *pl = (const ULong *)regs[1];
    Addr buf = *(const ULong *)pl[1];
    SizeT n = (SizeT)*(const Int *)pl[3];
    Addr bad = first_noaccess(buf, n);
    Addr st[MAX_STACK];
    int sn, show;
    if (bad) {
        service_stack(regs, st, &sn);
        error_start(stub == stub_read ? "Syscall param read(buf) points to unaddressable byte(s)"
                                      : "Syscall param write(buf) points to unaddressable byte(s)", st, sn, &show);
        if (show) describe(bad);
    } else if (stub == stub_write && (bad = first_undefined(buf, n))) {
        service_stack(regs, st, &sn);
        error_start("Syscall param write(buf) points to uninitialised byte(s)", st, sn, &show);
        if (show) describe(bad);
    }
}

void mc_service_post(Addr stub, const ULong *regs) {
    native_post();
    if (stub != stub_read) return;
    const ULong *pl = (const ULong *)regs[1];
    Int got = *(const Int *)pl[4];
    if (got > 0) set_state(*(const ULong *)pl[1], (SizeT)got, ST_DEFINED);
}

/* ------------------------------------------------------------------ */
/* The stack                                                           */
/* ------------------------------------------------------------------ */

/*
 * XPLINK's stack pointer is R4, biased by 2048: a function's frame is
 * [R4+2048, its caller's R4+2048). When a function's prologue moves R4
 * down, the new frame is undefined (as coregrind's SP tracking does
 * for Linux's R15), except its first 128 bytes: the register save area
 * (and the words after), which the prologue's STMG wrote before it
 * moved R4. Only prologues count, R4 written in a function's entry
 * block (just after its entry point marker), and only moves within the
 * guest's stack: other code uses R4 for other things, as a pointer into
 * the stack among them, and taking its moves for frames would make live
 * frames undefined.
 */
#define XPL_BIAS 2048
#define XPL_SAVED 128


static void sp_change(ULong newsp, ULong oldsp, ULong fn) {
    if (newsp + XPL_BIAS >= stack_lo && newsp + XPL_BIAS < stack_hi) last_sp = newsp;
    if (newsp >= oldsp || oldsp - newsp > (stack_hi - stack_lo)) return;
    if (newsp + XPL_BIAS < stack_lo || oldsp + XPL_BIAS > stack_hi) return;
    Addr lo = newsp + XPL_BIAS + XPL_SAVED, hi = oldsp + XPL_BIAS;
    if (lo < hi) {
        set_state(lo, hi - lo, ST_UNDEFINED);
        if (MC_(clo_mc_level) == 3) {
            Addr st[1] = { fn };
            otag_range(lo, hi - lo, ecu_of(st, 1) | MC_OKIND_STACK);
        }
    }
}

/* After memcheck's instrumentation: call sp_change before each write
 * of R4 */
static IRSB *sp_pass(IRSB *in, Addr fn) {
    const Int off = offsetof(VexGuestS390XState, guest_r4);
    IRSB *out = deepCopyIRSBExceptStmts(in);
    for (Int i = 0; i < in->stmts_used; i++) {
        IRStmt *st = in->stmts[i];
        if (st->tag == Ist_Put && st->Ist.Put.offset == off && typeOfIRExpr(in->tyenv, st->Ist.Put.data) == Ity_I64) {
            IRTemp old = newIRTemp(out->tyenv, Ity_I64);
            addStmtToIRSB(out, IRStmt_WrTmp(old, IRExpr_Get(off, Ity_I64)));
            IRDirty *d = unsafeIRDirty_0_N(0, "sp_change", (void *)sp_change,
                                           mkIRExprVec_3(st->Ist.Put.data, IRExpr_RdTmp(old), IRExpr_Const(IRConst_U64(fn))));
            addStmtToIRSB(out, IRStmt_Dirty(d));
        }
        addStmtToIRSB(out, st);
    }
    return out;
}

/*
 * What a native service, PC or SVC writes. It changes memory memcheck
 * does not see, so what it wrote would stay as it was: undefined, if
 * it is a new frame or a new block. Without a wrapper for each service
 * saying what it writes, do this: before it runs, fill the undefined
 * bytes it could write (the live stack, and the blocks its parameter
 * list or registers point into) with a marker; after, every one of
 * them that is no longer the marker was written, and is defined. (An
 * undefined byte has no value a correct program can use, so changing it
 * is safe, as long as memcheck is right that it is undefined: native
 * calls whose effects zvex knows, as pthread_create's and
 * pthread_join's, say so instead (mc_defined). A byte the native code
 * writes with the marker itself stays undefined: putting the old byte
 * back there would undo a real write.)
 */
#define MARK 0xA5
#define MAX_MARKED MC_MAX_MARKED
#define marked (cur_t->marked)      /* (per thread: it may wait in the native call) */
#define n_marked (cur_t->n_marked)

static void mark_range(Addr a, SizeT n) {
    for (int i = 0; i < n_marked; i++)
        if (marked[i].a == a) return;
    if (n_marked == MAX_MARKED) return;
    marked[n_marked].a = a;
    marked[n_marked].n = n;
    n_marked++;
    for (SizeT i = 0; i < n; i++) {
        SM *s = sm_find(a + i);
        if (!s) { i += SM_BYTES - sm_off(a + i) - 1; continue; }
        if (s->v[sm_off(a + i)] == 0xFF && !sm_na(s, a + i)) *(UChar *)(a + i) = MARK;
    }
}

static void mark_pointee(Addr c) {
    Blk *b = live_holding(c);
    if (b) mark_range(b->p, b->n);
}

/* Read a doubleword that may not be there */
static int peek(Addr a, ULong *out) {
    volatile int ok = 0;
    struct sigaction sa, o_segv;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = walk_fault;
    sigaction(SIGSEGV, &sa, &o_segv);
    if (!sigsetjmp(walk_jb, 1)) {
        *out = *(const volatile ULong *)a;
        ok = 1;
    }
    sigaction(SIGSEGV, &o_segv, NULL);
    return ok;
}

/* regs: the guest's R0-R15; plist: the service's parameter list (or 0) */
static void native_pre(const ULong *regs, Addr plist) {
    n_marked = 0;
    ULong sp = regs[4];
    if (!(sp + XPL_BIAS >= stack_lo && sp + XPL_BIAS < stack_hi)) sp = last_sp;
    if (sp + XPL_BIAS >= stack_lo && sp + XPL_BIAS < stack_hi) mark_range(sp + XPL_BIAS, stack_hi - (sp + XPL_BIAS));
    for (int r = 0; r < 16; r++) mark_pointee(regs[r]);
    if (plist && !(plist & 7))
        for (int i = 0; i < 12; i++) {
            ULong p, q;
            if (!peek(plist + 8 * i, &p)) break;
            mark_pointee(p);
            if (!(p & 7) && peek(p, &q)) mark_pointee(q);
        }
}

static void native_post(void) {
    for (int k = 0; k < n_marked; k++) {
        Addr a = marked[k].a;
        for (SizeT i = 0; i < marked[k].n; i++) {
            SM *s = sm_find(a + i);
            if (!s) { i += SM_BYTES - sm_off(a + i) - 1; continue; }
            UWord o = sm_off(a + i);
            if (s->v[o] == 0xFF && !sm_na(s, a + i) && *(const UChar *)(a + i) != MARK) s->v[o] = 0;
        }
    }
    n_marked = 0;
}

void mc_defined(Addr a, SizeT n) { set_state(a, n, ST_DEFINED); }

void mc_native_pre(const ULong *regs) { native_pre(regs, regs[1]); }   /* (R1: a parameter list, often) */
void mc_native_post(void) { native_post(); }

/* ------------------------------------------------------------------ */
/* Start and end                                                       */
/* ------------------------------------------------------------------ */

void mc_reg_defined(UInt offset, UInt size) {
    memset((UChar *)G + sizeof(VexGuestS390XState) + offset, 0, size);
}

/* every guest thread memcheck has seen: their registers and stacks are
 * roots of the leak search */
#define MAX_THREADS 256
static struct mc_thread *all_threads[MAX_THREADS];
static int n_all_threads;

void mc_switch(struct mc_thread *t) {
    int seen = 0;
    for (int i = 0; i < n_all_threads && !seen; i++) seen = all_threads[i] == t;
    if (!seen && n_all_threads < MAX_THREADS) all_threads[n_all_threads++] = t;
    if (cur_t) cur_t->last_sp = last_sp;
    cur_t = t;
    G = t->g;
    stack_lo = t->stack_lo;
    stack_hi = t->stack_hi;
    last_sp = t->last_sp;
}

void mc_init(struct mc_thread *t, Addr stop) {
    mc_switch(t);
    stop_ia = stop;
    pid = (int)getpid();
    ent_malloc = ((const Addr *)(void *)malloc)[1];
    ent_calloc = ((const Addr *)(void *)calloc)[1];
    ent_realloc = ((const Addr *)(void *)realloc)[1];
    ent_free = ((const Addr *)(void *)free)[1];
    ent_setspecific = ((const Addr *)(void *)pthread_setspecific)[1];
    ent_putenv = ((const Addr *)(void *)putenv)[1];
    ent_setvbuf = ((const Addr *)(void *)setvbuf)[1];
    MC_(do_instrumentation_startup_checks)();
}

void mc_banner(const char *command) {
    if (quiet) return;
    zv_eprintf("==%d== Memcheck, a memory error detector\n", pid);
    zv_eprintf("==%d== Using Valgrind-3.27.1 (zvex: VEX and memcheck's instrumentation, natively on z/OS)\n", pid);
    zv_eprintf("==%d== Command: %s\n==%d==\n", pid, command, pid);
}

static IRSB *instrument(void *closure, IRSB *sb, const VexGuestLayout *l, const VexGuestExtents *e,
                        const VexArchInfo *ai, IRType gw, IRType hw) {
    VgCallbackClosure c;
    c.nraddr = c.readdr = e->base[0];
    c.tid = 1;
    (void)closure;
    sb = MC_(instrument)(&c, sb, l, e, ai, gw, hw);
    ULong m0, m1;   /* a function's entry block: its entry point marker before it */
    Addr b = e->base[0];
    if (b > 16 && peek(b - 16, &m0) && peek(b - 8, &m1) && !memcmp(&m0, epm, 8)) sb = sp_pass(sb, b);
    (void)m1;
    return sb;
}

void *mc_instrument_fn(void) { return (void *)instrument; }
void *mc_finaltidy_fn(void) { return (void *)MC_(final_tidy); }

/* ------------------------------------------------------------------ */
/* The leak search                                                     */
/* ------------------------------------------------------------------ */

/*
 * As memcheck's: from the roots, every defined, aligned doubleword that
 * points at a live block reaches it (at its start, or inside it), and
 * the blocks reached are searched in turn. A block not reached is
 * definitely lost, and what only it reaches is indirectly lost. The
 * roots are the client's static data (its writable static area, which
 * LE allocated: the descriptor's environment points into it, and LE's
 * heap header before it gives its length).
 */
enum { R_NONE, R_INTERIOR, R_START };
static struct { Addr a; SizeT n; } roots[16];
static int n_roots;
static Blk **wl;
static size_t n_wl, cap_wl;
static Blk *clique;

static void wl_push(Blk *b) {
    if (n_wl == cap_wl) {
        cap_wl = cap_wl ? 2 * cap_wl : 256;
        wl = zv_realloc(wl, cap_wl * sizeof(Blk *));
        if (!wl) VG_(tool_panic)("no storage for the leak search");
    }
    wl[n_wl++] = b;
}

static void reach(ULong v, int lost_pass) {
    Blk *b = live_holding(v);
    if (!b) return;
    if (!lost_pass) {
        int how = v == b->p ? R_START : R_INTERIOR;
        if (how > b->reach) {
            if (!b->reach) wl_push(b);
            b->reach = how;
        }
    } else if (!b->reach && !b->indirect && b != clique) {
        b->indirect = 1;
        wl_push(b);
    }
}

static void scan(Addr a, SizeT n, int lost_pass) {
    for (Addr w = (a + 7) & ~(Addr)7; w + 8 <= a + n; w += 8) {
        SM *s = sm_find(w);
        if (s && (first_noaccess(w, 8) || first_undefined(w, 8))) continue;
        reach(*(const ULong *)w, lost_pass);
    }
}

/* A root whose end is a guess: a fault ends it */
static void scan_guarded(Addr a, SizeT n) {
    static volatile Addr at;
    struct sigaction sa, o_segv;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = walk_fault;
    sigaction(SIGSEGV, &sa, &o_segv);
    at = a;
    while (at < a + n) {
        if (sigsetjmp(walk_jb, 1)) {   /* a fault: go on at the next page */
            at = (at + 4096) & ~(Addr)4095;
            continue;
        }
        Addr end = (at + 4096) & ~(Addr)4095;
        if (end > a + n) end = a + n;
        scan(at, end - at, 0);
        at = end;
    }
    sigaction(SIGSEGV, &o_segv, NULL);
}

static void drain(int lost_pass) {
    while (n_wl) {
        Blk *b = wl[--n_wl];
        scan(b->p, b->n, lost_pass);
    }
}

void mc_add_root_area(Addr a, SizeT n) {
    if (n_roots == 16) return;
    roots[n_roots].a = a;
    roots[n_roots].n = n;
    n_roots++;
}

/* The LE heap element that holds p: LE's heap header is 16 bytes, the
 * segment's address then the element's length (header included), just
 * before the element's storage. Returns its storage's start (and
 * length in *len), or 0 */
Addr le_element(Addr p, SizeT *len) {
    for (Addr h = (p & ~(Addr)15) - 16; h + 4096 > p; h -= 16) {
        ULong seg, n;
        if (!peek(h, &seg) || !peek(h + 8, &n)) break;
        if (seg && seg <= h && n >= 32 && n < (1UL << 30) && !(n & 15) && h + n > p) {
            *len = n - 16;
            return h + 16;
        }
    }
    return 0;
}

void mc_add_roots(Addr env) {
    SizeT n;
    Addr a = le_element(env, &n);
    if (a) {
        mc_add_root_area(a, n);
        return;
    }
    roots[n_roots].a = env;   /* not found: what is near */
    roots[n_roots].n = 4096;
    n_roots++;
}

static const char *const kind_name[] = { "definitely lost", "indirectly lost", "possibly lost", "still reachable" };

static int kind_of(const Blk *b) {
    if (b->reach == R_START) return 3;
    if (b->reach == R_INTERIOR) return 2;
    return b->indirect ? 1 : 0;
}

static unsigned long leak_check(void) {
    for (size_t i = 0; i < n_live; i++) live[i]->reach = live[i]->indirect = live[i]->reported = 0;
    for (int r = 0; r < n_roots; r++) scan_guarded(roots[r].a, roots[r].n);
    for (int i = 0; i < n_kept; i++) reach(kept[i].p, 0);
    for (int i = 0; i < n_all_threads; i++) {   /* each thread's registers and its live stack */
        const struct mc_thread *t = all_threads[i];
        for (int r = 0; r < 16; r++) reach((&t->g->guest_r0)[r], 0);
        Addr sp = t->g->guest_r4 + XPL_BIAS;
        if (sp >= t->stack_lo && sp < t->stack_hi) scan_guarded(sp, t->stack_hi - sp);
    }
    drain(0);
    for (size_t i = 0; i < n_live; i++) {
        Blk *b = live[i];
        if (b->reach || b->indirect) continue;
        clique = b;
        scan(b->p, b->n, 1);
        drain(1);
    }
    clique = NULL;

    SizeT bytes[4] = { 0 }, supp_bytes = 0;
    unsigned long blocks[4] = { 0 }, records = 0, shown = 0, supp_blocks = 0;
    for (size_t i = 0; i < n_live; i++) {
        int k = kind_of(live[i]);
        bytes[k] += live[i]->n;
        blocks[k]++;
    }
    /* one record per kind and place of allocation; definitely and
     * possibly lost ones shown, as memcheck's --leak-check=full */
    for (size_t i = 0; i < n_live; i++) {
        Blk *b = live[i];
        if (b->reported) continue;
        int k = kind_of(b);
        SizeT rb = 0;
        unsigned long rn = 0;
        for (size_t j = i; j < n_live; j++) {
            Blk *c = live[j];
            if (!c->reported && kind_of(c) == k && c->an == b->an && !memcmp(c->astk, b->astk, b->an * sizeof(Addr))) {
                c->reported = 1;
                rb += c->n;
                rn++;
            }
        }
        records++;
        if ((k == 0 || k == 2) && suppressed("Leak", "", b->astk, b->an)) {   /* counted as suppressed */
            n_suppressed++;
            supp_bytes += rb;
            supp_blocks += rn;
            bytes[k] -= rb;
            blocks[k] -= rn;
            continue;
        }
        if ((k == 0 || k == 2) && leak_mode == 2) {
            zv_eprintf("==%d== %lu bytes in %lu blocks are %s\n", pid, (unsigned long)rb, rn, kind_name[k]);
            print_stack(b->astk, b->an);
            if (gen_supps) print_suppression("Leak", "", b->astk, b->an);
            zv_eprintf("==%d==\n", pid);
            n_errs++;
            n_err_total++;
            shown++;
        }
    }
    if (quiet) return shown;
    zv_eprintf("==%d== LEAK SUMMARY:\n", pid);
    zv_eprintf("==%d==    definitely lost: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[0], blocks[0]);
    zv_eprintf("==%d==    indirectly lost: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[1], blocks[1]);
    zv_eprintf("==%d==      possibly lost: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[2], blocks[2]);
    zv_eprintf("==%d==    still reachable: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[3], blocks[3]);
    zv_eprintf("==%d==         suppressed: %lu bytes in %lu blocks\n", pid, (unsigned long)supp_bytes, supp_blocks);
    if (blocks[3] || blocks[1])
        zv_eprintf("==%d== Reachable and indirectly lost blocks are not shown.\n", pid);
    (void)records;
    return shown;
}

unsigned long mc_fini(void) {
    if (quiet) {   /* errors only: the leak records, under --leak-check=full */
        if (n_live && leak_mode == 2) leak_check();
        return n_err_total;
    }
    zv_eprintf("==%d==\n==%d== HEAP SUMMARY:\n", pid, pid);
    SizeT in_use = 0;
    for (size_t i = 0; i < n_live; i++) in_use += live[i]->n;
    zv_eprintf("==%d==     in use at exit: %lu bytes in %lu blocks\n", pid, (unsigned long)in_use,
            (unsigned long)n_live);
    zv_eprintf("==%d==   total heap usage: %lu allocs, %lu frees, %lu bytes allocated\n", pid, n_allocs,
            n_frees, (unsigned long)allocd_bytes);
    zv_eprintf("==%d==\n", pid);
    if (n_live && leak_mode) {
        leak_check();
        if (leak_mode == 1)
            zv_eprintf("==%d== Rerun with --leak-check=full to see details of leaked memory\n", pid);
        zv_eprintf("==%d==\n", pid);
    } else if (n_live)
        zv_eprintf("==%d== Rerun with --leak-check=full to see details of leaked memory\n==%d==\n", pid, pid);
    else
        zv_eprintf("==%d== All heap blocks were freed -- no leaks are possible\n==%d==\n", pid, pid);
    if (n_supps) {
        zv_eprintf("==%d== used suppressions:\n", pid);
        for (int i = 0; i < n_supps; i++)
            if (supps[i].count) zv_eprintf("==%d== %6lu %s\n", pid, supps[i].count, supps[i].name);
    }
    zv_eprintf("==%d== ERROR SUMMARY: %lu errors from %u contexts (suppressed: %lu)\n", pid, n_err_total, n_errs,
            n_suppressed);
    return n_err_total;
}

/* ------------------------------------------------------------------ */
/* The core's pieces mc_translate.c uses                               */
/* ------------------------------------------------------------------ */

UInt VG_(printf)(const HChar *format, ...) {
    va_list ap;
    va_start(ap, format);
    char buf[2048];
    int n = vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);
    zv_eprintf("%s", buf);
    return n < 0 ? 0 : (UInt)n;
}

void VG_(tool_panic)(const HChar *str) {
    zv_eprintf("zvex memcheck: panic: %s\n", str);
    abort();
}

void VG_(assert_fail)(Bool isCore, const HChar *expr, const HChar *file, Int line, const HChar *fn,
                      const HChar *format, ...) {
    (void)isCore;
    (void)format;
    zv_eprintf("zvex memcheck: %s:%d (%s): assertion '%s' failed\n", file, line, fn, expr);
    abort();
}

void *VG_(malloc)(const HChar *cc, SizeT n) {
    void *p = zv_alloc(n ? n : 1);
    if (!p) VG_(tool_panic)(cc);
    return p;
}

void *VG_(calloc)(const HChar *cc, SizeT n, SizeT m) {
    void *p = zv_calloc(n ? n : 1, m ? m : 1);
    if (!p) VG_(tool_panic)(cc);
    return p;
}

void VG_(free)(void *p) { zv_free(p); }
void *VG_(memset)(void *s, Int c, SizeT n) { return memset(s, c, n); }
Int VG_(strcmp)(const HChar *a, const HChar *b) { return strcmp(a, b); }

/* A z/OS function pointer is a descriptor, which is what zvex's helper
 * thunk takes (VEX/priv/host_s390_defs.c) */
void *VG_(fnptr_to_fnentry)(void *f) { return f; }

struct _XArray {
    Alloc_Fn_t alloc;
    Free_Fn_t release;
    const HChar *cc;
    Word esz, used, cap;
    char *a;
};

XArray *VG_(newXA)(Alloc_Fn_t alloc_fn, const HChar *cc, Free_Fn_t free_fn, Word elemSzB) {
    XArray *x = alloc_fn(cc, sizeof(XArray));
    memset(x, 0, sizeof(*x));
    x->alloc = alloc_fn;
    x->release = free_fn;
    x->cc = cc;
    x->esz = elemSzB;
    return x;
}

void VG_(deleteXA)(XArray *x) {
    if (x->a) x->release(x->a);
    x->release(x);
}

void VG_(hintSizeXA)(XArray *x, Word n) {
    if (n <= x->cap) return;
    char *a = x->alloc(x->cc, (SizeT)(n * x->esz));
    if (x->used) memcpy(a, x->a, (size_t)(x->used * x->esz));
    if (x->a) x->release(x->a);
    x->a = a;
    x->cap = n;
}

Word VG_(addToXA)(XArray *x, const void *elem) {
    if (x->used == x->cap) VG_(hintSizeXA)(x, x->cap ? 2 * x->cap : 8);
    memcpy(x->a + x->used * x->esz, elem, (size_t)x->esz);
    return x->used++;
}

Word VG_(sizeXA)(const XArray *x) { return x->used; }

void *VG_(indexXA)(const XArray *x, Word n) {
    if (n < 0 || n >= x->used) VG_(tool_panic)("indexXA: out of range");
    return x->a + n * x->esz;
}
