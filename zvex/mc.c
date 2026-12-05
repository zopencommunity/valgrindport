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

static VexGuestS390XState *G;   /* the guest state; its shadow follows */
static Addr stop_ia;            /* the guest's run is over there */
static Addr stack_lo, stack_hi; /* the guest's stack */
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

static SM *sm_find(Addr a) {
    Addr b = a & ~(SM_BYTES - 1);
    if (sm_last && sm_last->base == b) return sm_last;
    for (unsigned i = sm_hash(b); smt[i]; i = (i + 1) & (SMT_SIZE - 1))
        if (smt[i]->base == b) return sm_last = smt[i];
    return NULL;
}

static SM *sm_get(Addr a) {
    SM *s = sm_find(a);
    if (s) return s;
    if (n_sm >= SMT_SIZE / 2) {
        fprintf(stderr, "zvex memcheck: out of shadow memory\n");
        exit(2);
    }
    s = calloc(1, sizeof(SM));
    if (!s) {
        fprintf(stderr, "zvex memcheck: no storage for shadow memory\n");
        exit(2);
    }
    s->base = a & ~(SM_BYTES - 1);
    unsigned i = sm_hash(s->base);
    while (smt[i]) i = (i + 1) & (SMT_SIZE - 1);
    smt[i] = s;
    n_sm++;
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

static void print_stack(const Addr *st, int n) {
    for (int i = 0; i < n; i++) {
        char nm[132];
        Addr e;
        const char *s = st[i] == ent_malloc ? (e = st[i], "malloc")
                      : st[i] == ent_calloc ? (e = st[i], "calloc")
                      : st[i] == ent_realloc ? (e = st[i], "realloc")
                      : st[i] == ent_free ? (e = st[i], "free")
                      : name_at(st[i], &e, nm, sizeof(nm));
        if (s) fprintf(stderr, "==%d==    %s 0x%08lX: %s (+0x%lx)\n", pid, i ? "by" : "at",
                       (unsigned long)st[i], s, (unsigned long)(st[i] - e));
        else fprintf(stderr, "==%d==    %s 0x%08lX: ???\n", pid, i ? "by" : "at", (unsigned long)st[i]);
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
        live = realloc(live, cap_live * sizeof(Blk *));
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

static Addr do_malloc(SizeT n, int zero, const Addr *st, int sn) {
    UChar *base = malloc(n + RZ);
    if (!base) return 0;
    Addr p = (Addr)base;
    if (zero) {
        memset((void *)p, 0, n);
        set_state(p, n, ST_DEFINED);
    } else
        set_state(p, n, ST_UNDEFINED);
    set_state(p + n, RZ, ST_NOACCESS);
    Blk *b = calloc(1, sizeof(Blk));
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
        free((void *)o->p);
        blk_unhash(o);
        free(o);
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

int mc_intercept(void) {
    Addr ia = G->guest_IA;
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
            else if (!bad_free(a1, st, sn)) free((void *)a1);   /* LE's own */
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
            else set_result((ULong)realloc((void *)a1, a2));   /* LE's own */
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

/* One error: shown the first time it happens at a place, counted after */
static void error_start(const char *what, const Addr *st, int sn, int *show) {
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
    fprintf(stderr, "==%d== %s\n", pid, what);
    print_stack(st, sn);
}

static void describe(Addr a) {
    Blk *b = blk_near(a);
    if (!b) {
        fprintf(stderr, "==%d==  Address 0x%lx is not stack'd, malloc'd or (recently) free'd\n", pid,
                (unsigned long)a);
    } else {
        const char *rel;
        SizeT d;
        if (a < b->p) { rel = "before"; d = b->p - a; }
        else if (a >= b->p + b->n) { rel = "after"; d = a - (b->p + b->n); }
        else { rel = "inside"; d = a - b->p; }
        fprintf(stderr, "==%d==  Address 0x%lx is %lu bytes %s a block of size %lu %s\n", pid,
                (unsigned long)a, (unsigned long)d, rel, (unsigned long)b->n, b->freed ? "free'd" : "alloc'd");
        if (b->freed) {
            print_stack(b->fstk, b->fn);
            fprintf(stderr, "==%d==  Block was alloc'd at\n", pid);
        }
        print_stack(b->astk, b->an);
    }
    fprintf(stderr, "==%d==\n", pid);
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

static void value_error(const char *what) {
    Addr st[MAX_STACK];
    int sn, show;
    here(st, &sn);
    error_start(what, st, sn, &show);
    if (show) fprintf(stderr, "==%d==\n", pid);
}

/* ------------------------------------------------------------------ */
/* The helpers the instrumentation calls                               */
/* ------------------------------------------------------------------ */

/* The V bytes of [a, a+n), in memory order. A load from a byte that is
 * not addressable is an error and reads as defined, except an aligned
 * load of 4 or more bytes that is partly addressable (memcheck's
 * --partial-loads-ok=yes, its default): then those bytes are undefined */
static void loadv(Addr a, int n, UChar *out) {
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
void MC_(helperc_value_check0_fail_w_o)(UWord o) { (void)o; value_error(e_cond); }
void MC_(helperc_value_check1_fail_w_o)(UWord o) { (void)o; value_error(e_val1); }
void MC_(helperc_value_check4_fail_w_o)(UWord o) { (void)o; value_error(e_val4); }
void MC_(helperc_value_check8_fail_w_o)(UWord o) { (void)o; value_error(e_val8); }
void MC_(helperc_value_checkN_fail_w_o)(HWord sz, UWord o) { (void)sz; (void)o; value_error(e_valn); }

/* s390 has no stack redzone: these are not called */
void MC_(helperc_MAKE_STACK_UNINIT_w_o)(Addr base, UWord len, Addr nia) { (void)base; (void)len; (void)nia; }
void MC_(helperc_MAKE_STACK_UNINIT_no_o)(Addr base, UWord len) { (void)base; (void)len; }
void MC_(helperc_MAKE_STACK_UNINIT_128_no_o)(Addr base) { (void)base; }

/* Origin tracking (level 3) is not done */
#define NO_ORIGINS(name) void MC_(name)(Addr a, UWord d) { (void)a; (void)d; VG_(tool_panic)("origin tracking"); }
NO_ORIGINS(helperc_b_store1)
NO_ORIGINS(helperc_b_store2)
NO_ORIGINS(helperc_b_store4)
NO_ORIGINS(helperc_b_store8)
NO_ORIGINS(helperc_b_store16)
NO_ORIGINS(helperc_b_store32)
#define NO_ORIGINS_L(name) UWord MC_(name)(Addr a) { (void)a; VG_(tool_panic)("origin tracking"); return 0; }
NO_ORIGINS_L(helperc_b_load1)
NO_ORIGINS_L(helperc_b_load2)
NO_ORIGINS_L(helperc_b_load4)
NO_ORIGINS_L(helperc_b_load8)
NO_ORIGINS_L(helperc_b_load16)
NO_ORIGINS_L(helperc_b_load32)

Int MC_(clo_mc_level) = 2;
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
 * [R4+2048, its caller's R4+2048). When R4 moves down, the new frame is
 * undefined, as coregrind's SP tracking does for Linux's R15, except
 * its first 128 bytes: the register save area (and the words after),
 * which the prologue's STMG wrote before it moved R4. Only moves within
 * the guest's stack count: LE's own code uses R4 for other things.
 */
#define XPL_BIAS 2048
#define XPL_SAVED 128

static void sp_change(ULong newsp, ULong oldsp) {
    if (newsp >= oldsp || oldsp - newsp > (stack_hi - stack_lo)) return;
    if (newsp + XPL_BIAS < stack_lo || oldsp + XPL_BIAS > stack_hi) return;
    Addr lo = newsp + XPL_BIAS + XPL_SAVED, hi = oldsp + XPL_BIAS;
    if (lo < hi) set_state(lo, hi - lo, ST_UNDEFINED);
}

/* After memcheck's instrumentation: call sp_change before each write
 * of R4 */
static IRSB *sp_pass(IRSB *in) {
    const Int off = offsetof(VexGuestS390XState, guest_r4);
    IRSB *out = deepCopyIRSBExceptStmts(in);
    for (Int i = 0; i < in->stmts_used; i++) {
        IRStmt *st = in->stmts[i];
        if (st->tag == Ist_Put && st->Ist.Put.offset == off && typeOfIRExpr(in->tyenv, st->Ist.Put.data) == Ity_I64) {
            IRTemp old = newIRTemp(out->tyenv, Ity_I64);
            addStmtToIRSB(out, IRStmt_WrTmp(old, IRExpr_Get(off, Ity_I64)));
            IRDirty *d = unsafeIRDirty_0_N(0, "sp_change", (void *)sp_change,
                                           mkIRExprVec_2(st->Ist.Put.data, IRExpr_RdTmp(old)));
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
 * undefined byte has no value a correct program can use, so changing
 * it is safe; a byte the service writes with the marker itself stays
 * undefined.)
 */
#define MARK 0xA5
#define MAX_MARKED 64
static struct { Addr a; SizeT n; } marked[MAX_MARKED];
static int n_marked;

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

void mc_native_pre(const ULong *regs) { native_pre(regs, 0); }
void mc_native_post(void) { native_post(); }

/* ------------------------------------------------------------------ */
/* Start and end                                                       */
/* ------------------------------------------------------------------ */

void mc_reg_defined(UInt offset, UInt size) {
    memset((UChar *)G + sizeof(VexGuestS390XState) + offset, 0, size);
}

void mc_init(VexGuestS390XState *g, Addr stop, Addr stack, SizeT stack_size) {
    G = g;
    stop_ia = stop;
    stack_lo = stack;
    stack_hi = stack + stack_size;
    pid = (int)getpid();
    ent_malloc = ((const Addr *)(void *)malloc)[1];
    ent_calloc = ((const Addr *)(void *)calloc)[1];
    ent_realloc = ((const Addr *)(void *)realloc)[1];
    ent_free = ((const Addr *)(void *)free)[1];
    MC_(do_instrumentation_startup_checks)();
    fprintf(stderr, "==%d== Memcheck, a memory error detector (zvex: VEX and memcheck's instrumentation on z/OS)\n", pid);
    fprintf(stderr, "==%d==\n", pid);
}

static IRSB *instrument(void *closure, IRSB *sb, const VexGuestLayout *l, const VexGuestExtents *e,
                        const VexArchInfo *ai, IRType gw, IRType hw) {
    VgCallbackClosure c;
    c.nraddr = c.readdr = e->base[0];
    c.tid = 1;
    (void)closure;
    return sp_pass(MC_(instrument)(&c, sb, l, e, ai, gw, hw));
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
        wl = realloc(wl, cap_wl * sizeof(Blk *));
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

static void drain(int lost_pass) {
    while (n_wl) {
        Blk *b = wl[--n_wl];
        scan(b->p, b->n, lost_pass);
    }
}

void mc_add_roots(Addr env) {
    /* LE's heap header: 16 bytes, the segment's address then the
     * element's length (header included), just before the area */
    for (Addr h = (env & ~(Addr)15) - 16; h + 4096 > env && n_roots < 16; h -= 16) {
        ULong seg, len;
        if (!peek(h, &seg) || !peek(h + 8, &len)) break;
        if (seg && seg <= h && len >= 32 && len < (1UL << 30) && !(len & 15) && h + len > env) {
            roots[n_roots].a = h + 16;
            roots[n_roots].n = len - 16;
            n_roots++;
            return;
        }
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
    for (int r = 0; r < n_roots; r++) scan(roots[r].a, roots[r].n, 0);
    drain(0);
    for (size_t i = 0; i < n_live; i++) {
        Blk *b = live[i];
        if (b->reach || b->indirect) continue;
        clique = b;
        scan(b->p, b->n, 1);
        drain(1);
    }
    clique = NULL;

    SizeT bytes[4] = { 0 };
    unsigned long blocks[4] = { 0 }, records = 0, shown = 0;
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
        if (k == 0 || k == 2) {
            fprintf(stderr, "==%d== %lu bytes in %lu blocks are %s\n", pid, (unsigned long)rb, rn, kind_name[k]);
            print_stack(b->astk, b->an);
            fprintf(stderr, "==%d==\n", pid);
            n_errs++;
            n_err_total++;
            shown++;
        }
    }
    fprintf(stderr, "==%d== LEAK SUMMARY:\n", pid);
    fprintf(stderr, "==%d==    definitely lost: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[0], blocks[0]);
    fprintf(stderr, "==%d==    indirectly lost: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[1], blocks[1]);
    fprintf(stderr, "==%d==      possibly lost: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[2], blocks[2]);
    fprintf(stderr, "==%d==    still reachable: %lu bytes in %lu blocks\n", pid, (unsigned long)bytes[3], blocks[3]);
    if (blocks[3] || blocks[1])
        fprintf(stderr, "==%d== Reachable and indirectly lost blocks are not shown.\n", pid);
    (void)records;
    return shown;
}

unsigned long mc_fini(void) {
    fprintf(stderr, "==%d==\n==%d== HEAP SUMMARY:\n", pid, pid);
    SizeT in_use = 0;
    for (size_t i = 0; i < n_live; i++) in_use += live[i]->n;
    fprintf(stderr, "==%d==     in use at exit: %lu bytes in %lu blocks\n", pid, (unsigned long)in_use,
            (unsigned long)n_live);
    fprintf(stderr, "==%d==   total heap usage: %lu allocs, %lu frees, %lu bytes allocated\n", pid, n_allocs,
            n_frees, (unsigned long)allocd_bytes);
    fprintf(stderr, "==%d==\n", pid);
    if (n_live) {
        leak_check();
        fprintf(stderr, "==%d==\n", pid);
    } else
        fprintf(stderr, "==%d== All heap blocks were freed -- no leaks are possible\n==%d==\n", pid, pid);
    fprintf(stderr, "==%d== ERROR SUMMARY: %lu errors from %u contexts\n", pid, n_err_total, n_errs);
    return n_err_total;
}

/* ------------------------------------------------------------------ */
/* The core's pieces mc_translate.c uses                               */
/* ------------------------------------------------------------------ */

UInt VG_(printf)(const HChar *format, ...) {
    va_list ap;
    va_start(ap, format);
    int n = vfprintf(stderr, format, ap);
    va_end(ap);
    return n < 0 ? 0 : (UInt)n;
}

void VG_(tool_panic)(const HChar *str) {
    fprintf(stderr, "zvex memcheck: panic: %s\n", str);
    abort();
}

void VG_(assert_fail)(Bool isCore, const HChar *expr, const HChar *file, Int line, const HChar *fn,
                      const HChar *format, ...) {
    (void)isCore;
    (void)format;
    fprintf(stderr, "zvex memcheck: %s:%d (%s): assertion '%s' failed\n", file, line, fn, expr);
    abort();
}

void *VG_(malloc)(const HChar *cc, SizeT n) {
    void *p = malloc(n ? n : 1);
    if (!p) VG_(tool_panic)(cc);
    return p;
}

void *VG_(calloc)(const HChar *cc, SizeT n, SizeT m) {
    void *p = calloc(n ? n : 1, m ? m : 1);
    if (!p) VG_(tool_panic)(cc);
    return p;
}

void VG_(free)(void *p) { free(p); }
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
