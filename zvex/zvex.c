/*
 * zvex - run z/OS code under VEX, natively (spike for a z/OS valgrind)
 *
 * Valgrind's core does not exist for z/OS yet. This is the smallest
 * thing that shows its CPU half working there: VEX translates z/OS
 * machine code (XPLINK functions compiled by clang) into new code, and
 * that code runs, block by block, through the dispatcher in
 * zvexdisp.s, the way coregrind's scheduler runs a client. The guest
 * functions are in guest.c; each is run natively and translated, and
 * the results compared.
 *
 *   zvex [-t] [NAME]          -t: VEX's front-end trace of each block
 *   zvex [-m] --dll LIB.so ARGS...
 *                             run LIB's exported zvex_main(argc, argv) (z/OS
 *                             does not export a DLL's main) translated,
 *                             in zvex's own LE environment (LE's start-up is
 *                             not translated), and exit with its status;
 *                             its exit() or _exit() ends the run. A program
 *                             builds as one with -Dmain=zvex_main -shared
 *                             -fvisibility=default (build.sh's sqltest, ztest)
 *   zvex [-m] PROGRAM ARGS... run an ordinary z/OS program, as it was built:
 *                             LE loads it (dlopen takes an executable),
 *                             zvex finds its main by name, and runs
 *                             main(argc, argv) translated, in zvex's own
 *                             LE environment (the program's own LE start-up
 *                             is not run: its #pragma runopts are not used)
 *   -m [--suppressions=FILE]... [--gen-suppressions=yes] [--track-origins=yes]
 *       memcheck (mc.c): memcheck's instrumentation on every block, its
 *       malloc and free, its errors, heap summary and leak search
 *
 *   ZVEX_SYSTRACE=1     each callable service and system instruction
 *   ZVEX_TRACE_AFTER=N  each block (and VEX's front end) after the Nth
 *                       system instruction
 */

#define _ALL_SOURCE 1
#define _UNIX03_SOURCE 1
#define _UNIX03_THREADS 1   /* (PTHREAD_COND_INITIALIZER is UNIX03 threads') */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>

#include "libvex_basictypes.h"
#include "libvex.h"
#include "libvex_guest_s390x.h"
#include "libvex_trc_values.h"
#include "libvex_emnote.h"
#include "mc.h"
#include "zvalloc.h"

extern void ZVRUN(ULong *two, void *gst, void *host);
extern void ZVADDRS(void **out);
extern void ZVNATIVE(ULong entry, ULong *regs);
extern ULong s390_host_zos_helper_thunk;   /* VEX/priv/host_s390_defs.c */

/* The dispatcher's context, then the guest state (zvexdisp.s), then
 * what VEX's code finds after it, as in coregrind's ThreadArchState:
 * the two shadow states memcheck's instrumentation keeps, and the
 * register allocator's spill slots (at 3 times the guest state's size) */
struct zv_run {
    ULong le_r4, le_r12, two;
    ULong gpr[12];      /* R4-R15 */
    ULong fpr[8];       /* F8-F15 */
    UInt fpc, pad;
    ULong th_r6, th_r7, th_r12, th_r14;
    ULong fast;   /* -> fast_tt (zvexdisp.s CTX_FAST) */
    UChar spare[24];
    UChar vr[128];      /* V16-V23 (XPLINK callee-saved) */
    VexGuestS390XState g, shadow1, shadow2;
    UChar spill[LibVEX_N_SPILL_BYTES];
} __attribute__((aligned(16)));
_Static_assert(offsetof(struct zv_run, vr) == 256, "CTX_VR");
_Static_assert(offsetof(struct zv_run, g) == 384, "context is 384 bytes");
_Static_assert(offsetof(struct zv_run, fpc) == 184, "CTX_FPC");
_Static_assert(offsetof(struct zv_run, th_r6) == 192, "CTX_TR6");
_Static_assert(offsetof(struct zv_run, fast) == 224, "CTX_FAST");
_Static_assert(offsetof(VexGuestS390XState, guest_IA) == 720, "GST_IA");
_Static_assert(offsetof(VexGuestS390XState, guest_fpc) == 712, "GST_FPC");
_Static_assert(offsetof(struct zv_run, spill) - offsetof(struct zv_run, g) == 3 * sizeof(VexGuestS390XState),
               "VEX's spill slots");

enum { TRC_SLOW = 1001, TRC_FAST, TRC_MISS, TRC_EVC };

/*
 * A guest thread: its guest state (with room below it: R15 points at
 * the context while translations run, and VEX's code moves it down to
 * make room for a V128 a helper returns), its stack, its slot for
 * native instructions, its linkage stack, memcheck's view of it.
 * cur is the one that holds zvex's big lock, and so is running.
 */
#define LS_MAX 256
struct zv_thread {
    struct { UChar below[256]; struct zv_run r; } __attribute__((aligned(16))) frame;
    UChar *gstack;
    size_t gstack_size;
    UChar *s_code, *s_insn, *s_vsave, *s_pre, *s_post;
    ULong *s_regs, *s_save, *s_cc, *s_ccword, *s_gvr;
    ULong s_desc[2];
    void (*volatile s_fn)(void);
    struct { ULong gpr[16]; UInt ar[16]; Addr ret; int cc, amode31; } ls[LS_MAX];
    int n_ls;
    int amode31;   /* the guest's addressing mode: 31-bit (and 24), or 64 */
    int is_main, done;
    UChar *sigstack;   /* where the guest's signal handlers run */
    int in_handler;
    const ULong *start;   /* a new thread's start routine (descriptor), and its argument */
    ULong arg;
    struct mc_thread mc;
} __attribute__((aligned(16)));

static struct zv_thread main_thread;
static struct zv_thread *cur = &main_thread;
#define R (cur->frame.r)
#define slot (cur->s_code)
#define slot_insn (cur->s_insn)
#define slot_regs (cur->s_regs)
#define slot_save (cur->s_save)
#define slot_cc (cur->s_cc)
#define slot_ccword (cur->s_ccword)
#define slot_gvr (cur->s_gvr)
#define slot_vsave (cur->s_vsave)
#define slot_desc (cur->s_desc)
#define slot_fn (cur->s_fn)
#define lstack (cur->ls)
#define n_lstack (cur->n_ls)
static void *cp[6];          /* ZVADDRS: slow, fast, xindir, xassisted, evcheck, thunk */
static int trace, memcheck, systrace;

/* What the machine has, by STFLE, as coregrind's m_machine.c maps it
 * for VEX (facility bit, capability) */
static UInt host_hwcaps(void) {
    static const struct { int bit; UInt cap; } fac[] = {
        { 129, VEX_HWCAPS_S390X_VX },    { 57, VEX_HWCAPS_S390X_MSA5 },   { 58, VEX_HWCAPS_S390X_MI2 },
        { 53, VEX_HWCAPS_S390X_LSC2 },   { 135, VEX_HWCAPS_S390X_VXE },   { 151, VEX_HWCAPS_S390X_DFLT },
        { 165, VEX_HWCAPS_S390X_NNPA },  { 148, VEX_HWCAPS_S390X_VXE2 },  { 134, VEX_HWCAPS_S390X_VXD },
        { 146, VEX_HWCAPS_S390X_MSA8 },  { 155, VEX_HWCAPS_S390X_MSA9 },  { 61, VEX_HWCAPS_S390X_MI3 },
        { 198, VEX_HWCAPS_S390X_VXE3 },  { 86, VEX_HWCAPS_S390X_MSA12 },
    };
    ULong fl[4] = { 0 }, n = 3;
    __asm__ volatile(" LGR 0,%[n]\n"
                     " STFLE %[out]\n"
                     : [out] "=Q"(fl)
                     : [n] "r"(n)
                     : "r0", "cc", "memory");
    UInt caps = 0;
    for (size_t i = 0; i < sizeof(fac) / sizeof(fac[0]); i++)
        if (fl[fac[i].bit / 64] >> (63 - fac[i].bit % 64) & 1) caps |= fac[i].cap;
    return caps;
}

/* Stop at once: LE's exit() can wait for a latch the guest holds */
static __attribute__((noreturn)) void die(int status) {
    fflush(stdout);
    fflush(stderr);
    _exit(status);
}

static __attribute__((noreturn)) void vex_failed(void) {
    zv_eprintf("zvex: VEX failed\n");
    die(2);
}

static void vex_log(const HChar *b, SizeT n) { fwrite(b, 1, n, stdout); }
static Bool no_chase(void *o, Addr a) { (void)o; (void)a; return False; }
static UInt no_check(void *o, VexRegisterUpdates *px, const VexGuestExtents *e) {
    (void)o; (void)px; (void)e;
    return 0;
}

/* The translation cache: guest address -> host code, no chaining */
#define TC_SIZE (16UL << 20)
#define TT_SIZE (1 << 16)
static UChar *tc, *tc_next;
static struct { Addr g, lo, hi; void *h; } tt[TT_SIZE];   /* hi: one past the guest bytes */
static unsigned ntrans, ndiscards;

static VexArchInfo archinfo;
static unsigned long nsysinsns, trace_after;   /* ZVEX_TRACE_AFTER=N: each block after N */
static VexAbiInfo abiinfo;

static void *translate(Addr ga, Addr *lo, Addr *hi) {
    static UChar buf[64 * 1024];
    Int used = 0;
    VexGuestExtents ext;
    VexTranslateArgs vta;
    memset(&vta, 0, sizeof(vta));
    vta.arch_guest = vta.arch_host = VexArchS390X;
    vta.archinfo_guest = vta.archinfo_host = archinfo;
    vta.abiinfo_both = abiinfo;
    vta.guest_bytes = (const UChar *)ga;
    vta.guest_bytes_addr = ga;
    vta.chase_into_ok = no_chase;
    vta.guest_extents = &ext;
    vta.host_bytes = buf;
    vta.host_bytes_size = sizeof(buf);
    vta.host_bytes_used = &used;
    vta.needs_self_check = no_check;
    vta.traceflags = trace || (trace_after && nsysinsns >= trace_after) ? (1 << 7) : 0;   /* front end */
    vta.sigill_diag = trace != 0;   /* (VEX would note each PC, which zvex runs natively) */
    vta.disp_cp_chain_me_to_slowEP = cp[0];
    vta.disp_cp_chain_me_to_fastEP = cp[1];
    vta.disp_cp_xindir = cp[2];
    vta.disp_cp_xassisted = cp[3];
    if (memcheck) {
        vta.instrument1 = (IRSB * (*)(void *, IRSB *, const VexGuestLayout *, const VexGuestExtents *,
                                      const VexArchInfo *, IRType, IRType))mc_instrument_fn();
        vta.finaltidy = (IRSB * (*)(IRSB *))mc_finaltidy_fn();
    }
    VexTranslateResult res = LibVEX_Translate(&vta);
    if (res.status != VexTransOK) {
        zv_eprintf("zvex: no translation for 0x%lx (status %d)\n", (unsigned long)ga, (int)res.status);
        die(2);
    }
    if (tc_next + used > tc + TC_SIZE) {
        zv_eprintf("zvex: translation cache full\n");
        die(2);
    }
    *lo = ext.base[0];
    *hi = ext.base[0] + ext.len[0];
    for (UInt i = 1; i < ext.n_used; i++) {
        if (ext.base[i] < *lo) *lo = ext.base[i];
        if (ext.base[i] + ext.len[i] > *hi) *hi = ext.base[i] + ext.len[i];
    }
    void *h = tc_next;
    memcpy(tc_next, buf, (size_t)used);
    tc_next += (used + 15) & ~15;
    ntrans++;
    return h;
}

/*
 * Going from one translation to the next without coming back here, as
 * valgrind's core does: a direct branch is chained (VEX patches its
 * exit to jump to the target's translation) the first time it is
 * taken, and an indirect one (an XPLINK return, a call through a
 * descriptor) finds its target in the fast table, from the dispatcher
 * (ZVXIND). Neither goes to an address zvex must see: a function it
 * replaces, a callable service, the end of a run (is_special).
 */
#define FAST_SIZE 65536
static struct { ULong g, h; } fast_tt[FAST_SIZE];
static struct chain { void *place; Addr target_lo, target_hi; void *to; int fast; } *chains;
static size_t n_chains, cap_chains;
static unsigned long nchained;

static int is_special(Addr ga);

static void *lookup(Addr ga) {
    unsigned i = (unsigned)(ga >> 1) & (TT_SIZE - 1);
    while (tt[i].g && tt[i].g != ga) i = (i + 1) & (TT_SIZE - 1);
    if (!tt[i].g) {
        tt[i].h = translate(ga, &tt[i].lo, &tt[i].hi);
        tt[i].g = ga;
    }
    if (!is_special(ga)) {
        unsigned f = (unsigned)(ga >> 1) & (FAST_SIZE - 1);
        fast_tt[f].g = ga;
        fast_tt[f].h = (ULong)tt[i].h;
    }
    return tt[i].h;
}

static int lookup_range(Addr ga, Addr *lo, Addr *hi) {
    unsigned i = (unsigned)(ga >> 1) & (TT_SIZE - 1);
    while (tt[i].g && tt[i].g != ga) i = (i + 1) & (TT_SIZE - 1);
    if (!tt[i].g) return 0;
    *lo = tt[i].lo;
    *hi = tt[i].hi;
    return 1;
}

/* the exit at place (a chain-me to the slow or fast entry) jumps to the
 * translation of target from now on */
static void chain(void *place, int fast, Addr target) {
    if (is_special(target)) return;
    void *h = lookup(target);
    Addr lo, hi;
    if (!lookup_range(target, &lo, &hi)) return;
    void *to = fast ? (UChar *)h + LibVEX_evCheckSzB(VexArchS390X) : h;
    LibVEX_Chain(VexArchS390X, VexEndnessBE, place, fast ? cp[1] : cp[0], to);
    if (n_chains == cap_chains) {
        cap_chains = cap_chains ? 2 * cap_chains : 4096;
        chains = zv_realloc(chains, cap_chains * sizeof(*chains));
    }
    chains[n_chains].place = place;
    chains[n_chains].target_lo = lo;
    chains[n_chains].target_hi = hi;
    chains[n_chains].to = to;
    chains[n_chains].fast = fast;
    n_chains++;
    nchained++;
}

/* Forget the translations of any guest bytes in [a, a+len) (VEX asks
 * after an EXECUTE, whose target it translated as part of the block).
 * Rare: rebuild the table without them. Their code stays in the cache. */
static void discard(Addr a, ULong len) {
    static struct { Addr g, lo, hi; void *h; } keep[TT_SIZE];
    unsigned n = 0, gone = 0;
    for (unsigned i = 0; i < TT_SIZE; i++) {
        if (!tt[i].g) continue;
        if (tt[i].lo < a + len && a < tt[i].hi) { gone++; continue; }
        keep[n].g = tt[i].g; keep[n].lo = tt[i].lo; keep[n].hi = tt[i].hi; keep[n].h = tt[i].h;
        n++;
    }
    for (size_t c = 0; c < n_chains;) {   /* jumps into what goes: back to chain-me exits */
        if (chains[c].target_lo < a + len && a < chains[c].target_hi) {
            LibVEX_UnChain(VexArchS390X, VexEndnessBE, chains[c].place, chains[c].to, chains[c].fast ? cp[1] : cp[0]);
            chains[c] = chains[--n_chains];
        } else
            c++;
    }
    for (unsigned f = 0; f < FAST_SIZE; f++)
        if (fast_tt[f].g) {
            Addr lo, hi;
            if (!lookup_range(fast_tt[f].g, &lo, &hi) || (lo < a + len && a < hi)) fast_tt[f].g = 0;
        }
    memset(tt, 0, sizeof(tt));
    for (unsigned k = 0; k < n; k++) {
        unsigned i = (unsigned)(keep[k].g >> 1) & (TT_SIZE - 1);
        while (tt[i].g) i = (i + 1) & (TT_SIZE - 1);
        tt[i].g = keep[k].g; tt[i].lo = keep[k].lo; tt[i].hi = keep[k].hi; tt[i].h = keep[k].h;
    }
    ndiscards += gone;
}

/*
 * z/OS's callable services (BPX1xxx/BPX4xxx: write, open, fork...) are
 * entered through stubs in the system, whose addresses are in the
 * vector at CSRT+24 (PSA+16 -> CVT, CVT+544 -> CSRT). They are where
 * the program leaves for the kernel (a PC instruction), so they are
 * this port's system calls: run natively, and later wrapped, as
 * coregrind's syswrap wraps Linux's.
 */
#define NSTUB 2048
static unsigned stubs[NSTUB];   /* sorted */
static unsigned nstubs;
static unsigned long nservices;

static int cmp_u(const void *a, const void *b) {
    unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
    return x < y ? -1 : x > y;
}

static void find_stubs(void) {
    const unsigned *cvt = (const unsigned *)(unsigned long)*(const unsigned *)16UL;
    const unsigned char *csrt = (const unsigned char *)(unsigned long)*(const unsigned *)((const char *)cvt + 544);
    const unsigned *vec = (const unsigned *)(unsigned long)*(const unsigned *)(csrt + 24);
    for (unsigned i = 0; i < 1500 && nstubs < NSTUB; i++)   /* (the vector's slots, by offset/4) */
        if (vec[i] && vec[i] < 0x80000000u) stubs[nstubs++] = vec[i] & 0x7fffffffu;
    qsort(stubs, nstubs, sizeof(stubs[0]), cmp_u);
}

static int is_stub(Addr a) {
    unsigned lo = 0, hi = nstubs;
    if (a >> 31) return 0;
    while (lo < hi) {
        unsigned m = (lo + hi) / 2;
        if (stubs[m] == (unsigned)a) return 1;
        if (stubs[m] < (unsigned)a) lo = m + 1; else hi = m;
    }
    return 0;
}

/* The guest calls a callable service: run it natively (it changes R0,
 * R1 and R15, and the memory its parameter list names), then go on at
 * the guest's return address */
static Addr probed;   /* the last service a probe called */

/*
 * zvex's big lock, as coregrind's: one guest thread runs at a time
 * (translations, VEX and memcheck's state are shared). It is a ticket
 * lock, so threads take turns in order. A thread gives it up around a
 * callable service and a native instruction (SVC, PC), where it may
 * wait, around memcheck's own calls into LE, and every event check
 * (100000 blocks) when another thread is waiting for it.
 */
static pthread_mutex_t big_m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t big_c = PTHREAD_COND_INITIALIZER;
static unsigned long tk_next, tk_serving;
static unsigned long nthreads;   /* guest threads started */
static int schedtrace;           /* ZVEX_SCHEDTRACE=1 */

void zv_acquire(void *t) {
    pthread_mutex_lock(&big_m);
    unsigned long me = tk_next++;
    while (me != tk_serving) {
        if (!schedtrace) {
            pthread_cond_wait(&big_c, &big_m);
            continue;
        }
        struct timespec ts;   /* (with ZVEX_SCHEDTRACE: say so when a wait is long) */
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 5;
        if (pthread_cond_timedwait(&big_c, &big_m, &ts))
            zv_eprintf("zvex: [%p] has waited 5 s for the lock (ticket %lu, serving %lu, holder %p)\n", t, me,
                    tk_serving, (void *)cur);
    }
    pthread_mutex_unlock(&big_m);
    cur = t;
    if (memcheck) mc_switch(&cur->mc);
}

static int others_waiting(void) {
    pthread_mutex_lock(&big_m);
    int w = tk_next != tk_serving + 1;
    pthread_mutex_unlock(&big_m);
    return w;
}

void *zv_release(void) {
    void *t = cur;
    pthread_mutex_lock(&big_m);
    tk_serving++;
    pthread_cond_broadcast(&big_c);
    pthread_mutex_unlock(&big_m);
    return t;
}

static void native_service(void) {
    ULong regs[16 + 12];
    memcpy(regs, &R.g.guest_r0, 16 * sizeof(ULong));
    if (systrace) {
        zv_eprintf("zvex: service 0x%lx R1 0x%lx:", (unsigned long)R.g.guest_IA, (unsigned long)regs[1]);
        if (regs[1]) for (int k = 0; k < 7; k++) zv_eprintf(" %lx", (unsigned long)((ULong *)regs[1])[k]);
        zv_eprintf("\n");
        if (regs[1] && systrace > 1)
            for (int k = 0; k < 9; k++) {
                const UChar *q = (const UChar *)((ULong *)regs[1])[k];
                if (!q || (ULong)q < 4096) break;
                zv_eprintf("    [%d] ->", k);
                for (int i = 0; i < 16; i++) zv_eprintf("%s%02x", i % 4 ? "" : " ", q[i]);
                zv_eprintf("\n");
            }
    }
    if (memcheck) mc_service_pre(R.g.guest_IA, regs);
    ULong before[16];
    memcpy(before, regs, sizeof(before));
    ULong entry = R.g.guest_IA;
    if (schedtrace) zv_eprintf("zvex: [%p] service 0x%lx from 0x%lx\n", (void *)cur, (unsigned long)entry,
                            (unsigned long)R.g.guest_r14);
    void *me = zv_release();   /* (cur may change from here) */
    ZVNATIVE(entry, regs);
    zv_acquire(me);
    if (schedtrace) zv_eprintf("zvex: [%p] back from 0x%lx\n", (void *)cur, (unsigned long)entry);
    if (memcheck) {
        mc_service_post(R.g.guest_IA, before);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_r0), 16);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_r15), 8);
    }
    probed = R.g.guest_IA;
    R.g.guest_r0 = regs[0];
    R.g.guest_r1 = regs[1];
    R.g.guest_r15 = regs[15];
    R.g.guest_IA = R.g.guest_r14;
    nservices++;
}

/*
 * Instructions in the guest's code that VEX does not translate (a
 * Program Call, how LE enters system services; SVC; hexadecimal
 * floating point; instructions VEX leaves to valgrind's core) run
 * natively, in a slot of code zvex writes into executable storage:
 *   save the caller's R4-R15, vector registers and FPC;
 *   load the guest's vector registers (the FPRs are their left halves)
 *   and FPC, its condition code (SPM), and its sixteen registers;
 *   the guest's own instruction (its operands name its registers);
 *   store the sixteen registers, the condition code (IPM), the vector
 *   registers and FPC back into the guest state; restore the caller's.
 * LGRL, STGRL and LARL address the slot's data relative to the
 * instruction, so no register is needed for it. The slot is an XPLINK
 * function to C. Setting the condition code first means an instruction
 * that does not set one leaves the guest's as it was.
 */
/* (each thread's slot: its fields in struct zv_thread) slot: the code;
 * slot_insn: where the guest's instruction goes (6 bytes); slot_regs:
 * the guest's R0-R15; slot_save: the caller's R4-R15; slot_cc: the
 * condition code after it (IPM's); slot_ccword: the guest's condition
 * code, for SPM; slot_gvr: -> the guest's vector registers; slot_vsave:
 * the caller's vector registers and FPC; slot_desc: the slot as a
 * function descriptor; slot_fn: a pointer to it (volatile: clang would
 * call slot_desc as code) */

static UChar *ril(UChar *p, UChar op1, UChar op2, int r, const void *target) {
    long off = ((const UChar *)target - p) / 2;
    p[0] = op1;
    p[1] = (UChar)(r << 4 | op2);
    p[2] = (UChar)(off >> 24);
    p[3] = (UChar)(off >> 16);
    p[4] = (UChar)(off >> 8);
    p[5] = (UChar)off;
    return p + 6;
}

static UChar *put(UChar *p, const UChar *b, int n) {
    memcpy(p, b, (size_t)n);
    return p + n;
}

/* VLM/VSTM V0,V15,d(R1) and V16,V31,d+256(R1); LFPC/STFPC d2(R1) */
static UChar *vregs(UChar *p, int store, unsigned d, unsigned dfpc) {
    UChar op = store ? 0x3E : 0x36;
    UChar a[6] = { 0xE7, 0x0F, (UChar)(0x10 | (d >> 8)), (UChar)d, 0x00, op };
    UChar b[6] = { 0xE7, 0x0F, (UChar)(0x10 | ((d + 256) >> 8)), (UChar)(d + 256), 0x0C, op };
    UChar f[4] = { 0xB2, (UChar)(store ? 0x9C : 0x9D), (UChar)(0x10 | (dfpc >> 8)), (UChar)dfpc };
    p = put(p, a, 6);
    p = put(p, b, 6);
    return put(p, f, 4);
}

static void make_slot(UChar *at) {   /* (cur's) */
    enum { LGRL = 0x8, STGRL = 0xB };
    static const UChar spm1[2] = { 0x04, 0x10 }, ipm0[4] = { 0xB2, 0x22, 0x00, 0x00 };
    static const UChar ret[4] = { 0x47, 0xF0, 0x70, 0x02 };   /* B 2(,R7) */
    slot = at;
    slot_regs = (ULong *)(at + 1024);
    slot_save = slot_regs + 16;
    slot_cc = slot_save + 12;
    slot_ccword = slot_cc + 1;
    slot_gvr = slot_ccword + 1;
    slot_vsave = at + 1536;                     /* 512 bytes, then the FPC */
    *slot_gvr = (ULong)&R.g.guest_v0;
    const unsigned gfpc = offsetof(VexGuestS390XState, guest_fpc) - offsetof(VexGuestS390XState, guest_v0);
    UChar *p = at;
    for (int r = 4; r <= 15; r++) p = ril(p, 0xC4, STGRL, r, &slot_save[r - 4]);
    p = ril(p, 0xC0, 0x0, 1, slot_vsave);           /* LARL R1 */
    p = vregs(p, 1, 0, 512);
    p = ril(p, 0xC4, LGRL, 1, slot_gvr);
    p = vregs(p, 0, 0, gfpc);
    p = ril(p, 0xC4, LGRL, 1, slot_ccword);
    p = put(p, spm1, 2);
    for (int r = 0; r <= 15; r++) p = ril(p, 0xC4, LGRL, r, &slot_regs[r]);
    cur->s_pre = p;    /* SAM31 when the guest is in 31-bit mode, else NOPR */
    p += 2;
    slot_insn = p;
    p += 6;
    cur->s_post = p;   /* SAM64 then */
    p += 2;
    for (int r = 0; r <= 15; r++) p = ril(p, 0xC4, STGRL, r, &slot_regs[r]);
    p = put(p, ipm0, 4);
    p = ril(p, 0xC4, STGRL, 0, slot_cc);
    p = ril(p, 0xC4, LGRL, 1, slot_gvr);
    p = vregs(p, 1, 0, gfpc);
    p = ril(p, 0xC0, 0x0, 1, slot_vsave);
    p = vregs(p, 0, 0, 512);
    for (int r = 4; r <= 15; r++) p = ril(p, 0xC4, LGRL, r, &slot_save[r - 4]);
    put(p, ret, 4);
    slot_desc[0] = 0;
    slot_desc[1] = (ULong)slot;
    void *d = slot_desc;   /* (a function pointer is a descriptor's address) */
    slot_fn = (void (*)(void))d;
}

static unsigned long nsysinsns;

/* The length of the instruction at p (its first two bits) */
static int insn_len(const UChar *p) { return p[0] < 0x40 ? 2 : p[0] < 0xC0 ? 4 : 6; }

/* Instructions that must not run natively, because natively they
 * would leave translation: the linkage stack's branches (BAKR stacks a
 * return address, PR and PT branch to one), traps, and loading a PSW */
static const char *never_native(const UChar *p) {
    if (p[0] == 0x01 && p[1] == 0x01) return "PR";
    if (p[0] == 0x01 && p[1] == 0xFF) return "TRAP2";
    if (p[0] == 0x82) return "LPSW";
    if (p[0] == 0xB2)
        switch (p[1]) {
            case 0x28: return "PT";
            case 0x40: return "BAKR";
            case 0xB2: return "LPSWE";
            case 0xFF: return "TRAP4";
        }
    return NULL;
}

/* SAC and SACF (set address space control): zvex runs the guest in
 * primary mode, and keeps it there. Access-register mode is taken as
 * primary too: LE enters it around accesses whose access registers
 * name the primary space. Secondary and home mode would need the
 * system's other address spaces: stop. */
static int sac(const UChar *p) {
    if (!(p[0] == 0xB2 && (p[1] == 0x19 || p[1] == 0x79))) return 0;
    unsigned b2 = p[2] >> 4, d2 = (p[2] & 0xF) << 8 | p[3];
    ULong a = d2 + (b2 ? (&R.g.guest_r0)[b2] : 0);
    unsigned mode = (unsigned)(a >> 8) & 0xF;
    if (mode != 0 && mode != 2) {
        zv_eprintf("zvex: SAC to mode %u (secondary or home space) at 0x%lx\n", mode, (unsigned long)p);
        die(3);
    }
    if (systrace) zv_eprintf("zvex: SAC %u at 0x%lx (zvex stays in primary mode)\n", mode, (unsigned long)p);
    return 1;
}

extern UInt s390_calculate_cc(ULong cc_op, ULong cc_dep1, ULong cc_dep2, ULong cc_ndep);
static void set_cc(int cc);

/*
 * Addressing-mode changes. zvex runs everything in 64-bit mode: the
 * 31-bit code z/OS and LE still have works on addresses below the bar,
 * whose high halves are 0. So SAM24, SAM31 and SAM64 do nothing, and
 * BSM and BASSM are plain branches (BASSM's link address marked 64-bit,
 * as it would be from 64-bit mode); a branch address's mode bits are
 * taken off.
 */
static Addr strip_mode(ULong a) {
    if (a & 1) return a & ~1UL;                                  /* 64-bit */
    if ((a >> 32) == 0 && (a & 0x80000000UL)) return a & 0x7FFFFFFFUL;   /* 31-bit */
    return a;   /* (zvex's own link addresses carry no mode bits) */
}

/*
 * The linkage stack, for translated code. BAKR stacks the registers and
 * a return address, PR unstacks them and returns there, EREG and EREGG
 * read the registers back: natively, PR would return into the guest's
 * code outside translation, so zvex keeps the guest's entries itself.
 * (A PC, run natively, stacks and unstacks its own, natively.)
 */

static int linkage_stack(void) {
    const UChar *p = (const UChar *)R.g.guest_IA;
    ULong *g = &R.g.guest_r0;
    UInt *ar = &R.g.guest_a0;
    if (p[0] == 0xB2 && p[1] == 0x40) {   /* BAKR R1,R2 */
        unsigned r1 = p[3] >> 4, r2 = p[3] & 0xF;
        if (n_lstack == LS_MAX) { zv_eprintf("zvex: the guest's linkage stack is full\n"); die(3); }
        memcpy(lstack[n_lstack].gpr, g, sizeof(lstack[0].gpr));
        memcpy(lstack[n_lstack].ar, ar, sizeof(lstack[0].ar));
        lstack[n_lstack].ret = r1 ? strip_mode(g[r1]) : R.g.guest_IA + 4;
        lstack[n_lstack].amode31 = r1 ? ((g[r1] & 1) ? 0 : ((g[r1] >> 32) == 0 && (g[r1] & 0x80000000UL)) ? 1 : cur->amode31)
                                      : cur->amode31;
        lstack[n_lstack].cc = (int)s390_calculate_cc(R.g.guest_CC_OP, R.g.guest_CC_DEP1, R.g.guest_CC_DEP2,
                                                     R.g.guest_CC_NDEP);
        n_lstack++;
        R.g.guest_IA = r2 ? strip_mode(g[r2]) : R.g.guest_IA + 4;
        return 1;
    }
    if (p[0] == 0x01 && p[1] == 0x01) {   /* PR */
        if (!n_lstack) { zv_eprintf("zvex: PR at 0x%lx with no entry of the guest's\n", (unsigned long)p); die(3); }
        n_lstack--;
        for (int r = 2; r <= 14; r++) { g[r] = lstack[n_lstack].gpr[r]; ar[r] = lstack[n_lstack].ar[r]; }
        if (memcheck) mc_reg_defined(offsetof(VexGuestS390XState, guest_r2), 13 * 8);
        set_cc(lstack[n_lstack].cc);
        cur->amode31 = lstack[n_lstack].amode31;
        R.g.guest_IA = lstack[n_lstack].ret;
        return 1;
    }
    if ((p[0] == 0xB2 && p[1] == 0x49) || (p[0] == 0xB9 && p[1] == 0x0E)) {   /* EREG, EREGG R1,R2 */
        if (!n_lstack) return 0;   /* (not the guest's: natively) */
        unsigned r1 = p[3] >> 4, r2 = p[3] & 0xF;
        for (unsigned r = r1;; r = (r + 1) & 15) {
            ULong v = lstack[n_lstack - 1].gpr[r];
            g[r] = p[0] == 0xB9 ? v : (g[r] & 0xFFFFFFFF00000000UL) | (v & 0xFFFFFFFFUL);
            ar[r] = lstack[n_lstack - 1].ar[r];
            if (r == r2) break;
        }
        if (memcheck) mc_reg_defined(offsetof(VexGuestS390XState, guest_r0), 16 * 8);
        R.g.guest_IA += 4;
        return 1;
    }
    return 0;
}

static int mode_switch(void) {
    const UChar *p = (const UChar *)R.g.guest_IA;
    if (p[0] == 0x01 && (p[1] == 0x0C || p[1] == 0x0D || p[1] == 0x0E)) {   /* SAM24, SAM31, SAM64 */
        cur->amode31 = p[1] != 0x0E;
        if (systrace) zv_eprintf("zvex: SAM%s at 0x%lx\n", p[1] == 0x0C ? "24" : p[1] == 0x0D ? "31" : "64",
                              (unsigned long)p);
        R.g.guest_IA += 2;
        return 1;
    }
    if (p[0] == 0x0B || p[0] == 0x0C) {   /* BSM R1,R2 / BASSM R1,R2 */
        unsigned r1 = p[1] >> 4, r2 = p[1] & 0xF;
        ULong *g = &R.g.guest_r0;
        ULong target = g[r2];
        ULong mode = cur->amode31 ? 0x80000000UL : 1;   /* the current mode, as a link address shows it */
        if (p[0] == 0x0C) g[r1] = (R.g.guest_IA + 2) | mode;       /* BASSM: link */
        else if (r1) g[r1] = cur->amode31 ? (g[r1] & ~1UL) | mode : g[r1] | 1;   /* BSM: the mode bit */
        if (memcheck && r1) mc_reg_defined(offsetof(VexGuestS390XState, guest_r0) + 8 * r1, 8);
        if (r2) {
            cur->amode31 = !(target & 1);
            R.g.guest_IA = strip_mode(target);
        } else
            R.g.guest_IA += 2;
        if (systrace) zv_eprintf("zvex: %s at 0x%lx to %d-bit mode\n", p[0] == 0x0C ? "BASSM" : "BSM",
                              (unsigned long)p, cur->amode31 ? 31 : 64);
        return 1;
    }
    return 0;
}

/* Run the guest's instruction (len bytes at insn) natively; the
 * condition code it leaves becomes the guest's, which is also returned */
static int native_insn(const UChar *insn, int len) {
    static const UChar nopr[6] = { 0x07, 0x00, 0x07, 0x00, 0x07, 0x00 };
    static const UChar sam31[2] = { 0x01, 0x0D }, sam64[2] = { 0x01, 0x0E };
    memcpy(slot_insn, nopr, 6);
    memcpy(slot_insn, insn, (size_t)len);
    /* in the guest's addressing mode: a 31-bit caller's SVC or PC must be
     * one (the system reads only its registers' right halves then) */
    memcpy(cur->s_pre, cur->amode31 ? sam31 : nopr, 2);
    memcpy(cur->s_post, cur->amode31 ? sam64 : nopr, 2);
    memcpy(slot_regs, &R.g.guest_r0, 16 * sizeof(ULong));
    ULong mask;
    __asm__ volatile(" IPM %0\n" : "=r"(mask));   /* (SPM also sets the program mask: keep ours) */
    UInt gcc = s390_calculate_cc(R.g.guest_CC_OP, R.g.guest_CC_DEP1, R.g.guest_CC_DEP2, R.g.guest_CC_NDEP);
    *slot_ccword = (mask & 0x0F000000UL) | ((ULong)gcc << 28);
    if (systrace) {
        zv_eprintf("zvex: native %02x%02x%02x%02x%02x%02x at 0x%lx R0-R15:", slot_insn[0], slot_insn[1],
                slot_insn[2], slot_insn[3], slot_insn[4], slot_insn[5], (unsigned long)insn);
        for (int i = 0; i < 16; i++) zv_eprintf(" %lx", (unsigned long)slot_regs[i]);
        zv_eprintf("\n");
        if (memcheck) mc_backtrace();
    }
    if (memcheck) mc_native_pre(slot_regs);
    void (*fn)(void) = slot_fn;
    if (schedtrace) zv_eprintf("zvex: [%p] %02x%02x r0 %lx r1 %lx at 0x%lx\n", (void *)cur, insn[0], insn[1],
                            (unsigned long)slot_regs[0], (unsigned long)slot_regs[1], (unsigned long)insn);
    void *me = zv_release();   /* (it may wait: LE's pthread_cond_wait does, in an SVC) */
    fn();
    zv_acquire(me);
    if (schedtrace) zv_eprintf("zvex: [%p] back, r15 %lx\n", (void *)cur, (unsigned long)slot_regs[15]);
    if (memcheck) mc_native_post();
    if (systrace) {
        zv_eprintf("        after R0-R15:");
        for (int i = 0; i < 16; i++) zv_eprintf(" %lx", (unsigned long)slot_regs[i]);
        zv_eprintf("  cc %d\n", (int)(*slot_cc >> 28) & 3);
    }
    memcpy(&R.g.guest_r0, slot_regs, 16 * sizeof(ULong));
    if (memcheck) {
        mc_reg_defined(offsetof(VexGuestS390XState, guest_r0), 16 * 8);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_v0), 32 * 16);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_fpc), 4);
    }
    nsysinsns++;
    int cc = (int)(*slot_cc >> 28) & 3;
    set_cc(cc);
    return cc;
}

/* The guest's condition code, set (VEX's S390_CC_OP_SET) */
static void set_cc(int cc) {
    R.g.guest_CC_OP = 35;
    R.g.guest_CC_DEP1 = (ULong)cc;
    R.g.guest_CC_DEP2 = 0;
    R.g.guest_CC_NDEP = 0;
    if (memcheck) {
        mc_reg_defined(offsetof(VexGuestS390XState, guest_CC_OP), 8);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_CC_DEP1), 8);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_CC_DEP2), 8);
        mc_reg_defined(offsetof(VexGuestS390XState, guest_CC_NDEP), 8);
    }
}

/* The facilities STFLE may report: those VEX can translate (valgrind's
 * own list, coregrind/m_extension/extension-s390x.c) */
#define FBITS(w, a, b) ((~0UL >> ((a) - 64 * (w))) & (~0UL << (63 - ((b) - 64 * (w)))))
static const ULong stfle_ok[4] = {
    FBITS(0, 0, 19) | FBITS(0, 21, 22) | FBITS(0, 24, 25) | FBITS(0, 27, 28) | FBITS(0, 30, 30) |
        FBITS(0, 32, 41) | FBITS(0, 45, 47) | FBITS(0, 49, 49) | FBITS(0, 51, 55) | FBITS(0, 57, 63),
    FBITS(1, 64, 72) | FBITS(1, 74, 78) | FBITS(1, 82, 82) | FBITS(1, 84, 84) | FBITS(1, 86, 86),
    FBITS(2, 128, 131) | FBITS(2, 134, 135) | FBITS(2, 138, 142) | FBITS(2, 144, 149) | FBITS(2, 151, 151) |
        FBITS(2, 155, 156) | FBITS(2, 165, 165) | FBITS(2, 168, 168),
    FBITS(3, 193, 194) | FBITS(3, 196, 198),
};

/*
 * VEX leaves some instructions to valgrind's core ("extensions"): the
 * CPACF crypto ones (KM, KMC, KIMD, KLMD, KMAC, PCC, KMCTR, KMO, KMF,
 * KMA, KDSA), PRNO, DFLTCC, NNPA and STFLE. zvex runs each natively,
 * as coregrind's extension-s390x.c does, from the guest's registers;
 * STFLE's list is then cut to what VEX translates. All are 4 bytes,
 * before guest_IA.
 */
static void extension(void) {
    const UChar *insn = (const UChar *)R.g.guest_IA - 4;
    unsigned id = (unsigned)(R.g.guest_SYSNO & 0xFFFF);
    ULong r0_before = R.g.guest_r0;
    int cc = native_insn(insn, 4);
    if (id == 4) {   /* S390_EXT_STFLE */
        unsigned b2 = insn[2] >> 4, d2 = (insn[2] & 0xF) << 8 | insn[3];
        ULong *list = (ULong *)(d2 + (b2 ? (&R.g.guest_r0)[b2] : 0));
        ULong n = (r0_before & 0xFF) + 1;
        if (n > (R.g.guest_r0 & 0xFF) + 1) n = (R.g.guest_r0 & 0xFF) + 1;
        for (ULong i = 0; i < n; i++) list[i] &= i < 4 ? stfle_ok[i] : 0;
    }
    set_cc(cc);
}

static ULong host_r12(void) {
    ULong r;
    __asm__ volatile(" LGR %0,12\n" : "=r"(r));
    return r;
}

/* Where a guest function "returns" to: XPLINK returns to R7+2, and
 * this address is never translated */
static const unsigned short stop_here[4];

static long run_desc(const ULong *desc, ULong r1, ULong r2, unsigned long *blocks);
static long run_loop(unsigned long *blocks);
static void deliver_signals(void);
static void stack_check(void);
static void run_atexit(void);
static int end_status(long st, unsigned long errors);
static volatile sig_atomic_t sig_any;   /* a signal for the guest is pending */

static long run_guest(long (*fn)(long), long arg, unsigned long *blocks) {
    return run_desc((const ULong *)(void *)fn, (ULong)arg, 0, blocks);
}

/* a guest thread's stack: the main thread's 16 MB (ZVEX_STACK_MB), the
 * others' 4 MB */
static size_t main_stack_size = 16 << 20;
#define THREAD_STACK_SIZE ((size_t)4 << 20)
#define STACK_SIZE (cur->gstack_size)
#define SIGSTACK_SIZE (256 << 10)
#define stack (cur->gstack)

/* exit() and _exit() end the guest's run (in LE they would end zvex);
 * pthread_create starts a guest thread, pthread_exit ends one */
static Addr ent_exit, ent__exit, ent_pthread_create, ent_pthread_exit;
static int threads(void);

static long run_desc(const ULong *desc, ULong r1, ULong r2, unsigned long *blocks) {
    /* desc: the function's descriptor (environment, entry) */
    cur->done = 0;
    memset(&R.g, 0, sizeof(R.g));
    memset(&R.shadow1, 0, sizeof(R.shadow1));   /* all defined */
    memset(&R.shadow2, 0, sizeof(R.shadow2));
    LibVEX_GuestS390X_initialise(&R.g);
    R.g.guest_r1 = r1;
    R.g.guest_r2 = r2;
    R.g.guest_r4 = (ULong)(stack + STACK_SIZE - 8192);   /* (biased by 2048) */
    R.g.guest_r5 = desc[0];
    R.g.guest_r6 = desc[1];
    R.g.guest_r7 = (ULong)stop_here;
    R.g.guest_r12 = host_r12();
    R.g.guest_IA = desc[1];
    R.fast = (ULong)fast_tt;
    R.g.host_EvC_FAILADDR = (ULong)cp[4];
    R.g.host_EvC_COUNTER = 100000;
    *blocks = 0;
    return run_loop(blocks);
}

/* Run the guest from guest_IA until it returns to stop_here (or exits,
 * cur->done); returns its R3 */
static long run_loop(unsigned long *blocks) {
    ULong two[2];
    for (;;) {
        Addr ia = R.g.guest_IA;
        if (ia == (Addr)stop_here + 2) break;
        if (sig_any) {   /* a signal came: the guest's handler, translated, here */
            deliver_signals();
            if (cur->done) break;
            continue;
        }
        if (ia && (ia == ent_exit || ia == ent__exit)) {
            R.g.guest_r3 = (ULong)(int)R.g.guest_r1;
            if (!cur->is_main) {   /* a thread's exit() ends them all */
                fflush(stdout);
                zv_eprintf("zvex: exit(%d) in a thread\n", (int)R.g.guest_r3);
                run_atexit();
                die(end_status((long)(int)R.g.guest_r3, memcheck ? mc_fini() : 0));
            }
            cur->done = 1;
            break;
        }
        if (threads()) {
            if (cur->done) break;
            continue;
        }
        if (memcheck && mc_intercept()) continue;
        if (is_stub(ia)) {
            stack_check();
            native_service();
            continue;
        }
        if (trace_after && nsysinsns >= trace_after) {
            zv_eprintf("zvex: block 0x%lx:", (unsigned long)ia);
            for (int k = 0; k < 64; k++) zv_eprintf("%s%02x", k % 4 ? "" : " ", ((UChar *)ia)[k]);
            zv_eprintf("\n R0-R15:");
            for (int k = 0; k < 16; k++) zv_eprintf(" %lx", (unsigned long)(&R.g.guest_r0)[k]);
            zv_eprintf("\n");
            if (memcheck) mc_backtrace();
        }
        ZVRUN(two, &R.g, lookup(ia));
        (*blocks)++;
        switch (two[0]) {
            case TRC_SLOW: case TRC_FAST:   /* two[1]: the exit to patch */
                chain((void *)two[1], two[0] == TRC_FAST, R.g.guest_IA);
                break;
            case TRC_MISS: case VEX_TRC_JMP_BORING:
            case VEX_TRC_JMP_YIELD:    /* a spin-loop hint */
            case VEX_TRC_JMP_EMWARN:   /* an emulation warning */
                break;
            case TRC_EVC:
                R.g.host_EvC_COUNTER = 100000;
                stack_check();
                if (schedtrace) zv_eprintf("zvex: [%p] running at 0x%lx\n", (void *)cur, (unsigned long)R.g.guest_IA);
                if (nthreads && others_waiting()) {   /* their turn */
                    if (schedtrace) zv_eprintf("zvex: [%p] yields at 0x%lx\n", (void *)cur, (unsigned long)R.g.guest_IA);
                    void *me = zv_release();
                    zv_acquire(me);
                }
                break;
            case VEX_TRC_JMP_INVALICACHE:   /* after an EXECUTE */
                discard(R.g.guest_CMSTART, R.g.guest_CMLEN);
                break;
            case VEX_TRC_JMP_EXTENSION:
                extension();
                break;
            case VEX_TRC_JMP_SYS_SYSCALL: {   /* SVC: guest_IA is after it */
                const UChar *svc = (const UChar *)R.g.guest_IA - 2;
                if (svc[0] != 0x0A) {
                    zv_eprintf("zvex: a system call not by SVC at 0x%lx\n", (unsigned long)svc);
                    die(3);
                }
                native_insn(svc, 2);
                break;
            }
            case VEX_TRC_JMP_NODECODE:
                if (mode_switch() || linkage_stack()) break;
                if (sac((const UChar *)R.g.guest_IA)) {
                    R.g.guest_IA += 4;
                    break;
                }
                if (!never_native((const UChar *)R.g.guest_IA)) {   /* anything else: natively */
                    int n = insn_len((const UChar *)R.g.guest_IA);
                    native_insn((const UChar *)R.g.guest_IA, n);
                    R.g.guest_IA += n;
                    break;
                }
                zv_eprintf("zvex: %s at 0x%lx cannot run natively (it would leave translation)\n",
                        never_native((const UChar *)R.g.guest_IA), (unsigned long)R.g.guest_IA);
                zv_eprintf("zvex: VEX cannot decode the instruction at 0x%lx: %02x%02x%02x%02x%02x%02x\n",
                        (unsigned long)R.g.guest_IA, ((UChar *)R.g.guest_IA)[0], ((UChar *)R.g.guest_IA)[1],
                        ((UChar *)R.g.guest_IA)[2], ((UChar *)R.g.guest_IA)[3], ((UChar *)R.g.guest_IA)[4],
                        ((UChar *)R.g.guest_IA)[5]);
                if (memcheck) mc_backtrace();
                die(3);
            case VEX_TRC_JMP_EMFAIL:
                zv_eprintf("zvex: VEX cannot emulate the instruction at 0x%lx (%02x%02x%02x%02x%02x%02x): %s\n",
                        (unsigned long)R.g.guest_IA, ((UChar *)R.g.guest_IA)[0], ((UChar *)R.g.guest_IA)[1],
                        ((UChar *)R.g.guest_IA)[2], ((UChar *)R.g.guest_IA)[3], ((UChar *)R.g.guest_IA)[4],
                        ((UChar *)R.g.guest_IA)[5], LibVEX_EmNote_string((VexEmNote)R.g.guest_EMNOTE));
                if (memcheck) mc_backtrace();
                die(3);
            default:
                zv_eprintf("zvex: translation exit %lu at 0x%lx\n", (unsigned long)two[0],
                        (unsigned long)R.g.guest_IA);
                die(3);
        }
    }
    return (long)R.g.guest_r3;
}

/*
 * Guest threads. pthread_create makes a zv_thread (a guest state, a
 * stack, a slot) and starts a native thread, which takes the big lock
 * and runs the guest's start routine translated; pthread_exit ends
 * that run. The native thread's LE environment is the guest thread's
 * (R12, its CAA, is the native thread's).
 */
static UChar *tc_alloc(size_t n) {
    if (tc_next + n > tc + TC_SIZE) { zv_eprintf("zvex: translation cache full\n"); die(2); }
    UChar *p = tc_next;
    tc_next += (n + 15) & ~(size_t)15;
    return p;
}

static void set_ret(ULong r3) {   /* a replaced function returns r3 */
    R.g.guest_r3 = r3;
    if (memcheck) mc_reg_defined(offsetof(VexGuestS390XState, guest_r3), 8);
    R.g.guest_IA = R.g.guest_r7 + 2;   /* XPLINK return */
}

static struct zv_thread *new_thread(void) {
    UChar *m = zv_alloc(sizeof(struct zv_thread) + 16);   /* (not LE's heap: see zvalloc.h) */
    UChar *st = zv_alloc(THREAD_STACK_SIZE);
    if (!m || !st) { zv_eprintf("zvex: no storage for a thread\n"); die(2); }
    struct zv_thread *t = (struct zv_thread *)(((Addr)m + 15) & ~(Addr)15);
    memset(t, 0, sizeof(*t));
    t->gstack = st;
    t->gstack_size = THREAD_STACK_SIZE;
    struct zv_thread *was = cur;
    cur = t;
    make_slot(tc_alloc(4096));
    cur = was;
    t->mc.g = &t->frame.r.g;
    t->mc.stack_lo = (Addr)st;
    t->mc.stack_hi = (Addr)st + THREAD_STACK_SIZE;
    return t;
}

static void *thread_main(void *arg) {
    struct zv_thread *t = arg;
    zv_acquire(t);
    if (schedtrace) zv_eprintf("zvex: [%p] starts\n", (void *)cur);
    unsigned long blocks;
    long v = run_desc(t->start, t->arg, 0, &blocks);
    if (schedtrace) zv_eprintf("zvex: [%p] ends (%ld)\n", (void *)cur, v);
    zv_release();
    return (void *)v;
}

/*
 * LE's pthread synchronisation runs natively, replaced as malloc is:
 * translated, its waits (SVC 137, POST and WAIT on its own ECBs) do not
 * wake. Each is called with the big lock released, since it may wait.
 * The objects it works on are the guest's memory; of what it writes,
 * only pthread_join's value matters to memcheck, and zvex says so.
 */
enum { S_LOCK, S_UNLOCK, S_TRYLOCK, S_WAIT, S_TIMEDWAIT, S_SIGNAL, S_BROADCAST, S_JOIN, S_N };
extern void *const zv_pthread_base[S_N];   /* pthr.c: the base versions */
static Addr ent_sync[2][S_N];               /* [0] base, [1] UNIX03 (zvex.c's own names) */

static void sync_entries(void) {
    void *const mine[S_N] = { (void *)pthread_mutex_lock,  (void *)pthread_mutex_unlock, (void *)pthread_mutex_trylock,
                              (void *)pthread_cond_wait,   (void *)pthread_cond_timedwait,
                              (void *)pthread_cond_signal, (void *)pthread_cond_broadcast, (void *)pthread_join };
    for (int i = 0; i < S_N; i++) {
        ent_sync[0][i] = ((const ULong *)zv_pthread_base[i])[1];
        ent_sync[1][i] = ((const ULong *)mine[i])[1];
    }
}

static int pthread_sync(Addr ia) {
    int which = -1;
    for (int i = 0; i < S_N && which < 0; i++)
        if (ia == ent_sync[0][i] || ia == ent_sync[1][i]) which = i;
    if (which < 0) return 0;
    ULong a1 = R.g.guest_r1, a2 = R.g.guest_r2, a3 = R.g.guest_r3;
    if (schedtrace) zv_eprintf("zvex: [%p] pthread sync %d (0x%lx)\n", (void *)cur, which, (unsigned long)a1);
    void *me = zv_release();
    long rc = 0;
    switch (which) {
        case S_LOCK: rc = pthread_mutex_lock((pthread_mutex_t *)a1); break;
        case S_UNLOCK: rc = pthread_mutex_unlock((pthread_mutex_t *)a1); break;
        case S_TRYLOCK: rc = pthread_mutex_trylock((pthread_mutex_t *)a1); break;
        case S_WAIT: rc = pthread_cond_wait((pthread_cond_t *)a1, (pthread_mutex_t *)a2); break;
        case S_TIMEDWAIT:
            rc = pthread_cond_timedwait((pthread_cond_t *)a1, (pthread_mutex_t *)a2, (const struct timespec *)a3);
            break;
        case S_SIGNAL: rc = pthread_cond_signal((pthread_cond_t *)a1); break;
        case S_BROADCAST: rc = pthread_cond_broadcast((pthread_cond_t *)a1); break;
        case S_JOIN: {   /* (pthread_t, void **): the thread is passed by value */
            pthread_t t;
            memcpy(&t, &a1, sizeof(t) <= sizeof(a1) ? sizeof(t) : sizeof(a1));
            rc = pthread_join(t, (void **)a2);
            break;
        }
    }
    zv_acquire(me);
    if (schedtrace) zv_eprintf("zvex: [%p] pthread sync %d back (%ld)\n", (void *)cur, which, rc);
    if (memcheck && which == S_JOIN && a2) mc_defined(a2, sizeof(void *));   /* (the thread's value) */
    set_ret((ULong)rc);
    return 1;
}

static int process_calls(Addr ia);

static int threads(void) {
    Addr ia = R.g.guest_IA;
    if (ia && pthread_sync(ia)) return 1;
    if (ia && process_calls(ia)) return 1;
    if (ia && ia == ent_pthread_create) {   /* (tid, attr, start, arg): arg is at 2200(R4) */
        struct zv_thread *t = new_thread();
        t->start = (const ULong *)R.g.guest_r3;
        t->arg = *(const ULong *)(R.g.guest_r4 + 2200);
        pthread_t *tid = (pthread_t *)R.g.guest_r1;
        pthread_attr_t *attr = (pthread_attr_t *)R.g.guest_r2;   /* (z/OS's takes it non-const) */
        void *me = zv_release();
        int rc = pthread_create(tid, attr, thread_main, t);
        zv_acquire(me);
        if (memcheck) mc_defined((Addr)tid, sizeof(*tid));
        set_ret((ULong)(long)rc);
        nthreads++;
        return 1;
    }
    if (ia && ia == ent_pthread_exit) {
        R.g.guest_r3 = R.g.guest_r1;
        cur->done = 1;
        return 1;
    }
    return 0;
}

/*
 * Signals, as valgrind delivers them: the guest's signal() and
 * sigaction() are replaced; zvex installs its own native handler, which
 * only marks the signal pending, and the run loop then runs the guest's
 * handler translated, between two blocks, on a stack of its own (the
 * guest's state saved around it). A signal that comes while the thread
 * waits natively ends that wait (EINTR), as for the program alone.
 */
#define ZV_NSIG 65
static volatile sig_atomic_t sig_pending[ZV_NSIG];
static siginfo_t sig_info[ZV_NSIG];
static struct { ULong desc; int flags; } guest_sig[ZV_NSIG];   /* desc 0: not the guest's handler */
static Addr ent_signal, ent_sigaction, ent_atexit, ent_raise, ent_kill, ent_pthread_kill, ent_sigprocmask,
    ent_pthread_sigmask;

static void zv_sighandler(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    if (sig <= 0 || sig >= ZV_NSIG) return;
    if (si) sig_info[sig] = *si;
    sig_pending[sig] = 1;
    sig_any = 1;
}

static void run_handler(int sig) {
    if (schedtrace) zv_eprintf("zvex: [%p] run_handler(%d)\n", (void *)cur, sig);
    struct zv_run *save = zv_alloc(sizeof(struct zv_run));
    memcpy(save, &R, sizeof(R));
    if (!cur->sigstack) cur->sigstack = zv_alloc(SIGSTACK_SIZE);
    const ULong *desc = (const ULong *)guest_sig[sig].desc;
    memset(&R.shadow1, 0, sizeof(R.shadow1));
    memset(&R.shadow2, 0, sizeof(R.shadow2));
    R.g.guest_r1 = (ULong)sig;
    R.g.guest_r2 = (guest_sig[sig].flags & SA_SIGINFO) ? (ULong)&sig_info[sig] : 0;
    R.g.guest_r3 = 0;
    R.g.guest_r4 = (ULong)(cur->sigstack + SIGSTACK_SIZE - 8192);   /* (biased by 2048) */
    R.g.guest_r5 = desc[0];
    R.g.guest_r6 = desc[1];
    R.g.guest_r7 = (ULong)stop_here;
    R.g.guest_IA = desc[1];
    if (schedtrace || systrace) zv_eprintf("zvex: [%p] signal %d: the guest's handler\n", (void *)cur, sig);
    unsigned long blocks;
    cur->in_handler++;
    run_loop(&blocks);
    cur->in_handler--;
    if (!cur->done) memcpy(&R, save, sizeof(R));   /* (an exit in the handler ends the run) */
    zv_free(save);
}

static void deliver_signals(void) {
    if (schedtrace) zv_eprintf("zvex: [%p] delivering signals\n", (void *)cur);
    sig_any = 0;
    for (int sig = 1; sig < ZV_NSIG && !cur->done; sig++)
        if (sig_pending[sig]) {
            sig_pending[sig] = 0;
            if (guest_sig[sig].desc) run_handler(sig);
        }
}

static int is_handler(ULong h) { return h && h != (ULong)SIG_DFL && h != (ULong)SIG_IGN && h != (ULong)SIG_ERR; }

/* the guest's sigaction(sig, act, oldact) */
static long guest_sigaction(int sig, const struct sigaction *act, struct sigaction *oldact) {
    if (sig <= 0 || sig >= ZV_NSIG) return sigaction(sig, act, oldact);
    ULong prev = guest_sig[sig].desc;
    int prev_flags = guest_sig[sig].flags;
    struct sigaction nold;
    int rc;
    if (act && is_handler((ULong)act->sa_handler)) {
        struct sigaction na = *act;
        na.sa_sigaction = zv_sighandler;
        na.sa_flags |= SA_SIGINFO;
        rc = sigaction(sig, &na, &nold);
        if (!rc) {
            guest_sig[sig].desc = (ULong)act->sa_handler;
            guest_sig[sig].flags = act->sa_flags;
        }
    } else {
        rc = sigaction(sig, act, &nold);
        if (!rc && act) guest_sig[sig].desc = 0;
    }
    if (!rc && oldact) {
        *oldact = nold;
        if (prev) {
            oldact->sa_handler = (void (*)(int))prev;
            oldact->sa_flags = prev_flags;
        }
        if (memcheck) mc_defined((Addr)oldact, sizeof(*oldact));
    }
    return rc;
}

/*
 * A fault in the guest (a protection exception in translated code, say):
 * as valgrind, say what it was and where the guest was, give the
 * summaries, then end with the signal. The guest's instruction address
 * is exact at a memory access (VEX keeps it up to date there).
 */
static const char *sig_name(int sig) {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV";
        case SIGILL: return "SIGILL";
        case SIGFPE: return "SIGFPE";
        case SIGBUS: return "SIGBUS";
#ifdef SIGABND
        case SIGABND: return "SIGABND";
#endif
    }
    return "?";
}

static void zv_fault(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    static volatile int once;
    if (once++) _exit(128 + sig);
    int pid = (int)getpid();
    zv_eprintf("==%d==\n==%d== Process terminating with default action of signal %d (%s)\n", pid, pid, sig,
               sig_name(sig));
    (void)si;   /* (z/OS's si_addr is the instruction's address, in zvex's translations, not the data's) */
    if (memcheck) mc_backtrace();
    else zv_backtrace(&cur->mc, (Addr)stop_here + 2);
    if (memcheck) mc_fini();
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}

static void catch_faults(void) {
    static const int sigs[] = { SIGSEGV, SIGILL, SIGFPE, SIGBUS,
#ifdef SIGABND
                                SIGABND
#endif
    };
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = zv_fault;
    sa.sa_flags = SA_SIGINFO;
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) sigaction(sigs[i], &sa, NULL);
}

/* atexit: the guest's handlers, run translated at its end (in reverse) */
#define MAX_ATEXIT 64
static ULong atexit_fn[MAX_ATEXIT];
static int n_atexit;

static void run_atexit(void) {
    while (n_atexit > 0) {
        unsigned long blocks;
        run_desc((const ULong *)atexit_fn[--n_atexit], 0, 0, &blocks);
    }
}

static int is_entry(ULong a);

static int process_calls(Addr ia) {
    if (schedtrace && (ia == ent_sigaction || ia == ent_signal || ia == ent_atexit))
        zv_eprintf("zvex: [%p] %s(%ld)\n", (void *)cur,
                   ia == ent_sigaction ? "sigaction" : ia == ent_signal ? "signal" : "atexit", (long)R.g.guest_r1);
    if (ia == ent_sigaction) {
        set_ret((ULong)guest_sigaction((int)R.g.guest_r1, (const struct sigaction *)R.g.guest_r2,
                                       (struct sigaction *)R.g.guest_r3));
        return 1;
    }
    if (ia == ent_signal) {   /* signal(sig, handler): the old handler */
        int sig = (int)R.g.guest_r1;
        struct sigaction a, o;
        memset(&a, 0, sizeof(a));
        a.sa_handler = (void (*)(int))R.g.guest_r2;
        a.sa_flags = SA_RESTART;
        set_ret(guest_sigaction(sig, &a, &o) ? (ULong)SIG_ERR : (ULong)o.sa_handler);
        return 1;
    }
    /* LE's signal sending and masking run natively: translated, its
     * delivery of a signal the thread sends itself waits for the latch
     * the translated code still holds */
    if (ia == ent_raise) {
        set_ret((ULong)(long)raise((int)R.g.guest_r1));
        return 1;
    }
    if (ia == ent_kill) {
        set_ret((ULong)(long)kill((pid_t)R.g.guest_r1, (int)R.g.guest_r2));
        return 1;
    }
    if (ia == ent_pthread_kill) {
        pthread_t t;
        ULong a1 = R.g.guest_r1;
        memcpy(&t, &a1, sizeof(t) <= sizeof(a1) ? sizeof(t) : sizeof(a1));
        set_ret((ULong)(long)pthread_kill(t, (int)R.g.guest_r2));
        return 1;
    }
    if (ia == ent_sigprocmask || ia == ent_pthread_sigmask) {
        sigset_t *old = (sigset_t *)R.g.guest_r3;
        int rc = ia == ent_sigprocmask
                     ? sigprocmask((int)R.g.guest_r1, (const sigset_t *)R.g.guest_r2, old)
                     : pthread_sigmask((int)R.g.guest_r1, (const sigset_t *)R.g.guest_r2, old);
        if (memcheck && old && !rc) mc_defined((Addr)old, sizeof(*old));
        set_ret((ULong)(long)rc);
        return 1;
    }
    if (ia == ent_atexit) {
        /* (only a function's descriptor: zoslib's start-up hands LE's
         * atexit something else, for LE to deal with) */
        const ULong *d = (const ULong *)R.g.guest_r1;
        if (!d || (ULong)d < 4096 || !is_entry(d[1])) return 0;
        if (n_atexit == MAX_ATEXIT) set_ret((ULong)-1);
        else {
            atexit_fn[n_atexit++] = R.g.guest_r1;
            if (schedtrace) {
                const ULong *d = (const ULong *)R.g.guest_r1;
                zv_eprintf("zvex: atexit(0x%lx): env 0x%lx entry 0x%lx, from 0x%lx\n", (unsigned long)R.g.guest_r1,
                           (unsigned long)d[0], (unsigned long)d[1], (unsigned long)R.g.guest_r7);
            }
            set_ret(0);
        }
        return 1;
    }
    return 0;
}

/* An address the run loop must see: zvex never chains to it nor puts
 * it in the fast table */
/* The guest's stack pointer near the bottom of its stack: as valgrind,
 * say so and stop, before it writes below it */
static void stack_check(void) {
    Addr sp = R.g.guest_r4 + 2048, lo = (Addr)stack;
    if (cur->in_handler) return;   /* (on its signal stack) */
    if (sp >= lo + 65536 || sp + (1 << 20) < lo) return;   /* (fine, or not the stack: R4 is something else) */
    int pid = (int)getpid();
    zv_eprintf("==%d==\n==%d== Stack overflow in thread %p: the guest's stack is %lu MB (ZVEX_STACK_MB sets the "
               "main thread's)\n", pid, pid, (void *)cur, (unsigned long)(STACK_SIZE >> 20));
    if (memcheck) mc_backtrace();
    else zv_backtrace(&cur->mc, (Addr)stop_here + 2);
    if (memcheck) mc_fini();
    die(128 + SIGSEGV);
}

static int is_special(Addr ga) {
    if (ga == (Addr)stop_here + 2 || is_stub(ga)) return 1;
    if (memcheck && mc_is_intercept(ga)) return 1;
    const Addr e[] = { ent_exit, ent__exit, ent_pthread_create, ent_pthread_exit, ent_signal, ent_sigaction,
                       ent_atexit, ent_raise, ent_kill, ent_pthread_kill, ent_sigprocmask, ent_pthread_sigmask };
    for (size_t i = 0; i < sizeof(e) / sizeof(e[0]); i++)
        if (ga == e[i]) return 1;
    for (int i = 0; i < S_N; i++)
        if (ga == ent_sync[0][i] || ga == ent_sync[1][i]) return 1;
    return 0;
}

/* guest.c */
long g_fib(long), g_sumsq(long), g_via_ptr(long), g_harmonic(long), g_sort(long), g_divs(long),
     g_strings(long), g_printf(long), g_write(long), g_hello(long), g_probe_read(long), g_probe_write(long), g_probe_dlopen(long);

/* Which stubs LE's read and write call: run each translated once, on
 * /dev/null, and see */
static void probe_services(void) {
    static const struct { const char *name; long (*fn)(long); int flags; } pr[] = {
        { "read", g_probe_read, O_RDONLY }, { "write", g_probe_write, O_WRONLY } };
    for (size_t i = 0; i < sizeof(pr) / sizeof(pr[0]); i++) {
        int fd = open("/dev/null", pr[i].flags);
        unsigned long blocks;
        probed = 0;
        if (fd >= 0) run_guest(pr[i].fn, fd, &blocks);
        if (fd >= 0) close(fd);
        if (probed && systrace)
            zv_eprintf("zvex: %s calls the service at 0x%lx\n", pr[i].name, (unsigned long)probed);
        if (probed) mc_set_service(pr[i].name, probed);
        else zv_eprintf("zvex: did not see the service %s calls\n", pr[i].name);
    }
    nservices = 0;
}

static const struct { const char *name; long (*fn)(long); long arg; } tests[] = {
    { "fib", g_fib, 20 },
    { "sumsq", g_sumsq, 100000 },
    { "via_ptr", g_via_ptr, 15 },
    { "harmonic", g_harmonic, 1000 },
    { "sort", g_sort, 500 },
    { "divs", g_divs, 1000 },
    { "strings", g_strings, 12 },
    { "printf", g_printf, 7 },
    { "write", g_write, 1000 },
    { "hello", g_hello, 1 },
};

/*
 * An executable, through LE's dlopen. LE's handle for it (undocumented,
 * checked by its eyecatcher "DLLHADLL") points to two blocks: the
 * second has the module's load point and length (at +8 and +24), the
 * first the writable static area LE made for it (address at +40). main is found by name in the
 * module, and its descriptor (environment, entry) in the static area.
 */
/* Is a an XPLINK function's entry (its entry point marker before it)? */
static int is_entry(ULong a) {
    static const UChar epm[8] = { 0x00, 0xC3, 0x00, 0xC5, 0x00, 0xC5, 0x00, 0xF1 };
    return a > 16 && !(a & 1) && a < (1UL << 31) && !memcmp((const void *)(a - 16), epm, 8);
}

/*
 * main's environment (what R5 holds in it), when no descriptor of main
 * is in the static area: the program's CELQMAIN section, which LE's
 * start-up reads, is XL4'04nnnnnn', XL4'0', A(main), A(CELQINPL) and
 * R(main), the offset of main's environment in the static area.
 */
static Addr main_env(Addr load, ULong len, Addr entry, Addr wsa, SizeT *wsa_len) {
    for (Addr a = (load + 7) & ~(Addr)7; a + 24 <= load + len; a += 8) {
        const ULong *q = (const ULong *)a;
        if ((q[0] >> 56) == 0x04 && (q[0] & 0xFFFFFFFF) == 0 && q[1] == entry &&
            (*wsa_len ? q[3] < *wsa_len : q[3] < (1UL << 28))) {
            if (!*wsa_len) *wsa_len = q[3] + 65536;   /* (not known: at least this; the leak search's reads are guarded) */
            if (systrace) zv_eprintf("zvex: CELQMAIN at 0x%lx: R(main) 0x%lx\n", (unsigned long)a, (unsigned long)q[3]);
            return wsa + q[3];
        }
    }
    if (systrace)
        for (Addr a = (load + 7) & ~(Addr)7; a + 24 <= load + len; a += 8)
            if (*(const ULong *)a == entry)
                zv_eprintf("zvex: A(main) at 0x%lx: %lx %lx %lx %lx %lx\n", (unsigned long)a,
                        (unsigned long)((const ULong *)a)[-1], (unsigned long)((const ULong *)a)[0],
                        (unsigned long)((const ULong *)a)[1], (unsigned long)((const ULong *)a)[2],
                        (unsigned long)((const ULong *)a)[3]);
    return 0;
}

static const char *command_line(int argc, char **argv) {
    static char line[1024];
    size_t o = 0;
    for (int i = 0; i < argc && o + 2 < sizeof(line); i++)
        o += (size_t)snprintf(line + o, sizeof(line) - o, "%s%s", i ? " " : "", argv[i]);
    return line;
}

/* the exit status: the program's, or --error-exitcode's when memcheck
 * found errors (as valgrind's) */
static int end_status(long st, unsigned long errors) {
    if (errors && mc_error_exitcode()) return mc_error_exitcode();
    return (int)st;
}

static int run_program(int argc, char **argv) {
    static const UChar dllhadll[8] = { 0xC4, 0xD3, 0xD3, 0xC8, 0xC1, 0xC4, 0xD3, 0xD3 };
    const ULong *h = dlopen(argv[0], RTLD_NOW);
    if (!h) { zv_eprintf("zvex: %s: %s\n", argv[0], dlerror()); return 2; }
    if (memcmp(h, dllhadll, 8)) { zv_eprintf("zvex: %s: LE's handle is not as expected\n", argv[0]); return 2; }
    const ULong *b1 = (const ULong *)h[1], *b2 = (const ULong *)h[2];
    Addr load = b2[1];
    ULong len = *(const UInt *)((const UChar *)b2 + 24);
    Addr wsa = b1[5];
    /* its length: LE's block has the address again with the length
     * after it, past the program's path name (so not at a fixed
     * place); else LE's heap header before it */
    SizeT wsa_len = 0;
    for (int i = 6; i < 96 && !wsa_len; i++)
        if (b1[i] == wsa && b1[i + 1] && b1[i + 1] < (1UL << 28) && !(b1[i + 1] & 7)) wsa_len = b1[i + 1];
    if (!wsa_len && le_element(wsa, &wsa_len) != wsa) wsa_len = 0;

    Addr entry = xpl_find_function(load, load + len, "main");
    if (!entry) { zv_eprintf("zvex: %s: no main in it\n", argv[0]); return 2; }
    const ULong *desc = NULL;
    for (Addr a = wsa; a + 8 <= wsa + wsa_len; a += 8)
        if (*(const ULong *)a == entry && a >= wsa + 8) { desc = (const ULong *)(a - 8); break; }
    if (systrace) {
        zv_eprintf("zvex: load 0x%lx len %lu wsa 0x%lx len %lu main 0x%lx; b1:", (unsigned long)load,
                (unsigned long)len, (unsigned long)wsa, (unsigned long)wsa_len, (unsigned long)entry);
        for (int i = 0; i < 32; i++) zv_eprintf("%s%lx", i % 8 ? " " : "\n  ", (unsigned long)b1[i]);
        zv_eprintf("\n wsa:");
        for (int i = 0; i < 24; i++) zv_eprintf("%s%lx", i % 8 ? " " : "\n  ", (unsigned long)((const ULong *)wsa)[i]);
        zv_eprintf("\n");
    }
    static ULong made[2];
    if (!desc) {
        made[0] = main_env(load, len, entry, wsa, &wsa_len);
        made[1] = entry;
        if (!made[0]) { zv_eprintf("zvex: %s: main's environment not found\n", argv[0]); return 2; }
        desc = made;
        if (systrace) zv_eprintf("zvex: main's environment worked out as 0x%lx\n", (unsigned long)made[0]);
    }
    if (systrace)
        zv_eprintf("zvex: %s at 0x%lx (%lu bytes), static area 0x%lx (%lu bytes), main 0x%lx\n", argv[0],
                (unsigned long)load, (unsigned long)len, (unsigned long)wsa, (unsigned long)wsa_len,
                (unsigned long)entry);
    if (memcheck) {
        mc_add_root_area(wsa, wsa_len);
        mc_banner(command_line(argc, argv));
    }
    unsigned long blocks;
    long st = run_desc(desc, (ULong)argc, (ULong)argv, &blocks);
    run_atexit();
    fflush(stdout);
    if (!memcheck || !mc_quiet() || systrace)
        zv_eprintf("zvex: %s exited %ld (%u translations, %lu blocks run, %lu services, %lu system instructions, "
                   "%lu threads)\n", argv[0], st, ntrans, blocks, nservices, nsysinsns, nthreads + 1);
    return end_status(st, memcheck ? mc_fini() : 0);
}

int main(int argc, char **argv) {
    const char *only = NULL;
    setvbuf(stderr, NULL, _IONBF, 0);   /* (LE buffers a redirected stderr; zvex may be killed) */
    zv_log_init();
    size_t arena_mb = getenv("ZVEX_ARENA_MB") ? strtoul(getenv("ZVEX_ARENA_MB"), NULL, 0) : 1024;
    if (zv_arena_init(arena_mb << 20)) {
        zv_eprintf("zvex: no storage for its arena (%lu MB; ZVEX_ARENA_MB sets it)\n", (unsigned long)arena_mb);
        return 2;
    }
    systrace = getenv("ZVEX_SYSTRACE") ? atoi(getenv("ZVEX_SYSTRACE")) : 0;
    schedtrace = getenv("ZVEX_SCHEDTRACE") != NULL;
    if (getenv("ZVEX_TRACE_AFTER")) trace_after = strtoul(getenv("ZVEX_TRACE_AFTER"), NULL, 0);
    if (argc >= 2 && !strcmp(argv[1], "-m")) {
        memcheck = 1;
        /* the default suppressions beside zvex: LE's own (le.supp) and
         * zoslib's known bugs (zoslib.supp) */
        static const char *const defaults[] = { "le.supp", "zoslib.supp" };
        const char *slash = strrchr(argv[0], '/');
        for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
            char supp[1100];
            snprintf(supp, sizeof(supp), "--suppressions=%.*s%s", slash ? (int)(slash - argv[0] + 1) : 0, argv[0],
                     defaults[i]);
            if (access(supp + 15, R_OK) == 0) mc_option(supp);
        }
        argv[1] = argv[0];
        argv++;
        argc--;
        while (argc >= 2 && ((!strncmp(argv[1], "--", 2) && strcmp(argv[1], "--dll") && strncmp(argv[1], "--probe", 7)) ||
                             !strcmp(argv[1], "-q") || !strcmp(argv[1], "-v"))) {
            if (!mc_option(argv[1])) {
                zv_eprintf("zvex: memcheck does not take %s\n", argv[1]);
                return 2;
            }
            argv[1] = argv[0];
            argv++;
            argc--;
        }
    }
    int dll = argc >= 3 && !strcmp(argv[1], "--dll");
    for (int i = 1; i < argc && !dll; i++) {
        if (!strcmp(argv[i], "-t")) trace = 1;
        else only = argv[i];
    }
    /* executable storage: LE's 64-bit heap may not be (zsl found z/OS's
     * IARNONEXEC64 on some systems), and z/OS's mmap has no anonymous
     * mappings: storage below the bar */
    tc = __malloc31(TC_SIZE);
    if (!tc) {
        perror("zvex: no storage for translations");
        return 2;
    }
    main_thread.is_main = 1;
    if (getenv("ZVEX_STACK_MB")) main_stack_size = strtoul(getenv("ZVEX_STACK_MB"), NULL, 0) << 20;
    main_thread.gstack_size = main_stack_size;
    stack = malloc(STACK_SIZE);
    make_slot(tc);
    ent_exit = ((const ULong *)(void *)exit)[1];
    ent__exit = ((const ULong *)(void *)_exit)[1];
    ent_pthread_create = ((const ULong *)(void *)pthread_create)[1];
    ent_pthread_exit = ((const ULong *)(void *)pthread_exit)[1];
    sync_entries();
    ent_signal = ((const ULong *)(void *)signal)[1];
    ent_sigaction = ((const ULong *)(void *)sigaction)[1];
    ent_atexit = ((const ULong *)(void *)atexit)[1];
    ent_raise = ((const ULong *)(void *)raise)[1];
    catch_faults();
    ent_kill = ((const ULong *)(void *)kill)[1];
    ent_pthread_kill = ((const ULong *)(void *)pthread_kill)[1];
    ent_sigprocmask = ((const ULong *)(void *)sigprocmask)[1];
    ent_pthread_sigmask = ((const ULong *)(void *)pthread_sigmask)[1];
    tc_next = tc + 4096;
    zv_acquire(&main_thread);   /* the main thread holds the big lock */
    ZVADDRS(cp);
    find_stubs();
    s390_host_zos_helper_thunk = (ULong)cp[5];

    VexControl vcon;
    LibVEX_default_VexControl(&vcon);
    LibVEX_Init(vex_failed, vex_log, 0, &vcon);
    LibVEX_default_VexArchInfo(&archinfo);
    archinfo.endness = VexEndnessBE;
    archinfo.hwcaps = VEX_S390X_MODEL_Z14 | host_hwcaps();
    LibVEX_default_VexAbiInfo(&abiinfo);
    main_thread.mc.g = &R.g;   /* (memcheck's view; zvex's stack traces use it too) */
    main_thread.mc.stack_lo = (Addr)stack;
    main_thread.mc.stack_hi = (Addr)stack + STACK_SIZE;
    if (memcheck) {
        mc_init(&main_thread.mc, (Addr)stop_here + 2);
        probe_services();
    }

    if (argc >= 3 && !strcmp(argv[1], "--probe-dlopen")) {   /* (finding BPX4LOD) */
        unsigned long blocks;
        if (!systrace) systrace = 2;
        long h = run_guest(g_probe_dlopen, (long)argv[2], &blocks);
        printf("dlopen %s: %lx\n", argv[2], (unsigned long)h);
        return 0;
    }
    if (argc >= 2 && strchr(argv[1], '/') && access(argv[1], X_OK) == 0) return run_program(argc - 1, argv + 1);
    if (argc >= 3 && !strcmp(argv[1], "--dll")) {
        void *h = dlopen(argv[2], RTLD_NOW);
        if (!h) { zv_eprintf("zvex: %s: %s\n", argv[2], dlerror()); return 2; }
        void *m = dlsym(h, "zvex_main");
        if (!m) { zv_eprintf("zvex: %s exports no zvex_main\n", argv[2]); return 2; }
        unsigned long blocks;
        if (memcheck) {
            mc_add_roots(((const ULong *)m)[0]);
            mc_banner(command_line(argc - 2, argv + 2));
        }
        long st = run_desc((const ULong *)m, (ULong)(argc - 2), (ULong)(argv + 2), &blocks);
        run_atexit();
        fflush(stdout);
        if (!memcheck || !mc_quiet())
            zv_eprintf("zvex: %s exited %ld (%u translations, %lu blocks run, %lu services, %lu system instructions)\n",
                       argv[2], st, ntrans, blocks, nservices, nsysinsns);
        return end_status(st, memcheck ? mc_fini() : 0);
    }

    int fails = 0;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (only && strcmp(only, tests[i].name)) continue;
        long want = tests[i].fn(tests[i].arg);
        unsigned long blocks;
        unsigned before = ntrans;
        long got = run_guest(tests[i].fn, tests[i].arg, &blocks);
        printf("%-9s native %-12ld translated %-12ld %s  (%u translations, %lu blocks run, %lu services)\n",
               tests[i].name, want, got, want == got ? "ok" : "DIFFERENT", ntrans - before, blocks, nservices);
        nservices = 0;
        fails += want != got;
    }
    return fails != 0;
}
