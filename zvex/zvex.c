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
 *   zvex --dll LIB.so ARGS... run LIB's exported zvex_main(argc, argv) (z/OS
 *                             does not export a DLL's main) translated,
 *                             in zvex's own LE environment (LE's start-up is
 *                             not translated), and exit with its status
 */

#define _ALL_SOURCE 1
#define _UNIX03_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <dlfcn.h>

#include "libvex_basictypes.h"
#include "libvex.h"
#include "libvex_guest_s390x.h"
#include "libvex_trc_values.h"

extern void ZVRUN(ULong *two, void *gst, void *host);
extern void ZVADDRS(void **out);
extern void ZVNATIVE(ULong entry, ULong *regs);
extern ULong s390_host_zos_helper_thunk;   /* VEX/priv/host_s390_defs.c */

/* The dispatcher's context, then the guest state (zvexdisp.s) */
struct zv_run {
    ULong le_r4, le_r12, two;
    ULong gpr[12];      /* R4-R15 */
    ULong fpr[8];       /* F8-F15 */
    UInt fpc, pad;
    ULong th_r6, th_r7, th_r12, th_r14;
    UChar spare[32];
    VexGuestS390XState g;
} __attribute__((aligned(16)));
_Static_assert(offsetof(struct zv_run, g) == 256, "context is 256 bytes");
_Static_assert(offsetof(struct zv_run, fpc) == 184, "CTX_FPC");
_Static_assert(offsetof(struct zv_run, th_r6) == 192, "CTX_TR6");
_Static_assert(offsetof(VexGuestS390XState, guest_fpc) == 712, "GST_FPC");

enum { TRC_SLOW = 1001, TRC_FAST, TRC_MISS, TRC_EVC };

static struct zv_run R;
static void *cp[6];          /* ZVADDRS: slow, fast, xindir, xassisted, evcheck, thunk */
static int trace;

static __attribute__((noreturn)) void vex_failed(void) {
    fprintf(stderr, "zvex: VEX failed\n");
    exit(2);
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
    vta.traceflags = trace ? (1 << 7) : 0;   /* front end */
    vta.sigill_diag = True;
    vta.disp_cp_chain_me_to_slowEP = cp[0];
    vta.disp_cp_chain_me_to_fastEP = cp[1];
    vta.disp_cp_xindir = cp[2];
    vta.disp_cp_xassisted = cp[3];
    VexTranslateResult res = LibVEX_Translate(&vta);
    if (res.status != VexTransOK) {
        fprintf(stderr, "zvex: no translation for 0x%lx (status %d)\n", (unsigned long)ga, (int)res.status);
        exit(2);
    }
    if (tc_next + used > tc + TC_SIZE) {
        fprintf(stderr, "zvex: translation cache full\n");
        exit(2);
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

static void *lookup(Addr ga) {
    unsigned i = (unsigned)(ga >> 1) & (TT_SIZE - 1);
    while (tt[i].g && tt[i].g != ga) i = (i + 1) & (TT_SIZE - 1);
    if (!tt[i].g) {
        tt[i].h = translate(ga, &tt[i].lo, &tt[i].hi);
        tt[i].g = ga;
    }
    return tt[i].h;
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
static void native_service(void) {
    ULong regs[16 + 12];
    memcpy(regs, &R.g.guest_r0, 16 * sizeof(ULong));
    ZVNATIVE(R.g.guest_IA, regs);
    R.g.guest_r0 = regs[0];
    R.g.guest_r1 = regs[1];
    R.g.guest_r15 = regs[15];
    R.g.guest_IA = R.g.guest_r14;
    nservices++;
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

static long run_guest(long (*fn)(long), long arg, unsigned long *blocks) {
    return run_desc((const ULong *)(void *)fn, (ULong)arg, 0, blocks);
}

static long run_desc(const ULong *desc, ULong r1, ULong r2, unsigned long *blocks) {
    static UChar *stack;
    if (!stack) stack = malloc(1 << 20);
    /* desc: the function's descriptor (environment, entry) */
    memset(&R.g, 0, sizeof(R.g));
    LibVEX_GuestS390X_initialise(&R.g);
    R.g.guest_r1 = r1;
    R.g.guest_r2 = r2;
    R.g.guest_r4 = (ULong)(stack + (1 << 20) - 8192);   /* (biased by 2048) */
    R.g.guest_r5 = desc[0];
    R.g.guest_r6 = desc[1];
    R.g.guest_r7 = (ULong)stop_here;
    R.g.guest_r12 = host_r12();
    R.g.guest_IA = desc[1];
    R.g.host_EvC_FAILADDR = (ULong)cp[4];
    R.g.host_EvC_COUNTER = 100000;
    ULong two[2];
    *blocks = 0;
    for (;;) {
        Addr ia = R.g.guest_IA;
        if (ia == (Addr)stop_here + 2) break;
        if (is_stub(ia)) {
            native_service();
            continue;
        }
        ZVRUN(two, &R.g, lookup(ia));
        (*blocks)++;
        switch (two[0]) {
            case TRC_SLOW: case TRC_FAST: case TRC_MISS: case VEX_TRC_JMP_BORING:
                break;
            case TRC_EVC:
                R.g.host_EvC_COUNTER = 100000;
                break;
            case VEX_TRC_JMP_INVALICACHE:   /* after an EXECUTE */
                discard(R.g.guest_CMSTART, R.g.guest_CMLEN);
                break;
            case VEX_TRC_JMP_NODECODE:
                fprintf(stderr, "zvex: VEX cannot decode the instruction at 0x%lx: %02x%02x%02x%02x%02x%02x\n",
                        (unsigned long)R.g.guest_IA, ((UChar *)R.g.guest_IA)[0], ((UChar *)R.g.guest_IA)[1],
                        ((UChar *)R.g.guest_IA)[2], ((UChar *)R.g.guest_IA)[3], ((UChar *)R.g.guest_IA)[4],
                        ((UChar *)R.g.guest_IA)[5]);
                exit(3);
            default:
                fprintf(stderr, "zvex: translation exit %lu at 0x%lx\n", (unsigned long)two[0],
                        (unsigned long)R.g.guest_IA);
                exit(3);
        }
    }
    return (long)R.g.guest_r3;
}

/* guest.c */
long g_fib(long), g_sumsq(long), g_via_ptr(long), g_harmonic(long), g_sort(long), g_divs(long),
     g_strings(long), g_printf(long), g_write(long), g_hello(long);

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

int main(int argc, char **argv) {
    const char *only = NULL;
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
    tc_next = tc;
    ZVADDRS(cp);
    find_stubs();
    s390_host_zos_helper_thunk = (ULong)cp[5];

    VexControl vcon;
    LibVEX_default_VexControl(&vcon);
    LibVEX_Init(vex_failed, vex_log, 0, &vcon);
    LibVEX_default_VexArchInfo(&archinfo);
    archinfo.endness = VexEndnessBE;
    archinfo.hwcaps = VEX_S390X_MODEL_Z14 | VEX_HWCAPS_S390X_VX | VEX_HWCAPS_S390X_MSA5 |
                      VEX_HWCAPS_S390X_MI2 | VEX_HWCAPS_S390X_LSC2 | VEX_HWCAPS_S390X_VXE;
    LibVEX_default_VexAbiInfo(&abiinfo);

    if (argc >= 3 && !strcmp(argv[1], "--dll")) {
        void *h = dlopen(argv[2], RTLD_NOW);
        if (!h) { fprintf(stderr, "zvex: %s: %s\n", argv[2], dlerror()); return 2; }
        void *m = dlsym(h, "zvex_main");
        if (!m) { fprintf(stderr, "zvex: %s exports no zvex_main\n", argv[2]); return 2; }
        unsigned long blocks;
        long st = run_desc((const ULong *)m, (ULong)(argc - 2), (ULong)(argv + 2), &blocks);
        fflush(stdout);
        fprintf(stderr, "zvex: %s exited %ld (%u translations, %lu blocks run, %lu services)\n",
                argv[2], st, ntrans, blocks, nservices);
        return (int)st;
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
