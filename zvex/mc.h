/*
 * mc.h - memcheck's runtime for zvex (mc.c)
 */
#ifndef ZVEX_MC_H
#define ZVEX_MC_H

#include "libvex_basictypes.h"
#include "libvex_guest_s390x.h"

/* A guest thread, as memcheck sees it: its guest state (followed by
 * its two shadows) and its stack */
#define MC_MAX_MARKED 64
struct mc_thread {
    VexGuestS390XState *g;
    Addr stack_lo, stack_hi;
    /* (memcheck's) */
    ULong last_sp;
    struct { Addr a; SizeT n; } marked[MC_MAX_MARKED];   /* around a native call */
    int n_marked;
};

/* t: the first thread; stop: where the guest returns to when its run is
 * over */
void mc_init(struct mc_thread *t, Addr stop);

/* The thread that runs from now on (zvex's big lock changed hands) */
void mc_switch(struct mc_thread *t);

/* zvex's big lock, released around a native call that may wait (and
 * taken again with what zv_release returned) */
void *zv_release(void);
void zv_acquire(void *t);

/* LibVEX_Translate's instrument1 and finaltidy (memcheck's own) */
void *mc_instrument_fn(void);
void *mc_finaltidy_fn(void);

/* The guest is at a function memcheck replaces (malloc, free...): do
 * it and return to the guest's caller. 0: not one of them */
int mc_intercept(void);
int mc_is_intercept(Addr ia);   /* (zvex never chains to one) */

/* A z/OS callable service, before and after it runs natively; regs:
 * the guest's R0-R15 as the service sees them (before it, both times:
 * the parameter list is R1's) */
void mc_service_pre(Addr stub, const ULong *regs);
void mc_service_post(Addr stub, const ULong *regs);
void mc_set_service(const char *name, Addr stub);

/* Memory a native call zvex makes for the guest has written */
void mc_defined(Addr a, SizeT n);

/* A system instruction (PC, SVC) run natively, before and after */
void mc_native_pre(const ULong *regs);
void mc_native_post(void);

/* The guest state's shadow: registers a native call has set */
void mc_reg_defined(UInt offset, UInt size);

/* Where the guest is, as a stack trace; zv_backtrace: without memcheck */
void mc_backtrace(void);
void zv_backtrace(struct mc_thread *t, Addr stop);

/* The client's static data, for the leak search: env is a function
 * descriptor's environment */
void mc_add_roots(Addr env);
void mc_add_root_area(Addr a, SizeT n);

/* The LE heap element holding p: its start, its length in *len; or 0 */
Addr le_element(Addr p, SizeT *len);

/* The XPLINK function named name in [lo, hi): its entry, or 0 */
Addr xpl_find_function(Addr lo, Addr hi, const char *name);

/* A memcheck option, valgrind's: --suppressions=FILE,
 * --gen-suppressions=yes, --track-origins=yes, --leak-check=no|summary|
 * full, --error-exitcode=N, --log-file=FILE, -q. 1 if taken */
int mc_option(const char *arg);
int mc_error_exitcode(void);
int mc_quiet(void);

/* The start of memcheck's output: the command run */
void mc_banner(const char *command);

/* The heap summary, the leak search and the error summary; returns the
 * number of errors */
unsigned long mc_fini(void);

#endif
