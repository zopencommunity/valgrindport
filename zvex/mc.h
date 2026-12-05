/*
 * mc.h - memcheck's runtime for zvex (mc.c)
 */
#ifndef ZVEX_MC_H
#define ZVEX_MC_H

#include "libvex_basictypes.h"
#include "libvex_guest_s390x.h"

/* g: the guest state, followed by its two shadows; stop: where the
 * guest returns to when its run is over; the guest's stack */
void mc_init(VexGuestS390XState *g, Addr stop, Addr stack, SizeT stack_size);

/* LibVEX_Translate's instrument1 and finaltidy (memcheck's own) */
void *mc_instrument_fn(void);
void *mc_finaltidy_fn(void);

/* The guest is at a function memcheck replaces (malloc, free...): do
 * it and return to the guest's caller. 0: not one of them */
int mc_intercept(void);

/* A z/OS callable service, before and after it runs natively; regs:
 * the guest's R0-R15 as the service sees them (before it, both times:
 * the parameter list is R1's) */
void mc_service_pre(Addr stub, const ULong *regs);
void mc_service_post(Addr stub, const ULong *regs);
void mc_set_service(const char *name, Addr stub);

/* A system instruction (PC, SVC) run natively, before and after */
void mc_native_pre(const ULong *regs);
void mc_native_post(void);

/* The guest state's shadow: registers a native call has set */
void mc_reg_defined(UInt offset, UInt size);

/* Where the guest is, as a stack trace */
void mc_backtrace(void);

/* The client's static data, for the leak search: env is a function
 * descriptor's environment */
void mc_add_roots(Addr env);

/* The heap summary, the leak search and the error summary; returns the
 * number of errors */
unsigned long mc_fini(void);

#endif
