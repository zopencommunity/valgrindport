/* SPDX-License-Identifier: BSD-2-Clause */
/*--------------------------------------------------------------------*/
/*--- Rewind in-process Flight-Recorder Client API        rewind.h ---*/
/*---                                                              ---*/
/*--- Notice that this client request header is permissively       ---*/
/*--- licensed (BSD-2-Clause, matching upstream valgrind.h) so     ---*/
/*--- proprietary and open-source C/C++ applications on z/OS may   ---*/
/*--- #include it without GPL obligations.                         ---*/
/*---                                                              ---*/
/*--- Include this header in any C/C++ program on z/OS (s390x) to  ---*/
/*--- programmatically control Valgrind --tool=rewind recording,   ---*/
/*--- drop named timeline bookmarks, or dump live .rw snapshots    ---*/
/*--- without stopping the process.                                ---*/
/*---                                                              ---*/
/*--- When run outside Valgrind, all macros execute as harmless    ---*/
/*--- NOPs returning 0 with near-zero overhead.                    ---*/
/*--------------------------------------------------------------------*/

#ifndef VALGRIND_REWIND_H
#define VALGRIND_REWIND_H

#define VG_USERREQ_REWIND_BASE  (((unsigned int)'R' << 24) | ((unsigned int)'W' << 16))

typedef enum {
   VG_USERREQ__REWIND_START = VG_USERREQ_REWIND_BASE + 1,
   VG_USERREQ__REWIND_STOP  = VG_USERREQ_REWIND_BASE + 2,
   VG_USERREQ__REWIND_SAVE  = VG_USERREQ_REWIND_BASE + 3,
   VG_USERREQ__REWIND_MARK  = VG_USERREQ_REWIND_BASE + 4
} Vg_RewindClientRequest;

#if defined(__s390x__) || defined(__zarch__) || defined(__MVS__)
static __inline__ unsigned long
vg_rewind_client_req ( unsigned long req, unsigned long a1, unsigned long a2 )
{
   volatile unsigned long _args[6];
   unsigned long _res;
   _args[0] = req;
   _args[1] = a1;
   _args[2] = a2;
   _args[3] = 0;
   _args[4] = 0;
   _args[5] = 0;
   __asm__ __volatile__(
      " LGR 2,%1\n"
      " LGR 3,%2\n"
      " LR 15,15\n"
      " LR 1,1\n"
      " LR 2,2\n"
      " LR 3,3\n"
      " LR 2,2\n"
      " LGR %0,3\n"
      : "=r" (_res)
      : "r" (&_args[0]), "0" (0UL)
      : "2", "3", "memory"
   );
   return _res;
}
#else
static __inline__ unsigned long
vg_rewind_client_req ( unsigned long req, unsigned long a1, unsigned long a2 )
{
   (void)req; (void)a1; (void)a2;
   return 0UL;
}
#endif

/* Resume/enable Rewind execution & store recording. Returns 1 under Rewind, 0 natively. */
#define VALGRIND_REWIND_START() \
   vg_rewind_client_req((unsigned long)VG_USERREQ__REWIND_START, 0UL, 0UL)

/* Pause Rewind recording (low-overhead passthrough). Returns 1 under Rewind, 0 natively. */
#define VALGRIND_REWIND_STOP() \
   vg_rewind_client_req((unsigned long)VG_USERREQ__REWIND_STOP, 0UL, 0UL)

/* Dump a self-contained .rw flight-recorder trace to PATH without stopping the process.
   PATH may contain "%p" which expands to the current PID. Returns 1 on success, 0 natively. */
#define VALGRIND_REWIND_SAVE(path_cstr) \
   vg_rewind_client_req((unsigned long)VG_USERREQ__REWIND_SAVE, \
                        (unsigned long)(const char*)(path_cstr), 0UL)

/* Drop a named bookmark at the current timeline position (inspect via 'marks' / 'jump'). */
#define VALGRIND_REWIND_MARK(name_cstr) \
   vg_rewind_client_req((unsigned long)VG_USERREQ__REWIND_MARK, \
                        (unsigned long)(const char*)(name_cstr), 0UL)

#endif /* VALGRIND_REWIND_H */
