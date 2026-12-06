*---------------------------------------------------------------------
* zvexdisp.s - run VEX's translations on z/OS (spike)
*
* The z/OS counterpart of coregrind/m_dispatch/dispatch-s390x-linux.S
* plus the thunk VEX's code calls C helpers through. VEX's s390x
* code follows the Linux convention (arguments in R2-R6, result in
* R2, R6-R13 and R15 kept, return through R14, guest state in R13);
* z/OS C is
* XPLINK (arguments in R1-R3 and at 2200(R4) up, result in R3, R4 the
* biased stack pointer, R8-R15 kept, R12 the LE anchor, a function
* pointer is a descriptor: environment, entry). VEX never uses R15
* (its stack pointer), so R15 holds the context while translations run.
*
* The context (zvex.c, struct zv_run) is the 384 bytes before the guest
* state: offsets below are checked there.
*---------------------------------------------------------------------
ZVEXDISP CSECT
ZVEXDISP AMODE 64
ZVEXDISP RMODE ANY
R0       EQU   0
R1       EQU   1
R2       EQU   2
R3       EQU   3
R4       EQU   4
R5       EQU   5
R6       EQU   6
R7       EQU   7
R8       EQU   8
R9       EQU   9
R10      EQU   10
R11      EQU   11
R12      EQU   12
R13      EQU   13
R14      EQU   14
R15      EQU   15
CTX_LER4 EQU   0                   LE stack pointer (for C helpers)
CTX_LR12 EQU   8                   LE anchor (CAA)
CTX_TWO  EQU   16                  -> two words to return
CTX_GPR  EQU   24                  caller's R4-R15
CTX_FPR  EQU   120                 caller's F8-F15
CTX_FPC  EQU   184                 caller's FPC
CTX_TR6  EQU   192                 thunk: R6, R7, R12, R14
CTX_TR7  EQU   200
CTX_TR12 EQU   208
CTX_TR14 EQU   216
CTX_FAST EQU   224                 -> the fast table (zvex.c)
CTX_VR   EQU   256                 caller's V16-V23 (XPLINK)
CTXLEN   EQU   384                 the guest state follows
GST_IA   EQU   720                 VexGuestS390XState.guest_IA
GST_FPC  EQU   712                 VexGuestS390XState.guest_fpc
TRC_SLOW EQU   1001                chain me to the slow entry point
TRC_FAST EQU   1002                chain me to the fast entry point
TRC_MISS EQU   1003                indirect jump: look the target up
TRC_EVC  EQU   1004                event counter reached zero
*
*---------------------------------------------------------------------
* ZVRUN(two_words, guest_state, host_code) (XPLINK)
*
* Runs translations from host_code until one leaves through a
* continuation point below; two_words[0] is then the TRC, two_words[1]
* the place to patch (chain-me exits) or 0.
*---------------------------------------------------------------------
         ENTRY ZVRUN
ZVRUN    XATTR LINKAGE(XPLINK),SCOPE(X)
ZVRUN    DS    0H
         STMG  R4,R15,CTX_GPR-CTXLEN(R2)
         LAY   R15,-CTXLEN(,R2)
         STD   8,CTX_FPR+0(,R15)
         STD   9,CTX_FPR+8(,R15)
         STD   10,CTX_FPR+16(,R15)
         STD   11,CTX_FPR+24(,R15)
         STD   12,CTX_FPR+32(,R15)
         STD   13,CTX_FPR+40(,R15)
         STD   14,CTX_FPR+48(,R15)
         STD   15,CTX_FPR+56(,R15)
         VSTM  16,23,CTX_VR(R15)   XPLINK callee-saved V16-V23
         STFPC CTX_FPC(R15)
         STG   R1,CTX_TWO(,R15)
         STG   R4,CTX_LER4(,R15)
         STG   R12,CTX_LR12(,R15)
         LGR   R13,R2              The guest state
         LFPC  GST_FPC(R13)        The guest's FPC
         BR    R3
*
* R0 = TRC, R1 = second word, R15 -> context
ZVPOST   DS    0H
         LG    R2,CTX_TWO(,R15)
         STG   R0,0(,R2)
         STG   R1,8(,R2)
         LFPC  CTX_FPC(R15)
         LD    8,CTX_FPR+0(,R15)
         LD    9,CTX_FPR+8(,R15)
         LD    10,CTX_FPR+16(,R15)
         LD    11,CTX_FPR+24(,R15)
         LD    12,CTX_FPR+32(,R15)
         LD    13,CTX_FPR+40(,R15)
         LD    14,CTX_FPR+48(,R15)
         LD    15,CTX_FPR+56(,R15)
         VLM   16,23,CTX_VR(R15)
         LMG   R4,R15,CTX_GPR(R15)
         B     2(,R7)              XPLINK return
*
* Continuation points (VEX's disp_cp_*)
ZVCHSLW  DS    0H                  R1 = the place to patch
         LGHI  R0,TRC_SLOW
         J     ZVPOST
ZVCHFST  DS    0H
         LGHI  R0,TRC_FAST
         J     ZVPOST
ZVXIND   DS    0H                  guest_IA holds the target
*        The fast table: 65536 entries of guest address, host code,
*        at (guest_IA >> 1) & 65535 (zvex.c fills it). R0-R12 are
*        free here.
         LG    R6,GST_IA(,R13)
         LG    R7,CTX_FAST-CTXLEN(,R13)
         SRLG  R8,R6,1
         LLGHR R8,R8
         SLLG  R8,R8,4
         ALGR  R8,R7
         CLG   R6,0(,R8)
         JNE   ZVXMISS
         LG    R1,8(,R8)
         BR    R1
ZVXMISS  DS    0H
         LGHI  R0,TRC_MISS
         LGHI  R1,0
         J     ZVPOST
ZVXASS   DS    0H                  R13 holds the TRC
         LGR   R0,R13
         LGHI  R1,0
         J     ZVPOST
ZVEVCF   DS    0H
         LGHI  R0,TRC_EVC
         LGHI  R1,0
         J     ZVPOST
*
*---------------------------------------------------------------------
* ZVTHUNK - a C helper call from VEX's code: R0 -> the helper's
* descriptor, arguments in R2, R3, R5, R6, R7 (R4 is reserved as the
* LE XPLINK stack pointer), return to R14 with the result in R2.
* The context is found from R13 (the guest state, which XPLINK keeps),
* not R15: VEX moves R15 down for a helper that returns a V128 there.
*---------------------------------------------------------------------
ZVTHUNK  DS    0H
         STG   R6,CTX_TR6-CTXLEN(,R13)  XPLINK may change R6, R7, R12
         STG   R7,CTX_TR7-CTXLEN(,R13)
         STG   R12,CTX_TR12-CTXLEN(,R13)
         STG   R14,CTX_TR14-CTXLEN(,R13)
         LG    R4,CTX_LER4-CTXLEN(,R13)  The LE stack (already in R4)
         STG   R6,2200(,R4)        Arguments 4 and 5 (from R6, R7)
         STG   R7,2208(,R4)
         LGR   R1,R2               Arguments 1-3 (from R2, R3, R5)
         LGR   R2,R3
         LGR   R3,R5
         LG    R12,CTX_LR12-CTXLEN(,R13)
         LGR   R5,R0
         LG    R6,8(,R5)           Entry point
         LG    R5,0(,R5)           Environment
         BASR  R7,R6
         BCR   0,0                 XPLINK returns to R7+2
         LGR   R2,R3               The result
         LG    R6,CTX_TR6-CTXLEN(,R13)
         LG    R7,CTX_TR7-CTXLEN(,R13)
         LG    R12,CTX_TR12-CTXLEN(,R13)
         LG    R14,CTX_TR14-CTXLEN(,R13)
         BR    R14
*
*---------------------------------------------------------------------
* ZVNATIVE(entry, regs) (XPLINK): call a z/OS callable service (a BPX
* stub) natively, with OS linkage: R1 = regs[1] (the parameter list),
* R13 = regs[13] (the save area), R14 = here. The stub keeps R2-R13
* (OS linkage), so R2 holds our own registers' save area across it;
* regs[0], regs[1] and regs[15] get what the stub left there.
* regs: 16 words (R0-R15), then 12 for ours (R4-R15).
*---------------------------------------------------------------------
         ENTRY ZVNATIVE
ZVNATIVE XATTR LINKAGE(XPLINK),SCOPE(X)
ZVNATIVE DS    0H
         STMG  R4,R15,128(R2)      Ours
         LGR   R15,R1              The stub
         LG    R0,0(,R2)
         LG    R1,8(,R2)
         LG    R13,104(,R2)
         BALR  R14,R15
         STG   R0,0(,R2)
         STG   R1,8(,R2)
         STG   R15,120(,R2)
         LMG   R4,R15,128(R2)
         B     2(,R7)
*
*---------------------------------------------------------------------
* ZVADDRS(out) (XPLINK): the code addresses of the continuation points
* and the thunk (C would take a descriptor's address)
*---------------------------------------------------------------------
         ENTRY ZVADDRS
ZVADDRS  XATTR LINKAGE(XPLINK),SCOPE(X)
ZVADDRS  DS    0H
         LARL  R0,ZVCHSLW
         STG   R0,0(,R1)
         LARL  R0,ZVCHFST
         STG   R0,8(,R1)
         LARL  R0,ZVXIND
         STG   R0,16(,R1)
         LARL  R0,ZVXASS
         STG   R0,24(,R1)
         LARL  R0,ZVEVCF
         STG   R0,32(,R1)
         LARL  R0,ZVTHUNK
         STG   R0,40(,R1)
         B     2(,R7)
         END
