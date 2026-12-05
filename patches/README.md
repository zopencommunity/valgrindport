# Patches

Against valgrind 3.27.1 (`VALGRIND_3_27_1`). Valgrind has no z/OS
support upstream; these start a native port (`VGO_zos`, platform
`s390x-zos`) from its s390x support.

- `configure.ac.patch`: z/OS as an operating system. `config.guess`
  calls z/OS `i370-ibm-openedition`: that CPU is s390x, and the OS is
  `zos`. Adds platform `S390X_ZOS`, the `VGCONF_OS_IS_ZOS` and
  `VGCONF_PLATFORMS_INCLUDE_S390X_ZOS` conditionals, and LE as the C
  library (`ZOS_LE_LIBC`).
- `VEX-guest_s390_helpers.c.patch`: VEX's s390x helpers that run
  instructions natively, in inline assembly that z/OS clang's
  HLASM-style integrated assembler takes. Every line starts with a blank
  (column 1 is a label). Operands have no blank after a comma. Constants
  are decimal (`0x` is not accepted). Registers are numbers (`10`, not
  `%r10`). Local labels are in column 1 with no colon, made unique with
  `%=`. Raw encodings are not accepted at all (`.insn`, `.short`,
  `.long`, `DC`), so each one is now its mnemonic: STCKF, ECAG, LTDTR,
  LTXTR, PFPO, TDCET and the other DFP tests, CLFEBR and the other
  conversions, and MSRKC/MSGRKC. GNU `.insn rrf` lists R1,R2,R3,M4, so
  the RRF-e conversions take their operands in mnemonic order, R1,M3,R2,M4.
  MSRKC needs z14 (`ZOPEN_EXTRA_CFLAGS=-march=z14`).

## State

- configure: passes for `s390x-zos`.
- VEX (`libvex-s390x-zos.a`, valgrind's z/Architecture decoder and code
  generator): builds natively. The generated `pub/libvex_guest_offsets.h`
  has the right s390x offsets.
- coregrind: not yet. It needs the z/OS layer (system-call wrappers for
  the BPX callable services, the address-space manager, program loading,
  signals and its own small C library), which does not exist. The build
  stops there with "Unknown OS".

The old patches (for a 2025 master) are kept in `old-patches/`.

## Step 2 spike: `zvex/`

- `VEX-host_s390_defs.c.patch`: on z/OS, VEX calls C helpers through a
  thunk (`s390_host_zos_helper_thunk`). It loads the XPLINK descriptor
  into R0, and the thunk converts the Linux convention to XPLINK.
- `VEX-guest_s390_toIR.c.patch`: instructions z/OS code uses that
  Linux code does not, so VEX lacked them:
  - BALR, decoded as BASR on z/OS. In 64-bit mode the two are the same,
    and z/OS enters its services with BALR.
  - TRT (TRANSLATE AND TEST) and its EXECUTE form, as an IR loop like TR.
  - CVBG, through a helper that runs it natively, as CVB does.
  - PKA (PACK ASCII), through a dirty helper (in
    `VEX-guest_s390_helpers.c.patch`, declared in
    `VEX-guest_s390_defs.h.patch`).

  LE's file I/O and number parsing need TRT, CVBG and PKA.
- `zvex/` is a standalone driver (`zvex.c`), a dispatcher and thunk in
  HLASM (`zvexdisp.s`) and test functions (`guest.c`). Build it with
  `zvex/build.sh` after zopen-build.

The test functions cover recursion, descriptor calls, floating point,
memory, LE's string functions, `snprintf`, `write()` and `printf` to
stdout. Each is run natively and translated, and all match. EXECUTE is
handled by discarding translations (`INVALICACHE`). BPX callable-service
stubs (found through PSA+16 â CVT+544 â CSRT+24) run natively with the
guest's registers: those are this port's system calls.

`zvex --dll client.so ARGS` runs a whole program in zvex's own LE
environment, so LE's start-up is not translated. The program is a DLL
that exports `zvex_main(argc, argv)`, because z/OS does not export a
DLL's main. `client.c` exercises arguments, the heap, `qsort` calling
back into the client, a file written and read back, `getenv` and its
exit status. All of it runs translated: about 1,400 translations and 13
native services.

Next:
- per-service wrappers for memcheck;
- coregrind's z/OS layer.
