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
