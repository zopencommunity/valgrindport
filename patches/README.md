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
  `zvex/build.sh` after zopen-build. With the `include-` patches applied,
  it also builds memcheck (step 3 below).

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

## Step 3: memcheck (`zvex -m`)

- `include-pub_tool_basics.h.patch`, `include-pub_tool_machine.h.patch`:
  `VGO_zos` and `VGP_s390x_zos` in the headers a tool compiles against.
  z/OS's system-call results are Linux-like (a value or an error), and
  its instruction sizes are s390x's.

`zvex -m` runs memcheck. Its instrumentation, `memcheck/mc_translate.c`,
is compiled unmodified. Its runtime is `zvex/mc.c`, which replaces
`mc_main.c` and the core pieces the instrumentation calls:
- Shadow memory: a V byte and an A bit for each byte, in 64 KB pieces.
  Memory memcheck has not seen is addressable and defined.
- malloc, calloc, realloc and free are replaced:
  - a redzone after each block;
  - new blocks are uninitialised;
  - freed blocks stay in quarantine.
  
  There is no redzone before a block, because LE can free a block it got
  from the replaced malloc through an entry point that isn't replaced.
- Errors, in valgrind's format, with XPLINK stack traces:
  - a function with a frame keeps R7 at SP+2072, and its caller's SP is
    SP plus the DSA size in its entry point marker;
  - names come from each function's PPA1;
  - only frames inside the guest's stack are walked, and a fault ends
    the trace.
- The read and write services are wrapped:
  - read marks what it read as defined;
  - write checks its buffer.
  
  zvex finds their stubs at start-up by running LE's `read()` and
  `write()` translated on `/dev/null`. The parameter list is R1 from
  before the call.
- Not done yet: origin tracking (`--track-origins`), a leak search
  (blocks not freed are listed with where they were allocated), the
  stack (locals are never uninitialised), and suppressions.

To support this, zvex itself gained:
- The guest state is followed by its two shadows and VEX's spill slots,
  as in coregrind's ThreadArchState. VEX spills at 3 Ã the guest state's
  size, so without them it was writing past zvex's structure.
- The helper thunk finds its context through R13, the guest state.
  VEX moves R15 down while a helper returns a V128, which memcheck's
  128-bit loads do.
- PC and SVC run natively. LE grows its 31-bit heap with a Program Call,
  which VEX doesn't decode. zvex writes a slot of code that loads the
  guest's 16 registers with LGRL, runs the guest's own instruction, and
  stores the registers back with STGRL.

`bugs.c` has one bug of each kind. Under `zvex -m --dll ./bugs.so`,
memcheck reports:
- the invalid write past a block;
- the conditional jump on an uninitialised value;
- the invalid read after free;
- write() of uninitialised bytes;
- the invalid free (a double free);
- the 100 bytes not freed.

Each comes with its stack, and with where the block was allocated and
freed. `client.so` and the ten function tests give no errors under
memcheck.

Next:
- a leak search;
- stack definedness (XPLINK's R4 moving down);
- origin tracking;
- wrappers for more services;
- coregrind's z/OS layer, so memcheck runs as valgrind does and not
  inside zvex.
