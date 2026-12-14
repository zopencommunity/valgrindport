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
- The stack. XPLINK's stack pointer is R4, biased by 2048. An IR pass
  after memcheck's instrumentation calls a helper before each write of
  R4. When R4 moves down within the guest's stack, the new frame becomes
  undefined, except its first 128 bytes: the prologue's STMG saves
  registers there before R4 moves. This is what coregrind's SP tracking
  does with R15 on Linux. LE's own code uses R4 for other things, so
  moves outside the stack are ignored.
- What native code writes. A callable service, a PC or an SVC can write
  memory memcheck doesn't see. Without a wrapper for each service, such
  a write would leave a new frame or block undefined. So before native
  code runs, memcheck fills the undefined bytes it could write with the
  marker 0xA5:
  - the live stack;
  - the blocks its registers point into;
  - the blocks its parameter list points into, directly or through one
    doubleword.
  
  Afterwards, any of those bytes that no longer holds 0xA5 was written
  and becomes defined. An undefined byte has no value a correct program
  can use, so changing it is safe. A byte written with 0xA5 itself stays
  undefined.
- The leak search, as memcheck's:
  - from the roots, every defined, aligned doubleword that points into a
    live block reaches it, at its start or inside it, and the blocks
    reached are searched in turn;
  - blocks not reached are definitely lost, and what only they reach is
    indirectly lost.
  
  The roots are the client's writable static area. LE allocates it, the
  descriptor's environment points into it, and LE's 16-byte heap header
  before it (segment, length) gives its extent. Definitely and possibly
  lost blocks are listed, one record per allocation stack, then a LEAK
  SUMMARY.
- Not done yet:
  - origin tracking (`--track-origins`);
  - suppressions;
  - roots in LE's own data (a pointer kept only by LE, as `setvbuf` or
    `putenv` keep one, counts as lost).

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

A client's `exit()` or `_exit()` ends the run with its status, so the
summaries still print. Without that, LE would end zvex too.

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

## Real programs

`build.sh` also builds two clients from zopen's libraries, when they are
installed:
- `sqltest.so`: SQLite 3.48 (`libsqlite3.a`). It creates an in-memory
  database, inserts 500 rows through a prepared statement, creates an
  index, and runs queries with sorting and aggregates.
- `ztest.so`: zlib 1.3.2 (`libz.a`). It deflates and inflates a megabyte,
  compares the result and checksums it, then ends with `exit()`.

A program becomes a client with `-Dmain=zvex_main -fvisibility=default`,
linked `-shared` with `clang++`, because zoslib has C++ in it.

Both run fully translated, with the same results as native:
- SQLite: about 12,000 translations and 1.4 million blocks.
- zlib: 37 million blocks, under 4 seconds with memcheck.

Under memcheck both report 0 errors and every block freed (SQLite: 338
allocations).

VEX exits zvex now handles:
- YIELD (a spin-loop hint) and EMWARN: zvex goes on.
- Fatal stops end with `_exit()`, because LE's `exit()` can hang on a
  latch the guest holds.

## Programs as they are built

`zvex [-m] PROGRAM ARGS` runs an ordinary z/OS executable, unmodified:
1. LE's `dlopen` loads it. `dlopen` takes an executable too, and sets up
   its writable static area.
2. zvex finds `main` by its PPA1 name in the module. LE's handle (with
   the eyecatcher `DLLHADLL`) gives the module's load point and length,
   and the static area.
3. zvex finds main's environment in the program's `CELQMAIN` section:
   `XL4'04nnnnnn'`, `A(main)`, `A(CELQINPL)`, then `R(main)`, the
   environment's offset in the static area.
4. `main(argc, argv)` runs translated, in zvex's LE environment. The
   program's own LE start-up isn't run, so its `#pragma runopts` aren't
   used.

zopen's jq 1.8, gzip 1.14, xz 5.8 and sqlite3 3.48 produce correct
output this way. gzip's and xz's output decompress to the input.

What real programs needed:
- Instructions VEX can't decode run natively. This covers hexadecimal
  floating point, `IPK`, `PC`, `SVC` and VEX's "extensions" (`STFLE`,
  the CPACF crypto family, `DFLTCC`, `PRNO`, `NNPA`). zvex's code slot
  loads and stores the guest's 16 GPRs, 32 vector registers (with the
  FPRs) and FPC around the guest's own instruction. It sets the guest's
  condition code first (`SPM`) and reads it back after (`IPM`), so an
  instruction that sets no condition code leaves the guest's as it was.
- `STFLE`'s facility list is cut to what VEX translates, using
  valgrind's own list. VEX is told the machine's facilities by `STFLE`,
  as coregrind's `m_machine.c` does. gzip uses the deflate-conversion
  facility.
- `VEX-guest_s390_toIR.c.patch`, `VEX-guest_s390_helpers.c.patch`: the
  packed-decimal instructions VEX lacks (`PACK`, `UNPK`, `MVO`, `ZAP`,
  `AP`, `SP`, `MP`, `DP`, `CP`, `SRP`, `ED`). Each runs natively in a
  helper, `EX`ecuted from a template on the guest's operands. LE's
  `dlopen` uses `UNPK`.
- Instructions that would leave translation if run natively are
  emulated:
  - the linkage stack: `BAKR`, `PR`, `EREG`, `EREGG`;
  - `SAM24`, `SAM31`, `SAM64`, `BSM`, `BASSM`: zvex stays in 64-bit
    mode, which 31-bit code below the bar tolerates;
  - `SAC` 0 and 512, both run as primary mode.
- VEX's YIELD, EMWARN and EMFAIL exits; EMFAIL is reported with VEX's
  note.

## Memcheck, more

- `--track-origins=yes`: memcheck's level 3. Each 4-byte word has an
  origin tag. Heap blocks are tagged with their allocation stack, and
  frames with their function. An error then ends "Uninitialised value
  was created by a heap/stack allocation" and where.
- `--suppressions=FILE` in valgrind's format: `fun:` patterns with `*`,
  `?` and `...`; `obj:` matches any frame. `--gen-suppressions=yes`
  prints a block after each error.
- `le.supp`, beside zvex, is loaded by default. It suppresses LE doing
  correct things memcheck can't tell from bugs:
  - `EDCSE2A` converts eight bytes at a time past a string's end;
  - `realpath` tests the converted buffer past its result;
  - `pthread_mutex_init` and `pthread_cond_init` look at the object
    before initialising it;
  - `fpclassify` (`i754type`) keeps its table for the program's life.
- Pointers only LE keeps are roots of the leak search:
  `pthread_setspecific` values, `putenv` strings, `setvbuf` buffers.
- Stack frames are made only in XPLINK prologues: R4 written in a
  function's entry block. Other code uses R4 as a pointer into the
  stack, and taking that for frames made live data undefined. The
  marker step then overwrote it, which crashed gzip.
- A `PC`'s R1 is followed as a parameter list, as a callable service's
  is.

Under memcheck:
- gzip: 0 errors, every block freed.
- jq: 3 leaks, which are a real zoslib bug. `__realpath_extended(path,
  NULL)` mallocs a buffer and loses it when `realpath` fails
  (zoslib `src/zos-bpx.cc`). jq's `find_lib` probes three library paths
  that don't exist.
- sqlite3: 1 leak record (72 bytes), not yet looked at.
- xz: hangs. It is multithreaded, and zvex translates only the thread
  it started on: `pthread_create`'s threads run natively.

## Threads

Each guest thread is translated, with a scheduler like coregrind's.
- **Per-thread state.** A `zv_thread` has the thread's guest state, its
  stack, its slot for native instructions, its linkage stack and its
  addressing mode. `cur` is the one running.
- **The big lock.** One guest thread runs at a time, under a ticket lock
  so threads take turns in order. A thread gives it up:
  - around a callable service or a native instruction, where it may
    wait;
  - around memcheck's own calls into LE;
  - every event check (100,000 blocks), when another thread is waiting.
- **`pthread_create`** starts a native thread. That thread takes the
  lock and runs the guest's start routine translated, with its own CAA
  in R12. **`pthread_exit`** ends that run.
- **LE's pthread synchronisation runs natively**, replaced as malloc is:
  mutex lock, unlock and trylock; condition wait, timed wait, signal and
  broadcast; `pthread_join`.
  - Translated, LE's wait never wakes. It waits with `SVC 137`, POST and
    WAIT on its own ECBs.
  - The calls run with the lock released.
  - LE's `_03` versions call the base ones, so `pthr.c`, built without
    `_UNIX03_THREADS`, gives zvex the base entry points.
- **zvex's own storage (`zvalloc.c`).** It takes an arena at start-up
  (`ZVEX_ARENA_MB`, 1024 by default) and writes messages with
  `write()` to its own copy of fd 2.
  - Once a program has threads, LE's heap takes a latch. memcheck,
    called in the middle of translated LE heap code, waited on that
    latch, held by the same thread. Valgrind's core has its own
    allocator for the same reason.
  - xz closes stderr before it exits, so the summaries need their own
    descriptor.
- **memcheck per thread.** Its view of the running thread (guest state,
  stack, marker records) switches with the lock. Every thread's
  registers and live stack are roots of the leak search.
  `pthread_create`'s thread ID and `pthread_join`'s value are marked
  defined directly.
- **The marker step leaves bytes as written.** A byte native code writes
  with the marker value (0xA5) itself stays undefined. Putting the old
  byte back there undid a real write: xz's thread returned 0x5A550.

`threads.c` has four workers, a mutex, a condition variable and one
planted bug. Its output under zvex is identical to native. Under
memcheck it reports exactly the planted bug, on the worker thread, and
no leaks.

zopen's `xz -T4` gives identical output with and without memcheck,
with 0 errors and no leaks.

Default suppressions:
- `le.supp` adds `getpwuid`/`getgr*`, which keep the struct they
  return.
- `zoslib.supp` suppresses zoslib's realpath leak, a real bug.

The LEAK SUMMARY reports suppressed leaks on their own line.

## Signals, atexit, and the `valgrind` command

- **Signals, as valgrind delivers them.**
  - `signal` and `sigaction` are replaced. zvex installs its own native
    handler, which only marks the signal pending.
  - Each thread's run loop runs the guest's handler translated, between
    two blocks, on a signal stack of its own, with the guest's state
    saved around it.
  - LE's signal sending and masking run natively: `raise`, `kill`,
    `pthread_kill`, `sigprocmask`, `pthread_sigmask`. Translated, LE's
    delivery of a signal the thread sends itself waited for the latch
    the translated `raise` still held.
  - `timeout` now stops a program under zvex: xz's SIGTERM handler runs
    translated and its loop sees the flag.
- **`atexit` handlers** registered with a function descriptor run
  translated at the guest's end, in reverse order, before memcheck's
  summaries. zoslib's start-up hands LE's `atexit` something that isn't
  a descriptor, and that stays LE's.
- **`zvex/valgrind`** is valgrind's command line:
  `valgrind [--tool=memcheck|none] [OPTION]... PROGRAM [ARG]...`.
  PROGRAM is looked up in PATH. Memcheck's options:
  - `--leak-check=no|summary|full` (summary by default, as valgrind's);
  - `--track-origins=yes`;
  - `--suppressions=FILE`, `--gen-suppressions=yes`;
  - `--error-exitcode=N`;
  - `--log-file=FILE` (`%p` is the process ID);
  - `-q`;
  - `--show-leak-kinds=`, `-v` and `--num-callers=` are accepted.
  
  The banner shows the command, as valgrind's does.
- `sig.c`: a SIGUSR1 handler run by `raise`, a SIGALRM that ends a busy
  loop, and an `atexit` handler that leaks, which memcheck reports.

Not done:
- Translated code in 31-bit mode still computes addresses in 64 bits.
  Native SVCs and PCs run in the guest's mode.
- Faults in the guest are reported as valgrind does:
  - "Process terminating with default action of signal 11 (SIGSEGV)"
    and the guest's stack (exact at a memory access), with or without
    memcheck;
  - then memcheck's summaries;
  - then zvex ends with the same signal.
  
  They are not delivered to the guest's own handler for the signal.
  z/OS's `si_addr` is the faulting instruction's address, in zvex's
  translations, so the data address isn't reported. `crash.c` tests
  this.
- Tools other than memcheck and none.

## Speed

zvex goes from one translation to the next as valgrind's core does:
- **Direct branches are chained.** VEX's `LibVEX_Chain` patches a
  chain-me exit to jump to the target's translation the first time it
  is taken.
- **Indirect branches use a fast table.** XPLINK returns and calls
  through descriptors look up a 65,536-entry direct-mapped table of
  (guest address, host code), in the dispatcher (`ZVXIND`).
- **Neither ever goes to a special address:** a replaced function, a
  callable service, a pthread or signal call zvex handles, or the end
  of a run (`is_special`).
- Discarding translations, after an EXECUTE, unchains the jumps into
  them and clears their table entries.

Times on zoscan2b:

| Program | zvex | zvex -m | native |
|---|---|---|---|
| zlib, 1 MB | 0.28 s | 1.57 s | |
| xz -T4 | 0.35 s | 2.55 s | 0.16 s |
| gzip | 0.09 s | 0.12 s | 0.04 s |
| jq | 0.19 s | 0.46 s | 0.05 s |

Memcheck on zlib took 3.9 s before chaining. Most of the time in
xz -T4 under memcheck is memcheck's per-byte shadow memory.

Guest stacks:
- 16 MB for the main thread (`ZVEX_STACK_MB`), 4 MB for the others.
- A stack pointer within 64 KB of the bottom is reported as a "Stack
  overflow", with the stack trace, as valgrind reports it. `deep.c`
  tests it.

Next: coregrind's z/OS layer, so the tools run as valgrind's do and
zvex's pieces become coregrind's:
- the scheduler;
- the replacements (as `vg_replace_malloc`);
- syswrap for the callable services;
- `m_aspacemgr` on z/OS storage.

## Coregrind on z/OS (in progress)

The aim is that `valgrind --tool=memcheck` runs as valgrind does: tools
built from their own sources (memcheck's `mc_main.c`, `mc_errors.c`,
`mc_leakcheck.c`, the malloc replacement) on valgrind's own core. What
zvex has found out becomes coregrind's z/OS layer.

The design follows from zvex:
- **Coregrind is an LE program on z/OS.** The client runs in the same
  LE environment, so LE's start-up is never translated.
- **System calls.**
  - The core's own calls (`VG_(do_syscall)`) are LE's C library:
    `vki-scnums-zos.h` names them, and `m_syscall.c` calls LE.
  - The client's are the callable services (BPX stubs) and native PC
    and SVC, as in zvex.
- **Kernel types.** `vki-zos.h` maps the `vki_`/`VKI_` names to LE's
  system headers.
- **Common code treats z/OS as Linux.** Its preprocessor tests of
  `VGO_linux` and `VGP_s390x_linux` also take z/OS. Where z/OS differs,
  it gets its own branch.

Milestone 1, done (`coregrind-zos-common.patch`):
- All 93 of valgrind's common coregrind files compile for `s390x-zos`
  with no errors (z/OS clang, `-fsyntax-only`).
- The three ELF readers (core dumps, debuginfo, program loading) are
  left out on z/OS: z/OS programs are GOFF program objects.
- z/OS branches so far:
  - the debug log writes with LE's `write`;
  - `GET_STARTREGS` reads XPLINK's R4 and R7;
  - `VG_(exit_now)`;
  - the platform lists (malloc alignment, ELF machine, sonames:
    `CELQLIB` is LE's C library);
  - `pub_core_initimg.h`'s z/OS image info (main's entry and
    environment, `argc`, `argv`).

Milestone 2, done: the core and memcheck link and start
(`coregrind/build.sh VALGRIND_TREE` builds `memcheck-s390x-zos`, with
no unresolved symbols).

Milestone 3, done: valgrind's own core runs a z/OS program to its end.
memcheck's instrumentation runs on it, and the core prints its summary.
The exit status is the program's:

```
$ VALGRIND_LAUNCHER=x VALGRIND_LIB=dir-with-default.supp \
    cgbuild/memcheck-s390x-zos -q ./hello a b
hello 3 b
$ echo $?
3
```

How the pieces fit:
- **The core is built as Linux's.** Its common code takes `VGO_zos`
  for `VGO_linux`, and its kernel interface is `vki-linux.h` with
  s390x Linux's call numbers. `m_syscall-zos.c` does each call the core
  makes with LE's C library and translates Linux's values (errno, open
  flags, modes, `stat`, signal numbers and sets, `sigaction`,
  `rlimit`, `poll`, wait status), as zsl does the other way round. The
  core's signal handlers get Linux's signal number and siginfo, and
  LE's context.
- **LE's context**: its `mcontext_t` is opaque (`long[160]`). Faulting
  with known registers put the GPRs at byte 128 and the PSW at 552 (mask)
  and 560 (address). `m_signals.c`'s z/OS `VG_UCONTEXT_*` read them.
- **Memory.** The aspacemgr is Linux's (`aspacemgr-linux.c`) with z/OS
  branches:
  - no `/proc/self/maps`: the segments are what valgrind maps and what
    it sees the client map;
  - the whole 64-bit space belongs to the segments;
  - anonymous maps go where z/OS puts them (`__moservices` takes no
    address, and fails with EINVAL without a dump priority).

  Code the core hasn't seen (the program, LE, the LPA) is free space to
  it, and translation is allowed there.
- **memcheck** takes memory it hasn't been told about as addressable
  and defined (`SM_DIST_UNSEEN`), as zvex did. z/OS and LE set up
  storage the core never sees: the PSA, control blocks, the program's
  static data.
- **The stack pointer** is XPLINK's R4: VEX's `guest_SP` is R4 on z/OS.
  R4 is biased by 2048, and a function stores its registers in its new
  frame before it moves R4 down, so `VG_STACK_REDZONE_SZB` is
  65536 - 2048. The live stack reaches 64 KB below R4 + 2048.
- **The client** (`m_initimg/initimg-zos.c`):
  - loaded by LE's `dlopen` into the core's own LE environment, with
    `main` found by its PPA1 name and its environment from its
    descriptor or `CELQMAIN`;
  - run on a stack the aspacemgr knows (SkAnonC), with `argc`/`argv` at
    its top;
  - `main` returns to a few instructions there that call `exit`.
- **The system** (`m_syswrap/syswrap-s390x-zos.c`, from zvex):
  - callable services' stubs are not translated: the scheduler calls a
    stub natively (OS linkage, `VG_(zos_native_call)`) when the guest
    gets there, with the big lock released;
  - SVC and the instructions VEX doesn't decode run natively in a slot
    (PC, system instructions), or are done for the guest (SAC, the
    linkage stack, addressing modes);
  - VEX's extensions (the CPACF family, DFLTCC, STFLE) run natively;
  - `exit()` ends the run.
- **Function names** come from each function's PPA1, for any z/OS code
  (the client's, LE's, the core's own in its host stack traces). The
  backward search for the entry marker only reads pages it can read: a
  page counts as readable if `write()` from it to a pipe doesn't fail
  with EFAULT.
- **The dispatcher** (`m_dispatch/dispatch-s390x-zos.s`, HLASM, from
  `zvexdisp.s`):
  - the fast cache's address comes as a fourth argument, and the
    continuation points' code addresses from `VG_(disp_init_zos)`
    (HLASM can't name an XPLINK program's data, and a C function's
    address is its descriptor's);
  - helpers run with R4 1 KB below the dispatcher's, since an XPLINK
    callee may store its arguments in its caller's argument area
    (`2176(R4)` up).
- Also: an LE `main` (the core stays on LE's stack); LE's ASCII
  environment (`__EnvnA()`); `setjmp` in HLASM; ECAG, STFLE and the
  debug log in HLASM-syntax inline assembly; no fake `/proc` files; no
  vgdb (yet).

Milestone 4, done: memcheck's malloc replacement and stack traces.
`coregrind/tests/mcbugs.c`'s four planted bugs are found, as on Linux:

```
==16777970== Invalid read of size 4
==16777970==    at 0x27FFB378: leaf (in ???)
==16777970==    by 0x27FFB16F: main (in ???)
==16777970==  Address 0x500a260338 is 0 bytes after a block of size 40 alloc'd
==16777970==    at 0x27CB99E8: malloc (in ???)
==16777970==    by 0x27FFB10B: main (in ???)
...
==16777970== 100 bytes in 1 blocks are definitely lost in loss record 1 of 1
```

- **malloc, calloc, realloc and free** are replaced at LE's entry points
  (the core's own: one LE environment). The scheduler calls the tool's
  functions when the guest gets there, and returns to its R7+2 with
  the result in R3.
- **The client's blocks are LE's heap's** (`VG_(cli_malloc)` on z/OS),
  as zvex has them:
  - LE frees some of them through its own entries;
  - LE's heap header is right before a block, so the redzone is after
    it only;
  - a block given back to LE becomes unseen (defined) again;
  - a `free` or `realloc` of a block memcheck didn't hand out (LE's
    own, such as `strdup`'s) goes to LE.
- **Stack traces walk XPLINK frames** (`m_stacktrace.c`): a function
  that has made its frame keeps its return address at SP+2072, and its
  caller's SP is SP plus its DSA size (from its entry marker).

- **What native code writes** (a callable service, PC, SVC) is found
  as zvex finds it. The core tells the tool before and after each
  native call: `VG_(track_zos_native_pre/post)`, events that exist only
  on z/OS. memcheck fills the undefined bytes the call could write with
  a marker (0xA5): the live stack, and the blocks the registers and
  parameter list point to. After the call, every byte that is no longer
  the marker is defined. `coregrind/tests/svcdef.c` reads into a heap
  and a stack buffer and uses them: 0 errors.

Milestone 5, done: real programs. zopen's gzip and jq run clean under
valgrind's own memcheck on z/OS, with the right output and no leaks
reported: `coregrind/tests/run.sh MEMCHECK` passes 8 of 8.
- **The leak search's roots** also cover what is not a segment: the
  program's WSA, and the pointers only LE keeps
  (`pthread_setspecific`'s values, `putenv`'s strings, `setvbuf`'s
  buffers). Those three run natively when the guest calls them, with
  the pointer recorded. Free space counts as the client's
  (`VG_(am_is_valid_for_client)`), so the search reads it.
- **LE's functions are matched by descriptor, entry and environment.**
  LE's descriptors share glue code: `atexit`'s entry is also
  `fopen`'s, and they differ by R5.
- **`exit()`** runs the guest's `atexit` handlers translated, newest
  first, each returning into `exit` again. Then it flushes the guest's
  output (LE's stdio, shared with the core) and shuts the core down.
  LE's own exit can't be let run: its termination holds latches that
  the core's shut-down would wait for.
- **Stack tracking** covers the guest's own stack only. LE runs code
  on stacks of its own (around its OS-linkage routines), and memcheck
  would make those unaddressable. z/OS uses memcheck's generic stack
  handlers, filtered.
- Code below 64 MB (below the line, the LPA) is translated:
  `aspacem_minAddr` is 4 KB on z/OS. `free(NULL)` does nothing.

Milestone 6, done: threads, XPLINK vector saves, and larger programs.
Multithreaded `xz -T4`, `sqlite3`, `gzip`, `jq`, and the planted-bug
and thread tests all run clean under valgrind's own core and memcheck
(`coregrind/tests/run.sh MEMCHECK`: 12 of 12; `valgrind --core=valgrind`).
- **Threads** (`syswrap-s390x-zos.c`, `syswrap-s390x-zos-pthr.c`,
  `syswrap-zos.c`): `pthread_create` allocates a thread state and stack
  and starts a native thread running translated under the big lock;
  LE's mutex, condvar and join (both base and UNIX03 entries) run
  natively with the big lock released. `exit()`/`_exit()` shuts down
  the process holding the big lock even while worker threads sleep in
  native waits.
- **XPLINK callee-saved vector registers (`V16âV23`)**: z/OS XPLINK-64
  treats `V16âV23` as callee-saved (unlike s390x Linux, where VEX
  allocates them freely). `dispatch-s390x-zos.s`,
  `m_libcsetjmp-s390x-zos.s` and `zvex/zvexdisp.s` save and restore
  `V16âV23`. The dispatcher frame (`1536` bytes) keeps `CTX_LER4` as a
  valid XPLINK backchain for LE condition handling.
- **Pooled anonymous mmap** (`m_syscall-zos.c`): small (`< 1 MB`)
  anonymous maps (memcheck's 64 KB shadow maps, arena superblocks) are
  carved page-aligned from 64 MB memory objects instead of allocating a
  1 MB memory object each; native pre-marking caps at 1 MB per block.

Milestone 7, done: service read/write checking, translated signal
handlers, EBCDIC programs, and the multi-tool suite
(`coregrind/tests/run.sh MEMCHECK`: 22 of 22; 38+ in `buildenv` (44 with gzip/jq/xz)).
- **What services read and write** (`syswrap-s390x-zos.c`): `BPX4WRT`
  (vector `+220`) checks `write(buf)` via `VG_TRACK(pre_mem_read)`
  with `guest_IA` pointing at LE's caller (`R14`) for a clean XPLINK
  stack trace; `BPX4RED` (vector `+176`) checks `pre_mem_write` and
  marks the bytes read defined via `post_mem_write`.
- **Translated signal handlers** (`m_sigframe/sigframe-s390x-zos.c`,
  `syswrap-s390x-zos.c`, `m_syscall-zos.c`): client calls to
  `sigaction` (handling z/OS's separate `sa_handler`/`sa_sigaction`
  fields), `signal`, `sigprocmask`, `pthread_sigmask`, `raise`, `kill`
  and `pthread_kill` are wired into `m_signals.c`.
  `VG_(sigframe_create)` pushes an XPLINK signal frame (saving guest
  state, memcheck shadows, mask, and z/OS `siginfo_t`) and returns
  through an intercepted sigreturn trampoline to
  `VG_(sigframe_destroy)`.
- **EBCDIC programs** (`initimg-zos.c`): `main`'s `PPA2+20` bit `0x04`
  distinguishes ASCII vs EBCDIC compile units. For EBCDIC programs,
  `argv` and `envp` (passed in `R3`) are converted to IBM-1047 via
  `__atoe_l`, and `stdin`/`stdout` program CCSID is switched to `1047`
  via `fcntl(F_CONTROL_CVT)` while keeping Valgrind's log fd in ASCII.

- **Multi-tool suite & launcher** (`coregrind/build.sh`, `callgrind/main.c`,
  `zvex/valgrind`, `buildenv`): builds and installs `memcheck-s390x-zos`,
  `none-s390x-zos`, `massif-s390x-zos`, `cachegrind-s390x-zos`, and
  `callgrind-s390x-zos` on the shared z/OS core. `valgrind` defaults to
  Valgrind's own core (`--core=zvex` keeps zvex available as fallback).

Milestone 8, done: real-world tool & IBM Python 3.12 hardening, live LE
DLCB DLL leak roots, stack-trace object names, `fork()`, ESA/390
`BAL`/`BALR`, and AMODE-31 translation (`coregrind/tests/run.sh MEMCHECK`:
30 of 30; 46+ in `buildenv`, 52 with gzip/jq/xz).
- **Non-destructive native snapshot-and-diff** (`memcheck/mc_main.c`):
  replaced `0xA5` pre-scribbling with a per-thread 256 KB snapshot buffer
  (64 KB cap per range, R1 parameter-list pointees only, with a per-thread
  nesting stack for signals delivered inside blocking services) that
  defines only the containing 8-byte aligned words of bytes actually
  changed by a native service â unblocks `git log` and avoids corrupting
  client inputs.
- **LE `errno` preservation & sigaction round-trip** (`m_syscall-zos.c`):
  `VG_(zos_syscall)` and `VG_(zos_readable)` save and restore LE's shared
  thread-local `errno` (with a self-healing non-blocking pipe drain loop
  and overflow guard), fixing `BlockingIOError` (`EDC5112I` / `EAGAIN`)
  in `readdir()` loops (IBM Python 3.12, `gfind`, `gls`). `do_sigaction`
  caches exact `vki_sigaction` flags for `m_signals.c` round-trips
  (unblocking `curl`).
- **Live LE `DLCB` DLL WSA roots & `VG_(zos_objname)`** (`initimg-zos.c`,
  `syswrap-s390x-zos.c`, `debuginfo.c`, `mc_leakcheck.c`): shared guarded
  `VG_(zos_dlcb_wsa)` reads the LE 64-bit `"HANQ"` heap-chunk header at
  `wsa - 16` (falling back to the early `DLCB` `(wsa, len)` pair and
  clamping to readable storage) and walks LE's live `DLCB` chain starting
  at `client_dlcb` for all implicit (direct, transitive, lazy) and
  `dlopen`'d DLLs, excluding Valgrind's own `DLCB` and `dlclose`'d DLLs.
  `VG_(zos_objname)` walks the live chain with CP-1047/ASCII detection and
  permanent string interning, epoch-gated in `VG_(get_objname)`, so stack
  traces display `(in libpython3.12.so)` and `(in /path/to/exe)`.
- **Bounds & thread cleanup** (`syswrap-s390x-zos.c`, `syswrap-zos.c`):
  clamped `BPX4WRT`/`BPX4RED` counts (`<= 16 MB`, `*rw_gotp <= cnt`) and
  reclaimed exiting client worker threads' 4 MB stacks via
  `VG_(am_munmap_client)`.
- **`fork()` support** (`syswrap-s390x-zos.c`, `syswrap-main.c`,
  `m_syscall-zos.c`): recognizes `BPX4FRK` (CSRT `vec[60]`), keeps the
  BigLock across the fork and runs `VG_(do_atfork_pre/child/parent)` (with
  a universal PID-change fallback and `tst->os_state.lwpid` refresh after
  LE's post-fork thread re-init), ensures `__NR_gettid` never returns `0`
  (which collides with `sema->owner_lwpid == 0`), recreates
  `VG_(zos_readable)`'s probe pipe in the child, and guards
  `VG_(clear_syscallInfo)` for `VGO_zos`.
- **ESA/390 `BAL`/`BALR` & `zos_client_stack` wrap-around fix**
  (`syswrap-s390x-zos.c`, `mc_main.c`, `initimg-zos.c`): emulates `BAL`
  (`0x45`) and `BALR` (`0x05`) in `mode_switch()` and blocks all branch
  and `EX` opcodes in `never_native()` so LE's floating-point routines
  (`printf("%.3f")`, `strtod`) never silently escape translation; fixes
  unsigned underflow/wrap-around in `ZOS_STACK_ONLY`/`zos_client_stack`
  when non-XPLINK LE code uses `R4` as a small scratch integer (which
  previously wrapped `-VG_STACK_REDZONE_SZB + 0` past `2^64` and marked
  z/OS Page-0 PSA pointers `0x10`/`0x21C`/`0x4B8` unaddressable); sets
  `VG_(clstk_start_base)`/`VG_(clstk_end)` to register the real client
  stack. Verified clean on `fork_bal`, `ztrace-analyze`, `ztrace-diff`,
  and `zsl/zrun`.
- **DeepSeek review hardening & LE heap / signal / thread fixes**
  (`mc_malloc_wrappers.c`, `mc_leakcheck.c`, `m_syscall-zos.c`,
  `sigframe-s390x-zos.c`, `m_translate.c`, `m_stacks.c`, `debuginfo.c`,
  `zvex/le.supp`): removed the leading redzone from `MC_(realloc)` on
  z/OS (LE's 16-byte header sits at `a_new - 16`); evicted stale
  `MC_Chunk`s when LE natively frees per-thread buffers on thread exit
  and later reuses the address; tightened `VG_(zos_le_size)` with the
  `"HANQ"` segment eyecatcher (both 16-byte 64-bit and 8-byte 31-bit
  `__malloc31` headers); replaced `pthread_t` folding with a lock-free
  monotonic `lwpid` table (`zos_tids[1024]`) and real per-thread
  `pthread_kill` for `__NR_tkill`; saved/restored `Slot::amode31` and
  `Slot::n_ls` + populated real `ucontext_t` in `ZosSigFrame`; gated
  `vg_SP_update_pass` on `VG_(zos_entry_of)(curr_IP) != 0` and suppressed
  non-client-stack switch warnings (eliminating `SP change: ... --> 0x0`
  noise); stripped AMODE-31 bit 31 in `VG_(zos_entry_of)`/`zos_ppa1_name`;
  restored the core's program mask (`SPM`) in `slot_for()`; added
  `deci754` suppression in `zvex/le.supp`.
- **AMODE-31 execution support** (`VEX/pub/libvex.h`,
  `VEX/priv/main_main.c`, `VEX/priv/guest_s390_toIR.c`, `m_translate.c`,
  `syswrap-s390x-zos.c`): added `VexAbiInfo::guest_s390x_amode31`
  propagated from `VG_(zos_in_amode31)(tid)` to mask effective addresses
  (`load`/`store`/`LA`/`LAY`/`LAE`/`LAEY`/`MVCL`/`CLCL`/`MVCLE`/`CLCLE`/
  `SRST`/`CLST`/`MVST`/`EX`/`SS_native`) and branch targets/links
  (`BASR`/`BAS`/`BRAS`/`BRASL`/`BASSM`/`BSM`) to 31 bits with zero
  overhead on 64-bit blocks; moved `slot_for()`'s native-instruction slot
  below the 2 GB bar (`__malloc31`) so `SAM31` -> 31-bit `SVC`/`PC`/
  `BPX1` (`BASR 14,15`) -> `SAM64` stays at a valid 31-bit PSW IA; added
  `ESTA` (`0xB24A`) and `MSTA` (`0xB247`) to the emulated linkage stack.
  Unblocks `zsl/zrun` running static s390x Linux ELF binaries (`hello`)
  and advances IBM Binder (`iewbndd6.so`) through `__iew_openW` and
  31-bit `BPX1` I/O (stopping only at z/OS Access-Register mode
  dataspaces, `SAC 512` + `DSPSERV`/`ALESERV`).
- **Socket/iovec `BPX4` I/O tracking, large XPLINK-64 frames, LE
  `flocks`, and table hardening**: added pre/post memory tracking for
  `BPX4RW` (`pread`/`pwrite`, `vec[277]`), `BPX4RDV`/`BPX4WRV`
  (`readv`/`writev`, `vec[134]`/`vec[145]`, LP64 `IOV64`),
  `BPX4RCV`/`BPX4SND` (`recv`/`send`, `vec[135]`/`vec[139]`), and
  `BPX4RFM`/`BPX4STO` (`recvfrom`/`sendto`, `vec[136]`/`vec[141]`,
  including peer `sockaddr`); raised `VG_STACK_REDZONE_SZB` in
  `include/pub_tool_machine.h` from `63488` to `524288` to match
  `STMG`'s 20-bit signed displacement (`-524288..+524287`) for XPLINK-64
  `STMG`-before-`AGFI` prologues up to 512 KB (eliminating the last
  4 runtime errors in `git clone --no-local`'s 66 KB `recv_sideband`
  frame); suppressed LE's internal `flockfile` (`flocks`) 8-byte lock
  nodes in `zvex/le.supp`; replaced fixed caps on `root_areas`,
  `tsd_values`, `kept`, and `interned_objnames` with dynamic growth
  (`mc_leakcheck.c` root array bumped to 1024); clamped
  `inaccessible_len` in `m_main.c` for small `--main-stacksize` and
  rejected `--alignment > 16` cleanly in `replacemalloc_core.c`.
  Covered by `coregrind/tests/io_bigframe.c` (32/32 in `run.sh`).
- **Native `pthread_rwlock_*` / `mutex`/`cond` `init`/`destroy` and
  hardware `SIGSEGV` delivery**: intercepted `pthread_rwlock_init`,
  `destroy`, `rdlock`, `tryrdlock`, `wrlock`, `trywrlock`, `unlock`,
  plus `pthread_mutex_init`/`destroy` and `pthread_cond_init`/`destroy`
  (both base and UNIX03 descriptors in `syswrap-s390x-zos-pthr.c` and
  `syswrap-s390x-zos.c`), dropping live `curl -I https://example.com`
  (OpenSSL 4.0.2 / TLS 1.3) from 158,242 errors to 0 errors and
  preventing multithreaded rwlock ECB waits from stalling. Reserved host
  `R4` (LE's XPLINK-64 stack pointer) out of VEX's s390x allocatable
  register universe (`VEX-host_s390_defs.h.patch`,
  `VEX-host_s390_defs.c.patch`, passing helper args 0..4 in
  `R2, R3, R5, R6, R7` in `dispatch-s390x-zos.s` and
  `zvex/zvexdisp.s`), kept `R4` on the C caller's real XPLINK frame in
  `DRUN` (storing context in caller DSA via `pub_core_dispatch.h`),
  stopped passing `SA_ONSTACK` to LE's `sigaction()` in
  `m_syscall-zos.c`, and made `VG_(make_coredump)` a no-op in
  `zos-todo.c` so hardware faults (`S0C4` -> `SIGSEGV`) deliver cleanly
  both to client `sigaction(SIGSEGV)` handlers and to Valgrind's
  default-action crash reporter. Covered by
  `coregrind/tests/rwlock_segv.c` and `zvex/crash` (34/34 in `run.sh`,
  56/56 in `zopen_vg_check`).
- **Memcheck granularity improvements (heap underflow, stack-return
  poisoning, and 10 more `BPX4` syscalls)**:
  - **16-byte leading heap redzone**: `VG_(cli_malloc)` poisons LE's
    16-byte `"HANQ"` chunk header `[p-16, p)` (`NOACCESS`) alongside the
    trailing redzone, `die_and_free_mem` re-poisons `[data-16, data+szB+rzB)`,
    and `VG_(cli_free)` restores `[p-16, p+n)` before returning to LE,
    catching 1..16 B heap underflows (`p[-1]`..`p[-16]`).
  - **Initial-stack and stack-return `UNDEFINED` poisoning**: fixed
    `m_main.c` (`die_mem_brk` + `new_mem_brk`), `pthread_create`, and
    `sigframe-s390x-zos.c` so stack memory below `SP - VG_STACK_REDZONE_SZB`
    is `NOACCESS` and `[SP - VG_STACK_REDZONE_SZB, SP + 2048)` is filled
    with `0xA5` + marked `UNDEFINED`; updated `mc_die_mem_stack` to fill
    and poison popped XPLINK-64 frames `[a+2048, a+2048+len)` (`0xA5` +
    `UNDEFINED`, with stack-allocation origin tags under `--track-origins=yes`)
    so uninitialized stack-slot reuse and stack use-after-return reads are
    caught at 1-byte granularity and `0`-writes by `BPX4*` services into
    stack output variables are detected by `mc_zos_native_post`. Deferred
    `PUT(R4)` to the end of `s390_irgen_LMG` (`VEX-guest_s390_toIR.c.patch`)
    so XPLINK epilogues (`lmg %r4,%r14,2048(%r4)`) finish loading `R5..R14`
    before `mc_die_mem_stack` runs; dispatched known constant `R4 += delta`
    pops directly in `m_translate.c` and guarded unknown `R4` increases in
    `m_stacks.c` with a 32-byte-aligned XPLINK backchain check so OS-linkage
    helpers (`CEEMAMIB`) reusing `R4` as a scratch pointer do not poison live
    caller frames. Also moved `tsd_values`/`kept` leak roots to LE storage
    (`VG_(zos_le_realloc)`) and added base `pthread_setspecific` so
    `lc_scan_memory` scans them reliably, and suppressed LE `mktemp`'s
    uninitialized-stack entropy hash in `zvex/le.supp`.
  - **Expanded `BPX4` pre/post tracking**: added exact byte-level
    pre-read/pre-write/post-write tracking in `syswrap-s390x-zos.c` for
    `BPX4FST` (`fstat`, `vec[26]`), `BPX4LST` (`lstat`, `vec[33]`),
    `BPX4STA` (`stat`, `vec[48]`), `BPX4ACP` (`accept`, `vec[127]`),
    `BPX4GNM` (`getpeername`/`getsockname`, `vec[131]`), `BPX4OPT`
    (`getsockopt`/`setsockopt`, `vec[132]`), `BPX4SEL` (`select`,
    `vec[138]`), `BPX4POL` (`poll`, `vec[233]`), `BPX4RMS` (`recvmsg`,
    `vec[244]`), and `BPX4SMS` (`sendmsg`, `vec[245]`).
  - Covered by `coregrind/tests/granularity.c` (38/38 in `run.sh`,
    58/58 in `zopen_vg_check`; live `curl -I https://example.com` at
    `0 errors from 0 contexts`).
- **z/OS Program Object embedded DWARF reader (`file.c:line` + inlined
  frames)**:
  - Added `coregrind/m_debuginfo/readzos.c` (compiled by
    `coregrind/build.sh`), which lazily opens `/usr/lib/iewbndd6.so`
    (Binder Fast Data Access API) via `dlopen()` â zero build-time
    side-deck dependency, and hides `iewbndd6.so`'s DLCB via
    `VG_(zos_ignore_dlcb)` so it never pollutes client leak roots or
    module lookups.
  - Reads `B_MAP` (`0xC3` class entries) to compute `C_CODE64`'s exact
    runtime `text_bias` (`DLCB.load_a + (C_CODE64_off - first_class_off)`,
    `0` for executables and `B_TEXT` size for shared `.so` DLLs), resolves
    module paths via `LIBPATH` + `realpath()` to canonical `/` HFS paths
    (so `__iew_fd_startName` never treats basenames as MVS DDNAMEs), and
    extracts `D_INFO`, `D_LINE`, `D_ABREV`, `D_STR`, `D_RNGES`, `D_RLIST`,
    `D_LOC`, `D_LOCL`, `D_LSTR`, `D_ADDR`, `D_STR_O`, and `D_TYPES`
    multi-chunk via `__iew_fd_getD` directly into Valgrind's own
    `ML_(read_debuginfo_dwarf3)` and `ML_(new_dwarf3_reader)`.
  - Added 8-byte Binder alignment zero-padding skip between compilation
    units in `readdwarf.c` and `readdwarf3.c` for multi-CU Program
    Objects, and lazy `zos_maybe_load_di()` hooks in `debuginfo.c`
    (with `dlclose`+reload eviction) backed by `VG_(zos_objinfo)` in
    `syswrap-s390x-zos.c`.
  - Covered by `coregrind/tests/dwarf_lines.c` and
    `coregrind/tests/dwarf_dll.c` (40/40 in `run.sh`, 60/60 in
    `zopen_vg_check`; resolves `file.c:line` in `-g` executables, `-O2 -g`
    inlined call stacks, `-g` shared DLLs, and multi-CU zopen binaries
    like `git`'s `zoslib/src/zos-io.cc:902`).
- **DHAT (`--tool=dhat`) and companion profiling report tools**:
  - Built `dhat-s390x-zos` in `coregrind/build.sh` and enabled
    `--tool=dhat` in `zvex/valgrind`.
  - Patched `dhat/dh_main.c` under `VGO_zos` for LE's heap model: evict
    stale overlapping intervals before `VG_(addToFM)` (when LE frees a
    per-thread buffer natively and reuses the address), fall back to
    `VG_(zos_le_realloc)`/`VG_(zos_le_size)` for LE-native allocations,
    and print the runtime `VG_(libdir)` path for `dh_view.html`.
  - Updated `buildenv` (`zopen_vg_install`) to install `dhat-s390x-zos`,
    the DHAT browser viewer (`dh_view.html`, `dh_view.js`, `dh_view.css`),
    and the generated report scripts (`ms_print`, `cg_annotate`,
    `cg_diff`, `cg_merge`, `callgrind_annotate`, `callgrind_control`)
    tagged ASCII (CCSID 819).
  - Covered by the `dhat: heap profile` check in `coregrind/tests/run.sh`
    (41/41 in `run.sh`, 61/61 in `zopen_vg_check`; verified on `jq`,
    `curl -I https://example.com`, and `-g` binaries with DWARF
    `file:line` in `ftbl`).
- **Helgrind (`--tool=helgrind`, data-race & lock-order detector)**:
  - Built `helgrind-s390x-zos` in `coregrind/build.sh`, enabled
    `--tool=helgrind` in `zvex/valgrind`, and installed
    `helgrind-s390x-zos` in `buildenv`.
  - Wired all 19 already-intercepted z/OS LE pthread primitives
    (`pthread_mutex_*`, `pthread_cond_*`, `pthread_rwlock_*`,
    `pthread_join`, both base and `_UNIX03_THREADS` variants) in
    `coregrind/m_syswrap/syswrap-s390x-zos.c` to dispatch Helgrind's
    `_VG_USERREQ__HG_*` pre/post notifications directly from coregrind
    (no `LD_PRELOAD` needed), and added `VG_(zos_helgrind_set_my_pthread_t)`
    in `coregrind/m_syswrap/syswrap-zos.c` `thread_wrapper()` so every
    thread binds its `pthread_t` before its first instruction.
  - Registered client executable and DLL WSAs via `new_mem_startup` in
    `coregrind/m_main.c` so Helgrind tracks data races on global/static
    variables; moved child stack `new_mem_brk` ownership into
    `thread_wrapper()` under `ctid` and reclaimed child stacks before
    `pre_thread_ll_exit`.
  - Patched `helgrind/hg_main.c` under `VGO_zos` for LE allocator
    overlap eviction / LE-native `free`/`realloc`/`malloc_usable_size`
    fallback and `is_in_dynamic_linker_shared_object` (`False` on z/OS).
  - Covered by `coregrind/tests/helgrind_test.c` (`clean`, `race`,
    `lockorder`, `holdexit`) in `coregrind/tests/run.sh` (45/45 in
    `run.sh`, `totalTests:67` / `actualFailures:0` in `zopen_vg_check`;
    `xz -T4` and `curl -I https://example.com` both run with `0 errors`).
- **DRD (`--tool=drd`, second thread & data-race detector)**:
  - Built `drd-s390x-zos` in `coregrind/build.sh`, enabled `--tool=drd`
    in `zvex/valgrind`, and installed `drd-s390x-zos` in `buildenv`.
  - Dispatched DRD's `VG_USERREQ_DRD_*` pre/post notifications directly
    from `coregrind/m_syswrap/syswrap-s390x-zos.c` across all 19
    intercepted LE pthread primitives plus thread startup
    (`SET_PTHREAD_COND_INITIALIZER`, `SET_PTHREADID`, `SET_JOINABLE`,
    `START_NEW_SEGMENT`), seeding child `guest_r4`/`guest_IA`/`guest_r7`
    before `pre_thread_ll_create` so DRD's initial `sg_init()` captures
    a valid stacktrace.
  - Patched `drd/drd_main.c` under `VGO_zos` to narrow XPLINK-64 stack
    push/pop tracking to `len` bytes (avoiding scanning the 512 KB
    redzone on every frame) and acknowledge `VGO_zos`, and patched
    `drd/drd_malloc_wrappers.c` for LE heap reuse eviction and LE-native
    `free`/`realloc`/`malloc_usable_size` fallback.
  - Covered by `drd: synced clean`, `drd: data race`, and
    `drd: lock held on exit` in `coregrind/tests/run.sh` (48/48 in
    `run.sh`, `totalTests:70` / `actualFailures:0` in `zopen_vg_check`;
    `xz -T4` runs with `0 errors` and `curl -I https://example.com`
    completes cleanly).
- **Rewind (`--tool=rewind`, VEX time-travel & reverse-watchpoint debugger)**:
  - Implemented cleanly as a port-local tool in `rewind/rw_main.c`
    (zero changes to upstream Valgrind patches), built as
    `rewind-s390x-zos` in `coregrind/build.sh`, enabled in `zvex/valgrind`,
    and installed in `buildenv`.
  - Instruments `Ist_IMark`, `Ist_Store`, `Ist_StoreG`, `Ist_CAS`, and
    native syscall `pre_mem_write`/`post_mem_write` into circular
    execution-trace and reversible store undo-log ring buffers.
  - Supports automatic fatal-signal (`SIGSEGV`/`SIGABRT`/etc.) crash
    post-mortem reports (source-line execution history skipping `:0`
    trampolines, inline ASCII or EBCDIC source context, `SIGSEGV`/`SIGBUS`
    register auto-blame tracing bad pointers back to the last non-stack
    write, and recent stores tagged with `[syscall:<name>]` with
    redundant `old == new` no-op stores elided), `--dump-on-nonzero=yes`,
    `--app-only=yes` (skipping LE/system instruction logging while keeping
    exact store rollback), `--trace-mode=insn|bb|line` & `--fast=yes`
    (with a 4KB readable-page cache and exact per-store IP tagging),
    `--record-from=<func>`, function-entry historical GPR snapshots
    (`--reg-log`, `calls`, `gf`/`goto-fn`), heap alloc/free lifecycle
    tracking (`--heap-log`, `heap`, automatic Use-After-Free auto-blame),
    multi-hop data-flow `blame`, resumable `--stop-at=<func>`
    (`c`/`continue`), and interactive (`--interactive=yes`) or scripted
    (`--commands=...`) time-travel commands (`b`/`f`, `bl`/`fl`,
    `list`/`src`, `regs`, `$r0..$r15`/`$sp`/`$lr`/`$ia` arguments, `goto`,
    `find <0xVAL>`, `rw`/`fw` reverse & forward watchpoints, `who`,
    `diff [s1] [s2] [ns]`, dual ASCII + CP1047 EBCDIC `x`, `bt`, `hist`,
    `stores`), rolling live client memory backward/forward and walking
    restored XPLINK-64 stacks with full z/OS DWARF `file.c:line` frames.
  - Fixed LE XPLINK-64 stack unwinding above `main` in
    `coregrind/m_initimg/initimg-zos.c`: wrapped `client_ret` in a valid
    XPLINK-64 Entry Point Marker + PPA1/PPA2 (`CELQINIT`) and linked the
    root caller DSA's backchain to the enclave's BOS DSA discovered by
    walking Valgrind's own native stack (`find_enclave_bos_dsa`), so
    LE's `CEEHDSFX` terminates cleanly on handled LE conditions (e.g.
    `dlsym` misses raising `CEE3594I`, as used by `curl 8.24.0` /
    `OpenSSL 4.1.1`).
  - Covered by `coregrind/tests/rewind_test.c` and `dlsym: miss (CEE3594I
    root unwind)` in `coregrind/tests/run.sh` (55/55 in `run.sh`,
    `totalTests:77` / `actualFailures:0` in `zopen_vg_check`).

`coregrind/zos-todo.c` names what is left (10 stubs, each a panic
naming itself: Linux `do_syscall_for_client_WRK`, ELF/PDB debuginfo,
coredumps, `pre_exec_check`, and Linux `index` redir).
