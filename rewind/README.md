# Valgrind Rewind (`--tool=rewind` + `valgrind-rewind`)

Time-travel, reverse-watchpoint, and offline post-mortem debugger for native z/OS (s390x-zos) binaries.

## 1. Record a self-contained `.rw` trace on z/OS

```bash
# Record a crash or run into a portable .rw trace (%p expands to PID for fork() children;
# auto-compresses traces >=256KB via built-in LZ blocks, or force with --compress=yes|no;
# add --spill=yes or --spill-dir=/tmp for unbounded store recording beyond RAM ring size)
valgrind --tool=rewind --fast=yes --spill=yes --save=crash.%p.rw ./your_program [args...]

# Flight-recorder mode: dump a live .rw snapshot on SIGUSR2 without stopping the process
valgrind --tool=rewind --fast=yes --save=daemon.rw --snapshot-sig=USR2 ./your_server

# Or inspect interactively live on crash/exit
valgrind --tool=rewind --interactive=yes ./your_program
```

You can also `#include "rewind.h"` in C/C++ programs to control recording in-process (compiles to zero-overhead NOPs outside Valgrind):
- `VALGRIND_REWIND_START()` / `VALGRIND_REWIND_STOP()`
- `VALGRIND_REWIND_MARK("txn-42")` â drop a named timeline bookmark
- `VALGRIND_REWIND_SAVE("anomaly.%p.rw")` â dump a non-stopping live `.rw` snapshot

## 2. Offline CLI Replay (`valgrind-rewind`)

Open `crash.rw` instantaneously on z/OS â or copy it to macOS/Linux (endianness is handled automatically):

```bash
valgrind-rewind crash.rw
```

Key commands inside `rewind>`:
- **Symbolic C expression inspection:** `p <var|&var|*ptr|ptr->field|s.field|arr[i]|$reg>` (with DWARF struct/array/string pretty-printing), `locals` (per-frame historical locals at any rewound frame), `vars [pat]`, `x <expr> [len]` (dual ASCII + EBCDIC CP1047)
- **Call stack frames:** `bt`, `frame [N]`, `up [N]`, `down [N]` (inspect any caller frame's locals and source without moving time)
- **Reverse / forward watchpoints & blame:** `rw <expr> [==|!= val]`, `fw <expr> [==|!= val]`, `who <expr>`, `find <val>`, `blame <expr|val>`
- **Reverse event & heap navigation:** `rsys [pat|err]` (jump to prev matching or failing syscall), `rlock [addr|pat]`, `rsig [pat]`, `ralloc <expr>` / `rfree <expr>` (jump straight to `malloc()`/`free()`)
- **Navigation & timelines:** `b`/`f`, `bl`/`fl`, `rn` (reverse-next over calls), `rfin` (reverse-finish to caller), `calls`, `gf <func>`, `events` / `syscalls` (args, path, `ret`, `errno` + decoded z/OS `errno2` `JR*` reason codes, `F_SETTAG`/`F_CONTROL_CVT`, ASCII/EBCDIC data) / `locks` (`pthread_*`) / `signals` / `zos` (`SAM31`/`SAM64`/`BSM`/`BASSM` AMODE switches, `PC`, `SVC`), `rzos [pat]`, `threads`, `thread <tid>`, `mark`/`jump`/`marks`, `diff [s1] [s2]`
- **z/OS Mainframe Diagnostics, Datasets & COBOL/PL/I Data:** `abend` (z/OS `S0Cx`/`CEE32xx` classification + auto-blame), `ceedump [file]` (generate an LE CEEDUMP at any rewound timestamp), `cdump [title]` (invoke native z/OS LE `cdump()` live at the rewound memory state), `dsa` (XPLINK-64 DSA chain & frame sizes), `ipcs` (IPCS-style below/above-2GB-bar virtual storage map), `caa` (Language Environment CAA control block @ `$r12`), `dsn [N]` / `rdsn [pat|err]` (MVS dataset `SVC 99 DYNALLOC` with `DSN`/`DD`/`DISP`/`S99ERROR` decoding + `OPEN`/`CLOSE`/`STOW`/`LOCATE`), `pdec <expr> [len]` (IBM `COMP-3` packed decimal + `S0C7` nibble validator & EBCDIC zoned decimal), `procs` / `child <pid>` (multi-process `fork()`/`spawn()`/`exec()` `PRE_EXEC` trace tree navigation), and `valgrind-rewind --dump <CEEDUMP | IPCS.dump>` to inspect real IBM LE CEEDUMPs (ASCII or EBCDIC, full DSA traceback + `GPREG STORAGE`) and 4160-byte FBS IPCS `TDUMP`/`SYSMDUMP` files with the same CLI/DAP interface!
- **Quickstart demo:** run `sh rewind/demo.sh` on z/OS for an end-to-end S0C4 crash-to-CEEDUMP walkthrough.

## 3. VS Code / Cursor / Neovim DAP (`valgrind-rewind --dap` + `rewind/vscode/`)

`valgrind-rewind --dap` implements the Debug Adapter Protocol over stdio with:
- **`supportsStepBack: true`** (native Step Back & Reverse Continue buttons)
- **Clickable Call Stack & Expandable Struct/Pointer/Array Trees** (clicking any caller frame switches locals & hover; expanding `â¸ ptr` or `â¸ arr` walks DWARF structs, pointers, and arrays recursively)
- **`supportsDataBreakpoints: true`** (watch globals, frame locals, or struct fields like `node->next->val` â Reverse Continue)
- **`supportsEvaluateForHovers: true`** (hover over `ptr->field`, `arr[i]`, or `*ptr` in any stack frame)
- **`supportsReadMemoryRequest: true`** (Hex Memory Viewer at any rewound timestamp)
- **`source` (`sourceReference`)** (displays embedded z/OS source files even on a workstation without the source tree)
- **Debug Console** (runs any `rewind>` command such as `blame 0xdeadbeef`, `events`, `rsys err`, `syscalls`, `locks`, `signals`, `calls`, `threads`)
- **Zero-dependency VS Code extension** in `rewind/vscode/` (`package.json` + `extension.js`) supporting both local replay and direct `sshHost` remote replay on z/OS!

Example `.vscode/launch.json` (using any generic stdio DAP bridge or `debugAdapterExecutable`):
```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Replay z/OS Rewind Trace",
      "type": "valgrind-rewind",
      "request": "launch",
      "trace": "${workspaceFolder}/crash.rw"
    }
  ]
}
```
Point the debug adapter executable at:
```bash
valgrind-rewind --dap
```
(Or `ssh zoshost valgrind-rewind --dap` to debug a trace remotely without even copying it!)

## 4. GDB Remote Reverse Debugging (`valgrind-rewind --gdb`)

Start the GDB RSP reverse-debugging server (supports `ReverseContinue+`, `ReverseStep+`, hardware write watchpoints `Z2`, and `monitor <rewind-cmd>`):

```bash
valgrind-rewind --gdb=1234 crash.rw
```

Connect from `gdb` / `gdb-multiarch`:
```gdb
(gdb) set architecture s390:64-bit
(gdb) target remote 127.0.0.1:1234
(gdb) monitor vars
(gdb) monitor p &rw_target
(gdb) watch *(unsigned long long*)0x500924dc30
(gdb) reverse-continue
(gdb) reverse-stepi
(gdb) monitor blame 0xdeadbeef
```

## Mainframe Batch JCL, VS Code `.vsix`, and AI MCP Server (v0.14)

- **Auto-`S0C7` Packed-Decimal Blame:** On hardware `SIGFPE`/`S0C7` Data Exceptions (`AP`/`SP`/`MP`/`DP`/`CP`/`ZAP`/`SRP`/`ED`/`CVB`), Rewind automatically decodes the faulting `COMP-3` operand, pinpoints the bad digit/sign nibble (e.g. EBCDIC space `0x40`), and blames the exact upstream store & source line.
- **MVS Datasets & PDS/PDSE:** `dsn [N]` and `rdsn [pat|err|1708]` decode `SVC 99` (`DYNALLOC` `DSN`/`DD`/`DISP`/`S99ERROR`) and `SVC 18`/`21` (`BLDL/FIND`/`STOW` `MEM=<name>`).
- **z/OS Batch JCL (`valgrind.jcl`):** Ready-to-submit `//VALGRIND EXEC PGM=BPXBATCH` template for Memcheck and Rewind flight-recorder runs.
- **VS Code `.vsix` (`vscode/build-vsix.py`):** Zero-dependency packager (`python3 rewind/vscode/build-vsix.py`) supporting `.rw` traces and static `CEEDUMP`/IPCS dumps with live timeline-updating Debug Console commands.
- **AI Agent MCP Server (`mcp_server.py`):** Zero-dependency stdio MCP server exposing `rewind_info`, `rewind_exec`, `rewind_blame_var`, and `rewind_dump_analyze` (`VALGRIND_REWIND_BIN=/path/to/valgrind-rewind python3 rewind/mcp_server.py`).

