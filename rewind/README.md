# Valgrind Rewind (`--tool=rewind` + `valgrind-rewind`)

Time-travel, reverse-watchpoint, and offline post-mortem debugger for native z/OS (s390x-zos) binaries.

## 1. Record a self-contained `.rw` trace on z/OS

```bash
# Record a crash or run into a portable .rw trace (with embedded symbols, DWARF vars, source, and memory)
valgrind --tool=rewind --fast=yes --save=crash.rw ./your_program [args...]

# Or inspect interactively live on crash/exit
valgrind --tool=rewind --interactive=yes ./your_program
```

## 2. Offline CLI Replay (`valgrind-rewind`)

Open `crash.rw` instantaneously on z/OS â or copy it to macOS/Linux (endianness is handled automatically):

```bash
valgrind-rewind crash.rw
```

Key commands inside `rewind>`:
- **Symbolic C expression inspection:** `p <var|&var|*ptr|ptr->field|s.field|arr[i]|$reg>` (with DWARF struct/array/string pretty-printing), `locals` (per-frame historical locals at any rewound frame), `vars [pat]`, `x <expr> [len]` (dual ASCII + EBCDIC CP1047)
- **Reverse / forward watchpoints & blame:** `rw <expr>`, `fw <expr>`, `who <expr>`, `find <val>`, `blame <expr|val>`
- **Navigation & timelines:** `b`/`f`, `bl`/`fl`, `rn` (reverse-next over calls), `rfin` (reverse-finish to caller), `calls`, `gf <func>`, `events` / `syscalls` (args, path, `ret`, `errno`, ASCII/EBCDIC data) / `locks` (`pthread_*`) / `signals`, `threads`, `thread <tid>`, `mark`/`jump`/`marks`, `diff [s1] [s2]`

## 3. VS Code / Cursor / Neovim DAP (`valgrind-rewind --dap`)

`valgrind-rewind --dap` implements the Debug Adapter Protocol over stdio with:
- **`supportsStepBack: true`** (native Step Back & Reverse Continue buttons)
- **`supportsDataBreakpoints: true`** (watch globals, frame locals, or struct fields like `node->next->val` â Reverse Continue)
- **`supportsEvaluateForHovers: true`** (hover over `ptr->field`, `arr[i]`, or `*ptr` at any rewound frame)
- **`supportsReadMemoryRequest: true`** (Hex Memory Viewer at any rewound timestamp)
- **`source` (`sourceReference`)** (displays embedded z/OS source files even on a workstation without the source tree)
- **Debug Console** (runs any `rewind>` command such as `blame 0xdeadbeef`, `events`, `syscalls`, `locks`, `signals`, `calls`, `threads`)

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
