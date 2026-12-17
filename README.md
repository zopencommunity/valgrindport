# Valgrind 3.27.1 for z/OS (`s390x-zos`)

A native 64-bit XPLINK z/OS port of **Valgrind 3.27.1** (VEX + Valgrind's own coregrind) shipping **8 upstream Valgrind tools** (`memcheck`, `helgrind`, `drd`, `massif`, `dhat`, `cachegrind`, `callgrind`, `none`) plus **Rewind** (**9 tools total**), a z/OS-native time-travel debugger with cross-endian offline replay, VS Code DAP, GDB RSP, and MCP AI-agent support.

```bash
# 1. Memory errors & leaks (Memcheck)
valgrind --leak-check=full --track-origins=yes ./myprog args

# 2. Time-travel flight recorder (Rewind)
valgrind --tool=rewind --fast=yes --compress=yes --save=crash.rw ./myprog args
valgrind-rewind crash.rw
```

Run `valgrind --tool=<name> --help` for any tool's options, and `valgrind-rewind --help` for the full offline/REPL command reference.

---

## Included Tools & Support Matrix

| Tool | Invocation | Status on z/OS |
|---|---|---|
| **Memcheck** | `valgrind --leak-check=full ...` | Production-tested on `curl`, `openssl`, `sqlite3`, `python3`, `perl`, `gzip`, `jq`, `xz -T4`, and Enterprise COBOL 6.1 DLLs via `CEL4RO31` |
| **Rewind** | `valgrind --tool=rewind ...` | Time-travel & reverse-watchpoint debugger (`valgrind-rewind`, VS Code DAP, GDB RSP, MCP, `Auto-S0C7`, `COMP-3`, VSAM `RPLFDBWD`/`ACBERFLG`, DYNALLOC, `CEEDUMP`/IPCS) â see [`rewind/README.md`](rewind/README.md) |
| **Helgrind / DRD** | `valgrind --tool=helgrind\|drd ...` | Data-race, lock-order & lock-held-on-exit checks for UNIX03 and base `_OPEN_THREADS` pthreads |
| **Massif / DHAT** | `valgrind --tool=massif\|dhat ...` | Heap profiling (`ms_print`, `dh_view.html`) |
| **Cachegrind / Callgrind** | `valgrind --tool=cachegrind\|callgrind ...` | Instruction/cache & call-graph profiling (`cg_annotate`, `callgrind_annotate`) |
| **None (Nulgrind)** | `valgrind --tool=none ...` | Zero-instrumentation JIT validation (tested on Node.js v24 / V8) |

### Supported vs. Not Yet Supported
- **Supported:** 64-bit XPLINK C/C++/Python/Perl/Node/zopen binaries (ASCII or EBCDIC), DWARF from GOFF/Binder program objects, AMODE-31 callees (including Enterprise COBOL 6.1 `COMP-3` DLLs called via `CEL4RO31`), `fork`/`spawn`, `BPX4*` callable services, LE signals & `CEEDUMP`.
- **Not yet supported:** Direct `EXEC PGM=` of non-XPLINK 31-bit/24-bit modules, CICS (`EXEC CICS`), DB2 (`EXEC SQL`), Access-Register mode / dataspaces (`SAC 512` / `DSPSERV` / `ALESERV`), allocations aligned past 16 bytes (`memalign(32)`+), and Enterprise COBOL `TEST`/ADATA symbol tables (use `pdec <addr> <len>` for raw `COMP-3`/zoned fields).

---

## Quickstarts

### 1. zopen / Open-Source C, C++, Python, Perl, Node
```bash
zopen install valgrind
valgrind --leak-check=full --track-origins=yes ./myprog arg1
valgrind --tool=helgrind ./my_threaded_app
valgrind --tool=massif ./myprog && ms_print massif.out.*
```
Compile C/C++ with `-g` for source file/line numbers and historical local variables.

### 2. Batch JCL, Mainframe S0C4/S0C7, MVS Datasets & VSAM
- Sample batch JCL is installed at `$ZOPEN_INSTALL_DIR/share/valgrind/valgrind.jcl` (see [`rewind/valgrind.jcl`](rewind/valgrind.jcl)).
- Daemon standby mode (zero trace writes until `SIGUSR1` toggles recording ON/OFF; works even if the daemon has no `SIGUSR1` handler):
  ```bash
  valgrind --tool=rewind --fast=yes --record-on-signal=USR1 --save=daemon.%p.rw ./my_daemon
  kill -USR1 <pid>   # arm capture
  kill -USR1 <pid>   # pause capture & write snapshot
  ```
- Inspecting an existing static IBM LE `CEEDUMP` or IPCS 4160B FBS dump:
  ```bash
  valgrind-rewind --dump CEEDUMP
  ```

### 3. Workstation Replay on macOS / Linux (CLI, VS Code DAP, GDB, MCP)
`.rw` traces are **binary** (endian-independent with `ZRWZ` compression). Always transfer them in **binary mode** (`scp`, `sftp`, or `FTP BINARY` â never ASCII text transfer):
```bash
# Build portable viewer on macOS/Linux
cc -O2 -o valgrind-rewind rewind/valgrind_rewind.c rewind/rw_dap.c rewind/rw_gdb.c

# Interactive CLI / doctor check
./valgrind-rewind --doctor crash.rw
./valgrind-rewind crash.rw

# VS Code Debug Adapter (or set "sshHost" in launch.json to replay directly on z/OS)
./valgrind-rewind --dap

# AI coding agent MCP server (stdio JSON-RPC)
python3 rewind/mcp_server.py
```

---

## Building from Source (zopen)
```bash
zopen build -vv
```
See [`rewind/README.md`](rewind/README.md) for the full Rewind guide, [`rewind/vscode/README.md`](rewind/vscode/README.md) for VS Code setup, and [`patches/README.md`](patches/README.md) for z/OS porting internals and architecture notes.

## License
Valgrind and this z/OS port (including `rewind/`) are licensed under the **GNU General Public License v2 or later** (`GPL-2.0-or-later`), matching upstream Valgrind.
