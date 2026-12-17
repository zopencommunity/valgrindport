# Valgrind Rewind for VS Code (z/OS Time-Travel Debugger)

Time-travel, reverse-watchpoint, and z/OS mainframe post-mortem debugging for `.rw` traces, IBM LE `CEEDUMP` files, and IPCS 4160B FBS dumps captured on z/OS.

## Features
- **Native Step Back & Reverse Continue** (full VEX instruction/source-line/memory rollback).
- **Data Breakpoints (Reverse Watchpoints)** & expandable DWARF struct/pointer/array trees.
- **Mainframe Debug Console commands** (automatically updates editor cursor & call stack when moving in time):
  - `abend` â `S0Cx`/`CEE32xx` classification + Auto-blame + Auto-`S0C7` packed-decimal blame
  - `dsn [N]` / `rdsn [pat|err|1708]` â MVS `SVC 99 DYNALLOC` / `OPEN` / `CLOSE` / `BLDL` / `STOW` timeline & reverse jump
  - `pdec <expr> [len]` â IBM `COMP-3` Packed Decimal (`S0C7` nibble check) & EBCDIC Zoned Decimal
  - `zos [N]` / `rzos [pat]` â `SAM31`/`SAM64`, `BSM`/`BASSM`, `PC`, `SVC` transitions
  - `caa` / `dsa` / `ipcs` â LE CAA (`$r12`), XPLINK-64 DSA chain, below/above-2GB-bar storage map
  - `procs` / `child <pid>` â multi-process `fork()`/`spawn()`/`PRE_EXEC` trace tree switching

## Packaging as `.vsix`
```sh
python3 build-vsix.py
code --install-extension valgrind-rewind-0.15.0.vsix
```
