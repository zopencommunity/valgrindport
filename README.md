# Valgrind

Valgrind is an instrumentation framework for building dynamic analysis tools.

This port runs valgrind's **memcheck** natively on z/OS, on ordinary
z/OS programs (64-bit, XPLINK, LE), built as they are:

```bash
valgrind --leak-check=full --track-origins=yes ./myprog args
```

It finds what memcheck finds on Linux:
- reads and writes outside heap blocks;
- use after free;
- uses of uninitialised memory, on the heap and the stack, with
  `--track-origins` saying where it came from;
- system calls given uninitialised buffers;
- invalid frees;
- leaks: definitely, indirectly and possibly lost, and still reachable.

Errors come with XPLINK stack traces and function names. Programs may
use threads and signals.

How it works: valgrind's z/Architecture translator (VEX) and memcheck's
instrumentation are valgrind's own, built for z/OS. They run inside
`zvex`, a small core in place of valgrind's coregrind, which doesn't
have a z/OS layer yet. `patches/README.md` has the details.

# Installation and Usage

Use the zopen package manager ([QuickStart Guide](https://zopen.community/#/Guides/QuickStart)) to install:
```bash
zopen install valgrind
```

# Building from Source

1. Clone the repository:
```bash
git clone https://github.com/zopencommunity/valgrindport.git
cd valgrindport
```
2. Build using zopen:
```bash
zopen build -vv
```

See the [zopen porting guide](https://zopen.community/#/Guides/Porting) for more details.

# Documentation

- `valgrind --help`, and `patches/README.md` for how the port works.
- Options as valgrind's:
  - `--tool=memcheck|none`
  - `--leak-check=no|summary|full`
  - `--track-origins=yes`
  - `--suppressions=FILE`, `--gen-suppressions=yes`
  - `--error-exitcode=N`
  - `--log-file=FILE`
  - `-q`
- Default suppressions: `le.supp` covers LE's own code; `zoslib.supp`
  covers known zoslib bugs.


# Troubleshooting

- A program is run through LE's `dlopen` and its `main`. The program's
  own LE start-up isn't run, so its `#pragma runopts` are not used.
- LE's pthread synchronisation, signal sending and masking run
  natively, not translated.
- A program stuck in a loop stops on `timeout -s KILL`.
- `ZVEX_SYSTRACE=1` and `ZVEX_SCHEDTRACE=1` trace services, native
  instructions and threads. `ZVEX_ARENA_MB` sizes zvex's own storage
  (1024 MB by default).

# Contributing
Contributions are welcome! Please follow the [zopen contribution guidelines](https://github.com/zopencommunity/meta/blob/main/CONTRIBUTING.md).
