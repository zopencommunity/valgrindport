#!/bin/sh
# End-to-end showcase of Valgrind Rewind on z/OS:
#   1. Builds a small crash reproducer with DWARF debug info
#   2. Records the S0C4 crash into a portable compressed .rw trace
#   3. Demonstrates offline reverse-watchpoint, auto-blame, z/OS abend/CEEDUMP/DSA/IPCS/CAA
set -e

WORK="${1:-/tmp/rewind_demo}"
mkdir -p "$WORK"
cd "$WORK"

cat > demo_bug.c << 'EOF'
#include <stdio.h>
#include <stdlib.h>

typedef struct Node {
   int id;
   int* target;
} Node;

static Node g_node = { 1, NULL };

static __attribute__((noinline)) void corrupt_pointer(Node* n) {
   n->target = (int*)(unsigned long)0xdeadbeefUL; /* bug: invalid pointer */
}

static __attribute__((noinline)) int use_node(Node* n) {
   return *(n->target); /* S0C4 / SIGSEGV here */
}

int main(void) {
   int ok = 42;
   g_node.target = &ok;
   corrupt_pointer(&g_node);
   return use_node(&g_node);
}
EOF

echo "=== 1. Compiling demo_bug.c (64-bit XPLINK ASCII + DWARF) ==="
clang -m64 -g -fzos-le-char-mode=ascii -o demo_bug demo_bug.c

echo "=== 2. Recording S0C4 crash with valgrind --tool=rewind --save=demo.rw ==="
rm -f demo.rw demo.ceedump
valgrind --tool=rewind --compress=yes --save=demo.rw ./demo_bug || true

echo "=== 3. Offline time-travel analysis (valgrind-rewind demo.rw) ==="
valgrind-rewind -q demo.rw -c \
  "abend; p g_node; rw g_node.target; p g_node; dsa; caa; ipcs; ceedump demo.ceedump; q"

echo "=== 4. Re-opening exported LE CEEDUMP with valgrind-rewind --dump ==="
valgrind-rewind -q --dump demo.ceedump -c "abend; bt; regs; q"

echo ""
echo "Demo artifacts in $WORK:"
ls -lh "$WORK/demo.rw" "$WORK/demo.ceedump"
echo "Tip: copy $WORK/demo.rw to macOS/Linux and open with 'valgrind-rewind demo.rw' or VS Code DAP!"
