#!/bin/bash
# coregrind/tests/run.sh MEMCHECK [LIBDIR]
# Valgrind's own core and memcheck on z/OS (coregrind/build.sh makes
# MEMCHECK, memcheck-s390x-zos): the planted bugs are found, and real
# programs run clean. LIBDIR holds default.supp (zvex's le.supp and
# zoslib.supp). Prints one line per check, "ok" or "DIFFERENT".
set -u
MC=$1
LIB=${2:-$(cd "$(dirname "$0")/../../zvex" && pwd)}
T=$(mktemp -d)
here=$(cd "$(dirname "$0")" && pwd)
trap 'rm -rf "$T"' EXIT
cat "$LIB"/le.supp "$LIB"/zoslib.supp > "$T/default.supp" 2>/dev/null
export VALGRIND_LAUNCHER=valgrind VALGRIND_LIB=$T
check() { if eval "$2"; then echo "[ ok ] $1"; else echo "[DIFFERENT] $1"; fi; }
cd "$T"
for p in mcbugs svcdef threads writeuninit; do
  clang -m64 -fzos-le-char-mode=ascii -D_XOPEN_SOURCE=600 -D_EXT -o $p "$here/$p.c" || exit 2
done
"$MC" --leak-check=full ./mcbugs > mcbugs.out 2>&1
check "mcbugs: 4 errors" 'grep -q "ERROR SUMMARY: 4 errors" mcbugs.out'
check "mcbugs: overflow" 'grep -q "0 bytes after a block of size 40" mcbugs.out'
check "mcbugs: leak" 'grep -q "definitely lost: 100 bytes in 1 blocks" mcbugs.out'
"$MC" ./svcdef > svcdef.out 2>&1
check "svcdef: clean" 'grep -q "ERROR SUMMARY: 0 errors" svcdef.out'
"$MC" ./threads > threads.out 2>&1
check "threads: total" 'grep -q "total 4000 values 60" threads.out'
check "threads: 1 error" 'grep -q "ERROR SUMMARY: 1 errors" threads.out'
if command -v gzip >/dev/null; then
  cp "$here/mcbugs.c" data.txt
  "$MC" -q "$(command -v gzip)" -c data.txt > data.gz 2> gzip.err
  check "gzip: output" 'gzip -dc data.gz | cmp -s - data.txt'
  check "gzip: clean" '! grep -q "Invalid\|uninitialised" gzip.err'
fi
if command -v jq >/dev/null; then
  printf '{"a":[1,2,3]}\n' > j.json
  "$MC" --leak-check=full "$(command -v jq)" -c '.a|map(.*2)' j.json > jq.out 2>&1
  check "jq: output" 'grep -q "^\[2,4,6\]" jq.out'
  check "jq: clean" 'grep -q "ERROR SUMMARY: 0 errors" jq.out'
fi
if command -v xz >/dev/null; then
  cp "$here/mcbugs.c" xzdata.txt
  "$MC" -q "$(command -v xz)" -T4 -c xzdata.txt > xzdata.xz 2> xz.err
  check "xz -T4: output" 'xz -dc xzdata.xz | cmp -s - xzdata.txt'
  check "xz -T4: clean" '! grep -q "Invalid\|uninitialised" xz.err'
fi
"$MC" ./writeuninit > writeuninit.out 2>&1
check "writeuninit: param" 'grep -q "Syscall param write(buf) points to uninitialised" writeuninit.out'
check "writeuninit: 1 error" 'grep -q "ERROR SUMMARY: 1 errors" writeuninit.out'
if [ -f "$LIB/sig.c" ]; then
  clang -m64 -fzos-le-char-mode=ascii -D_ALL_SOURCE=1 -o sig "$LIB/sig.c" || exit 2
  "$MC" --leak-check=full ./sig > sig.out 2>&1
  check "sig: handlers" 'grep -q "sig: usr1 .*, alrm .*, spun yes" sig.out'
  check "sig: atexit" 'grep -q "sig: atexit handler ran" sig.out'
fi
clang -m64 -fzos-le-char-mode=ebcdic -o ebcdic "$here/ebcdic.c" || exit 2
VG_EBC_TEST=ok "$MC" --leak-check=full ./ebcdic hello > ebcdic.out 2> ebcdic.err
check "ebcdic: output" 'grep -q "ebcdic: argc=2 arg1=hello env=ok p=hi" ebcdic.out'
check "ebcdic: clean" 'grep -q "ERROR SUMMARY: 0 errors" ebcdic.err'
clang -m64 -fzos-le-char-mode=ascii -o errno_snap "$here/errno_snap.c" || exit 2
"$MC" --leak-check=full ./errno_snap > errno_snap.out 2>&1
check "errno_snap: clean" 'grep -q "errno_snap: ok entries=" errno_snap.out && grep -q "ERROR SUMMARY: 0 errors" errno_snap.out'
clang -m64 -fzos-le-char-mode=ascii -o fork_bal "$here/fork_bal.c" || exit 2
"$MC" --leak-check=full ./fork_bal > fork_bal.out 2>&1
check "fork_bal: clean" 'grep -q "fork_bal: fp=123.456 child_rc=7" fork_bal.out && [ "$(grep -c "ERROR SUMMARY: 0 errors" fork_bal.out)" -eq 2 ]'
clang -m64 -fzos-le-char-mode=ascii -o realloc_sig "$here/realloc_sig.c" || exit 2
"$MC" --leak-check=full ./realloc_sig > realloc_sig.out 2>&1
check "realloc_sig: clean" 'grep -q "realloc_sig: sum=.* hits=2 uc=1 w=1" realloc_sig.out && grep -q "ERROR SUMMARY: 0 errors" realloc_sig.out'
clang -m64 -fzos-le-char-mode=ascii -o amode31 "$here/amode31.c" || exit 2
"$MC" --leak-check=full ./amode31 > amode31.out 2>&1
check "amode31: clean" 'grep -q "amode31: res=0x6688aacc" amode31.out && grep -q "ERROR SUMMARY: 0 errors" amode31.out'
clang -m64 -fzos-le-char-mode=ascii -D_XOPEN_SOURCE=600 -o io_bigframe "$here/io_bigframe.c" || exit 2
"$MC" --leak-check=full ./io_bigframe > io_bigframe.out 2>&1
check "io_bigframe: clean" 'grep -q "io_bigframe: io=1 m=.* th=1" io_bigframe.out && grep -q "ERROR SUMMARY: 0 errors" io_bigframe.out'
"$MC" ./io_bigframe uninit > io_bigframe_u.out 2>&1
check "io_bigframe: uninit send" 'grep -q "Syscall param send(buf) points to uninitialised" io_bigframe_u.out && grep -q "ERROR SUMMARY: 1 errors" io_bigframe_u.out'
clang -m64 -fzos-le-char-mode=ascii -D_XOPEN_SOURCE=600 -o rwlock_segv "$here/rwlock_segv.c" || exit 2
"$MC" --leak-check=full ./rwlock_segv > rwlock_segv.out 2>&1
check "rwlock_segv: clean" 'grep -q "rwlock_segv: val=300" rwlock_segv.out && grep -q "rwlock_segv: caught SIGSEGV ok" rwlock_segv.out && grep -q "ERROR SUMMARY: 0 errors" rwlock_segv.out'
if [ -x "$LIB/crash" ]; then
  "$MC" "$LIB/crash" > crash.out 2>&1 || true
  check "crash: SIGSEGV report" 'grep -q "Process terminating with default action of signal 11 (SIGSEGV)" crash.out && grep -q "ERROR SUMMARY: 1 errors" crash.out'
fi
clang -m64 -fzos-le-char-mode=ascii -D_XOPEN_SOURCE=600 -o granularity "$here/granularity.c" || exit 2
"$MC" --leak-check=full ./granularity > gran_clean.out 2>&1
check "granularity: clean" 'grep -q "granularity: clean ok=1" gran_clean.out && grep -q "ERROR SUMMARY: 0 errors" gran_clean.out'
"$MC" ./granularity underflow > gran_uf.out 2>&1
check "granularity: underflow" 'grep -q "1 bytes before a block of size 32" gran_uf.out && grep -q "16 bytes before a block of size 32" gran_uf.out && grep -q "ERROR SUMMARY: 2 errors" gran_uf.out'
"$MC" ./granularity stack > gran_st.out 2>&1
check "granularity: stack reuse" 'grep -q "Conditional jump or move depends on uninitialised" gran_st.out && grep -q "reuse_uninit_stack" gran_st.out && grep -q "ERROR SUMMARY: 1 errors" gran_st.out'
"$MC" ./granularity syscall > gran_sc.out 2>&1
check "granularity: BPX4 params" 'grep -q "Syscall param setsockopt(optval) points to uninitialised" gran_sc.out && grep -q "Syscall param sendmsg(msg.msg_iov\[i\]) points to uninitialised" gran_sc.out && grep -q "ERROR SUMMARY: 2 errors" gran_sc.out'
if clang -m64 -g -fzos-le-char-mode=ascii -fPIC -shared -o libdwarf_dll.so "$here/dwarf_dll.c" \
   && [ -s libdwarf_dll.x ] \
   && clang -m64 -O2 -g -fzos-le-char-mode=ascii -o dwarf_lines "$here/dwarf_lines.c" libdwarf_dll.x; then
  LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$MC" ./dwarf_lines > dwarf_inl.out 2>&1
  check "dwarf: exe+inline lines" 'grep -q "inline_overflow (.*dwarf_lines\.c:15)" dwarf_inl.out && grep -q "outer_caller (.*dwarf_lines\.c:22)" dwarf_inl.out && grep -q "outer_caller (.*dwarf_lines\.c:20)" dwarf_inl.out && grep -q "main (.*dwarf_lines\.c:33)" dwarf_inl.out'
  LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$MC" ./dwarf_lines dll > dwarf_dll.out 2>&1
  check "dwarf: shared DLL lines" 'grep -q "dwarf_dll_bug (.*dwarf_dll\.c:9)" dwarf_dll.out && grep -q "dwarf_dll_bug (.*dwarf_dll\.c:8)" dwarf_dll.out && grep -q "main (.*dwarf_lines\.c:29)" dwarf_dll.out'
else
  echo "[DIFFERENT] dwarf: exe+inline lines"
  echo "[DIFFERENT] dwarf: shared DLL lines"
fi
if clang -m64 -fzos-le-char-mode=ascii -fPIC -shared -o libimpdll2.so "$here/impdll2.c" \
   && [ -s libimpdll2.x ] \
   && clang -m64 -fzos-le-char-mode=ascii -fPIC -shared -o libimpdll1.so "$here/impdll1.c" libimpdll2.x \
   && [ -s libimpdll1.x ] \
   && clang -m64 -fzos-le-char-mode=ascii -o impdll "$here/impdll.c" libimpdll1.x \
   && clang -m64 -fzos-le-char-mode=ascii -DLAZY_MODE -o impdll_lazy "$here/impdll.c" \
   && clang -m64 -fzos-le-char-mode=ascii -DRELOAD_MODE -o impdll_reload "$here/impdll.c"; then
  LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$MC" --leak-check=full ./impdll > impdll.out 2>&1
  check "impdll: direct+transitive" 'grep -q "impdll: r=0x96" impdll.out && grep -q "definitely lost: 432 bytes in 2 blocks" impdll.out && grep -q "still reachable: 5,244 bytes in 4 blocks" impdll.out'
  check "impdll: objname" 'grep -q "dll2_work (in .*libimpdll2.so)" impdll.out && grep -q "dll1_work (in .*libimpdll1.so)" impdll.out && grep -q "main (in .*impdll)" impdll.out'
  LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$MC" --leak-check=full ./impdll_lazy 1 > impdll_lazy.out 2>&1
  check "impdll: lazy+overflow" 'grep -q "Invalid write of size 1" impdll_lazy.out && grep -q "definitely lost: 432 bytes in 2 blocks" impdll_lazy.out && grep -q "still reachable: 5,244 bytes in 4 blocks" impdll_lazy.out'
  LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$MC" --leak-check=full ./impdll_reload > impdll_reload.out 2>&1
  check "impdll: dlclose+reload" 'grep -q "impdll: r=0x96" impdll_reload.out && grep -q "dll2_work (in .*libimpdll2.so)" impdll_reload.out && grep -q "Invalid write of size 1" impdll_reload.out'
else
  echo "[DIFFERENT] impdll: direct+transitive"
  echo "[DIFFERENT] impdll: objname"
  echo "[DIFFERENT] impdll: lazy+overflow"
  echo "[DIFFERENT] impdll: dlclose+reload"
fi
BDIR=$(cd "$(dirname "$MC")" && pwd)
if [ -x "$BDIR/none-s390x-zos" ]; then
  "$BDIR/none-s390x-zos" ./svcdef > none.out 2>&1
  check "none: runs" 'grep -q "Nulgrind" none.out && grep -q "read 64 64" none.out'
fi
if [ -x "$BDIR/massif-s390x-zos" ]; then
  "$BDIR/massif-s390x-zos" --massif-out-file=massif.out ./mcbugs > massif.err 2>&1
  check "massif: heap profile" 'grep -q "^snapshot=" massif.out && grep -q "^mem_heap_B=[1-9]" massif.out'
fi
if [ -x "$BDIR/cachegrind-s390x-zos" ]; then
  "$BDIR/cachegrind-s390x-zos" --cachegrind-out-file=cg.out ./svcdef > cg.err 2>&1
  check "cachegrind: I refs" 'grep -q "I refs:" cg.err && [ -s cg.out ]'
fi
if [ -x "$BDIR/callgrind-s390x-zos" ]; then
  "$BDIR/callgrind-s390x-zos" --callgrind-out-file=clg.out ./svcdef > clg.err 2>&1
  check "callgrind: profile" 'grep -q "I   refs:" clg.err && grep -q "^# callgrind format" clg.out'
fi
if [ -x "$BDIR/dhat-s390x-zos" ]; then
  "$BDIR/dhat-s390x-zos" --dhat-out-file=dhat.out ./mcbugs > dhat.err 2>&1
  check "dhat: heap profile" 'grep -q "Total:" dhat.err && grep -q "\"dhatFileVersion\"" dhat.out && grep -q "\"ftbl\"" dhat.out'
fi
if [ -x "$BDIR/helgrind-s390x-zos" ] && [ -f "$here/helgrind_test.c" ]; then
  clang -m64 -g -fzos-le-char-mode=ascii -D_XOPEN_SOURCE=600 -D_UNIX03_THREADS -o helgrind_test "$here/helgrind_test.c" || exit 2
  "$BDIR/helgrind-s390x-zos" ./helgrind_test > hg_clean.out 2>&1
  check "helgrind: synced clean" 'grep -q "helgrind clean: cnt=200 heap=200 handoff=777 rw=42 ret=123" hg_clean.out && grep -q "ERROR SUMMARY: 0 errors" hg_clean.out'
  "$BDIR/helgrind-s390x-zos" ./helgrind_test race > hg_race.out 2>&1
  check "helgrind: data race" 'grep -q "Possible data race" hg_race.out && grep -q "race_worker (.*helgrind_test\.c:" hg_race.out'
  "$BDIR/helgrind-s390x-zos" ./helgrind_test lockorder > hg_lo.out 2>&1
  check "helgrind: lock order" 'grep -q "violated" hg_lo.out && grep -q "lo_t2 (.*helgrind_test\.c:" hg_lo.out'
  "$BDIR/helgrind-s390x-zos" ./helgrind_test holdexit > hg_he.out 2>&1
  check "helgrind: lock held on exit" 'grep -q "Exiting thread still holds 1 lock" hg_he.out'
fi
if [ -x "$BDIR/drd-s390x-zos" ] && [ -x ./helgrind_test ]; then
  "$BDIR/drd-s390x-zos" ./helgrind_test > drd_clean.out 2>&1
  check "drd: synced clean" 'grep -q "helgrind clean: cnt=200 heap=200 handoff=777 rw=42 ret=123" drd_clean.out && grep -q "ERROR SUMMARY: 0 errors" drd_clean.out'
  "$BDIR/drd-s390x-zos" ./helgrind_test race > drd_race.out 2>&1
  check "drd: data race" 'grep -q "Conflicting " drd_race.out && grep -q "race_worker (.*helgrind_test\.c:" drd_race.out'
  "$BDIR/drd-s390x-zos" ./helgrind_test holdexit > drd_he.out 2>&1
  check "drd: lock held on exit" 'grep -q "Mutex still locked at thread exit" drd_he.out'
fi
if [ -x "$BDIR/rewind-s390x-zos" ] && [ -f "$here/rewind_test.c" ]; then
  clang -m64 -g -fzos-le-char-mode=ascii -o rewind_test "$here/rewind_test.c" || exit 2
  # Crash post-mortem: automatic source context + auto-blame + stores leading up to SIGSEGV
  "$BDIR/rewind-s390x-zos" ./rewind_test crash > rw_crash.out 2>&1 || true
  check "rewind: crash post-mortem + auto-blame" 'grep -q "Rewind stopped on fatal signal 11" rw_crash.out && grep -q "Auto-blame: register .* holds unreadable address 0xdeadbeef" rw_crash.out && grep -q "crash_use (.*rewind_test\.c:" rw_crash.out && grep -q "step_corrupt (.*rewind_test\.c:" rw_crash.out && grep -q "=>.*rw_target = 0x00000000deadbeefULL" rw_crash.out'
  # Scripted find + reverse watchpoint + memory rollback + forward replay + dual ASCII/EBCDIC x
  "$BDIR/rewind-s390x-zos" --commands="find 0xdeadbeef; x; rw; x; rw; x; fw; x; q" ./rewind_test > rw_script.out 2>&1
  check "rewind: reverse watchpoint + memory rollback" 'grep -q "Found write of 0xdeadbeef" rw_script.out && grep -q "step_corrupt (.*rewind_test\.c:" rw_script.out && grep -q "step_update (.*rewind_test\.c:" rw_script.out && grep -q "step_init (.*rewind_test\.c:" rw_script.out && grep -q "33333333 44444444" rw_script.out && grep -q "A|3333DDDD|" rw_script.out && grep -q "11111111 22222222" rw_script.out'
  check "rewind: forward replay" 'grep -q "Forward watchpoint hit" rw_script.out && grep -q "11111111 22222222" rw_script.out'
  # Scripted regs + list + EBCDIC dump + diff + --dump-on-nonzero
  "$BDIR/rewind-s390x-zos" --commands="regs; find 0xc8e3e3d740c1c2c3; fw; x; list 1; diff ns; q" ./rewind_test > rw_v2.out 2>&1
  "$BDIR/rewind-s390x-zos" --dump-on-nonzero=yes ./rewind_test > rw_ok.out 2>&1
  "$BDIR/rewind-s390x-zos" --dump-on-nonzero=yes ./rewind_test nonzero > rw_nz.out 2>&1 || true
  check "rewind: regs + ebcdic + diff + nonzero" 'grep -q "Stop-point GPR snapshot" rw_v2.out && grep -q "r10=0x" rw_v2.out && grep -q "E|HTTP ABC|" rw_v2.out && grep -q "=>.*rw_ebcdic" rw_v2.out && grep -q "Memory diff" rw_v2.out && ! grep -q "Rewind summary" rw_ok.out && grep -q "Rewind summary on non-zero exit (7)" rw_nz.out'
  # Rewind v0.3: --app-only + --record-from + historical function-entry GPRs + resumable --stop-at (c)
  "$BDIR/rewind-s390x-zos" --app-only=yes --record-from=step_update --commands="find 0xdeadbeef; rw; regs; status; q" ./rewind_test > rw_v3a.out 2>&1
  "$BDIR/rewind-s390x-zos" --app-only=yes --stop-at=step_update --commands="regs; c" ./rewind_test crash > rw_v3b.out 2>&1 || true
  check "rewind: app-only + record-from + hist regs + continue" 'grep -q "Rewind: recording started at .step_update." rw_v3a.out && grep -q "Historical GPR snapshot at function entry" rw_v3a.out && grep -q "r1 =0x123456789abcdef0" rw_v3a.out && grep -q "noop_elided=" rw_v3a.out && grep -q "Resuming execution from .step_update." rw_v3b.out && grep -q "Auto-blame: register .* holds unreadable address 0xdeadbeef" rw_v3b.out'
  # Rewind v0.4: --fast=yes + calls + goto-fn + multi-hop blame + heap alloc/free lifecycle
  "$BDIR/rewind-s390x-zos" --fast=yes --commands="calls 12; gf step_update; blame 0xdeadbeef; blame 0xfeedfacecafebeef; heap; q" ./rewind_test > rw_v4.out 2>&1
  check "rewind: fast + calls + goto-fn + blame + heap" 'grep -q "Recent function calls" rw_v4.out && grep -q "Jumped to call .step_update." rw_v4.out && grep -q "args: r1=0x123456789abcdef0" rw_v4.out && grep -q "\[hop 1\].*write of 0xdeadbeef" rw_v4.out && grep -q "\[hop 2\] prior write" rw_v4.out && grep -q "Heap block:.*64B block" rw_v4.out && grep -q "FREED.*step_heap" rw_v4.out'
  # Rewind v0.5 adversarial regressions: >64K heap realloc, quarantine rewind+continue, mprotect(PROT_READ) writability, multithreaded >4KB syscall + child dlsym
  if [ -f "$here/rewind_adv_test.c" ]; then
    clang -m64 -g -fzos-le-char-mode=ascii -D_XOPEN_SOURCE=600 -o rewind_adv_test "$here/rewind_adv_test.c" || exit 2
    "$BDIR/rewind-s390x-zos" --fast=yes ./rewind_adv_test heap70k > rw_adv_h70.out 2>&1
    check "rewind: adv 70k allocs + realloc" 'grep -q "heap70k OK" rw_adv_h70.out'
    "$BDIR/rewind-s390x-zos" --fast=yes --stop-at=adv_checkpoint --commands="find 0xaabbccdd11223344; x; c" ./rewind_adv_test quarantine > rw_adv_quar.out 2>&1
    check "rewind: adv quarantine rewind + continue" 'grep -q "Found write of 0xaabbccdd11223344" rw_adv_quar.out && grep -q "11111111 22222222" rw_adv_quar.out && grep -q "Resuming execution from .adv_checkpoint." rw_adv_quar.out && grep -q "quarantine OK" rw_adv_quar.out'
    "$BDIR/rewind-s390x-zos" --commands="b 10; status; find 0xcafebabe12345678; q" ./rewind_adv_test mprotect_ro > rw_adv_mpr.out 2>&1 || true
    check "rewind: adv mprotect(PROT_READ) safe rewind" 'grep -q "Rewind stopped on fatal signal 11" rw_adv_mpr.out && grep -q "Found write of 0xcafebabe12345678" rw_adv_mpr.out && ! grep -q -- "-> 0xdead0000bad00000" rw_adv_mpr.out'
    "$BDIR/rewind-s390x-zos" --fast=yes --commands="blame 0x7766554433221101; blame 0x7766554433221102; find 0x7766554433221101; bt; goto badarg; q" ./rewind_adv_test mthread > rw_adv_mt.out 2>&1
    check "rewind: adv mthread >4KB syscall + child dlsym" 'grep -q "mthread OK: sym0=0 sym1=0 n0=8192 n1=8192 r0=10 r1=20" rw_adv_mt.out && grep -q "write of 0x7766554433221101" rw_adv_mt.out && grep -q "write of 0x7766554433221102" rw_adv_mt.out && grep -q "syscall:" rw_adv_mt.out && grep -q "goto: invalid sequence number" rw_adv_mt.out'
  fi
  # Rewind v0.6: DWARF symbolic vars/locals + rn/rfin/bookmarks + persistent .rw save + offline valgrind-rewind
  "$BDIR/rewind-s390x-zos" --watch=rw_target --commands="vars rw_; p rw_target; rw rw_target; p rw_target; mark m1; gf step_update; locals; rn; rfin; marks; jump m1; q" ./rewind_test > rw_v6_sym.out 2>&1
  check "rewind: v0.6 DWARF vars/locals + rn/rfin/marks" 'grep -q "rw_target (global, 8B @ 0x.* = 0xdeadbeef" rw_v6_sym.out && grep -q "rw_target (global, 8B @ 0x.* = 0x3333333344444444" rw_v6_sym.out && grep -q "tag (local, 8B @ 0x" rw_v6_sym.out && grep -q "Reverse-finished to caller" rw_v6_sym.out && grep -q "Jumped to bookmark .m1." rw_v6_sym.out'
  RW_VIEW=""
  if [ -x "$BDIR/valgrind-rewind" ]; then
    RW_VIEW="$BDIR/valgrind-rewind"
  elif [ -x "$(dirname "$BDIR")/../bin/valgrind-rewind" ]; then
    RW_VIEW="$(dirname "$BDIR")/../bin/valgrind-rewind"
  elif command -v valgrind-rewind >/dev/null 2>&1; then
    RW_VIEW="$(command -v valgrind-rewind)"
  fi
  if [ -n "$RW_VIEW" ]; then
    "$BDIR/rewind-s390x-zos" --save=rw_crash.rw ./rewind_test crash > rw_v6_save.out 2>&1 || true
    "$RW_VIEW" rw_crash.rw -c "status; p rw_target; rw rw_target; p rw_target; x rw_target; calls; threads; q" > rw_v6_off.out 2>&1
    check "rewind: v0.6 save .rw + offline valgrind-rewind" 'grep -q "saved trace .rw_crash.rw." rw_v6_save.out && grep -q "Auto-blame: register .* holds bad address 0xdeadbeef" rw_v6_off.out && grep -q "rw_target (global, 8B @ 0x.* = 0xdeadbeef" rw_v6_off.out && grep -q "rw_target (global, 8B @ 0x.* = 0x3333333344444444" rw_v6_off.out && grep -q "A|3333DDDD|" rw_v6_off.out && grep -q "Recorded threads" rw_v6_off.out'
    if [ -x ./rewind_adv_test ]; then
      "$BDIR/rewind-s390x-zos" --fast=yes --save=rw_mt.rw --commands="syscalls; threads; q" ./rewind_adv_test mthread > rw_v6_mt_save.out 2>&1
      "$RW_VIEW" rw_mt.rw -c "syscalls; threads; blame 0x7766554433221101; q" > rw_v6_mt_off.out 2>&1
      check "rewind: v0.6 offline syscalls + threads" 'grep -q "len=8192" rw_v6_mt_save.out && grep -q "len=8192" rw_v6_mt_off.out && grep -q "T2" rw_v6_mt_off.out && grep -q "write of 0x7766554433221101" rw_v6_mt_off.out'
    fi
    if command -v python3 >/dev/null 2>&1 && [ -f "$here/test_rewind_proto.py" ]; then
      python3 "$here/test_rewind_proto.py" "$RW_VIEW" rw_crash.rw > rw_proto.out 2>&1
      check "rewind: v0.7 VS Code DAP + GDB RSP reverse" 'grep -q "DAP OK" rw_proto.out && grep -q "GDB OK" rw_proto.out'
    else
      # Pure-shell DAP protocol test (no python3 required on z/OS)
      dap_msg() { printf "Content-Length: %d\r\n\r\n%s" "${#1}" "$1"; }
      {
        dap_msg '{"seq":1,"type":"request","command":"initialize","arguments":{"adapterID":"valgrind-rewind"}}'
        dap_msg '{"seq":2,"type":"request","command":"launch","arguments":{"trace":"rw_crash.rw"}}'
        dap_msg '{"seq":3,"type":"request","command":"configurationDone"}'
        dap_msg '{"seq":4,"type":"request","command":"stackTrace","arguments":{"threadId":1}}'
        dap_msg '{"seq":5,"type":"request","command":"variables","arguments":{"variablesReference":1}}'
        dap_msg '{"seq":6,"type":"request","command":"dataBreakpointInfo","arguments":{"name":"rw_target"}}'
        dap_msg '{"seq":7,"type":"request","command":"evaluate","arguments":{"expression":"rw rw_target","context":"repl"}}'
        dap_msg '{"seq":8,"type":"request","command":"variables","arguments":{"variablesReference":1}}'
        dap_msg '{"seq":9,"type":"request","command":"disconnect"}'
      } | "$RW_VIEW" --dap > rw_dap.out 2>&1
      check "rewind: v0.7 VS Code DAP reverse" 'grep -q "\"supportsStepBack\":true" rw_dap.out && grep -q "\"crash_use\"" rw_dap.out && grep -q "0xdeadbeef" rw_dap.out && grep -q "0x3333333344444444" rw_dap.out'
    fi
    # Rewind v0.8: DWARF C expressions (*p, ->, ., []), historical-frame locals, full syscall/lock/signal timeline
    if [ -f "$here/rewind_v8_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v8_test "$here/rewind_v8_test.c" || exit 2
      "$BDIR/rewind-s390x-zos" --save=rw_v8.rw \
        --commands="events 64; syscalls 40; locks 20; signals 10; p *g_head; p g_head->next->val; p g_n1.id; p g_arr[2]; rw g_head->next->val; p g_head->next->val; locals; q" \
        ./rewind_v8_test > rw_v8_live.out 2>&1
      check "rewind: v0.8 live C exprs + hist locals + events" \
        'grep -q "v8 OK: r=243 n2=242 arr2=333 sig=1" rw_v8_live.out && grep -q "label = 0x.* \"head\"" rw_v8_live.out && grep -q "g_head->next->val.* = 0xf2 (242)" rw_v8_live.out && grep -q "g_arr\[2\].* = 0x14d (333)" rw_v8_live.out && grep -q "g_head->next->val.* = 0xc8 (200)" rw_v8_live.out && grep -q "local_acc (local, 4B @ 0x.* = 0x309 (777)" rw_v8_live.out && grep -q "rewind_v8_missing.*ret=-1 errno=" rw_v8_live.out && grep -q "A|HELLO_V8|" rw_v8_live.out && grep -q "LCK\] pthread_mutex_lock" rw_v8_live.out && grep -q "SIG\] SIGUSR1" rw_v8_live.out'
      "$RW_VIEW" rw_v8.rw -c "events 64; syscalls 40; locks 20; signals 10; p *g_head; p g_head->next->val; p g_arr[2]; rw g_head->next->val; p g_head->next->val; locals; q" > rw_v8_off.out 2>&1
      check "rewind: v0.8 offline .rw v2 C exprs + hist locals + events" \
        'grep -q "label = 0x.* \"head\"" rw_v8_off.out && grep -q "g_head->next->val.* = 0xf2 (242)" rw_v8_off.out && grep -q "g_arr\[2\].* = 0x14d (333)" rw_v8_off.out && grep -q "g_head->next->val.* = 0xc8 (200)" rw_v8_off.out && grep -q "local_acc (local, 4B @ 0x.* = 0x309 (777)" rw_v8_off.out && grep -q "rewind_v8_missing.*ret=-1 errno=" rw_v8_off.out && grep -q "A|HELLO_V8|" rw_v8_off.out && grep -q "LCK\] pthread_mutex_lock" rw_v8_off.out && grep -q "SIG\] SIGUSR1" rw_v8_off.out'
      if command -v python3 >/dev/null 2>&1 && [ -f "$here/test_rewind_proto.py" ]; then
        python3 "$here/test_rewind_proto.py" "$RW_VIEW" rw_crash.rw rw_v8.rw > rw_proto_v9.out 2>&1
        check "rewind: v0.9 DAP expandable trees + caller frames" 'grep -q "DAP_V8 OK" rw_proto_v9.out'
      fi
      "$RW_VIEW" rw_v8.rw -c "rsig SIGUSR1; rlock; rsys err; rw g_head->next->val == 242; bt; up; locals; q" > rw_v9_nav.out 2>&1
      check "rewind: v0.9 offline bt/up + rsys/rlock/rsig + cond rw" \
        'grep -q "SIG\] SIGUSR1" rw_v9_nav.out && grep -q "LCK\] pthread_mutex_" rw_v9_nav.out && grep -q "rewind_v8_missing.*errno=" rw_v9_nav.out && grep -q "helper_mutate (rewind_v8_test.c:42)" rw_v9_nav.out && grep -q "Selected frame #1.*main (rewind_v8_test.c:91)" rw_v9_nav.out'
    fi
    # Rewind v0.9: flight-recorder API (rewind.h), --snapshot-sig=USR2, %p PID save, conditional rw, ralloc/rfree
    if [ -f "$here/rewind_v9_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -I"$here/../../rewind" -o rewind_v9_test "$here/rewind_v9_test.c" || exit 2
      rm -f rw_v9_api.*.rw rw_v9_final.rw rw_v9_final.rw.snap*.rw
      "$BDIR/rewind-s390x-zos" --save=rw_v9_final.rw --snapshot-sig=USR2 \
        --commands="marks; rfree g_box; ralloc g_box; rw g_counter == 30; p g_counter; q" \
        ./rewind_v9_test > rw_v9_live.out 2>&1
      V9_API_TRACE=$(ls rw_v9_api.*.rw 2>/dev/null | head -n 1)
      V9_SIG_TRACE=$(ls rw_v9_final.rw.snap*.rw 2>/dev/null | head -n 1)
      check "rewind: v0.9 flight-recorder API + snapshot-sig + cond rw + ralloc/rfree" \
        'grep -q "v9 OK:.*counter=70 mark=1 save=1 usr2=1" rw_v9_live.out && grep -q "before_30" rw_v9_live.out && grep -q "g_counter.* = 0x14 (20)" rw_v9_live.out && grep -q "Jumped to heap FREE" rw_v9_live.out && grep -q "Jumped to heap ALLOC" rw_v9_live.out && [ -n "$V9_API_TRACE" ] && [ -n "$V9_SIG_TRACE" ]'
      if [ -n "$V9_API_TRACE" ] && [ -n "$V9_SIG_TRACE" ]; then
        "$RW_VIEW" "$V9_API_TRACE" -c "p g_counter; q" > rw_v9_api_off.out 2>&1
        "$RW_VIEW" "$V9_SIG_TRACE" -c "p g_counter; q" > rw_v9_sig_off.out 2>&1
        check "rewind: v0.9 live snapshot .rw replay (API=50, USR2=60)" \
          'grep -q "g_counter.* = 0x32 (50)" rw_v9_api_off.out && grep -q "g_counter.* = 0x3c (60)" rw_v9_sig_off.out'
      fi
    fi
    # Rewind v0.10: z/OS errno2/JR decode, [ZOS] AMODE31/64 + F_SETTAG, abend, CEEDUMP export & --dump reload
    if [ -f "$here/rewind_v10_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v10_test "$here/rewind_v10_test.c" || exit 2
      rm -f rw_v10.rw rw_v10_live.ceedump rw_v10_crash.ceedump
      "$BDIR/rewind-s390x-zos" --save=rw_v10.rw \
        --commands="syscalls 64; zos 20; rzos SAM31; ceedump rw_v10_live.ceedump; q" \
        ./rewind_v10_test > rw_v10_live.out 2>&1
      check "rewind: v0.10 live z/OS errno2/JR + F_SETTAG + SAM31/64 + ceedump" \
        'grep -q "v10 OK:" rw_v10_live.out && grep -q "ENOENT.*JRDirNotFound" rw_v10_live.out && grep -q "EISDIR.*JRDirWriteRequest" rw_v10_live.out && grep -q "EBADF.*JRFileNotOpen" rw_v10_live.out && grep -q "F_SETTAG(ccsid=819" rw_v10_live.out && grep -q "ZOS\] SAM31" rw_v10_live.out && grep -q "wrote LE CEEDUMP" rw_v10_live.out'
      "$RW_VIEW" rw_v10.rw -c "syscalls 64; zos 20; rzos SAM31; q" > rw_v10_off.out 2>&1
      check "rewind: v0.10 offline .rw errno2/JR + [ZOS] timeline" \
        'grep -q "ENOENT.*JRDirNotFound" rw_v10_off.out && grep -q "EISDIR.*JRDirWriteRequest" rw_v10_off.out && grep -q "EBADF.*JRFileNotOpen" rw_v10_off.out && grep -q "F_SETTAG(ccsid=819" rw_v10_off.out && grep -q "ZOS\] SAM31" rw_v10_off.out'
      "$RW_VIEW" -q rw_crash.rw -c "abend; ceedump rw_v10_crash.ceedump; q" > rw_v10_abend.out 2>&1
      "$RW_VIEW" -q --dump rw_v10_crash.ceedump -c "abend; bt; regs; x \$r4 32; q" > rw_v10_dump.out 2>&1
      check "rewind: v0.10 abend S0C4/CEE3204S + CEEDUMP export & --dump reload" \
        'grep -q "System Abend : S0C4" rw_v10_abend.out && grep -q "LE Condition: CEE3204S" rw_v10_abend.out && grep -q "System Abend : S0C4" rw_v10_dump.out && grep -q "crash_use (rewind_test.c:41)" rw_v10_dump.out && grep -q "00000000deadbeef" rw_v10_dump.out'
    fi
    # Rewind v0.11: LZ compression, fork() trace trees (procs/child), real IBM CEEDUMP DSA/ipcs, BPX4TTY Memcheck
    if [ -f "$here/rewind_v11_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v11_test "$here/rewind_v11_test.c" || exit 2
      rm -f rw_v11.*.rw CEEDUMP.*
      "$MC" ./rewind_v11_test > mc_v11_tty.out 2>&1
      check "memcheck: BPX4TTY (ttyname) clean" 'grep -q "v11 OK:" mc_v11_tty.out && grep -q "ERROR SUMMARY: 0 errors" mc_v11_tty.out'
      "$BDIR/rewind-s390x-zos" --compress=yes --save="rw_v11.%p.rw" \
        --commands="cdump V11_DSA_CHECK; q" ./rewind_v11_test > rw_v11_run.out 2>&1
      V11_PPID=$(sed -n 's/.*v11 OK: parent=\([0-9]*\) child=\([0-9]*\).*/\1/p' rw_v11_run.out | head -n 1)
      V11_CPID=$(sed -n 's/.*v11 OK: parent=\([0-9]*\) child=\([0-9]*\).*/\2/p' rw_v11_run.out | head -n 1)
      if [ -n "$V11_PPID" ] && [ -n "$V11_CPID" ] && [ -f "rw_v11.${V11_PPID}.rw" ]; then
        "$RW_VIEW" -q "rw_v11.${V11_PPID}.rw" -c "p v11_parent_val; procs; ipcs; dsa; child ${V11_CPID}; p v11_child_val; q" > rw_v11_off.out 2>&1
        check "rewind: v0.11 compressed ZRWZ + fork procs/child + ipcs/dsa" \
          'grep -q "compressed " rw_v11_run.out && grep -q "0x1111000011110000" rw_v11_off.out && grep -q "Child #1" rw_v11_off.out && grep -q "Switched to child trace" rw_v11_off.out && grep -q "0x2222333344445555" rw_v11_off.out && grep -q "XPLINK-64 DSA Chain" rw_v11_off.out && grep -q "IPCS / z/OS Dump Summary" rw_v11_off.out'
      fi
      V11_IBM_CEE=$(ls CEEDUMP.* 2>/dev/null | head -n 1)
      if [ -n "$V11_IBM_CEE" ]; then
        "$RW_VIEW" -q --dump "$V11_IBM_CEE" -c "ipcs; dsa; bt; b 1; q" > rw_v11_ibmcee.out 2>&1
        "$RW_VIEW" --doctor --dump "$V11_IBM_CEE" > rw_v11_ibmcee_doc.out 2>&1
        check "rewind: v0.11 real IBM LE CEEDUMP DSA traceback + storage" \
          'grep -q "ASID:" rw_v11_ibmcee.out && grep -q "vgPlain_zos_trigger_cdump" rw_v11_ibmcee.out && grep -q "CELQLIB" rw_v11_ibmcee.out && grep -q "XPLINK-64 DSA Chain" rw_v11_ibmcee.out && grep -q "unavailable on static CEEDUMP/IPCS dumps" rw_v11_ibmcee.out'
        check "rewind: --doctor classifies static CEEDUMP accurately" \
          'grep -q "Static CEEDUMP/IPCS dump" rw_v11_ibmcee_doc.out && grep -q "Status:    STATIC_DUMP" rw_v11_ibmcee_doc.out'
        rm -f CEEDUMP.*
      fi
    fi
    # Rewind v0.12: unbounded disk-spilled stores, spawn/waitpid, fork+exec PRE_EXEC auto-save, LE CAA ($r12)
    if [ -f "$here/rewind_v12_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v12_test "$here/rewind_v12_test.c" || exit 2
      rm -f rw_v12.*.rw rw_v12_off.out
      "$BDIR/rewind-s390x-zos" --store-log=1024 --spill-dir="${TMPDIR:-/tmp}" --compress=yes \
        --save="rw_v12.%p.rw" ./rewind_v12_test > rw_v12_run.out 2>&1
      V12_PPID=$(sed -n 's/.*v12 OK: parent=\([0-9]*\) sp=\([0-9]*\) fp=\([0-9]*\).*/\1/p' rw_v12_run.out | head -n 1)
      V12_FPID=$(sed -n 's/.*v12 OK: parent=\([0-9]*\) sp=\([0-9]*\) fp=\([0-9]*\).*/\3/p' rw_v12_run.out | head -n 1)
      if [ -n "$V12_PPID" ] && [ -n "$V12_FPID" ] && [ -f "rw_v12.${V12_PPID}.rw" ]; then
        "$RW_VIEW" -q "rw_v12.${V12_PPID}.rw" \
          -c "syscalls 40; caa; procs; p v12_first; rw v12_first; p v12_first; rw v12_first; p v12_first; child ${V12_FPID}; p v12_preexec; procs; q" \
          > rw_v12_off.out 2>&1
      fi
      check "rewind: v0.12 disk-spilled unbounded stores + spawn/PRE_EXEC + CAA" \
        '[ -f rw_v12_off.out ] && grep -q "+spill" rw_v12_run.out && grep -q "0x777788889999aaaa" rw_v12_off.out && grep -q "0x123456789abcdef0" rw_v12_off.out && grep -q "v12_first.* = 0x0 (0)" rw_v12_off.out && grep -q "spawn.*bin/true" rw_v12_off.out && grep -q "waitpid" rw_v12_off.out && grep -q "CAA Storage" rw_v12_off.out && grep -q "Switched to child trace.*preexec.rw" rw_v12_off.out && grep -q "0x5555aaaa5555aaaa" rw_v12_off.out && grep -q "PRE_EXEC.*bin/true" rw_v12_off.out'
      rm -f rw_wrap.rw rw_wrap_doc.out
      "$BDIR/rewind-s390x-zos" --store-log=1024 --save=rw_wrap.rw ./rewind_v12_test > /dev/null 2>&1
      "$RW_VIEW" --doctor rw_wrap.rw > rw_wrap_doc.out 2>&1
      check "rewind: --doctor persists & reports INCOMPLETE [STORE_WRAPPED]" \
        'grep -q "Status:    INCOMPLETE" rw_wrap_doc.out && grep -q "STORE_WRAPPED" rw_wrap_doc.out'
    fi
    # Rewind v0.13: MVS Dataset DYNALLOC/SVC + IBM COMP-3 packed decimal / S0C7 rewind + Zoned Decimal
    if [ -f "$here/rewind_v13_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v13_test "$here/rewind_v13_test.c" || exit 2
      rm -f rw_v13.rw
      "$BDIR/rewind-s390x-zos" --fast=yes --save=rw_v13.rw \
        --commands="dsn 40; pdec g_comp3; pdec g_zoned; rw g_comp3; rw g_comp3; rw g_comp3; rw g_comp3; pdec g_comp3; q" \
        ./rewind_v13_test > rw_v13_live.out 2>&1
      "$RW_VIEW" -q rw_v13.rw \
        -c "dsn 40; rdsn 1708; pdec g_comp3; pdec g_zoned; rw g_comp3; rw g_comp3; rw g_comp3; rw g_comp3; pdec g_comp3; q" \
        > rw_v13_off.out 2>&1
      check "rewind: v0.13 MVS dataset DYNALLOC + rdsn 1708 + COMP-3/S0C7" \
        'grep -q "v13 OK:" rw_v13_live.out && grep -q "INVALID COMP-3.*S0C7" rw_v13_live.out && grep -q "COMP-3 Packed Decimal: +123456" rw_v13_live.out && grep -q "EBCDIC Zoned Decimal.*-1234" rw_v13_live.out && grep -q "DYNALLOC" rw_v13_off.out && grep -q "s99err=0x1708" rw_v13_off.out && grep -q "INVALID COMP-3.*S0C7" rw_v13_off.out && grep -q "COMP-3 Packed Decimal: +123456" rw_v13_off.out'
    fi
    # Rewind v0.14: real hardware AP S0C7 Data Exception Auto-S0C7 blame (live + offline)
    if [ -f "$here/rewind_v14_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v14_test "$here/rewind_v14_test.c" || exit 2
      rm -f rw_v14.rw
      "$BDIR/rewind-s390x-zos" --save=rw_v14.rw ./rewind_v14_test > rw_v14_live.out 2>&1
      "$RW_VIEW" rw_v14.rw -c "abend; q" > rw_v14_off.out 2>&1
      check "rewind: v0.14 hardware AP S0C7 Auto-S0C7 blame (live + offline)" \
        'grep -q "v14 before S0C7: acc=0001250c" rw_v14_live.out && grep -q "Auto-S0C7: faulting decimal insn AP" rw_v14_live.out && grep -q "clobber_packed_field" rw_v14_live.out && grep -q "Auto-S0C7: faulting decimal insn AP" rw_v14_off.out && grep -q "clobber_packed_field" rw_v14_off.out'
    fi
    # Rewind v0.15: daemon standby mode (--record-on-signal=USR1) + VSAM RPLFDBWD/ACBERFLG decoder
    if [ -f "$here/rewind_v15_test.c" ]; then
      clang -m64 -g -fzos-le-char-mode=ascii -o rewind_v15_test "$here/rewind_v15_test.c" || exit 2
      rm -f rw_v15.rw rw_v15.rw.snap*.rw
      "$BDIR/rewind-s390x-zos" --record-on-signal=USR1 --save=rw_v15.rw \
        --commands="zos 20; vsam &g_rplfdbwd; vsam 0x000c0004; vsam 00080010; vsam acb 0xa8; vsam acb xyz; rw g_active; p g_active; rw g_idle; q" \
        ./rewind_v15_test > rw_v15_live.out 2>&1
      V15_SNAP=$(ls rw_v15.rw.snap*.rw 2>/dev/null | head -n 1)
      "$RW_VIEW" -q rw_v15.rw \
        -c "zos 20; vsam &g_rplfdbwd; vsam 8 16; vsam 00080010; vsam acb 0x80; vsam acb xyz; rw g_rplfdbwd; vsam &g_rplfdbwd; q" \
        > rw_v15_off.out 2>&1
      check "rewind: v0.15 daemon standby (--record-on-signal) + VSAM RPLFDBWD" \
        'grep -q "v15 OK: idle=111 active=333 post=444 usr1=2 rpl=0x00080008" rw_v15_live.out && grep -q "recording ARMED via SIGUSR1" rw_v15_live.out && grep -q "recording PAUSED via SIGUSR1" rw_v15_live.out && grep -q "Duplicate key" rw_v15_live.out && grep -q "Read I/O error on data component" rw_v15_live.out && grep -q "SHAREOPTIONS conflict" rw_v15_live.out && grep -q "invalid ACBERFLG" rw_v15_live.out && grep -q "g_active.* = 0xde (222)" rw_v15_live.out && grep -q "No earlier matching write" rw_v15_live.out && [ -n "$V15_SNAP" ] && grep -q "Duplicate key" rw_v15_off.out && grep -q "No record found" rw_v15_off.out && grep -q "DD statement missing" rw_v15_off.out && grep -q "invalid ACBERFLG" rw_v15_off.out'
      # Standby mode when guest leaves SIGUSR1 at SIG_DFL (must NOT kill the daemon!)
      "$BDIR/rewind-s390x-zos" --record-on-signal=USR1 \
        --commands="rw g_active; p g_active; q" \
        ./rewind_v15_test --no-handler > rw_v15_dfl.out 2>&1
      check "rewind: v0.15 standby SIG_DFL daemon stays alive on SIGUSR1" \
        'grep -q "v15 OK: idle=111 active=333 post=444 usr1=0 rpl=0x00080008" rw_v15_dfl.out && grep -q "SIG_DFL intercepted" rw_v15_dfl.out && grep -q "g_active.* = 0xde (222)" rw_v15_dfl.out'
    fi
  fi
fi
# dlsym miss on global symbol object (triggers LE CEE3594I -> CEEHDSFX root-frame stack walk)
if [ -x "$BDIR/none-s390x-zos" ]; then
  cat > dlsym_miss.c <<'EOF'
#define _UNIX03_SOURCE
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
   void* h = dlopen(NULL, RTLD_LAZY);
   void* p = dlsym(h, "vg_zos_nonexistent_sym_xyz");
   printf("dlsym=%p err=%s\n", p, dlerror());
   return p == NULL ? 0 : 1;
}
EOF
  clang -m64 -g -fzos-le-char-mode=ascii -o dlsym_miss dlsym_miss.c || exit 2
  "$BDIR/none-s390x-zos" ./dlsym_miss > dlsym_miss.out 2>&1
  check "dlsym: miss (CEE3594I root unwind)" 'grep -q "dlsym=0" dlsym_miss.out && grep -q "CEE3594I" dlsym_miss.out'
fi
# Real zopen / IBM runtimes under Memcheck (skipped if not installed)
if command -v openssl >/dev/null 2>&1; then
  "$MC" "$(command -v openssl)" sha256 /etc/profile > mc_openssl.out 2>&1
  check "memcheck: openssl sha256 clean" 'grep -q "SHA2-256(/etc/profile)=" mc_openssl.out && grep -q "ERROR SUMMARY: 0 errors" mc_openssl.out'
fi
if command -v sqlite3 >/dev/null 2>&1; then
  "$MC" "$(command -v sqlite3)" :memory: "create table t(x int); insert into t values(42); select * from t;" > mc_sqlite3.out 2>&1
  check "memcheck: sqlite3 in-memory SQL clean" 'grep -q "^42$" mc_sqlite3.out && grep -q "ERROR SUMMARY: 0 errors" mc_sqlite3.out'
fi
PY3_BIN=$(command -v python3 2>/dev/null || ls /usr/lpp/IBM/cyp/v3r1*/pyz/bin/python3 /usr/lpp/IBM/cyp/*/pyz/bin/python3 2>/dev/null | head -n 1)
if [ -n "$PY3_BIN" ] && [ -x "$PY3_BIN" ]; then
  "$MC" "$PY3_BIN" -c "import os; os.listdir('/tmp'); print(sum(range(100)))" > mc_python3.out 2>&1
  check "memcheck: python3 + BPX4RDD + signals clean" 'grep -q "^4950$" mc_python3.out && grep -q "ERROR SUMMARY: 0 errors" mc_python3.out && ! grep -q "bad signal number" mc_python3.out'
fi
if command -v perl >/dev/null 2>&1; then
  "$MC" "$(command -v perl)" -e 'print 6*7, "\n"' > mc_perl.out 2>&1
  check "memcheck: perl (RTLD_LAZY zoslib_env_hook) clean" 'grep -q "^42$" mc_perl.out && grep -q "ERROR SUMMARY: 0 errors" mc_perl.out'
fi
cat > iconv_test.c <<'EOF'
#include <stdio.h>
#include <iconv.h>
int main(void) {
   iconv_t cd = iconv_open("UTF-8", "IBM-1047");
   printf("iconv=%d\n", cd != (iconv_t)-1);
   if (cd != (iconv_t)-1) iconv_close(cd);
   return cd == (iconv_t)-1;
}
EOF
clang -m64 -fzos-le-char-mode=ascii -o iconv_test iconv_test.c || exit 2
"$MC" ./iconv_test > mc_iconv.out 2>&1
check "memcheck: iconv_open (_CS_info) clean" 'grep -q "iconv=1" mc_iconv.out && grep -q "ERROR SUMMARY: 0 errors" mc_iconv.out'
NODE_BIN=$(command -v node 2>/dev/null || ls "$HOME"/install_test/node-*/bin/node 2>/dev/null | tail -n 1)
if [ -n "$NODE_BIN" ] && [ -x "$NODE_BIN" ] && [ -x "$BDIR/none-s390x-zos" ]; then
  "$BDIR/none-s390x-zos" "$NODE_BIN" -e 'console.log(6*7)' > none_node.out 2>&1
  check "none: node v24 (V8 JS engine + auto-LIBPATH + __get_stack_start)" 'grep -q "^42$" none_node.out'
fi
# Quarantined + interior-pointer + evicted double-free detection
cat > mc_dblfree.c <<'EOF'
#include <stdlib.h>
int main(void) {
   void* p = malloc(177);
   free(p);
   free(p);
   return 0;
}
EOF
clang -m64 -g -O0 -fzos-le-char-mode=ascii -o mc_dblfree mc_dblfree.c || exit 2
"$MC" ./mc_dblfree > mc_dblfree.out 2>&1
check "memcheck: quarantined double-free detection" \
  'grep -q "Invalid free()" mc_dblfree.out && grep -q "block of size 177 free" mc_dblfree.out && grep -q "ERROR SUMMARY: 1 errors" mc_dblfree.out'
cat > mc_intfree.c <<'EOF'
#include <stdlib.h>
#include <stdint.h>
int main(void) {
   char* p = (char*)malloc(128);
   /* Even if payload at p[0..15] mirrors an LE chunk header, free(p+16) must report Invalid free() */
   free(p + 16);
   free(p);
   return 0;
}
EOF
clang -m64 -g -O0 -fzos-le-char-mode=ascii -o mc_intfree mc_intfree.c || exit 2
"$MC" ./mc_intfree > mc_intfree.out 2>&1
check "memcheck: interior pointer free(p+16) detection" \
  'grep -q "Invalid free()" mc_intfree.out && grep -q "ERROR SUMMARY: 1 errors" mc_intfree.out'
# AMODE-31/64 mixed translation-cache safety (same code & helper across both modes)
cat > amode_mix.c <<'EOF'
#define _ALL_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
int main(void) {
   uint64_t* hi = (uint64_t*)malloc(16);
   uint64_t* lo = (uint64_t*)__malloc31(16);
   hi[0] = 100; hi[1] = 200;
   lo[0] = 10;  lo[1] = 32;
   uint64_t a = 0, b = 0, c = 0;
   uint64_t dirty_lo = ((uint64_t)0x12345678ULL << 32) | ((uint64_t)(uintptr_t)lo & 0x7FFFFFFFULL);
   /* Call the EXACT SAME guest code address (lg 2,0(,1); ag 2,8(,1); br 14) in
      AMODE-64 (above-the-bar hi), then AMODE-31 (dirty_lo), then AMODE-64 again! */
   __asm__ __volatile__(
      "   basr  3,0\n"
      "   brc   15,*+18\n"
      "   lg    2,0(,1)\n"
      "   ag    2,8(,1)\n"
      "   br    14\n"
      "   aghi  3,4\n"
      "   lgr   1,%3\n"
      "   basr  14,3\n"
      "   lgr   %0,2\n"
      "   lgr   1,%4\n"
      "   sam31\n"
      "   basr  14,3\n"
      "   sam64\n"
      "   lgr   %1,2\n"
      "   lgr   1,%3\n"
      "   basr  14,3\n"
      "   lgr   %2,2\n"
      : "=&r"(a), "=&r"(b), "=&r"(c)
      : "r"(hi), "r"(dirty_lo)
      : "1", "2", "3", "14", "cc", "memory"
   );
   printf("amode_mix a=%llu b=%llu c=%llu hi_above_2g=%d\n",
          (unsigned long long)a, (unsigned long long)b, (unsigned long long)c,
          ((uintptr_t)hi >= 0x80000000ULL) ? 1 : 0);
   free(hi);
   free(lo);
   return (a == 300 && b == 42 && c == 300) ? 0 : 1;
}
EOF
clang -m64 -O0 -fzos-le-char-mode=ascii -o amode_mix amode_mix.c || exit 2
"$MC" ./amode_mix > mc_amode_mix.out 2>&1
check "memcheck: AMODE-31/64 mixed transtab & high-half isolation" \
  'grep -q "amode_mix a=300 b=42 c=300" mc_amode_mix.out && grep -q "ERROR SUMMARY: 0 errors" mc_amode_mix.out'
# Non-_UNIX03_THREADS base pthread_create (@@PT@C) under Helgrind
if [ -x "$BDIR/helgrind-s390x-zos" ]; then
  cat > hg_base_pthr.c <<'EOF'
#define _OPEN_THREADS 3
#include <pthread.h>
#include <stdio.h>
static int g_x = 0;
static void* worker(void* arg) { (void)arg; g_x += 41; return NULL; }
int main(void) {
   pthread_t th;
   g_x = 1;
   if (pthread_create(&th, NULL, worker, NULL) != 0) return 1;
   if (pthread_join(th, NULL) != 0) return 2;
   printf("base_pthr=%d\n", g_x);
   return g_x == 42 ? 0 : 3;
}
EOF
  clang -m64 -g -O0 -fzos-le-char-mode=ascii -o hg_base_pthr hg_base_pthr.c || exit 2
  "$BDIR/helgrind-s390x-zos" ./hg_base_pthr > hg_base_pthr.out 2>&1
  check "helgrind: base _OPEN_THREADS (@@PT@C) pthread_create" \
    'grep -q "base_pthr=42" hg_base_pthr.out && grep -q "ERROR SUMMARY: 0 errors" hg_base_pthr.out'
fi
# Real IBM Enterprise COBOL 6.1 DLL (AMODE-31 COMP-3) called from 64-bit XPLINK C via CEL4RO31
if [ -x /usr/lpp/cobol/igyv6r1/bin/cob2 ]; then
  cat > cobcalc.asc <<'EOF'
       IDENTIFICATION DIVISION.
       PROGRAM-ID. COBCALC.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01 WS-FEE   PIC S9(5) COMP-3 VALUE 250.
       LINKAGE SECTION.
       01 LK-IN    PIC S9(7) COMP-3.
       01 LK-OUT   PIC S9(7) COMP-3.
       PROCEDURE DIVISION USING LK-IN LK-OUT.
           ADD LK-IN WS-FEE GIVING LK-OUT.
           GOBACK.
EOF
  _BPXK_AUTOCVT=OFF /bin/iconv -f ISO8859-1 -t IBM-1047 cobcalc.asc > cobcalc.cbl 2>/dev/null || cp cobcalc.asc cobcalc.cbl
  chtag -tc 1047 cobcalc.cbl 2>/dev/null || true
  if _BPXK_AUTOCVT=OFF STEPLIB="${COBOL_STEPLIB:-SHARE.IGY610.SIGYCOMP}" /usr/lpp/cobol/igyv6r1/bin/cob2 -qDLL,EXPORTALL,RENT -bdll -o libcobcalc.so cobcalc.cbl >/dev/null 2>&1 && [ -f libcobcalc.so ]; then
    cat > call_cob.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <__le_cwi.h>
typedef struct {
   uint32_t version, length, flags, off_module, off_func, off_args;
   uint32_t dll_handle, func_desc, ret_gr_buffer[5], retcode;
} RO31_cb;
typedef struct { int32_t length; char name[64]; } RO31_str;
typedef struct { int32_t length; uint32_t arg1_ptr, arg2_ptr; } RO31_args2;
typedef struct {
   RO31_cb cb; RO31_str mod; RO31_str fn; RO31_args2 args;
   uint8_t lk_in[4]; uint8_t lk_out[4];
} RO31_pack;
volatile uint32_t* g_cob_out = NULL;
int main(void) {
   RO31_pack *p = (RO31_pack*)__malloc31(sizeof(RO31_pack));
   memset(p, 0, sizeof(*p));
   g_cob_out = (volatile uint32_t*)p->lk_out;
   p->cb.version = 1; p->cb.length = sizeof(RO31_pack); p->cb.flags = 0xE0000000U;
   p->cb.off_module = (uint32_t)((char*)&p->mod  - (char*)p);
   p->cb.off_func   = (uint32_t)((char*)&p->fn   - (char*)p);
   p->cb.off_args   = (uint32_t)((char*)&p->args - (char*)p);
   strcpy(p->mod.name, "./libcobcalc.so"); p->mod.length = (int32_t)strlen(p->mod.name);
   __a2e_l(p->mod.name, (size_t)p->mod.length);
   strcpy(p->fn.name, "COBCALC"); p->fn.length = (int32_t)strlen(p->fn.name);
   __a2e_l(p->fn.name, (size_t)p->fn.length);
   p->lk_in[0]=0x00; p->lk_in[1]=0x01; p->lk_in[2]=0x00; p->lk_in[3]=0x0C;
   p->lk_out[0]=0x00; p->lk_out[1]=0x00; p->lk_out[2]=0x00; p->lk_out[3]=0x0C;
   p->args.length = 8;
   p->args.arg1_ptr = (uint32_t)(uintptr_t)p->lk_in;
   p->args.arg2_ptr = (uint32_t)(uintptr_t)p->lk_out | 0x80000000U;
   (*CEL4RO31)(p);
   {
      uint32_t cob_rc = p->cb.retcode;
      printf("COBOL CEL4RO31 rc=%u out=%02x%02x%02x%02x\n",
             cob_rc, p->lk_out[0], p->lk_out[1], p->lk_out[2], p->lk_out[3]);
      free(p);
      return cob_rc == 0 ? 0 : 1;
   }
}
EOF
    clang -m64 -g -fzos-le-char-mode=ascii -o call_cob call_cob.c || exit 2
    LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$MC" ./call_cob > mc_cobol.out 2>&1
    check "memcheck: Enterprise COBOL 6.1 COMP-3 DLL via CEL4RO31 clean" \
      'grep -q "COBOL CEL4RO31 rc=0 out=0001250c" mc_cobol.out && grep -q "ERROR SUMMARY: 0 errors" mc_cobol.out'
    if [ -x "$BDIR/rewind-s390x-zos" ]; then
      LIBPATH="$T:${LIBPATH:-/usr/lib:/lib}" "$BDIR/rewind-s390x-zos" \
        --commands="who *g_cob_out; rw *g_cob_out; pdec *g_cob_out 4; f 1; pdec *g_cob_out 4; q" \
        ./call_cob > rw_cobol.out 2>&1
      check "rewind: Enterprise COBOL 6.1 COMP-3 AP reversible in undo ring" \
        'grep -q "COBOL CEL4RO31 rc=0 out=0001250c" rw_cobol.out && grep -q "0xc -> 0x1250c" rw_cobol.out && grep -q "COMP-3.*+0" rw_cobol.out && grep -q "COMP-3.*+1250" rw_cobol.out'
    fi
  fi
fi
