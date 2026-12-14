#!/bin/bash
# coregrind/build.sh VALGRIND_TREE [OUT_DIR]
#
# Builds valgrind's own core and memcheck for z/OS (s390x-zos) into
# OUT_DIR/memcheck-s390x-zos, from a valgrind tree with this port's
# patches applied and configured (zopen-build does both; VEX is
# rebuilt here). Run on z/OS with clang and as (HLASM).
#
# Work in progress (patches/README.md, "Coregrind on z/OS"): the core
# links, and what has no z/OS implementation yet stops it with a panic
# naming itself (coregrind/zos-todo.c). OUT_DIR/unresolved.txt lists
# what the binder could not find.
set -u
PORT_ROOT=$(cd "$(dirname "$0")/.." && pwd)
V=$(cd "${1:?usage: build.sh VALGRIND_TREE [OUT_DIR]}" && pwd)
B=${2:-$PWD/cgbuild}; rm -rf "$B"; mkdir -p "$B"
CF="-m64 -march=z14 -fzos-le-char-mode=ascii -fno-short-enums -O1 \
 -DVGA_s390x -DVGO_zos -DVGP_s390x_zos -DVGPV_s390x_zos_vanilla \
 -D_ALL_SOURCE -D_UNIX03_SOURCE -D_UNIX03_THREADS -D_XOPEN_SOURCE_EXTENDED=1 \
 -DVG_LIBDIR=\"/x\" -DVG_PLATFORM=\"s390x-zos\" \
 -I$V -I$V/include -I$V/VEX/pub -I$V/coregrind"
# coregrind's files for z/OS: the common ones, m_main.c and zos-todo.c
# (the ELF, Mach-O and PDB readers, Xen and ARM's unwinder are left out)
FILES="
m_addrinfo.c
m_cache.c
m_commandline.c
m_compiler.c
m_clientstate.c
m_deduppoolalloc.c
m_debuglog.c
m_errormgr.c
m_execontext.c
m_hashtable.c
m_libcbase.c
m_libcassert.c
m_libcfile.c
m_libcprint.c
m_libcproc.c
m_libcsignal.c
m_machine.c
m_mallocfree.c
m_options.c
m_oset.c
m_pathscan.c
m_poolalloc.c
m_rangemap.c
m_redir.c
m_sbprofile.c
m_seqmatch.c
m_signals.c
m_sparsewa.c
m_stacktrace.c
m_syscall.c
m_threadstate.c
m_tooliface.c
m_translate.c
m_transtab.c
m_vki.c
m_vkiscnums.c
m_wordfm.c
m_xarray.c
m_xtree.c
m_xtmemory.c
m_aspacehl.c
m_aspacemgr/aspacemgr-common.c
m_aspacemgr/aspacemgr-linux.c
m_aspacemgr/aspacemgr-segnames.c
m_debuginfo/misc.c
m_debuginfo/d3basics.c
m_debuginfo/debuginfo.c
m_debuginfo/image.c
m_debuginfo/minilzo-inl.c
m_debuginfo/readdwarf.c
m_debuginfo/readdwarf3.c
m_debuginfo/readzos.c
m_debuginfo/storage.c
m_debuginfo/tinfl.c
m_debuginfo/tytypes.c
m_debuginfo/zstddeclib.c
m_demangle/cp-demangle.c
m_demangle/cplus-dem.c
m_demangle/demangle.c
m_demangle/dyn-string.c
m_demangle/d-demangle.c
m_demangle/rust-demangle.c
m_demangle/safe-ctype.c
m_extension/extension-main.c
m_gdbserver/inferiors.c
m_gdbserver/regcache.c
m_gdbserver/remote-utils.c
m_gdbserver/remote-utils-shared-gdbserver.c
m_gdbserver/server.c
m_gdbserver/signals.c
m_gdbserver/target.c
m_gdbserver/utils.c
m_gdbserver/valgrind-low-s390x.c
m_gdbserver/version.c
m_replacemalloc/replacemalloc_core.c
m_scheduler/sched-lock.c
m_scheduler/sched-lock-generic.c
m_scheduler/scheduler.c
m_scheduler/sema.c
m_sigframe/sigframe-common.c
m_sigframe/sigframe-s390x-zos.c
m_syswrap/syswrap-main.c
m_syswrap/syswrap-generic.c
m_libcsetjmp.c
m_stacks.c
m_gdbserver/m_gdbserver.c
m_initimg/initimg-zos.c
m_syscall-zos.c
m_syswrap/syswrap-zos.c
m_syswrap/syswrap-s390x-zos.c
m_syswrap/syswrap-s390x-zos-pthr.c
m_main.c
zos-todo.c
"
fail=0
# (the generated headers too: a fresh tree has neither)
(cd "$V" && make -s include/vgversion.h) || exit 1
(cd "$V/VEX" && make -s pub/libvex_guest_offsets.h libvex-s390x-zos.a) || exit 1
cd "$V/coregrind"
for f in $FILES; do
  o=$B/cg_$(echo $f | tr / _ | sed 's/\.c$/.o/')
  clang $CF -c $f -o $o 2> $o.err || { echo "FAIL $f: $(grep -m1 error: $o.err)"; fail=1; }
done
for a in m_libcsetjmp-s390x-zos.s m_dispatch/dispatch-s390x-zos.s; do
  o=$B/as_$(basename $a .s).o
  rc=0; (cd "$B" && as --SYSPARM\(AMODE64\),GOFF,LIST -o $o "$V/coregrind/$a" > $o.lst) || rc=$?
  [ $rc -le 4 ] || { echo "ASM FAIL $a"; grep -E "ASMA[0-9]+[EWS]" $o.lst | head -5; fail=1; }
done
link_tool() {
  local name=$1 dir=$2 extra=$3; shift 3
  local objs=""
  cd "$V/$dir"
  for f in "$@"; do
    local o=$B/t_${name}_${f%.c}.o
    clang $CF $extra -c $f -o $o 2> $o.err || { echo "FAIL $dir/$f: $(grep -m1 error: $o.err)"; fail=1; }
    objs="$objs $o"
  done
  cd "$B"
  clang -m64 -o ${name}-s390x-zos cg_*.o as_*.o $objs "$V/VEX/libvex-s390x-zos.a" > link_${name}.log 2>&1 || fail=1
  tr -s ' \n' ' ' < link_${name}.log | grep -o 'SYMBOL [^ ]* UNRESOLVED' | awk '{print $2}' | sort -u > unresolved_${name}.txt
  local u=$(wc -l < unresolved_${name}.txt)
  [ "$u" -eq 0 ] || echo "$name unresolved: $u"
  [ -x ${name}-s390x-zos ] && echo "built $B/${name}-s390x-zos"
}

link_tool memcheck   memcheck   "" mc_leakcheck.c mc_malloc_wrappers.c mc_main.c mc_main_asm.c mc_translate.c mc_machine.c mc_errors.c
link_tool none       none       "" nl_main.c
link_tool massif     massif     "" ms_main.c
link_tool cachegrind cachegrind "" cg_main.c cg_arch.c
link_tool callgrind  callgrind  "-I$V/cachegrind" bb.c bbcc.c callstack.c clo.c context.c costs.c debug.c dump.c events.c fn.c jumps.c main.c sim.c threads.c
link_tool dhat       dhat       "" dh_main.c
link_tool helgrind   helgrind   "" hg_addrdescr.c hg_basics.c hg_errors.c hg_lock_n_thread.c hg_main.c hg_wordset.c libhb_core.c
link_tool drd        drd        "-Wno-unused-parameter" drd_barrier.c drd_clientobj.c drd_clientreq.c drd_cond.c drd_cond_initializer.c drd_error.c drd_hb.c drd_load_store.c drd_main.c drd_malloc_wrappers.c drd_mutex.c drd_rwlock.c drd_semaphore.c drd_suppression.c
# Port-local tools (in valgrindport/rewind, outside upstream valgrind tree)
if [ -f "$PORT_ROOT/rewind/rw_main.c" ]; then
  o=$B/t_rewind_rw_main.o
  clang $CF -I"$PORT_ROOT/rewind" -c "$PORT_ROOT/rewind/rw_main.c" -o $o 2> $o.err || { echo "FAIL rewind/rw_main.c: $(grep -m1 error: $o.err)"; fail=1; }
  cd "$B"
  clang -m64 -o rewind-s390x-zos cg_*.o as_*.o $o "$V/VEX/libvex-s390x-zos.a" > link_rewind.log 2>&1 || fail=1
  tr -s ' \n' ' ' < link_rewind.log | grep -o 'SYMBOL [^ ]* UNRESOLVED' | awk '{print $2}' | sort -u > unresolved_rewind.txt
  u=$(wc -l < unresolved_rewind.txt)
  [ "$u" -eq 0 ] || echo "rewind unresolved: $u"
  [ -x rewind-s390x-zos ] && echo "built $B/rewind-s390x-zos"
fi
if [ -f "$PORT_ROOT/rewind/valgrind_rewind.c" ]; then
  clang -m64 -fzos-le-char-mode=ascii -D_ALL_SOURCE -O2 -I"$PORT_ROOT/rewind" \
    "$PORT_ROOT/rewind/valgrind_rewind.c" \
    "$PORT_ROOT/rewind/rw_dap.c" \
    "$PORT_ROOT/rewind/rw_gdb.c" \
    -o "$B/valgrind-rewind" 2> "$B/valgrind_rewind.err" \
    || { echo "FAIL rewind/valgrind_rewind.c: $(grep -m1 error: $B/valgrind_rewind.err)"; fail=1; }
  [ -x "$B/valgrind-rewind" ] && echo "built $B/valgrind-rewind"
fi
exit $fail
