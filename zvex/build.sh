#!/bin/bash
# build.sh: zvex against the VEX of a zopen-built valgrind tree
#   zvex/build.sh [VALGRIND_SRC]   (default: ../valgrind, as zopen-build makes it)
set -e
cd "$(dirname "$0")"
V=${1:-../valgrind}
CF="-m64 -march=z14 -fzos-le-char-mode=ascii -fno-short-enums -O1"   # (VEX is built with zopen's -fno-short-enums: enums in its structures)
(cd "$V/VEX" && make -s libvex-s390x-zos.a)
rc=0; as --SYSPARM\(AMODE64\),GOFF,LIST zvexdisp.s > zvexdisp.lst || rc=$?
[ $rc -le 4 ] || { grep -E "ASMA[0-9]+[EWS]" zvexdisp.lst; exit 1; }   # (4: warnings, as zsl allows)
clang $CF -I"$V/VEX/pub" -c zvex.c -o zvex.o
clang $CF -c guest.c -o guest.o
clang $CF -c pthr.c -o pthr.o
clang $CF -c zvalloc.c -o zvalloc.o
# memcheck: its instrumentation as valgrind has it, and mc.c's runtime
MF="$CF -DVGA_s390x -DVGO_zos -DVGP_s390x_zos -I$V/include -I$V/VEX/pub -I$V/memcheck"
clang $MF -c "$V/memcheck/mc_translate.c" -o mc_translate.o
clang $MF -c "$V/memcheck/mc_machine.c" -o mc_machine.o
clang $MF -I. -c mc.c -o mc.o
clang -m64 -o zvex zvex.o guest.o pthr.o zvalloc.o mc.o mc_translate.o mc_machine.o zvexdisp.o "$V/VEX/libvex-s390x-zos.a"
chtag -tc 819 valgrind; chmod +x valgrind   # (a script: z/OS's sh reads an untagged file as EBCDIC)
echo built zvex, valgrind
# the --dll test client: a DLL that exports main
clang $CF -fvisibility=default -shared -o client.so client.c
clang $CF -fvisibility=default -shared -o bugs.so bugs.c
echo built client.so bugs.so
clang $CF -o threads threads.c && echo built threads
clang $CF -o sig sig.c && echo built sig
clang $CF -o crash crash.c && echo built crash
clang $CF -o deep deep.c && echo built deep
# real programs, from zopen's libraries, if they are there
Z=${ZOPEN_PKGINSTALL:-$HOME/zopen/usr/local/zopen}
PROG="$CF -fvisibility=default -Dmain=zvex_main"
ZOSLIB=$(ls -d "$Z"/zoslib/*/lib 2>/dev/null | head -1)
for p in sqlite:sqltest:sqlite3 zlib:ztest:z; do
  IFS=: read pkg t lib <<< "$p"
  d=$(ls -d "$Z/$pkg"/*/ 2>/dev/null | head -1)
  [ -n "$d" ] || continue
  # (zopen's libraries use zoslib, which has C++ in it: link with clang++)
  clang $PROG -I"$d/include" -c $t.c -o $t.o &&
    clang++ -m64 -shared -o $t.so $t.o "$d/lib/lib$lib.a" ${ZOSLIB:+"$ZOSLIB/libzoslib.a"} && echo built $t.so
done
