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
clang -m64 -o zvex zvex.o guest.o zvexdisp.o "$V/VEX/libvex-s390x-zos.a"
echo built zvex
# the --dll test client: a DLL that exports main
clang $CF -fvisibility=default -shared -o client.so client.c
echo built client.so
