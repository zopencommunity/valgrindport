//VALGRIND JOB (ACCT),'VALGRIND Z/OS',CLASS=A,MSGCLASS=X,
//         NOTIFY=&SYSUID,MEMLIMIT=4G
//*--------------------------------------------------------------------
//* Sample JCL to run a 64-bit XPLINK program under Valgrind Memcheck
//* or Rewind (time-travel flight recorder) via BPXBATCH.
//*
//* Customize ZOPEN_HOME, APP_PATH, and TMPDIR before submitting.
//* Sizing: MEMLIMIT=4G covers moderate batch runs; raise MEMLIMIT for
//* large heaps or larger --store-log rings. Traces are saved mode 0600.
//*
//* Transfer .rw traces to macOS/Linux in BINARY mode only:
//*   scp user@zoshost:/path/to/batch.rw .   (or FTP: BINARY)
//* Then inspect with:
//*   valgrind-rewind --doctor batch.rw
//*   valgrind-rewind batch.rw
//*   valgrind-rewind --dap batch.rw         (VS Code)
//*   python3 mcp_server.py                  (AI debugging agent)
//*--------------------------------------------------------------------
//MEMCHECK EXEC PGM=BPXBATCH,REGION=0M
//STDENV   DD *
ZOPEN_HOME=/home/user/zopen
TMPDIR=/home/user/tmp
_BPXK_AUTOCVT=ON
/*
//STDPARM  DD *
SH . $ZOPEN_HOME/etc/zopen-config;
valgrind --leak-check=full --track-origins=yes
  /path/to/my_batch_app arg1
/*
//STDOUT   DD SYSOUT=*
//STDERR   DD SYSOUT=*
//*--------------------------------------------------------------------
//* Step 2: Run under Rewind Flight Recorder & print post-mortem report
//*--------------------------------------------------------------------
//REWIND   EXEC PGM=BPXBATCH,REGION=0M
//STDENV   DD *
ZOPEN_HOME=/home/user/zopen
TMPDIR=/home/user/tmp
_BPXK_AUTOCVT=ON
/*
//STDPARM  DD *
SH . $ZOPEN_HOME/etc/zopen-config;
mkdir -p "$TMPDIR";
TRACE="$TMPDIR/batch.$$.rw";
valgrind --tool=rewind --fast=yes --spill-dir="$TMPDIR" --spill-max=512
  --compress=yes --save="$TRACE"
  /path/to/my_batch_app arg1;
RC=$?;
if [ -f "$TRACE" ]; then
  echo "=== Rewind Post-Mortem Summary ($TRACE) ===";
  valgrind-rewind -q "$TRACE"
    -c "abend; bt; dynalloc 20; syscalls 16; caa; dsa; q";
fi;
exit $RC
/*
//STDOUT   DD SYSOUT=*
//STDERR   DD SYSOUT=*
