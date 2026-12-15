//VGJOB    JOB (ACCT),'VALGRIND REWIND',CLASS=A,MSGCLASS=H,
//         MSGLEVEL=(1,1),REGION=0M,MEMLIMIT=4G
//*--------------------------------------------------------------------
//* Sample z/OS Batch JCL for running Valgrind Memcheck or Rewind
//* (time-travel flight recorder) via BPXBATCH.
//*
//* Customize ZOPEN_HOME, APP_PATH, and OUT_DIR before submitting.
//* Copy the resulting .rw trace to macOS/Linux and open with:
//*   valgrind-rewind job.<pid>.rw
//*   valgrind-rewind --dap job.<pid>.rw    (VS Code)
//*   python3 mcp_server.py                 (AI debugging agent)
//*--------------------------------------------------------------------
//MEMCHECK EXEC PGM=BPXBATCH,REGION=0M,
//         PARM='SH . $ZOPEN_HOME/etc/zopen-config;
//         valgrind --leak-check=full --track-origins=yes
//         /path/to/my_batch_app arg1'
//STDENV   DD *
ZOPEN_HOME=/home/user/zopen
TMPDIR=/home/user/tmp
_BPXK_AUTOCVT=ON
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
valgrind --tool=rewind --fast=yes --spill-dir="$TMPDIR"
  --compress=yes --snapshot-sig=USR2
  --save="$TMPDIR/batch.%p.rw"
  /path/to/my_batch_app arg1;
RC=$?;
TRACE=$(ls -t "$TMPDIR"/batch.*.rw 2>/dev/null | head -n 1);
if [ -n "$TRACE" ]; then
  echo "=== Rewind Post-Mortem Summary ($TRACE) ===";
  valgrind-rewind -q "$TRACE"
    -c "abend; bt; dsn 20; syscalls 16; caa; dsa; q";
fi;
exit $RC
/*
//STDOUT   DD SYSOUT=*
//STDERR   DD SYSOUT=*
