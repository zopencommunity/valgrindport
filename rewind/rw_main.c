/*--------------------------------------------------------------------*/
/*--- Rewind: a VEX time-travel & reverse-watchpoint debugger      ---*/
/*--- for z/OS (s390x-zos).                              rw_main.c ---*/
/*--------------------------------------------------------------------*/

/*
   This file is part of zopencommunity/valgrindport (Valgrind on z/OS).

   This program is free software; you can redistribute it and/or
   modify it under the terms of the GNU General Public License as
   published by the Free Software Foundation; either version 3 of the
   License, or (at your option) any later version.

   This program is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/

#include "pub_core_basics.h"
#include "pub_core_vki.h"
#include "pub_core_threadstate.h"
#include "pub_core_stacktrace.h"
#include "pub_core_syscall.h"      /* VG_(zos_readable) */
#include "pub_tool_basics.h"
#include "pub_tool_debuginfo.h"
#include "pub_tool_libcassert.h"
#include "pub_tool_libcbase.h"
#include "pub_tool_libcfile.h"
#include "pub_tool_libcprint.h"
#include "pub_tool_libcproc.h"
#include "pub_tool_machine.h"
#include "pub_tool_mallocfree.h"
#include "pub_tool_options.h"
#include "pub_tool_tooliface.h"
#include "libvex_guest_s390x.h"

/*--------------------------------------------------------------------*/
/*--- Data structures: execution trace & reversible store undo log ---*/
/*--------------------------------------------------------------------*/

#define RW_STORE_SYSCALL 0x01U

typedef struct {
   ULong  seq;        /* 1-based monotonic instruction sequence */
   ULong  store_seq;  /* total stores completed BEFORE this instruction */
   Addr   ip;         /* guest instruction address */
   Addr   sp;         /* guest XPLINK-64 R4 */
   Addr   lr;         /* guest XPLINK-64 R7 (link register) */
   UInt   tid;        /* Valgrind ThreadId */
   UInt   _pad;
} ExecRec;

typedef struct {
   ULong        store_seq;  /* 1-based monotonic store sequence */
   ULong        exec_seq;   /* ExecRec.seq that executed this store */
   Addr         addr;       /* guest memory address */
   ULong        old_val;    /* previous bytes (host/BE numeric value for sz bytes) */
   ULong        new_val;    /* written bytes (host/BE numeric value for sz bytes) */
   Addr         ip;         /* guest instruction address */
   Addr         sp;         /* guest XPLINK-64 R4 */
   Addr         lr;         /* guest XPLINK-64 R7 */
   const HChar* sys_name;   /* non-NULL if originated from a native syscall */
   UShort       sz;         /* 1, 2, 4, or 8 bytes */
   UChar        flags;      /* RW_STORE_* */
   UChar        _pad;
   UInt         tid;        /* Valgrind ThreadId */
} StoreRec;

typedef struct {
   ULong  exec_seq;   /* ExecRec.seq at function entry */
   Addr   ip;         /* function entry IP */
   UInt   tid;        /* Valgrind ThreadId */
   UInt   _pad;
   ULong  gpr[16];    /* guest_r0..guest_r15 snapshot */
} RegSnap;

/* Command-line options */
static ULong        clo_exec_log        = 262144;
static ULong        clo_store_log       = 1048576;
static ULong        clo_reg_log         = 65536;
static ULong        clo_dump_last       = 16;
static Bool         clo_dump_on_exit    = False;
static Bool         clo_dump_on_nonzero = False;
static Bool         clo_app_only        = False;
static Bool         clo_interactive     = False;
static const HChar* clo_commands        = NULL;
static const HChar* clo_stop_at         = NULL;
static const HChar* clo_record_from     = NULL;

#define MAX_WATCHES 16
typedef struct { Addr addr; SizeT sz; } WatchSpec;
static WatchSpec clo_watches[MAX_WATCHES];
static UInt      clo_n_watches = 0;

/* Ring buffers */
static ExecRec*  exec_ring   = NULL;
static ULong     exec_cap    = 0;
static ULong     g_exec_seq  = 0;   /* total instructions logged */

static StoreRec* store_ring  = NULL;
static ULong     store_cap   = 0;
static ULong     g_store_seq = 0;   /* total stores logged */
static ULong     g_noop_elided = 0; /* redundant old==new stores elided */

static RegSnap*  reg_ring    = NULL;
static ULong     reg_cap     = 0;
static ULong     g_reg_seq   = 0;   /* total function-entry GPR snapshots */

/* Current instruction metadata (set by rw_log_insn before stores in insn) */
static ULong     cur_exec_seq = 0;
static Addr      cur_ip       = 0;
static Addr      cur_sp       = 0;
static Addr      cur_lr       = 0;
static UInt      cur_tid      = 1;

/* Staging state for 16-byte / guarded / CAS pre+post store logging */
static Addr      pending_addr = 0;
static SizeT     pending_sz   = 0;
static ULong     pending_old[2];

/* Staging state for native syscall (pre_mem_write -> post_mem_write) */
#define SYS_STAGE_MAX 4096
static Addr         sys_w_addr = 0;
static SizeT        sys_w_len  = 0;
static const HChar* sys_w_name = NULL;
static UChar        sys_w_old[SYS_STAGE_MAX];

/* Rewind playback state (used inside rewind session at crash/stop/exit) */
static Bool               rw_recording    = True;
static Bool               rw_session_ran  = False;
static Bool               rw_stop_at_done = False;
static Bool               rw_in_stop_at   = False;
static Bool               rw_continue_req = False;
static Bool               rw_quit_req     = False;
static ULong              cur_view_exec   = 0;  /* currently inspected exec_seq */
static ULong              mem_store_seq   = 0;  /* current store_seq in live memory */
static Addr               last_watch_a    = 0;  /* remembered addr for bare rw/fw/who/x */
static SizeT              last_watch_sz   = 8;
static Bool               has_stop_regs   = False;
static VexGuestS390XState stop_regs;            /* guest GPRs at crash/stop */
static ThreadId           stop_regs_tid   = 1;

/*--------------------------------------------------------------------*/
/*--- EBCDIC CP1047 -> ASCII & memory read/write helpers           ---*/
/*--------------------------------------------------------------------*/

static HChar rw_cp1047_to_ascii ( UChar c )
{
   if (c >= 0x81 && c <= 0x89) return (HChar)('a' + c - 0x81);
   if (c >= 0x91 && c <= 0x99) return (HChar)('j' + c - 0x91);
   if (c >= 0xA2 && c <= 0xA9) return (HChar)('s' + c - 0xA2);
   if (c >= 0xC1 && c <= 0xC9) return (HChar)('A' + c - 0xC1);
   if (c >= 0xD1 && c <= 0xD9) return (HChar)('J' + c - 0xD1);
   if (c >= 0xE2 && c <= 0xE9) return (HChar)('S' + c - 0xE2);
   if (c >= 0xF0 && c <= 0xF9) return (HChar)('0' + c - 0xF0);
   switch (c) {
      case 0x40: return ' ';
      case 0x4B: return '.';
      case 0x4C: return '<';
      case 0x4D: return '(';
      case 0x4E: return '+';
      case 0x4F: return '|';
      case 0x50: return '&';
      case 0x5A: return '!';
      case 0x5B: return '$';
      case 0x5C: return '*';
      case 0x5D: return ')';
      case 0x5E: return ';';
      case 0x5F: return '^';
      case 0x60: return '-';
      case 0x61: return '/';
      case 0x6A: return '|';
      case 0x6B: return ',';
      case 0x6C: return '%';
      case 0x6D: return '_';
      case 0x6E: return '>';
      case 0x6F: return '?';
      case 0x79: return '`';
      case 0x7A: return ':';
      case 0x7B: return '#';
      case 0x7C: return '@';
      case 0x7D: return '\'';
      case 0x7E: return '=';
      case 0x7F: return '"';
      case 0xA1: return '~';
      case 0xAD: case 0xBA: return '[';
      case 0xBD: case 0xBB: return ']';
      case 0xC0: return '{';
      case 0xD0: return '}';
      case 0xE0: return '\\';
      default:   return '.';
   }
}

static Bool read_mem_val ( Addr a, SizeT sz, ULong* out )
{
   if (!a || !VG_(zos_readable)(a, sz)) return False;
   switch (sz) {
      case 1: *out = (ULong)*(const UChar*)a;  return True;
      case 2: *out = (ULong)*(const UShort*)a; return True;
      case 4: *out = (ULong)*(const UInt*)a;   return True;
      case 8: *out = *(const ULong*)a;         return True;
      default: return False;
   }
}

static Bool write_mem_val ( Addr a, SizeT sz, ULong v )
{
   if (!a || !VG_(zos_readable)(a, sz)) return False;
   switch (sz) {
      case 1: *(UChar*)a  = (UChar)v;  return True;
      case 2: *(UShort*)a = (UShort)v; return True;
      case 4: *(UInt*)a   = (UInt)v;   return True;
      case 8: *(ULong*)a  = v;         return True;
      default: return False;
   }
}

static Bool addr_on_any_client_stack ( Addr a )
{
   ThreadId t;
   for (t = 1; t < VG_N_THREADS; t++) {
      ThreadState* tst = VG_(get_ThreadState)(t);
      if (tst->client_stack_highest_byte && tst->client_stack_szB) {
         Addr hi = tst->client_stack_highest_byte;
         Addr lo = hi + 1 - tst->client_stack_szB;
         if (a >= lo && a <= hi) return True;
      }
   }
   return False;
}

/*--------------------------------------------------------------------*/
/*--- Runtime logging helpers called from VEX-instrumented code    ---*/
/*--------------------------------------------------------------------*/

static void rw_append_store ( Addr addr, ULong old_v, ULong new_v, SizeT sz,
                              UChar flags, const HChar* sname )
{
   StoreRec* sr;
   if (!rw_recording || !store_ring || sz == 0) return;
   sr = &store_ring[g_store_seq % store_cap];
   g_store_seq++;
   sr->store_seq = g_store_seq;
   sr->exec_seq  = cur_exec_seq;
   sr->addr      = addr;
   sr->old_val   = old_v;
   sr->new_val   = new_v;
   sr->ip        = cur_ip;
   sr->sp        = cur_sp;
   sr->lr        = cur_lr;
   sr->sys_name  = sname;
   sr->sz        = (UShort)sz;
   sr->flags     = flags;
   sr->_pad      = 0;
   sr->tid       = cur_tid;
}

static void VG_REGPARM(3) rw_log_insn ( Addr ip, Addr sp, Addr lr )
{
   ExecRec* er;
   if (!rw_recording || !exec_ring) return;
   cur_tid = (UInt)VG_(get_running_tid)();
   if (cur_tid == 0) cur_tid = 1;
   er = &exec_ring[g_exec_seq % exec_cap];
   g_exec_seq++;
   er->seq       = g_exec_seq;
   er->store_seq = g_store_seq;
   er->ip        = ip;
   er->sp        = sp;
   er->lr        = lr;
   er->tid       = cur_tid;
   er->_pad      = 0;
   cur_exec_seq  = g_exec_seq;
   cur_ip        = ip;
   cur_sp        = sp;
   cur_lr        = lr;
}

static void VG_REGPARM(3) rw_log_store ( Addr addr, ULong new_val, SizeT sz )
{
   ULong old_val = 0;
   if (!rw_recording || !store_ring) return;
   if (!read_mem_val(addr, sz, &old_val)) return;
   if (old_val == new_val) {
      g_noop_elided++;
      return;
   }
   rw_append_store(addr, old_val, new_val, sz, 0, NULL);
}

static void VG_REGPARM(1) rw_log_regs ( Addr ip )
{
   ThreadId tid;
   RegSnap* rs;
   if (!rw_recording || !reg_ring) return;
   tid = VG_(get_running_tid)();
   if (tid < 1 || tid >= VG_N_THREADS) tid = 1;
   rs = &reg_ring[g_reg_seq % reg_cap];
   g_reg_seq++;
   rs->exec_seq = cur_exec_seq;
   rs->ip       = ip;
   rs->tid      = (UInt)tid;
   rs->_pad     = 0;
   VG_(memcpy)(rs->gpr, &VG_(threads)[tid].arch.vex.guest_r0, 16 * sizeof(ULong));
}

static void rw_record_from_hit ( void )
{
   if (rw_recording) return;
   rw_recording = True;
   if (VG_(clo_verbosity) >= 1)
      VG_(umsg)("Rewind: recording started at '%s'\n", clo_record_from);
}

static void VG_REGPARM(2) rw_log_mem_pre ( Addr addr, SizeT sz )
{
   if (!rw_recording || !store_ring) return;
   pending_addr = 0;
   pending_sz   = 0;
   if (sz == 16) {
      if (read_mem_val(addr, 8, &pending_old[0])
          && read_mem_val(addr + 8, 8, &pending_old[1])) {
         pending_addr = addr;
         pending_sz   = 16;
      }
   } else if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
      if (read_mem_val(addr, sz, &pending_old[0])) {
         pending_addr = addr;
         pending_sz   = sz;
      }
   }
}

static void rw_log_mem_post ( void )
{
   ULong nv0 = 0, nv1 = 0;
   if (!rw_recording || !pending_addr) return;
   if (pending_sz == 16) {
      if (read_mem_val(pending_addr, 8, &nv0) && nv0 != pending_old[0])
         rw_append_store(pending_addr, pending_old[0], nv0, 8, 0, NULL);
      if (read_mem_val(pending_addr + 8, 8, &nv1) && nv1 != pending_old[1])
         rw_append_store(pending_addr + 8, pending_old[1], nv1, 8, 0, NULL);
   } else if (read_mem_val(pending_addr, pending_sz, &nv0)
              && nv0 != pending_old[0]) {
      rw_append_store(pending_addr, pending_old[0], nv0, pending_sz, 0, NULL);
   }
   pending_addr = 0;
   pending_sz   = 0;
}

/* Native syscall writes (e.g. BPX4 read/recv/stat) */
static void rw_pre_mem_write ( CorePart part, ThreadId tid, const HChar* s,
                               Addr a, SizeT len )
{
   if (!rw_recording || !store_ring || !a || !len) return;
   if (len > SYS_STAGE_MAX) len = SYS_STAGE_MAX;
   if (VG_(zos_readable)(a, len)) {
      sys_w_addr = a;
      sys_w_len  = len;
      sys_w_name = s;
      VG_(memcpy)(sys_w_old, (const void*)a, len);
   } else {
      sys_w_addr = 0;
      sys_w_len  = 0;
      sys_w_name = NULL;
   }
}

static void rw_post_mem_write ( CorePart part, ThreadId tid, Addr a, SizeT len )
{
   SizeT off = 0;
   const HChar* sname = sys_w_name ? sys_w_name : "syscall";
   if (!rw_recording || !store_ring || !a || !len) return;
   if (a != sys_w_addr || sys_w_len == 0) return;
   if (len > sys_w_len) len = sys_w_len;
   cur_tid = (UInt)tid;
   while (off < len) {
      SizeT chunk = (len - off >= 8) ? 8 : (len - off >= 4) ? 4
                  : (len - off >= 2) ? 2 : 1;
      ULong ov = 0, nv = 0;
      if (chunk == 8) {
         VG_(memcpy)(&ov, sys_w_old + off, 8);
         if (read_mem_val(a + off, 8, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 8, RW_STORE_SYSCALL, sname);
      } else if (chunk == 4) {
         UInt o4 = 0; VG_(memcpy)(&o4, sys_w_old + off, 4); ov = o4;
         if (read_mem_val(a + off, 4, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 4, RW_STORE_SYSCALL, sname);
      } else if (chunk == 2) {
         UShort o2 = 0; VG_(memcpy)(&o2, sys_w_old + off, 2); ov = o2;
         if (read_mem_val(a + off, 2, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 2, RW_STORE_SYSCALL, sname);
      } else {
         ov = sys_w_old[off];
         if (read_mem_val(a + off, 1, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 1, RW_STORE_SYSCALL, sname);
      }
      off += chunk;
   }
   sys_w_addr = 0;
   sys_w_len  = 0;
   sys_w_name = NULL;
}

/* Forward declaration for --stop-at */
static void rw_enter_session ( Int fatalsig, Long exit_rc, ThreadId stop_tid,
                               const HChar* reason );

static void rw_stop_at_hit ( void )
{
   if (rw_stop_at_done) return;
   rw_stop_at_done = True;
   rw_enter_session(0, 0, VG_(get_running_tid)(), clo_stop_at);
}

/*--------------------------------------------------------------------*/
/*--- Inline source code viewer (reads .c file from DWARF info)    ---*/
/*--------------------------------------------------------------------*/

static void rw_print_source_lines ( Addr ip, UInt radius )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const HChar *fn = NULL, *dir = NULL;
   UInt ln = 0;
   HChar path[512];
   SysRes sr;
   Int fd;
   UChar* buf;
   SizeT cap = 262144, got = 0;
   Int r;
   UInt cur_line = 1, lo_line, hi_line;
   SizeT pos = 0;
   Bool is_ebcdic = False;

   if (!VG_(get_filename_linenum)(ep, ip, &fn, &dir, &ln) || !fn || ln == 0)
      return;

   if (fn[0] == '/' || !dir || !dir[0])
      VG_(snprintf)(path, sizeof(path), "%s", fn);
   else
      VG_(snprintf)(path, sizeof(path), "%s/%s", dir, fn);

   sr = VG_(open)(path, VKI_O_RDONLY, 0);
   if (sr_isError(sr) && dir && dir[0] && fn[0] != '/')
      sr = VG_(open)(fn, VKI_O_RDONLY, 0);
   if (sr_isError(sr)) return;
   fd = (Int)sr_Res(sr);

   buf = VG_(malloc)("rw.srcbuf", cap);
   while (got < cap) {
      r = VG_(read)(fd, buf + got, (Int)(cap - got));
      if (r <= 0) break;
      got += (SizeT)r;
   }
   VG_(close)(fd);
   if (got == 0) { VG_(free)(buf); return; }

   /* Detect EBCDIC source file (NL=0x15, no LF=0x0A in first 256B) */
   {
      SizeT scan = got < 256 ? got : 256, k;
      Bool has_lf = False, has_nl = False;
      for (k = 0; k < scan; k++) {
         if (buf[k] == 0x0A) has_lf = True;
         if (buf[k] == 0x15) has_nl = True;
      }
      if (!has_lf && has_nl) is_ebcdic = True;
   }

   lo_line = (ln > radius) ? (ln - radius) : 1;
   hi_line = ln + radius;

   while (pos < got && cur_line <= hi_line) {
      SizeT start = pos;
      UChar nl = is_ebcdic ? 0x15 : 0x0A;
      while (pos < got && buf[pos] != nl) pos++;
      if (cur_line >= lo_line && cur_line <= hi_line) {
         SizeT len = pos - start;
         HChar out[200];
         SizeT j, oi = 0;
         if (len > 0 && !is_ebcdic && buf[start + len - 1] == '\r') len--;
         for (j = 0; j < len && oi < sizeof(out) - 1; j++) {
            UChar c = buf[start + j];
            HChar ch = is_ebcdic ? rw_cp1047_to_ascii(c)
                       : (c == '\t' ? ' ' : (c >= 0x20 && c <= 0x7e ? (HChar)c : ' '));
            out[oi++] = ch;
         }
         out[oi] = '\0';
         VG_(umsg)("  %s %4u | %s\n", (cur_line == ln) ? "=>" : "  ", cur_line, out);
      }
      if (pos < got && buf[pos] == nl) pos++;
      cur_line++;
   }
   VG_(free)(buf);
}

/*--------------------------------------------------------------------*/
/*--- Rewind engine: roll memory backward/forward & inspect state  ---*/
/*--------------------------------------------------------------------*/

static ULong min_exec_seq ( void )
{
   return (g_exec_seq > exec_cap) ? (g_exec_seq - exec_cap + 1) : 1;
}

static ULong min_store_seq ( void )
{
   return (g_store_seq > store_cap) ? (g_store_seq - store_cap) : 0;
}

static const ExecRec* get_exec ( ULong seq )
{
   if (seq == 0 || seq > g_exec_seq || seq < min_exec_seq()) return NULL;
   return &exec_ring[(seq - 1) % exec_cap];
}

static const StoreRec* get_store ( ULong sseq )
{
   if (sseq == 0 || sseq > g_store_seq || sseq <= min_store_seq()) return NULL;
   return &store_ring[(sseq - 1) % store_cap];
}

/* Roll live client memory to reflect exact state at target_store_seq */
static void rw_sync_memory_to ( ULong target_store_seq )
{
   ULong floor_s = min_store_seq();
   if (target_store_seq < floor_s) target_store_seq = floor_s;
   if (target_store_seq > g_store_seq) target_store_seq = g_store_seq;

   while (mem_store_seq > target_store_seq) {
      const StoreRec* sr = get_store(mem_store_seq);
      if (sr) (void)write_mem_val(sr->addr, sr->sz, sr->old_val);
      mem_store_seq--;
   }
   while (mem_store_seq < target_store_seq) {
      const StoreRec* sr = get_store(mem_store_seq + 1);
      if (sr) (void)write_mem_val(sr->addr, sr->sz, sr->new_val);
      mem_store_seq++;
   }
}

static void rw_goto_exec ( ULong seq )
{
   const ExecRec* er;
   ULong lo = min_exec_seq();
   if (g_exec_seq == 0) return;
   if (seq < lo) seq = lo;
   if (seq > g_exec_seq) seq = g_exec_seq;
   cur_view_exec = seq;
   er = get_exec(seq);
   if (er) rw_sync_memory_to(er->store_seq);
}

static void rw_print_loc ( ULong seq, const ExecRec* er )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const HChar* desc = VG_(describe_IP)(ep, er->ip, NULL);
   VG_(umsg)("  [seq=%llu store=%llu T%u] %s\n",
             seq, er->store_seq, er->tid, desc);
}

static void rw_print_bt_at ( Addr ip, Addr sp, Addr lr, ThreadId tid )
{
   UnwindStartRegs uregs;
   Addr ips[32];
   UInt n;
   ThreadState* tst;
   Addr fp_max = 0;

   VG_(memset)(&uregs, 0, sizeof(uregs));
   uregs.r_pc = ip;
   uregs.r_sp = sp;
   uregs.misc.S390X.r_lr = lr;

   if (tid >= 1 && tid < VG_N_THREADS) {
      tst = VG_(get_ThreadState)(tid);
      fp_max = tst->client_stack_highest_byte;
   }
   if (!fp_max) fp_max = sp + (4UL << 20);

   n = VG_(get_StackTrace_wrk)(tid, ips, 32, NULL, NULL, &uregs, fp_max);
   VG_(pp_StackTrace)(VG_(current_DiEpoch)(), ips, n);
}

static void rw_print_store_rec ( UInt idx, const StoreRec* sr )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const HChar* desc = VG_(describe_IP)(ep, sr->ip, NULL);
   if (sr->flags & RW_STORE_SYSCALL) {
      VG_(umsg)("  #%u seq=%llu store=%llu [T%u syscall:%s] %uB @ 0x%lx: 0x%llx -> 0x%llx\n"
                "     at %s\n",
                idx, sr->exec_seq, sr->store_seq, sr->tid,
                sr->sys_name ? sr->sys_name : "sys",
                (UInt)sr->sz, sr->addr, sr->old_val, sr->new_val, desc);
   } else {
      VG_(umsg)("  #%u seq=%llu store=%llu [T%u] %uB @ 0x%lx: 0x%llx -> 0x%llx\n"
                "     at %s\n",
                idx, sr->exec_seq, sr->store_seq, sr->tid, (UInt)sr->sz,
                sr->addr, sr->old_val, sr->new_val, desc);
   }
}

static Bool ranges_overlap ( Addr a1, SizeT n1, Addr a2, SizeT n2 )
{
   return (a1 < a2 + n2) && (a2 < a1 + n1);
}

static ULong get_stop_gpr ( UInt reg )
{
   const ULong* gprs = &stop_regs.guest_r0;
   return (reg < 16) ? gprs[reg] : 0;
}

static const RegSnap* find_reg_snap ( ULong target_seq, UInt prefer_tid )
{
   ULong lo, s;
   const RegSnap* fallback = NULL;
   if (!reg_ring || g_reg_seq == 0) return NULL;
   lo = (g_reg_seq > reg_cap) ? (g_reg_seq - reg_cap) : 0;
   for (s = g_reg_seq; s > lo; s--) {
      const RegSnap* rs = &reg_ring[(s - 1) % reg_cap];
      if (rs->exec_seq <= target_seq) {
         if (!prefer_tid || rs->tid == prefer_tid) return rs;
         if (!fallback) fallback = rs;
      }
   }
   return fallback;
}

static ULong get_active_gpr ( UInt reg )
{
   if (reg >= 16) return 0;
   if (cur_view_exec < g_exec_seq) {
      const ExecRec* er = get_exec(cur_view_exec);
      const RegSnap* rs = find_reg_snap(cur_view_exec, er ? er->tid : 0);
      if (rs) return rs->gpr[reg];
   }
   return has_stop_regs ? get_stop_gpr(reg) : 0;
}

static void rw_cmd_regs ( void )
{
   const ExecRec* er = get_exec(cur_view_exec);
   UInt i;
   if (er) {
      VG_(umsg)("Rewound position (seq=%llu, T%u): IA=0x%016lx  SP(r4)=0x%016lx  LR(r7)=0x%016lx\n",
                cur_view_exec, er->tid, er->ip, er->sp, er->lr);
   }
   if (cur_view_exec < g_exec_seq) {
      const RegSnap* rs = find_reg_snap(cur_view_exec, er ? er->tid : 0);
      if (rs) {
         const HChar* desc = VG_(describe_IP)(VG_(current_DiEpoch)(), rs->ip, NULL);
         VG_(umsg)("Historical GPR snapshot at function entry (seq=%llu, T%u, %s):\n",
                   rs->exec_seq, rs->tid, desc);
         for (i = 0; i < 16; i += 2) {
            VG_(umsg)("  r%-2u=0x%016llx  r%-2u=0x%016llx\n",
                      i, rs->gpr[i], i + 1, rs->gpr[i + 1]);
         }
         return;
      }
   }
   if (has_stop_regs) {
      VG_(umsg)("Stop-point GPR snapshot (T%u, IA=0x%016llx):\n",
                stop_regs_tid, stop_regs.guest_IA);
      for (i = 0; i < 16; i += 2) {
         VG_(umsg)("  r%-2u=0x%016llx  r%-2u=0x%016llx\n",
                   i, get_stop_gpr(i), i + 1, get_stop_gpr(i + 1));
      }
   }
}

/* Automatic crash-time culprit finder: checks stop-point GPRs for
   unreadable pointer-like values (>= 0x1000) and traces who wrote them. */
static void rw_auto_blame ( void )
{
   ULong seen[16];
   UInt  n_seen = 0;
   UInt  r, blamed = 0;
   ULong lo = min_store_seq();

   if (!has_stop_regs) return;

   for (r = 0; r < 16 && blamed < 3; r++) {
      ULong v = get_stop_gpr(r);
      UInt  j;
      Bool  dup = False;
      const StoreRec* nonstack_hit = NULL;
      const StoreRec* any_hit = NULL;
      ULong s;

      /* Skip NULL/small ints, huge sentinel fill 0xa5..., and readable addrs */
      if (v < 0x1000UL || v == 0xa5a5a5a5a5a5a5a5ULL) continue;
      if (VG_(zos_readable)((Addr)v, 1)) continue;
      /* Skip 32-bit sign/zero-extended small negatives or masks */
      if ((Long)v < 0 && (Long)v > -4096) continue;

      for (j = 0; j < n_seen; j++)
         if (seen[j] == v) { dup = True; break; }
      if (dup) continue;
      seen[n_seen++] = v;

      for (s = g_store_seq; s > lo; s--) {
         const StoreRec* sr = get_store(s);
         if (!sr) continue;
         if (sr->new_val == v || (sr->sz == 4 && (UInt)sr->new_val == (UInt)v && (v >> 32) == 0)) {
            if (!any_hit) any_hit = sr;
            if (!addr_on_any_client_stack(sr->addr)) {
               nonstack_hit = sr;
               break;
            }
         }
      }

      if (nonstack_hit || any_hit) {
         const StoreRec* hit = nonstack_hit ? nonstack_hit : any_hit;
         blamed++;
         VG_(umsg)("Auto-blame: register r%u holds unreadable address 0x%llx\n", r, v);
         VG_(umsg)("  %s write of 0x%llx:\n",
                   nonstack_hit ? "Last non-stack" : "Last", v);
         rw_print_store_rec(1, hit);
         rw_print_source_lines(hit->ip, 1);
      }
   }
}

static void rw_cmd_who ( Addr addr, SizeT sz, UInt limit )
{
   ULong s, lo = min_store_seq();
   UInt found = 0;
   VG_(umsg)("Reverse write history for 0x%lx..0x%lx (%lluB):\n",
             addr, addr + sz - 1, (ULong)sz);
   for (s = g_store_seq; s > lo && found < limit; s--) {
      const StoreRec* sr = get_store(s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         found++;
         rw_print_store_rec(found, sr);
      }
   }
   if (found == 0)
      VG_(umsg)("  (no recorded writes in last %llu stores)\n",
                g_store_seq - lo);
}

static void rw_cmd_rwatch ( Addr addr, SizeT sz )
{
   ULong s, lo = min_store_seq();
   last_watch_a  = addr;
   last_watch_sz = sz;
   for (s = mem_store_seq; s > lo; s--) {
      const StoreRec* sr = get_store(s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         rw_sync_memory_to(sr->store_seq - 1);
         if (sr->exec_seq >= min_exec_seq() && sr->exec_seq <= g_exec_seq)
            cur_view_exec = sr->exec_seq;
         VG_(umsg)("Reverse watchpoint hit (rewound to BEFORE store #%llu):\n",
                   sr->store_seq);
         rw_print_store_rec(1, sr);
         rw_print_source_lines(sr->ip, 0);
         rw_print_bt_at(sr->ip, sr->sp, sr->lr, sr->tid);
         return;
      }
   }
   VG_(umsg)("No earlier write to 0x%lx (%lluB) in undo log.\n", addr, (ULong)sz);
}

static void rw_cmd_fwatch ( Addr addr, SizeT sz )
{
   ULong s;
   last_watch_a  = addr;
   last_watch_sz = sz;
   for (s = mem_store_seq + 1; s <= g_store_seq; s++) {
      const StoreRec* sr = get_store(s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         rw_sync_memory_to(sr->store_seq);
         if (sr->exec_seq >= min_exec_seq() && sr->exec_seq <= g_exec_seq)
            cur_view_exec = sr->exec_seq;
         VG_(umsg)("Forward watchpoint hit (replayed through store #%llu):\n",
                   sr->store_seq);
         rw_print_store_rec(1, sr);
         rw_print_source_lines(sr->ip, 0);
         rw_print_bt_at(sr->ip, sr->sp, sr->lr, sr->tid);
         return;
      }
   }
   VG_(umsg)("No later write to 0x%lx (%lluB) in undo log.\n", addr, (ULong)sz);
}

static void rw_cmd_find ( ULong needle )
{
   ULong s, lo = min_store_seq();
   for (s = mem_store_seq; s > lo; s--) {
      const StoreRec* sr = get_store(s);
      if (sr && sr->new_val == needle) {
         last_watch_a  = sr->addr;
         last_watch_sz = sr->sz;
         rw_sync_memory_to(sr->store_seq - 1);
         if (sr->exec_seq >= min_exec_seq() && sr->exec_seq <= g_exec_seq)
            cur_view_exec = sr->exec_seq;
         VG_(umsg)("Found write of 0x%llx (rewound to BEFORE store #%llu):\n",
                   needle, sr->store_seq);
         rw_print_store_rec(1, sr);
         rw_print_source_lines(sr->ip, 0);
         rw_print_bt_at(sr->ip, sr->sp, sr->lr, sr->tid);
         return;
      }
   }
   VG_(umsg)("No earlier store writing 0x%llx in undo log.\n", needle);
}

typedef struct {
   Addr   addr;
   UShort sz;
   UShort tid;
   ULong  first_old;
   ULong  last_new;
   UInt   writes;
   Addr   last_ip;
   UChar  flags;
   const HChar* sys_name;
} DiffEnt;

static void rw_cmd_diff ( ULong seq1, ULong seq2, Bool skip_stack )
{
   const ExecRec *e1, *e2;
   ULong s1, s2, s, lo = min_store_seq();
   DiffEnt ents[64];
   UInt n_ents = 0, overflow = 0, i, shown = 0;

   ULong lo_e = min_exec_seq();
   if (seq1 < lo_e) seq1 = lo_e;
   if (seq2 > g_exec_seq) seq2 = g_exec_seq;
   if (seq1 > seq2) { ULong tmp = seq1; seq1 = seq2; seq2 = tmp; }
   e1 = get_exec(seq1);
   e2 = get_exec(seq2);
   if (!e1 || !e2) {
      VG_(umsg)("diff: seq out of recorded range (%llu..%llu)\n",
                min_exec_seq(), g_exec_seq);
      return;
   }
   s1 = e1->store_seq;
   s2 = e2->store_seq;
   if (s1 < lo) s1 = lo;
   if (s2 > g_store_seq) s2 = g_store_seq;

   for (s = s1 + 1; s <= s2; s++) {
      const StoreRec* sr = get_store(s);
      if (!sr) continue;
      if (skip_stack && addr_on_any_client_stack(sr->addr)) continue;
      for (i = 0; i < n_ents; i++) {
         if (ents[i].addr == sr->addr && ents[i].sz == sr->sz) {
            ents[i].last_new = sr->new_val;
            ents[i].writes++;
            ents[i].last_ip  = sr->ip;
            ents[i].tid      = (UShort)sr->tid;
            ents[i].flags   |= sr->flags;
            if (sr->sys_name) ents[i].sys_name = sr->sys_name;
            break;
         }
      }
      if (i == n_ents) {
         if (n_ents < 64) {
            ents[n_ents].addr      = sr->addr;
            ents[n_ents].sz        = sr->sz;
            ents[n_ents].tid       = (UShort)sr->tid;
            ents[n_ents].first_old = sr->old_val;
            ents[n_ents].last_new  = sr->new_val;
            ents[n_ents].writes    = 1;
            ents[n_ents].last_ip   = sr->ip;
            ents[n_ents].flags     = sr->flags;
            ents[n_ents].sys_name  = sr->sys_name;
            n_ents++;
         } else {
            overflow++;
         }
      }
   }

   VG_(umsg)("Memory diff seq=%llu..%llu (stores %llu..%llu%s):\n",
             seq1, seq2, s1, s2, skip_stack ? ", non-stack only" : "");
   for (i = 0; i < n_ents; i++) {
      if (ents[i].first_old == ents[i].last_new) continue;
      DiEpoch ep = VG_(current_DiEpoch)();
      const HChar* desc = VG_(describe_IP)(ep, ents[i].last_ip, NULL);
      shown++;
      VG_(umsg)("  #%u [T%u%s] %uB @ 0x%lx: 0x%llx -> 0x%llx (%u write%s)\n"
                "     last at %s\n",
                shown, (UInt)ents[i].tid,
                (ents[i].flags & RW_STORE_SYSCALL) ? " syscall" : "",
                (UInt)ents[i].sz, ents[i].addr,
                ents[i].first_old, ents[i].last_new,
                ents[i].writes, ents[i].writes == 1 ? "" : "s", desc);
   }
   if (shown == 0)
      VG_(umsg)("  (no net memory changes)\n");
   if (overflow > 0)
      VG_(umsg)("  (... %u additional distinct addresses omitted)\n", overflow);
}

static void rw_cmd_hist ( ULong count )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   ULong lo = min_exec_seq();
   ULong seq = cur_view_exec;
   ULong shown[64];
   UInt  n_shown = 0;
   const HChar* prev_fn = NULL;
   UInt         prev_ln = 0;
   UInt  max_c = (count > 64) ? 64 : (UInt)count;
   Int   k;

   while (seq >= lo && n_shown < max_c) {
      const ExecRec* er = get_exec(seq);
      if (er) {
         const HChar *fn = NULL, *dir = NULL;
         UInt ln = 0;
         Bool has_line = VG_(get_filename_linenum)(ep, er->ip, &fn, &dir, &ln);
         if (has_line && ln > 0) {
            if (!(prev_fn && fn && VG_(strcmp)(prev_fn, fn) == 0 && ln == prev_ln)) {
               shown[n_shown++] = seq;
               prev_fn = fn;
               prev_ln = ln;
            }
         } else if (n_shown == 0 || seq == cur_view_exec) {
            shown[n_shown++] = seq;
            prev_fn = NULL;
            prev_ln = 0;
         }
      }
      if (seq == lo) break;
      seq--;
   }

   VG_(umsg)("Recent source execution history (up to seq=%llu):\n", cur_view_exec);
   for (k = (Int)n_shown - 1; k >= 0; k--) {
      const ExecRec* er = get_exec(shown[k]);
      if (er) rw_print_loc(shown[k], er);
   }
}

static void rw_cmd_step_lines ( Long delta )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   ULong lo = min_exec_seq();
   ULong seq = cur_view_exec;
   const ExecRec* start_er = get_exec(seq);
   const HChar *sfn = NULL, *sdir = NULL;
   UInt sln = 0;
   Long rem = (delta < 0) ? -delta : delta;
   Int  step = (delta < 0) ? -1 : 1;

   if (!start_er) return;
   (void)VG_(get_filename_linenum)(ep, start_er->ip, &sfn, &sdir, &sln);

   while (rem > 0) {
      if (step < 0 && seq <= lo) break;
      if (step > 0 && seq >= g_exec_seq) break;
      seq = (step < 0) ? (seq - 1) : (seq + 1);
      const ExecRec* er = get_exec(seq);
      if (!er) break;
      const HChar *fn = NULL, *dir = NULL;
      UInt ln = 0;
      if (VG_(get_filename_linenum)(ep, er->ip, &fn, &dir, &ln) && ln > 0) {
         if (!sfn || !fn || VG_(strcmp)(sfn, fn) != 0 || ln != sln) {
            sfn = fn;
            sln = ln;
            rem--;
         }
      }
   }
   rw_goto_exec(seq);
   start_er = get_exec(cur_view_exec);
   if (start_er) {
      rw_print_loc(cur_view_exec, start_er);
      rw_print_source_lines(start_er->ip, 0);
   }
}

/* Dual ASCII + EBCDIC (CP1047) hex memory dump */
static void rw_cmd_x ( Addr addr, SizeT len )
{
   SizeT off;
   if (len == 0) len = 16;
   if (len > 256) len = 256;
   if (!VG_(zos_readable)(addr, 1)) {
      VG_(umsg)("  0x%lx: <unreadable>\n", addr);
      return;
   }
   for (off = 0; off < len; off += 16) {
      SizeT n = (len - off < 16) ? (len - off) : 16;
      SizeT i;
      HChar hex[64], asc[20], ebc[20];
      UInt hp = 0;
      for (i = 0; i < n; i++) {
         UChar b = VG_(zos_readable)(addr + off + i, 1)
                   ? *(const UChar*)(addr + off + i) : 0;
         static const HChar hx[] = "0123456789abcdef";
         hex[hp++] = hx[(b >> 4) & 0xF];
         hex[hp++] = hx[b & 0xF];
         if ((i & 3) == 3) hex[hp++] = ' ';
         asc[i] = (b >= 0x20 && b <= 0x7e) ? (HChar)b : '.';
         ebc[i] = rw_cp1047_to_ascii(b);
      }
      hex[hp] = '\0';
      asc[n]  = '\0';
      ebc[n]  = '\0';
      VG_(umsg)("  0x%012lx: %-36s A|%s| E|%s|\n", addr + off, hex, asc, ebc);
   }
}

static void rw_cmd_stores ( ULong count )
{
   ULong lo = min_store_seq();
   ULong s = mem_store_seq;
   UInt n = 0;
   if (count == 0) count = 10;
   if (count > 64) count = 64;
   VG_(umsg)("Last %llu stores up to store_seq=%llu:\n", count, mem_store_seq);
   while (s > lo && n < count) {
      const StoreRec* sr = get_store(s);
      if (sr) {
         n++;
         rw_print_store_rec(n, sr);
      }
      s--;
   }
}

/*--------------------------------------------------------------------*/
/*--- Command parser ($r0..$r15 / $sp / $lr / $ia supported)       ---*/
/*--------------------------------------------------------------------*/

static const HChar* skip_ws ( const HChar* s )
{
   while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
   return s;
}

static ULong parse_val ( const HChar* s, const HChar** endp )
{
   ULong v = 0;
   s = skip_ws(s);
   if (*s == '$') {
      s++;
      if ((s[0] == 'r' || s[0] == 'R') && s[1] >= '0' && s[1] <= '9') {
         UInt r = (UInt)(s[1] - '0');
         s += 2;
         if (*s >= '0' && *s <= '9') { r = r * 10 + (UInt)(*s - '0'); s++; }
         v = get_active_gpr(r);
      } else if (VG_(strncmp)(s, "sp", 2) == 0) {
         const ExecRec* er = get_exec(cur_view_exec);
         v = er ? er->sp : (has_stop_regs ? stop_regs.guest_r4 : 0);
         s += 2;
      } else if (VG_(strncmp)(s, "lr", 2) == 0) {
         const ExecRec* er = get_exec(cur_view_exec);
         v = er ? er->lr : (has_stop_regs ? stop_regs.guest_r7 : 0);
         s += 2;
      } else if (VG_(strncmp)(s, "ia", 2) == 0 || VG_(strncmp)(s, "pc", 2) == 0) {
         const ExecRec* er = get_exec(cur_view_exec);
         v = er ? er->ip : (has_stop_regs ? stop_regs.guest_IA : 0);
         s += 2;
      }
      if (endp) *endp = s;
      return v;
   }
   if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
      s += 2;
      while (True) {
         if (*s >= '0' && *s <= '9')      v = (v << 4) | (ULong)(*s - '0');
         else if (*s >= 'a' && *s <= 'f') v = (v << 4) | (ULong)(*s - 'a' + 10);
         else if (*s >= 'A' && *s <= 'F') v = (v << 4) | (ULong)(*s - 'A' + 10);
         else break;
         s++;
      }
   } else {
      while (*s >= '0' && *s <= '9') {
         v = v * 10 + (ULong)(*s - '0');
         s++;
      }
   }
   if (endp) *endp = s;
   return v;
}

static Bool rw_exec_cmd ( const HChar* line )
{
   HChar cmd[32];
   UInt  ci = 0;
   const HChar* p = skip_ws(line);
   if (!*p || *p == '#') return True;
   while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
          && ci < sizeof(cmd) - 1)
      cmd[ci++] = *p++;
   cmd[ci] = '\0';
   p = skip_ws(p);

   if (VG_(strcmp)(cmd, "q") == 0 || VG_(strcmp)(cmd, "quit") == 0) {
      rw_quit_req = True;
      return False;
   } else if (VG_(strcmp)(cmd, "c") == 0 || VG_(strcmp)(cmd, "cont") == 0
              || VG_(strcmp)(cmd, "continue") == 0) {
      if (rw_in_stop_at) {
         rw_continue_req = True;
         return False;
      }
      VG_(umsg)("continue: only available when stopped mid-run via --stop-at=<func>.\n");
   } else if (VG_(strcmp)(cmd, "help") == 0 || VG_(strcmp)(cmd, "?") == 0) {
      VG_(umsg)("Rewind commands (registers $r0..$r15, $sp, $lr, $ia accepted as args):\n"
                "  status              show current seq, store_seq, location\n"
                "  regs                show current IA/SP/LR and GPRs (historical when rewound)\n"
                "  list [N]            show +/-N lines of source around current location [3]\n"
                "  b|back [N]          rewind N instructions (default 1)\n"
                "  f|fwd  [N]          step forward N instructions (default 1)\n"
                "  bl [N] / fl [N]     rewind / advance N source lines\n"
                "  rw [addr [sz]]      reverse watchpoint (rewind before prev write)\n"
                "  fw [addr [sz]]      forward watchpoint (replay through next write)\n"
                "  who [addr [sz]]     list all recorded writes to [addr, addr+sz)\n"
                "  find <val>          find & rewind before store that wrote <val>\n"
                "  diff [s1] [s2] [ns] net memory changes from seq s1 to s2 (ns=non-stack)\n"
                "  goto <seq>          jump to instruction sequence number\n"
                "  bt                  print DWARF stack trace at current rewound state\n"
                "  x [addr [len]]      hex + ASCII + EBCDIC dump at rewound memory state\n"
                "  hist [N]            recent source-line execution history\n"
                "  stores [N]          recent memory stores up to current point\n"
                "  c|continue          resume execution (when stopped via --stop-at)\n"
                "  q|quit              exit\n");
   } else if (VG_(strcmp)(cmd, "status") == 0 || VG_(strcmp)(cmd, "info") == 0) {
      const ExecRec* er = get_exec(cur_view_exec);
      VG_(umsg)("Position: seq=%llu/%llu (min=%llu), mem_store=%llu/%llu (min=%llu), "
                "reg_snaps=%llu, noop_elided=%llu\n",
                cur_view_exec, g_exec_seq, min_exec_seq(),
                mem_store_seq, g_store_seq, min_store_seq(),
                g_reg_seq, g_noop_elided);
      if (er) rw_print_loc(cur_view_exec, er);
   } else if (VG_(strcmp)(cmd, "regs") == 0) {
      rw_cmd_regs();
   } else if (VG_(strcmp)(cmd, "list") == 0 || VG_(strcmp)(cmd, "src") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 3;
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) {
         rw_print_loc(cur_view_exec, er);
         rw_print_source_lines(er->ip, (UInt)(n > 20 ? 20 : n));
      }
   } else if (VG_(strcmp)(cmd, "b") == 0 || VG_(strcmp)(cmd, "back") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 1;
      if (n == 0) n = 1;
      rw_goto_exec(cur_view_exec > n ? cur_view_exec - n : min_exec_seq());
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) rw_print_loc(cur_view_exec, er);
   } else if (VG_(strcmp)(cmd, "f") == 0 || VG_(strcmp)(cmd, "fwd") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 1;
      if (n == 0) n = 1;
      rw_goto_exec(cur_view_exec + n);
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) rw_print_loc(cur_view_exec, er);
   } else if (VG_(strcmp)(cmd, "bl") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 1;
      rw_cmd_step_lines(-(Long)(n ? n : 1));
   } else if (VG_(strcmp)(cmd, "fl") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 1;
      rw_cmd_step_lines((Long)(n ? n : 1));
   } else if (VG_(strcmp)(cmd, "goto") == 0) {
      ULong seq = parse_val(p, NULL);
      rw_goto_exec(seq);
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) rw_print_loc(cur_view_exec, er);
   } else if (VG_(strcmp)(cmd, "bt") == 0) {
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) {
         VG_(umsg)("Backtrace at seq=%llu (mem_store=%llu):\n",
                   cur_view_exec, mem_store_seq);
         rw_print_bt_at(er->ip, er->sp, er->lr, er->tid);
      }
   } else if (VG_(strcmp)(cmd, "x") == 0) {
      const HChar* q = NULL;
      Addr a = *p ? (Addr)parse_val(p, &q) : last_watch_a;
      SizeT n = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL)
                : (*p ? 16 : last_watch_sz);
      rw_cmd_x(a, n);
   } else if (VG_(strcmp)(cmd, "rw") == 0) {
      const HChar* q = NULL;
      Addr a = *p ? (Addr)parse_val(p, &q) : last_watch_a;
      SizeT sz = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL) : last_watch_sz;
      rw_cmd_rwatch(a, sz ? sz : 8);
   } else if (VG_(strcmp)(cmd, "fw") == 0) {
      const HChar* q = NULL;
      Addr a = *p ? (Addr)parse_val(p, &q) : last_watch_a;
      SizeT sz = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL) : last_watch_sz;
      rw_cmd_fwatch(a, sz ? sz : 8);
   } else if (VG_(strcmp)(cmd, "who") == 0) {
      const HChar* q = NULL;
      Addr a = *p ? (Addr)parse_val(p, &q) : last_watch_a;
      SizeT sz = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL) : last_watch_sz;
      last_watch_a = a; last_watch_sz = sz ? sz : 8;
      rw_cmd_who(a, last_watch_sz, 20);
   } else if (VG_(strcmp)(cmd, "find") == 0) {
      ULong needle = parse_val(p, NULL);
      rw_cmd_find(needle);
   } else if (VG_(strcmp)(cmd, "diff") == 0) {
      const HChar* q = p;
      const HChar* r = NULL;
      ULong s1 = min_exec_seq();
      ULong s2 = cur_view_exec;
      Bool  ns = False;
      if (*q && ((*q >= '0' && *q <= '9') || *q == '$')) {
         s1 = parse_val(q, &r);
         q = r ? skip_ws(r) : "";
      }
      if (*q && ((*q >= '0' && *q <= '9') || *q == '$')) {
         s2 = parse_val(q, &r);
         q = r ? skip_ws(r) : "";
      }
      if (VG_(strncmp)(q, "ns", 2) == 0 || VG_(strncmp)(q, "nostack", 7) == 0)
         ns = True;
      rw_cmd_diff(s1, s2, ns);
   } else if (VG_(strcmp)(cmd, "hist") == 0) {
      ULong n = *p ? parse_val(p, NULL) : clo_dump_last;
      rw_cmd_hist(n ? n : 16);
   } else if (VG_(strcmp)(cmd, "stores") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 10;
      rw_cmd_stores(n);
   } else {
      VG_(umsg)("Unknown rewind command '%s' (type 'help').\n", cmd);
   }
   return True;
}

static void rw_run_scripted ( const HChar* script )
{
   HChar buf[256];
   const HChar* p = script;
   while (*p) {
      UInt n = 0;
      while (*p && *p != ';' && *p != '\n' && n < sizeof(buf) - 1)
         buf[n++] = *p++;
      buf[n] = '\0';
      if (*p == ';' || *p == '\n') p++;
      if (!rw_exec_cmd(buf)) break;
   }
}

static void rw_run_repl ( void )
{
   Int fd = 0;
   SysRes sr = VG_(open)("/dev/tty", VKI_O_RDONLY, 0);
   if (!sr_isError(sr)) fd = (Int)sr_Res(sr);

   VG_(umsg)("Entering interactive rewind shell (type 'help' for commands).\n");
   while (True) {
      HChar line[256];
      UInt n = 0;
      HChar c = 0;
      Int r;
      VG_(umsg)("rewind> ");
      while (n < sizeof(line) - 1) {
         r = VG_(read)(fd, &c, 1);
         if (r <= 0) break;
         if (c == '\n') break;
         line[n++] = c;
      }
      line[n] = '\0';
      if (n == 0 && r <= 0) break;
      if (!rw_exec_cmd(line)) break;
   }
   if (fd != 0) VG_(close)(fd);
}

static void rw_enter_session ( Int fatalsig, Long exit_rc, ThreadId stop_tid,
                               const HChar* reason )
{
   UInt i;
   rw_recording    = False;
   rw_session_ran  = True;
   rw_in_stop_at   = (reason != NULL);
   rw_continue_req = False;
   rw_quit_req     = False;
   cur_view_exec   = g_exec_seq;
   mem_store_seq   = g_store_seq;

   if (stop_tid >= 1 && stop_tid < VG_N_THREADS) {
      stop_regs     = VG_(threads)[stop_tid].arch.vex;
      stop_regs_tid = stop_tid;
      has_stop_regs = True;
   }

   VG_(umsg)("\n");
   if (fatalsig > 0) {
      VG_(umsg)("Rewind stopped on fatal signal %d (T%u) after %llu insns, %llu stores\n",
                fatalsig, stop_tid, g_exec_seq, g_store_seq);
   } else if (reason) {
      VG_(umsg)("Rewind stopped at '%s' (T%u) after %llu insns, %llu stores\n",
                reason, stop_tid, g_exec_seq, g_store_seq);
   } else if (exit_rc != 0) {
      VG_(umsg)("Rewind summary on non-zero exit (%lld): %llu insns, %llu stores recorded\n",
                exit_rc, g_exec_seq, g_store_seq);
   } else {
      VG_(umsg)("Rewind summary at exit: %llu insns, %llu stores recorded\n",
                g_exec_seq, g_store_seq);
   }

   /* Automatic post-mortem report on fatal signal, non-zero exit, --stop-at, or --dump-on-exit */
   if (fatalsig > 0 || (clo_dump_on_nonzero && exit_rc != 0)
       || clo_dump_on_exit || reason) {
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) {
         VG_(umsg)("Stop location:\n");
         rw_print_loc(cur_view_exec, er);
         rw_print_source_lines(er->ip, 2);
         rw_print_bt_at(er->ip, er->sp, er->lr, er->tid);
      }
      if (fatalsig == VKI_SIGSEGV || fatalsig == VKI_SIGBUS)
         rw_auto_blame();
      if (clo_dump_last > 0)
         rw_cmd_hist(clo_dump_last);
      if (fatalsig > 0)
         rw_cmd_stores(8);
   }

   for (i = 0; i < clo_n_watches; i++)
      rw_cmd_who(clo_watches[i].addr, clo_watches[i].sz, 20);

   if (clo_commands)
      rw_run_scripted(clo_commands);
   if (clo_interactive)
      rw_run_repl();

   /* Always restore live memory before returning or exiting */
   rw_sync_memory_to(g_store_seq);

   if (reason) {
      rw_in_stop_at = False;
      if (rw_continue_req || (!rw_quit_req && !clo_interactive)) {
         VG_(umsg)("Resuming execution from '%s'...\n", reason);
         clo_commands   = NULL;
         rw_session_ran = False;
         rw_recording   = True;
         return;
      }
      if (rw_quit_req)
         VG_(exit)(0);
   }
}

/*--------------------------------------------------------------------*/
/*--- VEX IR instrumentation                                       ---*/
/*--------------------------------------------------------------------*/

static IRExpr* expr_to_u64 ( IRSB* sbOut, IRExpr* data, IRType ty )
{
   IRTemp t1, t2;
   switch (ty) {
      case Ity_I64:
         return data;
      case Ity_I32:
         t1 = newIRTemp(sbOut->tyenv, Ity_I64);
         addStmtToIRSB(sbOut, IRStmt_WrTmp(t1, IRExpr_Unop(Iop_32Uto64, data)));
         return IRExpr_RdTmp(t1);
      case Ity_I16:
         t1 = newIRTemp(sbOut->tyenv, Ity_I64);
         addStmtToIRSB(sbOut, IRStmt_WrTmp(t1, IRExpr_Unop(Iop_16Uto64, data)));
         return IRExpr_RdTmp(t1);
      case Ity_I8:
         t1 = newIRTemp(sbOut->tyenv, Ity_I64);
         addStmtToIRSB(sbOut, IRStmt_WrTmp(t1, IRExpr_Unop(Iop_8Uto64, data)));
         return IRExpr_RdTmp(t1);
      case Ity_F64:
         t1 = newIRTemp(sbOut->tyenv, Ity_I64);
         addStmtToIRSB(sbOut, IRStmt_WrTmp(t1, IRExpr_Unop(Iop_ReinterpF64asI64, data)));
         return IRExpr_RdTmp(t1);
      case Ity_F32:
         t1 = newIRTemp(sbOut->tyenv, Ity_I32);
         t2 = newIRTemp(sbOut->tyenv, Ity_I64);
         addStmtToIRSB(sbOut, IRStmt_WrTmp(t1, IRExpr_Unop(Iop_ReinterpF32asI32, data)));
         addStmtToIRSB(sbOut, IRStmt_WrTmp(t2, IRExpr_Unop(Iop_32Uto64, IRExpr_RdTmp(t1))));
         return IRExpr_RdTmp(t2);
      default:
         return NULL;
   }
}

static IRSB* rw_instrument ( VgCallbackClosure* closure,
                             IRSB* sbIn,
                             const VexGuestLayout* layout,
                             const VexGuestExtents* vge,
                             const VexArchInfo* archinfo_host,
                             IRType gWordTy, IRType hWordTy )
{
   Int    i;
   IRSB*  sbOut;
   IRTypeEnv* tyenv = sbIn->tyenv;

   sbOut = deepCopyIRSBExceptStmts(sbIn);

   /* Copy verbatim any IR preamble preceding the first IMark */
   i = 0;
   while (i < sbIn->stmts_used && sbIn->stmts[i]->tag != Ist_IMark) {
      addStmtToIRSB(sbOut, sbIn->stmts[i]);
      i++;
   }

   for (; i < sbIn->stmts_used; i++) {
      IRStmt* st = sbIn->stmts[i];
      if (!st || st->tag == Ist_NoOp) continue;

      switch (st->tag) {
         case Ist_IMark: {
            Addr cia = st->Ist.IMark.addr;
            DiEpoch ep = VG_(current_DiEpoch)();
            const HChar* fn = NULL;
            const HChar* obj = NULL;
            Bool is_app = (!clo_app_only) || VG_(get_objname)(ep, cia, &obj);
            Bool is_fn_entry = VG_(get_fnname_if_entry)(ep, cia, &fn) && fn;

            addStmtToIRSB(sbOut, st);

            /* --record-from=<func>: activate recording before logging this entry */
            if (clo_record_from && is_fn_entry
                && VG_(strcmp)(fn, clo_record_from) == 0) {
               IRDirty* drec = unsafeIRDirty_0_N(
                  0, "rw_record_from_hit",
                  VG_(fnptr_to_fnentry)(&rw_record_from_hit),
                  mkIRExprVec_0());
               addStmtToIRSB(sbOut, IRStmt_Dirty(drec));
            }

            if (is_app) {
               IRTemp t_sp = newIRTemp(sbOut->tyenv, Ity_I64);
               IRTemp t_lr = newIRTemp(sbOut->tyenv, Ity_I64);
               IRDirty* di;
               addStmtToIRSB(sbOut, IRStmt_WrTmp(
                  t_sp, IRExpr_Get(offsetof(VexGuestS390XState, guest_r4), Ity_I64)));
               addStmtToIRSB(sbOut, IRStmt_WrTmp(
                  t_lr, IRExpr_Get(offsetof(VexGuestS390XState, guest_r7), Ity_I64)));
               di = unsafeIRDirty_0_N(
                       3, "rw_log_insn",
                       VG_(fnptr_to_fnentry)(&rw_log_insn),
                       mkIRExprVec_3(mkIRExpr_HWord(cia),
                                     IRExpr_RdTmp(t_sp),
                                     IRExpr_RdTmp(t_lr)));
               addStmtToIRSB(sbOut, IRStmt_Dirty(di));

               /* Snapshot all 16 GPRs at function entries for historical regs */
               if (is_fn_entry) {
                  IRDirty* dreg = unsafeIRDirty_0_N(
                     1, "rw_log_regs",
                     VG_(fnptr_to_fnentry)(&rw_log_regs),
                     mkIRExprVec_1(mkIRExpr_HWord(cia)));
                  dreg->nFxState             = 1;
                  dreg->fxState[0].fx        = Ifx_Read;
                  dreg->fxState[0].offset    = offsetof(VexGuestS390XState, guest_r0);
                  dreg->fxState[0].size      = 16 * sizeof(ULong);
                  dreg->fxState[0].nRepeats  = 0;
                  dreg->fxState[0].repeatLen = 0;
                  addStmtToIRSB(sbOut, IRStmt_Dirty(dreg));
               }
            }

            if (clo_stop_at && is_fn_entry
                && VG_(strcmp)(fn, clo_stop_at) == 0) {
               IRDirty* dstop = unsafeIRDirty_0_N(
                  0, "rw_stop_at_hit",
                  VG_(fnptr_to_fnentry)(&rw_stop_at_hit),
                  mkIRExprVec_0());
               dstop->nFxState             = 1;
               dstop->fxState[0].fx        = Ifx_Read;
               dstop->fxState[0].offset    = offsetof(VexGuestS390XState, guest_r0);
               dstop->fxState[0].size      = 16 * sizeof(ULong);
               dstop->fxState[0].nRepeats  = 0;
               dstop->fxState[0].repeatLen = 0;
               addStmtToIRSB(sbOut, IRStmt_Dirty(dstop));
            }
            break;
         }

         case Ist_Store: {
            IRExpr* addr = st->Ist.Store.addr;
            IRExpr* data = st->Ist.Store.data;
            IRType  ty   = typeOfIRExpr(tyenv, data);
            SizeT   sz   = (SizeT)sizeofIRType(ty);
            IRExpr* val64 = expr_to_u64(sbOut, data, ty);
            if (val64) {
               IRDirty* di = unsafeIRDirty_0_N(
                  3, "rw_log_store",
                  VG_(fnptr_to_fnentry)(&rw_log_store),
                  mkIRExprVec_3(addr, val64, mkIRExpr_HWord(sz)));
               addStmtToIRSB(sbOut, IRStmt_Dirty(di));
               addStmtToIRSB(sbOut, st);
            } else if (sz == 16) {
               IRDirty* dpre = unsafeIRDirty_0_N(
                  2, "rw_log_mem_pre",
                  VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
                  mkIRExprVec_2(addr, mkIRExpr_HWord(16)));
               IRDirty* dpost = unsafeIRDirty_0_N(
                  0, "rw_log_mem_post",
                  VG_(fnptr_to_fnentry)(&rw_log_mem_post),
                  mkIRExprVec_0());
               addStmtToIRSB(sbOut, IRStmt_Dirty(dpre));
               addStmtToIRSB(sbOut, st);
               addStmtToIRSB(sbOut, IRStmt_Dirty(dpost));
            } else {
               addStmtToIRSB(sbOut, st);
            }
            break;
         }

         case Ist_StoreG: {
            IRStoreG* sg = st->Ist.StoreG.details;
            IRType    ty = typeOfIRExpr(tyenv, sg->data);
            SizeT     sz = (SizeT)sizeofIRType(ty);
            IRDirty* dpre = unsafeIRDirty_0_N(
               2, "rw_log_mem_pre",
               VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
               mkIRExprVec_2(sg->addr, mkIRExpr_HWord(sz)));
            IRDirty* dpost = unsafeIRDirty_0_N(
               0, "rw_log_mem_post",
               VG_(fnptr_to_fnentry)(&rw_log_mem_post),
               mkIRExprVec_0());
            dpre->guard  = sg->guard;
            dpost->guard = sg->guard;
            addStmtToIRSB(sbOut, IRStmt_Dirty(dpre));
            addStmtToIRSB(sbOut, st);
            addStmtToIRSB(sbOut, IRStmt_Dirty(dpost));
            break;
         }

         case Ist_CAS: {
            IRCAS* cas = st->Ist.CAS.details;
            SizeT  sz  = (SizeT)sizeofIRType(typeOfIRExpr(tyenv, cas->dataLo));
            if (cas->dataHi) sz *= 2;
            IRDirty* dpre = unsafeIRDirty_0_N(
               2, "rw_log_mem_pre",
               VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
               mkIRExprVec_2(cas->addr, mkIRExpr_HWord(sz)));
            IRDirty* dpost = unsafeIRDirty_0_N(
               0, "rw_log_mem_post",
               VG_(fnptr_to_fnentry)(&rw_log_mem_post),
               mkIRExprVec_0());
            addStmtToIRSB(sbOut, IRStmt_Dirty(dpre));
            addStmtToIRSB(sbOut, st);
            addStmtToIRSB(sbOut, IRStmt_Dirty(dpost));
            break;
         }

         default:
            addStmtToIRSB(sbOut, st);
            break;
      }
   }
   return sbOut;
}

/*--------------------------------------------------------------------*/
/*--- Options, init, and fini                                      ---*/
/*--------------------------------------------------------------------*/

static Bool rw_process_cmd_line_option ( const HChar* arg )
{
   const HChar* val = NULL;
   if      VG_BINT_CLO(arg, "--exec-log",        clo_exec_log,  1024, 16777216) {}
   else if VG_BINT_CLO(arg, "--store-log",       clo_store_log, 1024, 33554432) {}
   else if VG_BINT_CLO(arg, "--reg-log",         clo_reg_log,   256,  1048576)  {}
   else if VG_BINT_CLO(arg, "--dump-last",       clo_dump_last, 0,    64)       {}
   else if VG_BOOL_CLO(arg, "--dump-on-exit",    clo_dump_on_exit)              {}
   else if VG_BOOL_CLO(arg, "--dump-on-nonzero", clo_dump_on_nonzero)           {}
   else if VG_BOOL_CLO(arg, "--app-only",        clo_app_only)                  {}
   else if VG_BOOL_CLO(arg, "--interactive",     clo_interactive)               {}
   else if VG_STR_CLO (arg, "--commands",        clo_commands)                  {}
   else if VG_STR_CLO (arg, "--stop-at",         clo_stop_at)                   {}
   else if VG_STR_CLO (arg, "--record-from",     clo_record_from)               {}
   else if VG_STR_CLO (arg, "--watch",           val) {
      if (clo_n_watches < MAX_WATCHES && val) {
         const HChar* q = NULL;
         Addr  a  = (Addr)parse_val(val, &q);
         SizeT sz = (q && *q == ':') ? (SizeT)parse_val(q + 1, NULL) : 8;
         if (sz == 0) sz = 8;
         clo_watches[clo_n_watches].addr = a;
         clo_watches[clo_n_watches].sz   = sz;
         clo_n_watches++;
      }
   }
   else
      return False;
   return True;
}

static void rw_print_usage ( void )
{
   VG_(printf)(
"    --exec-log=<N>            instructions to retain in ring buffer [262144]\n"
"    --store-log=<N>           memory stores to retain in undo log [1048576]\n"
"    --reg-log=<N>             function-entry GPR snapshots to retain [65536]\n"
"    --app-only=no|yes         skip logging LE/system insns (all stores kept) [no]\n"
"    --record-from=<func>      defer recording until first entry to <func>\n"
"    --dump-last=<N>           source lines to show on crash/stop [16]\n"
"    --dump-on-exit=no|yes     print rewind summary on normal exit [no]\n"
"    --dump-on-nonzero=no|yes  print rewind summary on non-zero exit [no]\n"
"    --watch=0xADDR[:SIZE]     dump reverse write history for ADDR on stop\n"
"    --stop-at=<func>          enter rewind session on entry to <func> (c resumes)\n"
"    --interactive=no|yes      open interactive rewind> shell on crash/exit [no]\n"
"    --commands=<c1; c2; ...>  run scripted rewind commands on crash/exit\n"
   );
}

static void rw_print_debug_usage ( void )
{
   VG_(printf)("    (none)\n");
}

static void rw_post_clo_init ( void )
{
   exec_cap   = clo_exec_log;
   store_cap  = clo_store_log;
   reg_cap    = clo_reg_log;
   exec_ring  = VG_(calloc)("rw.exec_ring",  exec_cap,  sizeof(ExecRec));
   store_ring = VG_(calloc)("rw.store_ring", store_cap, sizeof(StoreRec));
   reg_ring   = VG_(calloc)("rw.reg_ring",   reg_cap,   sizeof(RegSnap));
   if (clo_record_from)
      rw_recording = False;
   VG_(track_pre_mem_write) (rw_pre_mem_write);
   VG_(track_post_mem_write)(rw_post_mem_write);
}

static void rw_fini ( Int exitcode )
{
   ThreadId t;
   Int fatalsig = 0;
   Long exit_rc = 0;
   ThreadId stop_tid = 1;

   for (t = 1; t < VG_N_THREADS; t++) {
      if (VG_(threads)[t].os_state.fatalsig > 0) {
         fatalsig = VG_(threads)[t].os_state.fatalsig;
         stop_tid = t;
         break;
      }
   }
   if (fatalsig == 0) {
      exit_rc = (Long)VG_(threads)[1].os_state.exitcode;
   }

   if (!rw_session_ran
       && (fatalsig > 0
           || (clo_dump_on_nonzero && exit_rc != 0)
           || clo_dump_on_exit || clo_interactive
           || clo_commands || clo_n_watches > 0)) {
      rw_enter_session(fatalsig, exit_rc, stop_tid, NULL);
   } else if (!rw_session_ran && VG_(clo_verbosity) >= 1) {
      VG_(umsg)("Recorded %llu insns, %llu stores (pass --interactive=yes or "
                "--dump-on-exit=yes to inspect).\n",
                g_exec_seq, g_store_seq);
   }
}

static void rw_pre_clo_init ( void )
{
   VG_(details_name)            ("Rewind");
   VG_(details_version)         ("0.3");
   VG_(details_description)     ("a VEX time-travel & reverse-watchpoint debugger for z/OS");
   VG_(details_copyright_author)("Copyright (C) 2026 zopencommunity/valgrindport, GNU GPL'd.");
   VG_(details_bug_reports_to)  (VG_BUGS_TO);
   VG_(details_avg_translation_sizeB)(400);

   VG_(basic_tool_funcs)        (rw_post_clo_init,
                                 rw_instrument,
                                 rw_fini);
   VG_(needs_command_line_options)(rw_process_cmd_line_option,
                                   rw_print_usage,
                                   rw_print_debug_usage);
}

VG_DETERMINE_INTERFACE_VERSION(rw_pre_clo_init)
