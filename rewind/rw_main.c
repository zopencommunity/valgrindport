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
#include "pub_core_clientstate.h"  /* VG_(args_the_exename), VG_(args_for_client) */
#include "pub_core_debuginfo.h"    /* VG_(di_enum_vars), VG_(di_collect_vars_and_types) */
#include "pub_core_options.h"      /* VG_(args_the_exename), VG_(args_for_client) */
#include "pub_core_signals.h"      /* VG_(signame) */
#include "pub_core_threadstate.h"
#include "pub_core_stacktrace.h"
#include "pub_core_syscall.h"      /* VG_(zos_readable), VG_(zos_writable) */
#include "pub_core_syswrap.h"      /* ZOS_EV_*, VG_(zos_set_event_cb) */
#include "pub_tool_basics.h"
#include "pub_tool_debuginfo.h"
#include "pub_tool_hashtable.h"
#include "pub_tool_libcassert.h"
#include "pub_tool_libcbase.h"
#include "pub_tool_libcfile.h"
#include "pub_tool_libcprint.h"
#include "pub_tool_libcproc.h"
#include "pub_tool_machine.h"
#include "pub_tool_mallocfree.h"
#include "pub_tool_options.h"
#include "pub_tool_replacemalloc.h"
#include "pub_tool_tooliface.h"
#include "pub_tool_xarray.h"
#include "libvex_guest_s390x.h"

#define RW_U64 1
typedef UChar  rw_u8;
typedef UShort rw_u16;
typedef UInt   rw_u32;
typedef Int    rw_i32;
typedef ULong  rw_u64;
typedef Long   rw_i64;
#include "rw_format.h"
#include "rewind.h"
#include "rw_zos.h"
#include "rw_lz.h"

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

typedef struct {
   Addr   ptr;
   SizeT  sz;
   ULong  seq;        /* 1-based monotonic heap sequence */
   ULong  alloc_seq;
   ULong  free_seq;
   Addr   alloc_ip;
   Addr   free_ip;
   UInt   alloc_tid;
   UInt   free_tid;
   Bool   freed;
   UChar  _pad[7];
} HeapRec;

typedef struct {
   VgHashNode node;      /* key = (UWord)ptr */
   SizeT      sz;
   ULong      heap_seq;  /* 1-based index into heap_ring (0 if none) */
} LiveHeapNode;

#define RW_QUAR_MAX_BLOCKS 4096
#define RW_QUAR_MAX_BYTES  (16UL << 20)
#define RW_HEAP_LOG_STORE_MAX 65536

typedef struct {
   void* ptr;
   SizeT sz;
} QuarEnt;

typedef struct {
   ULong  sys_seq;
   ULong  exec_seq;
   ULong  store_seq;
   ULong  arg0;
   ULong  arg1;
   Long   ret_val;
   ULong  first8;
   UInt   tid;
   UInt   kind;         /* RW_EV_SYSCALL / LOCK / SIGNAL / ZOS */
   Int    err_no;
   UInt   err_rsn;      /* z/OS BPX4 errno2 / JR reason code */
   HChar  name[32];
   HChar  detail[96];
} SysRec;

#define RW_MAX_MARKS 32
typedef struct {
   HChar name[32];
   ULong exec_seq;
   ULong store_seq;
} Bookmark;

#define RW_TRACE_INSN 0
#define RW_TRACE_BB   1
#define RW_TRACE_LINE 2

/* Command-line options */
static ULong        clo_exec_log        = 262144;
static ULong        clo_store_log       = 1048576;
static ULong        clo_reg_log         = 65536;
static ULong        clo_heap_log        = 65536;
static ULong        clo_sys_log         = 16384;
static ULong        clo_dump_last       = 16;
static Bool         clo_dump_on_exit    = False;
static Bool         clo_dump_on_nonzero = False;
static Bool         clo_app_only        = False;
static Int          clo_trace_mode      = RW_TRACE_INSN;
static Bool         clo_interactive     = False;
static const HChar* clo_commands        = NULL;
static const HChar* clo_stop_at         = NULL;
static HChar        clo_stop_at_fn[128];
static ULong        clo_stop_at_target  = 1; /* 0 = stop on every hit; N = stop on Nth hit */
static ULong        rw_stop_at_hits     = 0;
static const HChar* clo_record_from     = NULL;
static const HChar* clo_save_file       = NULL;
static Int          clo_compress        = 2; /* 0=no, 1=yes, 2=auto (>=256KB) */
static const HChar* clo_spill_dir       = NULL;
static ULong        clo_spill_max_mb    = 0; /* 0 = unlimited; else max spill MiB */
static UInt         clo_max_mem_mb      = 8; /* max .rw memory snapshot MiB [8..256] */
static Int          spill_fd            = -1;
static HChar        spill_path[256];
static ULong        spill_count         = 0; /* stores 1..spill_count spilled as RwFileStore */
static Int          clo_snapshot_sig    = 0;
static UInt         rw_snap_count       = 0;
static Int          clo_record_sig      = 0;
static UInt         rw_rec_toggles      = 0;
/* Completeness tracking flags (persisted into RwFileHeader.flags) */
static Bool         rw_spill_capped     = False;
static Bool         rw_spill_failed     = False;
static Bool         rw_sys_staged_trunc = False;
static Bool         rw_save_mem_capped  = False;
static Bool         rw_save_range_clamped = False;
static Bool         rw_save_src_truncated = False;

#define MAX_WATCHES 16
typedef struct { Addr addr; SizeT sz; const HChar* sym; } WatchSpec;
static WatchSpec clo_watches[MAX_WATCHES];
static UInt      clo_n_watches = 0;

/* Ring buffers */
static ExecRec*  exec_ring   = NULL;
static ULong     exec_cap    = 0;
static ULong     g_exec_seq  = 0;   /* total exec events logged */

static StoreRec* store_ring  = NULL;
static ULong     store_cap   = 0;
static ULong     g_store_seq = 0;   /* total stores logged */
static ULong     g_noop_elided = 0; /* redundant old==new stores elided */

static RegSnap*  reg_ring    = NULL;
static ULong     reg_cap     = 0;
static ULong     g_reg_seq   = 0;   /* total function-entry GPR snapshots */

static HeapRec*     heap_ring   = NULL;
static ULong        heap_cap    = 0;
static ULong        g_heap_seq  = 0;   /* total heap allocations logged */
static VgHashTable* live_heap_ht = NULL;

static SysRec*      sys_ring    = NULL;
static ULong        sys_cap     = 0;
static ULong        g_sys_seq   = 0;   /* total syscall write events logged */

static Bookmark     rw_marks[RW_MAX_MARKS];
static UInt         rw_n_marks  = 0;
static Int          rw_last_fatalsig = 0;
static Long         rw_last_exit_rc  = 0;
static const HChar* rw_last_reason   = NULL;

/* Bounded FIFO quarantine for freed blocks: prevents Valgrind's client
   allocator from overwriting recently freed payloads with freelist
   metadata (keeping rewind-across-free + continue & UAF inspection safe). */
static QuarEnt*     quar_ring   = NULL;
static UInt         quar_head   = 0;
static UInt         quar_count  = 0;
static SizeT        quar_bytes  = 0;

/* O(1) 4,096-entry direct-mapped verified-writable 4KB page cache (16 MiB hot
   working set) with generation-counter invalidation (invalidated only on
   munmap/mprotect/mmap/SVC/session, NOT on every read/write/stat syscall). */
#define RW_W_PAGE_CACHE_SZ 4096U
static Addr         ok_w_pages[RW_W_PAGE_CACHE_SZ];
static UInt         ok_w_pgen[RW_W_PAGE_CACHE_SZ];
static UInt         ok_w_gen = 1;

/* Per-thread instruction metadata (allocated in rw_post_clo_init) */
static ULong*       t_exec_seq  = NULL;
static Addr*        t_ip        = NULL;
static Addr*        t_sp        = NULL;
static Addr*        t_lr        = NULL;

/* Staging state for 1..32-byte (16B store / guarded / CAS / native decimal) pre+post store logging */
static Addr         pending_addr = 0;
static SizeT        pending_sz   = 0;
static Addr         pending_ip   = 0;
static UChar        pending_old_bytes[32];

/* Per-thread staging state for native syscalls (pre_mem_write -> post_mem_write) */
#define SYS_STAGE_MAX 65536
typedef struct {
   Addr         addr;
   SizeT        len;
   const HChar* name;
   UChar*       old_buf;
   SizeT        buf_cap;
} SysStage;
static SysStage*    sys_stage   = NULL;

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

/* Cached DWARF variable & type tables (populated on session entry) */
static DiVarDesc*   rw_vars     = NULL;
static UInt         rw_n_vars   = 0;
static DiTypeDesc*  rw_types    = NULL;
static UInt         rw_n_types  = 0;
static DiFieldDesc* rw_fields   = NULL;
static UInt         rw_n_fields = 0;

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

static void rw_invalidate_page_cache ( void )
{
   ok_w_gen++;
   if (ok_w_gen == 0) {
      VG_(memset)(ok_w_pgen, 0, sizeof(ok_w_pgen));
      ok_w_gen = 1;
   }
}

static void rw_die_mem_munmap ( Addr a, SizeT len )
{
   (void)a; (void)len;
   rw_invalidate_page_cache();
}

static void rw_change_mem_mprotect ( Addr a, SizeT len,
                                     Bool rr, Bool ww, Bool xx )
{
   (void)a; (void)len; (void)rr; (void)ww; (void)xx;
   rw_invalidate_page_cache();
}

static void rw_new_mem_mmap ( Addr a, SizeT len,
                              Bool rr, Bool ww, Bool xx, ULong di_handle )
{
   (void)a; (void)len; (void)rr; (void)ww; (void)xx; (void)di_handle;
   rw_invalidate_page_cache();
}

static void rw_zos_native_post ( ThreadId tid )
{
   /* Do NOT wipe the 4096-page writable cache on every read/write/stat/native_insn;
      memory-mapping/permission changes invalidate via rw_die_mem_munmap,
      rw_change_mem_mprotect, rw_new_mem_mmap, and rw_on_zos_event. */
   (void)tid;
}

static Bool rw_check_writable_cached ( Addr a, SizeT sz )
{
   if (!a || sz == 0) return False;
   if (sz <= 8 && ((a ^ (a + sz - 1)) >> 12) == 0) {
      Addr pg  = a & ~(Addr)4095;
      UInt idx = (UInt)((pg >> 12) ^ (pg >> 24)) & (RW_W_PAGE_CACHE_SZ - 1);
      if (ok_w_pgen[idx] != ok_w_gen || ok_w_pages[idx] != pg) {
         if (!VG_(zos_writable)(a, sz)) return False;
         ok_w_pages[idx] = pg;
         ok_w_pgen[idx]  = ok_w_gen;
      }
      return True;
   }
   return VG_(zos_writable)(a, sz);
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

static Bool read_writable_mem_val ( Addr a, SizeT sz, ULong* out )
{
   if (!rw_check_writable_cached(a, sz)) return False;
   switch (sz) {
      case 1: *out = (ULong)*(const UChar*)a;  return True;
      case 2: *out = (ULong)*(const UShort*)a; return True;
      case 4: *out = (ULong)*(const UInt*)a;   return True;
      case 8: *out = *(const ULong*)a;         return True;
      default: return False;
   }
}

/* Exact live-memory backup during rw_enter_session(): records the true live
   value before the first rewind write to each address, so exiting a session
   (via 'q' or 'c') restores EVERY byteâincluding LE stdout/latches mutated
   natively after the last VEX storeâbit-for-bit identically. */
typedef struct {
   Addr   addr;
   UChar  sz;
   ULong  val;
} LiveBackupRec;
static LiveBackupRec* live_bkp     = NULL;
static UInt           live_bkp_n   = 0;
static UInt           live_bkp_cap = 0;
static Bool           live_bkp_on  = False;

static void rw_live_backup_begin ( void )
{
   live_bkp_n  = 0;
   live_bkp_on = True;
}

static void rw_live_backup_restore ( void )
{
   live_bkp_on = False;
   while (live_bkp_n > 0) {
      const LiveBackupRec* r = &live_bkp[--live_bkp_n];
      if (!rw_check_writable_cached(r->addr, r->sz)) continue;
      switch (r->sz) {
         case 1: *(UChar*)r->addr  = (UChar)r->val;  break;
         case 2: *(UShort*)r->addr = (UShort)r->val; break;
         case 4: *(UInt*)r->addr   = (UInt)r->val;   break;
         case 8: *(ULong*)r->addr  = r->val;         break;
         default: break;
      }
   }
}

static Bool write_mem_val ( Addr a, SizeT sz, ULong v )
{
   if (!rw_check_writable_cached(a, sz)) return False;
   if (live_bkp_on) {
      ULong cur = 0;
      switch (sz) {
         case 1: cur = (ULong)*(const UChar*)a;  break;
         case 2: cur = (ULong)*(const UShort*)a; break;
         case 4: cur = (ULong)*(const UInt*)a;   break;
         case 8: cur = *(const ULong*)a;         break;
         default: return False;
      }
      if (live_bkp_n >= live_bkp_cap) {
         UInt ncap = live_bkp_cap ? (live_bkp_cap * 2) : 4096;
         live_bkp = live_bkp
            ? VG_(realloc)("rw.livebkp", live_bkp, (SizeT)ncap * sizeof(LiveBackupRec))
            : VG_(malloc)("rw.livebkp", (SizeT)ncap * sizeof(LiveBackupRec));
         live_bkp_cap = ncap;
      }
      live_bkp[live_bkp_n].addr = a;
      live_bkp[live_bkp_n].sz   = (UChar)sz;
      live_bkp[live_bkp_n].val  = cur;
      live_bkp_n++;
   }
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

static ThreadId rw_cur_tid ( void )
{
   ThreadId tid = VG_(get_running_tid)();
   if (tid < 1 || tid >= VG_N_THREADS) tid = 1;
   return tid;
}

static Bool rw_write_all ( Int fd, const void* buf, SizeT len );

static void rw_spill_flush_oldest ( void )
{
   RwFileStore chunk[256];
   ULong avail, batch, done = 0;
   if (!clo_spill_dir || !store_ring || g_store_seq <= spill_count) return;
   if (clo_spill_max_mb > 0) {
      ULong max_stores = (clo_spill_max_mb * 1024ULL * 1024ULL) / (ULong)sizeof(RwFileStore);
      if (spill_count >= max_stores) {
         VG_(umsg)("Rewind spill: quota --spill-max=%llu MiB reached (%llu stores spilled); "
                   "disabling further spill (oldest stores will wrap).\n",
                   clo_spill_max_mb, spill_count);
         rw_spill_capped = True;
         clo_spill_dir = NULL;
         return;
      }
   }
   if (spill_fd < 0) {
      SysRes sr;
      VG_(snprintf)(spill_path, sizeof(spill_path), "%s/rw_spill.%d.bin",
                    clo_spill_dir, VG_(getpid)());
      sr = VG_(open)(spill_path, VKI_O_RDWR | VKI_O_CREAT | VKI_O_TRUNC, 0600);
      if (sr_isError(sr)) {
         VG_(umsg)("Rewind spill: failed to open '%s' (err=%ld); disabling spill.\n",
                   spill_path, (Long)sr_Err(sr));
         rw_spill_failed = True;
         clo_spill_dir = NULL;
         return;
      }
      spill_fd = (Int)sr_Res(sr);
   }
   avail = g_store_seq - spill_count;
   batch = store_cap / 2;
   if (batch == 0) batch = 1;
   if (batch > avail) batch = avail;
   while (done < batch) {
      UInt n = (batch - done > 256) ? 256 : (UInt)(batch - done), k;
      for (k = 0; k < n; k++) {
         const StoreRec* sr = &store_ring[(spill_count + done + k) % store_cap];
         chunk[k].store_seq    = sr->store_seq;
         chunk[k].exec_seq     = sr->exec_seq;
         chunk[k].addr         = sr->addr;
         chunk[k].old_val      = sr->old_val;
         chunk[k].new_val      = sr->new_val;
         chunk[k].ip           = sr->ip;
         chunk[k].sp           = sr->sp;
         chunk[k].lr           = sr->lr;
         chunk[k].sys_name_str = 0;
         chunk[k].sz           = sr->sz;
         chunk[k].flags        = sr->flags;
         chunk[k]._pad         = 0;
         chunk[k].tid          = sr->tid;
         chunk[k]._pad2        = 0;
      }
      if (!rw_write_all(spill_fd, chunk, (SizeT)n * sizeof(RwFileStore))) {
         VG_(umsg)("Rewind spill: write failed on '%s' (disk full?); disabling spill after %llu stores.\n",
                   spill_path, spill_count + done);
         rw_spill_failed = True;
         clo_spill_dir = NULL;
         return;
      }
      done += n;
   }
   spill_count += batch;
}

static void rw_append_store ( Addr addr, ULong old_v, ULong new_v, SizeT sz,
                              Addr ip, UChar flags, const HChar* sname )
{
   ThreadId tid;
   StoreRec* sr;
   if (!rw_recording || !store_ring || sz == 0) return;
   if (clo_spill_dir && (g_store_seq - spill_count) >= store_cap)
      rw_spill_flush_oldest();
   tid = rw_cur_tid();
   sr = &store_ring[g_store_seq % store_cap];
   g_store_seq++;
   sr->store_seq = g_store_seq;
   sr->exec_seq  = t_exec_seq[tid] ? t_exec_seq[tid] : g_exec_seq;
   sr->addr      = addr;
   sr->old_val   = old_v;
   sr->new_val   = new_v;
   sr->ip        = ip ? ip : t_ip[tid];
   sr->sp        = t_sp[tid];
   sr->lr        = t_lr[tid];
   sr->sys_name  = sname;
   sr->sz        = (UShort)sz;
   sr->flags     = flags;
   sr->_pad      = 0;
   sr->tid       = (UInt)tid;
}

static void VG_REGPARM(2) rw_sync_splr ( Addr sp, Addr lr )
{
   ThreadId tid;
   if (!rw_recording || !t_sp) return;
   tid = rw_cur_tid();
   t_sp[tid] = sp;
   t_lr[tid] = lr;
}

static void VG_REGPARM(3) rw_log_insn ( Addr ip, Addr sp, Addr lr )
{
   ThreadId tid;
   ExecRec* er;
   if (!rw_recording || !exec_ring) return;
   tid = rw_cur_tid();
   er = &exec_ring[g_exec_seq % exec_cap];
   g_exec_seq++;
   er->seq       = g_exec_seq;
   er->store_seq = g_store_seq;
   er->ip        = ip;
   er->sp        = sp;
   er->lr        = lr;
   er->tid       = (UInt)tid;
   er->_pad      = 0;
   t_exec_seq[tid] = g_exec_seq;
   t_ip[tid]       = ip;
   t_sp[tid]       = sp;
   t_lr[tid]       = lr;
}

static void rw_log_store ( Addr addr, ULong new_val, SizeT sz, Addr ip )
{
   ULong old_val = 0;
   if (!rw_recording || !store_ring) return;
   if (!read_writable_mem_val(addr, sz, &old_val)) return;
   if (old_val == new_val) {
      g_noop_elided++;
      return;
   }
   rw_append_store(addr, old_val, new_val, sz, ip, 0, NULL);
}

static void VG_REGPARM(1) rw_log_regs ( Addr ip )
{
   ThreadId tid;
   RegSnap* rs;
   if (!rw_recording || !reg_ring) return;
   tid = rw_cur_tid();
   rs = &reg_ring[g_reg_seq % reg_cap];
   g_reg_seq++;
   rs->exec_seq = t_exec_seq[tid] ? t_exec_seq[tid] : g_exec_seq;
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

static void VG_REGPARM(3) rw_log_mem_pre ( Addr addr, SizeT sz, Addr ip )
{
   if (!rw_recording || !store_ring) return;
   pending_addr = 0;
   pending_sz   = 0;
   pending_ip   = ip;
   if (sz >= 1 && sz <= sizeof(pending_old_bytes) && addr
       && VG_(zos_readable)(addr, sz)) {
      VG_(memcpy)(pending_old_bytes, (const void*)addr, sz);
      pending_addr = addr;
      pending_sz   = sz;
   }
}

static void rw_log_mem_post ( void )
{
   UChar nv_bytes[32];
   SizeT off = 0;
   if (!rw_recording || !pending_addr || pending_sz == 0
       || pending_sz > sizeof(nv_bytes)) {
      pending_addr = 0;
      pending_sz   = 0;
      pending_ip   = 0;
      return;
   }
   if (VG_(zos_readable)(pending_addr, pending_sz)) {
      VG_(memcpy)(nv_bytes, (const void*)pending_addr, pending_sz);
      while (off < pending_sz) {
         SizeT rem = pending_sz - off;
         SizeT chunk = (rem >= 8) ? 8 : (rem >= 4) ? 4 : (rem >= 2) ? 2 : 1;
         ULong ov = 0, nv = 0;
         SizeT k;
         for (k = 0; k < chunk; k++) {
            ov = (ov << 8) | (ULong)pending_old_bytes[off + k];
            nv = (nv << 8) | (ULong)nv_bytes[off + k];
         }
         if (ov != nv)
            rw_append_store(pending_addr + off, ov, nv, chunk, pending_ip, 0, NULL);
         off += chunk;
      }
   }
   pending_addr = 0;
   pending_sz   = 0;
   pending_ip   = 0;
}

/* Native syscall writes (e.g. BPX4 read/recv/stat) â per-thread staged */
static void rw_pre_mem_write ( CorePart part, ThreadId tid, const HChar* s,
                               Addr a, SizeT len )
{
   SysStage* st;
   (void)part;
   if (tid < 1 || tid >= VG_N_THREADS) return;
   if (!rw_recording || !store_ring || !sys_stage || !a || !len) {
      if (sys_stage) {
         sys_stage[tid].addr = 0;
         sys_stage[tid].len  = 0;
      }
      return;
   }
   if (len > SYS_STAGE_MAX) {
      len = SYS_STAGE_MAX;
      rw_sys_staged_trunc = True;
   }
   st = &sys_stage[tid];
   if (VG_(zos_readable)(a, len)) {
      if (st->buf_cap < len) {
         SizeT ncap = (len <= 4096) ? 4096 : len;
         st->old_buf = st->old_buf
            ? VG_(realloc)("rw.sysstage", st->old_buf, ncap)
            : VG_(malloc)("rw.sysstage", ncap);
         st->buf_cap = ncap;
      }
      st->addr = a;
      st->len  = len;
      st->name = s;
      VG_(memcpy)(st->old_buf, (const void*)a, len);
   } else {
      st->addr = 0;
      st->len  = 0;
      st->name = NULL;
   }
}

static void rw_record_event ( ThreadId tid, UInt kind, const HChar* name,
                              ULong arg0, ULong arg1, Long ret_val, Int err_no,
                              UInt err_rsn, const HChar* detail, ULong first8 )
{
   SysRec* sy;
   if (!rw_recording || !sys_ring) return;
   if (tid < 1 || tid >= VG_N_THREADS) tid = 1;
   sy = &sys_ring[g_sys_seq % sys_cap];
   g_sys_seq++;
   sy->sys_seq   = g_sys_seq;
   sy->exec_seq  = (t_exec_seq && t_exec_seq[tid]) ? t_exec_seq[tid] : g_exec_seq;
   sy->store_seq = g_store_seq;
   sy->arg0      = arg0;
   sy->arg1      = arg1;
   sy->ret_val   = ret_val;
   sy->first8    = first8;
   sy->tid       = (UInt)tid;
   sy->kind      = kind;
   sy->err_no    = err_no;
   sy->err_rsn   = err_rsn;
   if (name && name[0])
      VG_(snprintf)(sy->name, sizeof(sy->name), "%s", name);
   else
      VG_(snprintf)(sy->name, sizeof(sy->name), "%s", "sys");
   if (detail && detail[0])
      VG_(snprintf)(sy->detail, sizeof(sy->detail), "%s", detail);
   else
      sy->detail[0] = '\0';
}

static void rw_take_live_snapshot ( ThreadId tid, const HChar* path_override,
                                    const HChar* reason );

static void rw_on_zos_event ( ThreadId tid, UInt kind, const HChar* name,
                              ULong arg0, ULong arg1, Long ret_val, Int err_no,
                              UInt err_rsn, const HChar* detail )
{
   if (kind == ZOS_EV_ZOS
       || (name && (VG_(strcmp)(name, "mprotect") == 0
                    || VG_(strcmp)(name, "munmap") == 0
                    || VG_(strcmp)(name, "mmap") == 0
                    || VG_(strcmp)(name, "shmdt") == 0
                    || VG_(strcmp)(name, "shmat") == 0
                    || VG_(strcmp)(name, "brk") == 0
                    || VG_(strcmp)(name, "pthread_join") == 0)))
      rw_invalidate_page_cache();
   rw_record_event(tid, kind, name, arg0, arg1, ret_val, err_no, err_rsn, detail, 0);
   if (kind == ZOS_EV_ZOS && name && VG_(strcmp)(name, "PRE_EXEC") == 0
       && clo_save_file && clo_save_file[0]) {
      HChar epath[512];
      SizeT l = VG_(strlen)(clo_save_file);
      if (l >= 3 && l + 10 < sizeof(epath)
          && VG_(strcmp)(clo_save_file + l - 3, ".rw") == 0) {
         VG_(memcpy)(epath, clo_save_file, l - 3);
         VG_(strcpy)(epath + l - 3, ".preexec.rw");
      } else {
         VG_(snprintf)(epath, sizeof(epath), "%s.preexec.rw", clo_save_file);
      }
      rw_take_live_snapshot(tid, epath, detail ? detail : "pre-exec");
   }
}

static void rw_handle_control_signal ( ThreadId tid, Int sigNo, Bool consumed_dfl )
{
   const HChar* sn = VG_(signame)(sigNo);
   if (clo_record_sig > 0 && sigNo == clo_record_sig) {
      Bool next_rec = !rw_recording;
      rw_rec_toggles++;
      rw_recording = True;
      rw_record_event(tid, RW_EV_ZOS,
                      next_rec ? "RECORD_ON" : "RECORD_OFF",
                      (ULong)rw_rec_toggles, (ULong)(UInt)sigNo,
                      (Long)g_exec_seq, 0, 0U,
                      next_rec ? "standby recording ARMED"
                               : "standby recording PAUSED", 0);
      rw_recording = next_rec;
      if (!rw_recording && sys_stage) {
         UInt ti;
         for (ti = 0; ti < VG_N_THREADS; ti++) {
            sys_stage[ti].addr = 0;
            sys_stage[ti].len  = 0;
         }
      }
      VG_(umsg)("Rewind standby: recording %s via %s%s (toggle #%u; exec=%llu, stores=%llu)\n",
                rw_recording ? "ARMED" : "PAUSED",
                sn ? sn : "signal",
                consumed_dfl ? " [SIG_DFL intercepted]" : "",
                rw_rec_toggles, g_exec_seq, g_store_seq);
      if (!rw_recording && clo_save_file) {
         rw_take_live_snapshot(tid, NULL, "standby-pause");
      }
      return;
   }
   if (clo_snapshot_sig > 0 && sigNo == clo_snapshot_sig) {
      rw_take_live_snapshot(tid, NULL, sn ? sn : "snapshot-signal");
   }
}

/* Intercept --record-on-signal / --snapshot-sig before default_action() so
   daemons that did not install a SIGUSR1/SIGUSR2 handler stay alive. */
static Bool rw_on_signal_intercept ( ThreadId tid, Int sigNo, Bool is_dfl )
{
   if (!is_dfl) return False; /* guest installed a handler: rw_on_signal will run */
   if ((clo_record_sig > 0 && sigNo == clo_record_sig)
       || (clo_snapshot_sig > 0 && sigNo == clo_snapshot_sig)) {
      const HChar* sn = VG_(signame)(sigNo);
      rw_handle_control_signal(tid, sigNo, True);
      rw_record_event(tid, RW_EV_SIGNAL, sn ? sn : "SIG",
                      (ULong)(UInt)sigNo, 0ULL, 0, 0, 0,
                      "intercepted (SIG_DFL)", 0);
      return True;
   }
   return False;
}

static void rw_on_signal ( ThreadId tid, Int sigNo, Bool alt_stack )
{
   const HChar* sn = VG_(signame)(sigNo);
   rw_handle_control_signal(tid, sigNo, False);
   rw_record_event(tid, RW_EV_SIGNAL, sn ? sn : "SIG",
                   (ULong)(UInt)sigNo, alt_stack ? 1ULL : 0ULL, 0, 0, 0,
                   "delivered", 0);
}

static void rw_post_mem_write ( CorePart part, ThreadId tid, Addr a, SizeT len )
{
   SysStage* st;
   SizeT off = 0;
   const HChar* sname;
   (void)part;
   if (!rw_recording || !store_ring || !sys_stage || !a || !len) return;
   if (tid < 1 || tid >= VG_N_THREADS) return;
   st = &sys_stage[tid];
   if (a != st->addr || st->len == 0 || !st->old_buf) return;
   if (len > st->len) len = st->len;
   sname = st->name ? st->name : "syscall";
   if (sys_ring) {
      ULong f8 = 0;
      SizeT fn = (len < 8) ? len : 8;
      ULong cur_es = (t_exec_seq && t_exec_seq[tid]) ? t_exec_seq[tid] : g_exec_seq;
      Bool merged = False;
      if (VG_(zos_readable)(a, fn)) {
         UChar tmp[8] = { 0,0,0,0,0,0,0,0 };
         VG_(memcpy)(tmp, (const void*)a, fn);
         VG_(memcpy)(&f8, tmp, 8);
      }
      if (g_sys_seq > 0) {
         SysRec* prev = &sys_ring[(g_sys_seq - 1) % sys_cap];
         if (prev->tid == (UInt)tid && prev->kind == RW_EV_SYSCALL
             && prev->exec_seq == cur_es) {
            if (prev->first8 == 0 && f8 != 0) prev->first8 = f8;
            if (prev->arg1 == 0) prev->arg1 = (ULong)len;
            merged = True;
         }
      }
      if (!merged) {
         rw_record_event(tid, RW_EV_SYSCALL, sname,
                         (ULong)a, (ULong)len, (Long)len, 0, 0, NULL, f8);
      }
   }
   while (off < len) {
      SizeT chunk = (len - off >= 8) ? 8 : (len - off >= 4) ? 4
                  : (len - off >= 2) ? 2 : 1;
      ULong ov = 0, nv = 0;
      if (chunk == 8) {
         VG_(memcpy)(&ov, st->old_buf + off, 8);
         if (read_mem_val(a + off, 8, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 8, 0, RW_STORE_SYSCALL, sname);
      } else if (chunk == 4) {
         UInt o4 = 0; VG_(memcpy)(&o4, st->old_buf + off, 4); ov = o4;
         if (read_mem_val(a + off, 4, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 4, 0, RW_STORE_SYSCALL, sname);
      } else if (chunk == 2) {
         UShort o2 = 0; VG_(memcpy)(&o2, st->old_buf + off, 2); ov = o2;
         if (read_mem_val(a + off, 2, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 2, 0, RW_STORE_SYSCALL, sname);
      } else {
         ov = st->old_buf[off];
         if (read_mem_val(a + off, 1, &nv) && nv != ov)
            rw_append_store(a + off, ov, nv, 1, 0, RW_STORE_SYSCALL, sname);
      }
      off += chunk;
   }
   st->addr = 0;
   st->len  = 0;
   st->name = NULL;
}

/*--------------------------------------------------------------------*/
/*--- Heap allocation / free lifecycle tracking (malloc wrappers)  ---*/
/*--------------------------------------------------------------------*/

static Addr rw_caller_ip ( ThreadId tid )
{
   if (tid >= 1 && tid < VG_N_THREADS) {
      Addr r7 = VG_(threads)[tid].arch.vex.guest_r7;
      if (r7 > 2) return r7 - 2;
      if (t_ip) return t_ip[tid];
   }
   return t_ip ? t_ip[1] : 0;
}

static ULong min_heap_seq ( void )
{
   return (g_heap_seq > heap_cap) ? (g_heap_seq - heap_cap) : 0;
}

static void rw_mark_heap_rec_freed ( ULong hseq, Addr p, ThreadId tid )
{
   if (!heap_ring || hseq == 0 || hseq <= min_heap_seq() || hseq > g_heap_seq)
      return;
   {
      HeapRec* hr = &heap_ring[(hseq - 1) % heap_cap];
      if (hr->seq == hseq && hr->ptr == p && !hr->freed) {
         hr->freed    = True;
         hr->free_seq = g_exec_seq;
         hr->free_ip  = rw_caller_ip(tid);
         hr->free_tid = (UInt)tid;
      }
   }
}

static void rw_quarantine_push ( void* p, SizeT sz )
{
   if (!quar_ring || sz > (RW_QUAR_MAX_BYTES / 4)) {
      VG_(cli_free)(p);
      return;
   }
   while (quar_count >= RW_QUAR_MAX_BLOCKS
          || (quar_count > 0 && quar_bytes + sz > RW_QUAR_MAX_BYTES)) {
      QuarEnt* qe = &quar_ring[quar_head];
      VG_(cli_free)(qe->ptr);
      quar_bytes -= qe->sz;
      quar_head = (quar_head + 1) % RW_QUAR_MAX_BLOCKS;
      quar_count--;
   }
   {
      UInt tail = (quar_head + quar_count) % RW_QUAR_MAX_BLOCKS;
      quar_ring[tail].ptr = p;
      quar_ring[tail].sz  = sz;
      quar_count++;
      quar_bytes += sz;
   }
}

static void rw_log_buf_writes ( Addr dst, const UChar* src, SizeT len,
                                Addr ip, Bool zero_fill )
{
   SizeT off = 0;
   if (!rw_recording || !store_ring || len == 0) return;
   if (len > RW_HEAP_LOG_STORE_MAX) len = RW_HEAP_LOG_STORE_MAX;
   while (off < len) {
      SizeT chunk = (len - off >= 8) ? 8 : (len - off >= 4) ? 4
                  : (len - off >= 2) ? 2 : 1;
      ULong ov = 0, nv = 0;
      if (chunk == 8) {
         VG_(memcpy)(&ov, (const void*)(dst + off), 8);
         if (!zero_fill) VG_(memcpy)(&nv, src + off, 8);
      } else if (chunk == 4) {
         UInt o4 = 0, n4 = 0;
         VG_(memcpy)(&o4, (const void*)(dst + off), 4);
         if (!zero_fill) VG_(memcpy)(&n4, src + off, 4);
         ov = o4; nv = n4;
      } else if (chunk == 2) {
         UShort o2 = 0, n2 = 0;
         VG_(memcpy)(&o2, (const void*)(dst + off), 2);
         if (!zero_fill) VG_(memcpy)(&n2, src + off, 2);
         ov = o2; nv = n2;
      } else {
         ov = *(const UChar*)(dst + off);
         nv = zero_fill ? 0 : src[off];
      }
      if (ov != nv)
         rw_append_store(dst + off, ov, nv, chunk, ip, 0, NULL);
      off += chunk;
   }
}

static const HeapRec* rw_find_heap_rec ( Addr a )
{
   ULong lo, s;
   if (!heap_ring || g_heap_seq == 0 || !a) return NULL;
   lo = min_heap_seq();
   for (s = g_heap_seq; s > lo; s--) {
      const HeapRec* hr = &heap_ring[(s - 1) % heap_cap];
      SizeT span = hr->sz ? hr->sz : 1;
      if (a >= hr->ptr && a < hr->ptr + span) return hr;
   }
   return NULL;
}

static void* rw_alloc_block ( ThreadId tid, SizeT align, SizeT sz, Bool zeroed )
{
   void* p = VG_(cli_malloc)(align, sz);
   Addr cip;
   ULong hseq = 0;
   if (!p) return NULL;
   cip = rw_caller_ip(tid);
   if (zeroed && sz > 0) {
      rw_log_buf_writes((Addr)p, NULL, sz, cip, True);
      VG_(memset)(p, 0, sz);
   }
   if (live_heap_ht) {
      LiveHeapNode* prev = VG_(HT_remove)(live_heap_ht, (UWord)p);
      if (prev) {
         rw_mark_heap_rec_freed(prev->heap_seq, (Addr)p, tid);
         VG_(free)(prev);
      }
   }
   if (heap_ring) {
      HeapRec* hr = &heap_ring[g_heap_seq % heap_cap];
      g_heap_seq++;
      hseq          = g_heap_seq;
      hr->ptr       = (Addr)p;
      hr->sz        = sz;
      hr->seq       = hseq;
      hr->alloc_seq = g_exec_seq;
      hr->free_seq  = 0;
      hr->alloc_ip  = cip;
      hr->free_ip   = 0;
      hr->alloc_tid = (UInt)tid;
      hr->free_tid  = 0;
      hr->freed     = False;
   }
   if (live_heap_ht) {
      LiveHeapNode* ln = VG_(malloc)("rw.live_heap_node", sizeof(LiveHeapNode));
      ln->node.key = (UWord)p;
      ln->sz       = sz;
      ln->heap_seq = hseq;
      VG_(HT_add_node)(live_heap_ht, ln);
   }
   return p;
}

static void rw_free_block ( ThreadId tid, void* p )
{
   LiveHeapNode* ln;
   if (!p) return;
   rw_invalidate_page_cache();
   if (live_heap_ht) {
      ln = VG_(HT_remove)(live_heap_ht, (UWord)p);
      if (ln) {
         SizeT sz = ln->sz;
         rw_mark_heap_rec_freed(ln->heap_seq, (Addr)p, tid);
         VG_(free)(ln);
         rw_quarantine_push(p, sz);
         return;
      }
   }
   if (VG_(zos_le_size)(p)) {
      VG_(zos_le_free)(p);
      return;
   }
   if (VG_(cli_malloc_usable_size)(p) > 0)
      VG_(cli_free)(p);
}

static void* rw_malloc ( ThreadId tid, SizeT sz )
{ return rw_alloc_block(tid, VG_(clo_alignment), sz, False); }

static void* rw___builtin_new ( ThreadId tid, SizeT sz )
{ return rw_alloc_block(tid, VG_(clo_alignment), sz, False); }

static void* rw___builtin_new_aligned ( ThreadId tid, SizeT sz, SizeT align, SizeT orig_align )
{ (void)orig_align; return rw_alloc_block(tid, align, sz, False); }

static void* rw___builtin_vec_new ( ThreadId tid, SizeT sz )
{ return rw_alloc_block(tid, VG_(clo_alignment), sz, False); }

static void* rw___builtin_vec_new_aligned ( ThreadId tid, SizeT sz, SizeT align, SizeT orig_align )
{ (void)orig_align; return rw_alloc_block(tid, align, sz, False); }

static void* rw_calloc ( ThreadId tid, SizeT m, SizeT sz )
{ return rw_alloc_block(tid, VG_(clo_alignment), m * sz, True); }

static void* rw_memalign ( ThreadId tid, SizeT align, SizeT orig_align, SizeT sz )
{ (void)orig_align; return rw_alloc_block(tid, align, sz, False); }

static void rw_free ( ThreadId tid, void* p )
{ rw_free_block(tid, p); }

static void rw___builtin_delete ( ThreadId tid, void* p )
{ rw_free_block(tid, p); }

static void rw___builtin_delete_aligned ( ThreadId tid, void* p, SizeT align )
{ (void)align; rw_free_block(tid, p); }

static void rw___builtin_vec_delete ( ThreadId tid, void* p )
{ rw_free_block(tid, p); }

static void rw___builtin_vec_delete_aligned ( ThreadId tid, void* p, SizeT align )
{ (void)align; rw_free_block(tid, p); }

static void* rw_realloc ( ThreadId tid, void* p_old, SizeT new_sz )
{
   LiveHeapNode* ln = NULL;
   SizeT old_sz = 0;
   void* p_new;
   SizeT copy_sz;
   if (!p_old) return rw_alloc_block(tid, VG_(clo_alignment), new_sz, False);
   if (new_sz == 0) { rw_free_block(tid, p_old); return NULL; }
   if (live_heap_ht)
      ln = VG_(HT_lookup)(live_heap_ht, (UWord)p_old);
   if (ln) {
      old_sz = ln->sz;
   } else if (VG_(zos_le_size)(p_old)) {
      return VG_(zos_le_realloc)(p_old, new_sz);
   } else {
      old_sz = VG_(cli_malloc_usable_size)(p_old);
      if (old_sz == 0) return NULL;
   }
   p_new = rw_alloc_block(tid, VG_(clo_alignment), new_sz, False);
   if (!p_new) return NULL;
   copy_sz = (old_sz < new_sz) ? old_sz : new_sz;
   if (copy_sz > 0) {
      rw_log_buf_writes((Addr)p_new, (const UChar*)p_old, copy_sz,
                        rw_caller_ip(tid), False);
      VG_(memcpy)(p_new, p_old, copy_sz);
   }
   rw_free_block(tid, p_old);
   return p_new;
}

static SizeT rw_malloc_usable_size ( ThreadId tid, void* p )
{
   LiveHeapNode* ln;
   SizeT sz;
   (void)tid;
   if (!p) return 0;
   if (live_heap_ht) {
      ln = VG_(HT_lookup)(live_heap_ht, (UWord)p);
      if (ln) return ln->sz;
   }
   sz = VG_(zos_le_size)(p);
   if (sz) return sz;
   return VG_(cli_malloc_usable_size)(p);
}

/* Forward declaration for --stop-at */
static void rw_enter_session ( Int fatalsig, Long exit_rc, ThreadId stop_tid,
                               const HChar* reason );

static void rw_stop_at_hit ( void )
{
   rw_stop_at_hits++;
   if (clo_stop_at_target > 0) {
      if (rw_stop_at_done || rw_stop_at_hits < clo_stop_at_target) return;
      rw_stop_at_done = True;
   }
   rw_enter_session(0, 0, VG_(get_running_tid)(), clo_stop_at_fn);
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
   Int fd, r;
   UChar chunk[4096];
   HChar out[200];
   UInt oi = 0;
   UInt cur_line = 1, lo_line, hi_line;
   Bool is_ebcdic = False;
   Bool first_chunk = True;
   Bool saw_bytes = False;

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

   lo_line = (ln > radius) ? (ln - radius) : 1;
   hi_line = ln + radius;

   while (cur_line <= hi_line) {
      Int i;
      UChar nl;
      r = VG_(read)(fd, chunk, sizeof(chunk));
      if (r <= 0) break;
      saw_bytes = True;
      if (first_chunk) {
         Int scan = r < 256 ? r : 256, k;
         Bool has_lf = False, has_nl = False;
         for (k = 0; k < scan; k++) {
            if (chunk[k] == 0x0A) has_lf = True;
            if (chunk[k] == 0x15) has_nl = True;
         }
         if (!has_lf && has_nl) is_ebcdic = True;
         first_chunk = False;
      }
      nl = is_ebcdic ? 0x15 : 0x0A;
      for (i = 0; i < r && cur_line <= hi_line; i++) {
         UChar c = chunk[i];
         if (c == nl) {
            if (cur_line >= lo_line) {
               if (oi > 0 && !is_ebcdic && out[oi - 1] == '\r') oi--;
               out[oi] = '\0';
               VG_(umsg)("  %s %4u | %s\n", (cur_line == ln) ? "=>" : "  ", cur_line, out);
            }
            oi = 0;
            cur_line++;
         } else if (cur_line >= lo_line && oi < sizeof(out) - 1) {
            HChar ch = is_ebcdic ? rw_cp1047_to_ascii(c)
                       : (c == '\r' ? '\r'
                          : (c == '\t' ? ' '
                             : (c >= 0x20 && c <= 0x7e ? (HChar)c : ' ')));
            out[oi++] = ch;
         }
      }
   }
   /* Flush final line without trailing newline */
   if (saw_bytes && oi > 0 && cur_line >= lo_line && cur_line <= hi_line) {
      if (!is_ebcdic && out[oi - 1] == '\r') oi--;
      out[oi] = '\0';
      VG_(umsg)("  %s %4u | %s\n", (cur_line == ln) ? "=>" : "  ", cur_line, out);
   }
   VG_(close)(fd);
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

static Bool rw_print_heap_info ( Addr a, Bool show_src )
{
   const HeapRec* hr = rw_find_heap_rec(a);
   DiEpoch ep;
   if (!hr) return False;
   ep = VG_(current_DiEpoch)();
   VG_(umsg)("Heap block: 0x%lx (+%lluB inside %lluB block @ 0x%lx)\n",
             a, (ULong)(a - hr->ptr), (ULong)hr->sz, hr->ptr);
   VG_(umsg)("  Allocated at seq=%llu [T%u]: %s\n",
             hr->alloc_seq, hr->alloc_tid,
             VG_(describe_IP)(ep, hr->alloc_ip, NULL));
   if (show_src) rw_print_source_lines(hr->alloc_ip, 0);
   if (hr->freed) {
      VG_(umsg)("  FREED     at seq=%llu [T%u]: %s\n",
                hr->free_seq, hr->free_tid,
                VG_(describe_IP)(ep, hr->free_ip, NULL));
      if (show_src) rw_print_source_lines(hr->free_ip, 0);
   } else {
      VG_(umsg)("  Status: LIVE\n");
   }
   return True;
}

static void rw_cmd_heap ( Addr a, Bool has_addr )
{
   if (has_addr) {
      if (!rw_print_heap_info(a, True))
         VG_(umsg)("Address 0x%lx is not inside any recorded heap block (%llu tracked).\n",
                   a, g_heap_seq);
      return;
   }
   if (!heap_ring || g_heap_seq == 0) {
      VG_(umsg)("No heap allocations recorded.\n");
      return;
   }
   {
      ULong lo = (g_heap_seq > heap_cap) ? (g_heap_seq - heap_cap) : 0;
      ULong s;
      UInt n = 0;
      DiEpoch ep = VG_(current_DiEpoch)();
      VG_(umsg)("Recent heap blocks (%llu total tracked):\n", g_heap_seq);
      for (s = g_heap_seq; s > lo && n < 12; s--) {
         const HeapRec* hr = &heap_ring[(s - 1) % heap_cap];
         n++;
         VG_(umsg)("  #%u 0x%lx (%lluB) [%s] alloc@seq=%llu %s\n",
                   n, hr->ptr, (ULong)hr->sz,
                   hr->freed ? "FREED" : "LIVE",
                   hr->alloc_seq, VG_(describe_IP)(ep, hr->alloc_ip, NULL));
         if (hr->freed) {
            VG_(umsg)("      freed@seq=%llu %s\n",
                      hr->free_seq, VG_(describe_IP)(ep, hr->free_ip, NULL));
         }
      }
   }
}

static void rw_cmd_calls ( ULong count )
{
   ULong lo, s;
   UInt max_c = (count == 0) ? 16 : (count > 64 ? 64 : (UInt)count);
   const RegSnap* shown[64];
   UInt n = 0;
   Int k;
   DiEpoch ep = VG_(current_DiEpoch)();

   if (!reg_ring || g_reg_seq == 0) {
      VG_(umsg)("No function call snapshots recorded.\n");
      return;
   }
   lo = (g_reg_seq > reg_cap) ? (g_reg_seq - reg_cap) : 0;
   for (s = g_reg_seq; s > lo && n < max_c; s--) {
      const RegSnap* rs = &reg_ring[(s - 1) % reg_cap];
      if (rs->exec_seq <= cur_view_exec)
         shown[n++] = rs;
   }
   VG_(umsg)("Recent function calls (up to seq=%llu, %llu total):\n",
             cur_view_exec, g_reg_seq);
   for (k = (Int)n - 1; k >= 0; k--) {
      const RegSnap* rs = shown[k];
      VG_(umsg)("  [seq=%llu T%u] %s\n"
                "     args: r1=0x%llx r2=0x%llx r3=0x%llx\n",
                rs->exec_seq, rs->tid,
                VG_(describe_IP)(ep, rs->ip, NULL),
                rs->gpr[1], rs->gpr[2], rs->gpr[3]);
   }
}

static void rw_cmd_goto_fn ( const HChar* pat )
{
   ULong lo, s;
   DiEpoch ep = VG_(current_DiEpoch)();
   const RegSnap* cur_match = NULL;

   if (!pat || !*pat) {
      VG_(umsg)("Usage: goto-fn <func-substring>\n");
      return;
   }
   if (!reg_ring || g_reg_seq == 0) {
      VG_(umsg)("No function call snapshots recorded.\n");
      return;
   }
   lo = (g_reg_seq > reg_cap) ? (g_reg_seq - reg_cap) : 0;
   for (s = g_reg_seq; s > lo; s--) {
      const RegSnap* rs = &reg_ring[(s - 1) % reg_cap];
      const HChar* fn = NULL;
      if (rs->exec_seq > cur_view_exec) continue;
      if (!VG_(get_fnname)(ep, rs->ip, &fn) || !fn) continue;
      if (VG_(strstr)(fn, pat)) {
         /* If already sitting at this exact call, keep searching earlier */
         if (rs->exec_seq == cur_view_exec && !cur_match) {
            cur_match = rs;
            continue;
         }
         rw_goto_exec(rs->exec_seq);
         VG_(umsg)("Jumped to call '%s' (seq=%llu, T%u):\n",
                   fn, rs->exec_seq, rs->tid);
         VG_(umsg)("  %s\n", VG_(describe_IP)(ep, rs->ip, NULL));
         VG_(umsg)("  args: r1=0x%llx r2=0x%llx r3=0x%llx\n",
                   rs->gpr[1], rs->gpr[2], rs->gpr[3]);
         rw_print_source_lines(rs->ip, 1);
         return;
      }
   }
   if (cur_match) {
      VG_(umsg)("No earlier call matching '%s' before seq=%llu.\n",
                pat, cur_view_exec);
   } else {
      VG_(umsg)("No recorded call matching '%s' in last %llu entries.\n",
                pat, g_reg_seq - lo);
   }
}

static void rw_blame_value ( ULong target, ULong start_sseq )
{
   ULong lo = min_store_seq();
   ULong s;
   UInt hop = 0;
   const StoreRec* nonstack_hit = NULL;
   const StoreRec* any_hit = NULL;
   const StoreRec* hit = NULL;

   for (s = start_sseq; s > lo; s--) {
      const StoreRec* sr = get_store(s);
      if (!sr) continue;
      if (sr->new_val == target
          || (sr->sz == 4 && (UInt)sr->new_val == (UInt)target && (target >> 32) == 0)) {
         if (!any_hit) any_hit = sr;
         if (!addr_on_any_client_stack(sr->addr)) {
            nonstack_hit = sr;
            break;
         }
      }
   }
   hit = nonstack_hit ? nonstack_hit : any_hit;
   if (!hit && start_sseq < g_store_seq) {
      for (s = g_store_seq; s > start_sseq; s--) {
         const StoreRec* sr = get_store(s);
         if (!sr) continue;
         if (sr->new_val == target
             || (sr->sz == 4 && (UInt)sr->new_val == (UInt)target && (target >> 32) == 0)) {
            if (!any_hit) any_hit = sr;
            if (!addr_on_any_client_stack(sr->addr)) {
               nonstack_hit = sr;
               break;
            }
         }
      }
      hit = nonstack_hit ? nonstack_hit : any_hit;
      if (hit)
         VG_(umsg)("  (not written before store_seq=%llu; found later in trace)\n",
                   start_sseq);
   }
   if (!hit) {
      VG_(umsg)("  (no recorded store wrote 0x%llx)\n", target);
      return;
   }
   last_watch_a  = hit->addr;
   last_watch_sz = hit->sz;
   (void)rw_print_heap_info(hit->addr, False);
   VG_(umsg)("  [hop 1] %s write of 0x%llx:\n",
             nonstack_hit ? "Last non-stack" : "Last", target);
   rw_print_store_rec(1, hit);
   rw_print_source_lines(hit->ip, 1);
   hop = 1;
   for (s = hit->store_seq - 1; s > lo && hop < 5; s--) {
      const StoreRec* sr = get_store(s);
      if (sr && ranges_overlap(sr->addr, sr->sz, hit->addr, hit->sz)) {
         hop++;
         VG_(umsg)("  [hop %u] prior write to 0x%lx:\n", hop, sr->addr);
         rw_print_store_rec(hop, sr);
         rw_print_source_lines(sr->ip, 0);
      }
   }
}

/* Multi-hop data-flow blame: traces either a readable address (write
   timeline + provenance of stored pointer/value, with fallback to value
   blame if no writes target that address) or an unreadable bad value
   (who wrote it + full prior history of that storage location). */
static void rw_cmd_blame ( ULong target )
{
   ULong lo = min_store_seq();
   ULong s;
   UInt hop = 0;

   if (target >= 0x1000UL && VG_(zos_readable)((Addr)target, 1)) {
      Addr a = (Addr)target;
      ULong cur_v = 0;
      const StoreRec* latest = NULL;
      VG_(umsg)("Blame trace for readable address 0x%lx (at mem_store=%llu):\n",
                a, mem_store_seq);
      (void)rw_print_heap_info(a, True);
      if (read_mem_val(a, 8, &cur_v))
         VG_(umsg)("  Current 8B value at 0x%lx: 0x%llx\n", a, cur_v);
      for (s = mem_store_seq; s > lo && hop < 5; s--) {
         const StoreRec* sr = get_store(s);
         if (sr && ranges_overlap(sr->addr, sr->sz, a, 8)) {
            hop++;
            if (!latest) latest = sr;
            VG_(umsg)("  [hop %u] write to 0x%lx:\n", hop, sr->addr);
            rw_print_store_rec(hop, sr);
            rw_print_source_lines(sr->ip, 0);
         }
      }
      if (latest && latest->new_val >= 0x1000UL
          && latest->new_val != 0xa5a5a5a5a5a5a5a5ULL) {
         ULong val = latest->new_val;
         for (s = latest->store_seq - 1; s > lo; s--) {
            const StoreRec* sr = get_store(s);
            if (sr && sr->new_val == val && sr->addr != latest->addr
                && !addr_on_any_client_stack(sr->addr)) {
               VG_(umsg)("  [provenance] value 0x%llx earlier written to 0x%lx:\n",
                         val, sr->addr);
               rw_print_store_rec(1, sr);
               rw_print_source_lines(sr->ip, 0);
               break;
            }
         }
      }
      if (hop == 0) {
         VG_(umsg)("  (no recorded writes to 0x%lx; checking stores that wrote 0x%lx as a value)\n",
                   a, a);
         rw_blame_value(target, mem_store_seq);
      }
      return;
   }

   VG_(umsg)("Blame trace for value 0x%llx (at mem_store=%llu):\n",
             target, mem_store_seq);
   rw_blame_value(target, mem_store_seq);
}

/* Automatic crash-time culprit finder:
   Pass 0 (SIGFPE / S0C7): decode faulting s390x packed-decimal insn, validate
     COMP-3 operands, and blame the exact store that corrupted the bad nibble.
   Pass 1: unreadable pointer-like GPRs (>= 0x1000) â primary SIGSEGV cause.
   Pass 2: GPRs pointing into recently freed heap blocks (Use-After-Free). */
static Bool rw_auto_blame_s0c7_op ( const HChar* mnem, const HChar* which,
                                    Addr addr, UInt len )
{
   UChar raw[16];
   HChar hex[64], pbuf[48];
   UInt i, hp = 0, bad_off = 0;
   HChar bad_kind = 'D';
   ULong lo = min_store_seq(), s;
   const StoreRec* bad_hit = NULL;
   const StoreRec* any_hit = NULL;
   if (!addr || len == 0 || len > 16 || !VG_(zos_readable)(addr, len)) return False;
   VG_(memcpy)(raw, (const void*)addr, len);
   if (rw_zos_decode_pdec(raw, len, pbuf, sizeof(pbuf), &bad_off, &bad_kind))
      return False; /* valid COMP-3 */
   for (i = 0; i < len && hp + 4 < sizeof(hex); i++)
      hp += (UInt)VG_(snprintf)(hex + hp, sizeof(hex) - hp, "%s%02x",
                                i ? " " : "", (UInt)raw[i]);
   VG_(umsg)("Auto-S0C7: faulting decimal insn %s (%s @ 0x%lx, %uB) [%s] -> "
             "INVALID COMP-3 at +%u (bad %s nibble 0x%02x -> S0C7 Data Exception!)\n",
             mnem, which, addr, len, hex, bad_off,
             bad_kind == 'S' ? "sign" : "digit", (UInt)raw[bad_off]);
   for (s = g_store_seq; s > lo; s--) {
      const StoreRec* sr = get_store(s);
      if (!sr) continue;
      if (ranges_overlap(sr->addr, sr->sz, addr + bad_off, 1)) {
         bad_hit = sr;
         break;
      }
      if (!any_hit && ranges_overlap(sr->addr, sr->sz, addr, len))
         any_hit = sr;
   }
   if (bad_hit || any_hit) {
      const StoreRec* hit = bad_hit ? bad_hit : any_hit;
      VG_(umsg)("  Corrupting write to %s (+%u @ 0x%lx):\n",
                which, bad_off, addr + bad_off);
      rw_print_store_rec(1, hit);
      rw_print_source_lines(hit->ip, 1);
   }
   return True;
}

static void rw_auto_blame ( void )
{
   ULong seen[16];
   UInt  n_seen = 0;
   UInt  pass, r, blamed = 0;
   ULong lo = min_store_seq();

   if (!has_stop_regs) return;

   /* S0C7 Data Exception auto-blame on SIGFPE (signal 8) */
   if (rw_last_fatalsig == 8 && stop_regs.guest_IA >= 0x1000UL) {
      Addr cands[3] = { stop_regs.guest_IA, stop_regs.guest_IA - 6, stop_regs.guest_IA - 4 };
      UInt ci;
      Bool hit = False;
      Int  a31 = VG_(zos_in_amode31)(stop_regs_tid) ? 1 : 0;
      unsigned long long gprs[16];
      for (r = 0; r < 16; r++) gprs[r] = (unsigned long long)get_stop_gpr(r);
      for (ci = 0; ci < 3; ci++) {
         UChar insn[6];
         UInt  ilen = 0;
         RwZosDecInsn di;
         if (VG_(zos_readable)(cands[ci], 6))      ilen = 6;
         else if (VG_(zos_readable)(cands[ci], 4)) ilen = 4;
         else continue;
         VG_(memcpy)(insn, (const void*)cands[ci], ilen);
         if (rw_zos_decode_ss_decimal(insn, ilen, gprs, a31, &di)) {
            if (di.op2_is_pdec && rw_auto_blame_s0c7_op(di.mnem, "op2", (Addr)di.op2_addr, di.op2_len))
               hit = True;
            if (di.op1_is_pdec && rw_auto_blame_s0c7_op(di.mnem, "op1", (Addr)di.op1_addr, di.op1_len))
               hit = True;
            break;
         }
      }
      if (hit) return;
   }

   for (pass = 0; pass < 2 && blamed < 3; pass++) {
      for (r = 0; r < 16 && blamed < 3; r++) {
         ULong v = get_stop_gpr(r);
         UInt  j;
         Bool  dup = False;

         if (v < 0x1000UL || v == 0xa5a5a5a5a5a5a5a5ULL) continue;
         if ((Long)v < 0 && (Long)v > -4096) continue;

         for (j = 0; j < n_seen; j++)
            if (seen[j] == v) { dup = True; break; }
         if (dup) continue;

         if (pass == 0) {
            const StoreRec* nonstack_hit = NULL;
            const StoreRec* any_hit = NULL;
            ULong s;
            if (VG_(zos_readable)((Addr)v, 1)) continue;
            seen[n_seen++] = v;

            for (s = g_store_seq; s > lo; s--) {
               const StoreRec* sr = get_store(s);
               if (!sr) continue;
               if (sr->new_val == v
                   || (sr->sz == 4 && (UInt)sr->new_val == (UInt)v && (v >> 32) == 0)) {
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
               (void)rw_print_heap_info(hit->addr, False);
               VG_(umsg)("  %s write of 0x%llx:\n",
                         nonstack_hit ? "Last non-stack" : "Last", v);
               rw_print_store_rec(1, hit);
               rw_print_source_lines(hit->ip, 1);
            }
         } else {
            const HeapRec* hr = rw_find_heap_rec((Addr)v);
            if (hr && hr->freed) {
               seen[n_seen++] = v;
               blamed++;
               VG_(umsg)("Auto-blame (Use-After-Free): register r%u holds freed heap ptr 0x%llx\n", r, v);
               (void)rw_print_heap_info((Addr)v, True);
            }
         }
      }
   }
}

static void rw_cmd_who ( Addr addr, SizeT sz, UInt limit )
{
   ULong s, lo = min_store_seq();
   UInt found = 0;
   (void)rw_print_heap_info(addr, False);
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

static void rw_cmd_rwatch_cond ( Addr addr, SizeT sz, Bool has_cond,
                                 Bool cond_eq, ULong cond_val )
{
   ULong s, lo = min_store_seq();
   last_watch_a  = addr;
   last_watch_sz = sz;
   for (s = mem_store_seq; s > lo; s--) {
      const StoreRec* sr = get_store(s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         if (has_cond) {
            Bool matched = cond_eq ? (sr->new_val == cond_val)
                                   : (sr->new_val != cond_val);
            if (!matched) continue;
         }
         rw_sync_memory_to(sr->store_seq - 1);
         if (sr->exec_seq >= min_exec_seq() && sr->exec_seq <= g_exec_seq) {
            cur_view_exec = sr->exec_seq;
         } else {
            cur_view_exec = min_exec_seq();
            VG_(umsg)("  [Note: exec #%llu wrapped (earliest retained exec=#%llu); "
                      "memory rolled back to store #%llu, IP/stack shown is from store record]\n",
                      sr->exec_seq, min_exec_seq(), sr->store_seq - 1);
         }
         VG_(umsg)("Reverse watchpoint hit (rewound to BEFORE store #%llu):\n",
                   sr->store_seq);
         rw_print_store_rec(1, sr);
         rw_print_source_lines(sr->ip, 0);
         rw_print_bt_at(sr->ip, sr->sp, sr->lr, sr->tid);
         return;
      }
   }
   VG_(umsg)("No earlier matching write to 0x%lx (%lluB) in undo log.\n", addr, (ULong)sz);
   if (min_store_seq() > 1)
      VG_(umsg)("  Note: store ring wrapped â earliest retained store is #%llu "
                "(use --fast=yes, --store-log=, or --spill-dir=<dir>).\n",
                min_store_seq());
   if (rw_rec_toggles > 0)
      VG_(umsg)("  Note: standby mode paused recording %u toggle(s); writes while paused were not logged.\n",
                rw_rec_toggles);
}

static void rw_cmd_fwatch_cond ( Addr addr, SizeT sz, Bool has_cond,
                                 Bool cond_eq, ULong cond_val )
{
   ULong s;
   last_watch_a  = addr;
   last_watch_sz = sz;
   for (s = mem_store_seq + 1; s <= g_store_seq; s++) {
      const StoreRec* sr = get_store(s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         if (has_cond) {
            Bool matched = cond_eq ? (sr->new_val == cond_val)
                                   : (sr->new_val != cond_val);
            if (!matched) continue;
         }
         rw_sync_memory_to(sr->store_seq);
         if (sr->exec_seq >= min_exec_seq() && sr->exec_seq <= g_exec_seq) {
            cur_view_exec = sr->exec_seq;
         } else {
            cur_view_exec = min_exec_seq();
            VG_(umsg)("  [Note: exec #%llu wrapped (earliest retained exec=#%llu); "
                      "memory synced to store #%llu]\n",
                      sr->exec_seq, min_exec_seq(), sr->store_seq);
         }
         VG_(umsg)("Forward watchpoint hit (replayed through store #%llu):\n",
                   sr->store_seq);
         rw_print_store_rec(1, sr);
         rw_print_source_lines(sr->ip, 0);
         rw_print_bt_at(sr->ip, sr->sp, sr->lr, sr->tid);
         return;
      }
   }
   VG_(umsg)("No later matching write to 0x%lx (%lluB) in undo log.\n", addr, (ULong)sz);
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
         if (sr->exec_seq >= min_exec_seq() && sr->exec_seq <= g_exec_seq) {
            cur_view_exec = sr->exec_seq;
         } else {
            cur_view_exec = min_exec_seq();
            VG_(umsg)("  [Note: exec #%llu wrapped (earliest retained exec=#%llu); "
                      "memory rolled back to store #%llu, IP/stack shown is from store record]\n",
                      sr->exec_seq, min_exec_seq(), sr->store_seq - 1);
         }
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

#define RW_DIFF_MAX 512

static void rw_cmd_diff ( ULong seq1, ULong seq2, Bool skip_stack )
{
   const ExecRec *e1, *e2;
   ULong s1, s2, s, lo = min_store_seq();
   DiffEnt* ents;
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

   ents = VG_(malloc)("rw.diff", RW_DIFF_MAX * sizeof(DiffEnt));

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
         if (n_ents < RW_DIFF_MAX) {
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
   VG_(free)(ents);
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
/*--- DWARF symbolic variables & C expressions (p, locals, vars)   ---*/
/*--------------------------------------------------------------------*/

static void rw_refresh_dwarf_cache ( void )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   if (rw_vars)   { VG_(free)(rw_vars);   rw_vars   = NULL; rw_n_vars   = 0; }
   if (rw_types)  { VG_(free)(rw_types);  rw_types  = NULL; rw_n_types  = 0; }
   if (rw_fields) { VG_(free)(rw_fields); rw_fields = NULL; rw_n_fields = 0; }
   VG_(di_collect_vars_and_types)(ep, &rw_vars, &rw_n_vars,
                                  &rw_types, &rw_n_types,
                                  &rw_fields, &rw_n_fields);
}

static const DiTypeDesc* rw_get_type ( UInt tidx )
{
   if (tidx == 0 || tidx > rw_n_types || !rw_types) return NULL;
   return &rw_types[tidx - 1];
}

static SizeT rw_type_sz ( UInt tidx )
{
   const DiTypeDesc* td = rw_get_type(tidx);
   return td ? (SizeT)td->sz : 0;
}

typedef struct {
   const HChar* want;
   Addr         addr;
   SizeT        sz;
   Bool         is_local;
   Bool         found;
} VarFindCtx;

static Bool rw_var_find_cb ( const HChar* name, Addr addr, SizeT sz,
                             Bool is_local, void* opaque )
{
   VarFindCtx* ctx = (VarFindCtx*)opaque;
   if (name && VG_(strcmp)(name, ctx->want) == 0) {
      ctx->addr     = addr;
      ctx->sz       = sz;
      ctx->is_local = is_local;
      ctx->found    = True;
      return False; /* stop */
   }
   return True;
}

static Bool rw_resolve_var_typed ( const HChar* name, Addr* addr_out,
                                   SizeT* sz_out, UInt* type_out,
                                   Bool* is_local_out )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const ExecRec* er = get_exec(cur_view_exec);
   Addr ip = er ? er->ip : (has_stop_regs ? (Addr)stop_regs.guest_IA : 0);
   Addr sp = er ? er->sp : (has_stop_regs ? (Addr)stop_regs.guest_r4 : 0);
   UInt i;
   const DiVarDesc* best_loc = NULL;
   ULong best_span = ~0ULL;

   if (!name || !name[0]) return False;

   /* Pass 1: cached DWARF locals matching [ip_lo, ip_hi] (prefer narrowest scope) */
   if (ip && rw_vars) {
      for (i = 0; i < rw_n_vars; i++) {
         const DiVarDesc* v = &rw_vars[i];
         if (!v->is_local || !v->name) continue;
         if (ip >= v->ip_lo && ip <= v->ip_hi && VG_(strcmp)(v->name, name) == 0) {
            ULong span = v->ip_hi - v->ip_lo;
            if (!best_loc || span < best_span) {
               best_loc  = v;
               best_span = span;
            }
         }
      }
      if (best_loc) {
         if (addr_out)     *addr_out     = (Addr)((Long)sp + best_loc->sp_off);
         if (sz_out)       *sz_out       = best_loc->sz;
         if (type_out)     *type_out     = best_loc->type_idx;
         if (is_local_out) *is_local_out = True;
         return True;
      }
   }

   /* Pass 2: cached DWARF globals */
   if (rw_vars) {
      for (i = 0; i < rw_n_vars; i++) {
         const DiVarDesc* v = &rw_vars[i];
         if (v->is_local || !v->name) continue;
         if (VG_(strcmp)(v->name, name) == 0) {
            if (addr_out)     *addr_out     = v->addr;
            if (sz_out)       *sz_out       = v->sz;
            if (type_out)     *type_out     = v->type_idx;
            if (is_local_out) *is_local_out = False;
            return True;
         }
      }
   }

   /* Pass 3: fallback to dynamic VG_(di_enum_vars) for non-SP-relative locs */
   {
      VarFindCtx ctx;
      ctx.want = name; ctx.addr = 0; ctx.sz = 0;
      ctx.is_local = False; ctx.found = False;
      if (ip) VG_(di_enum_vars)(ep, ip, sp, True, rw_var_find_cb, &ctx);
      if (!ctx.found) VG_(di_enum_vars)(ep, ip, sp, False, rw_var_find_cb, &ctx);
      if (ctx.found) {
         if (addr_out)     *addr_out     = ctx.addr;
         if (sz_out)       *sz_out       = ctx.sz;
         if (type_out)     *type_out     = 0;
         if (is_local_out) *is_local_out = ctx.is_local;
         return True;
      }
   }
   return False;
}

static Bool rw_resolve_var ( const HChar* name, Addr* addr_out,
                             SizeT* sz_out, Bool* is_local_out )
{
   return rw_resolve_var_typed(name, addr_out, sz_out, NULL, is_local_out);
}

static Bool rw_read_cstr_preview ( Addr a, HChar* out, SizeT cap )
{
   SizeT i = 0;
   if (!a || cap < 4 || !VG_(zos_readable)(a, 1)) return False;
   while (i + 1 < cap && VG_(zos_readable)(a + i, 1)) {
      UChar c = *(const UChar*)(a + i);
      if (c == 0) break;
      if (c < 0x20 || c > 0x7e) return False;
      out[i++] = (HChar)c;
   }
   out[i] = '\0';
   return i > 0;
}

static UInt rw_fmt_typed_val ( HChar* buf, SizeT cap, Addr addr, SizeT sz,
                               UInt tidx, UInt depth )
{
   const DiTypeDesc* td = rw_get_type(tidx);
   ULong v = 0;
   if (cap < 2) return 0;

   if (td && td->kind == DI_TY_STRUCT && td->n_fields > 0 && depth < 2) {
      UInt pos = (UInt)VG_(snprintf)(buf, cap, "{ ");
      UInt k, lim = td->n_fields < 10 ? td->n_fields : 10;
      for (k = 0; k < lim && pos + 8 < cap; k++) {
         const DiFieldDesc* fd = &rw_fields[td->first_field + k];
         SizeT fsz = rw_type_sz(fd->type_idx);
         if (k > 0) pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, ", ");
         pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, "%s = ",
                                    fd->name ? fd->name : "?");
         pos += rw_fmt_typed_val(buf + pos, cap - pos,
                                 addr + fd->offset, fsz, fd->type_idx, depth + 1);
      }
      if (td->n_fields > lim && pos + 6 < cap)
         pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, ", ...");
      if (pos + 3 < cap)
         pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, " }");
      return pos;
   }

   if (td && td->kind == DI_TY_ARRAY && td->elem_type) {
      const DiTypeDesc* et = rw_get_type(td->elem_type);
      SizeT esz = et ? (SizeT)et->sz : 1;
      if (esz == 1 && et && et->kind == DI_TY_BASE) {
         HChar preview[48];
         if (rw_read_cstr_preview(addr, preview, sizeof(preview)))
            return (UInt)VG_(snprintf)(buf, cap, "\"%s\"", preview);
      }
      if (esz > 0 && (esz == 1 || esz == 2 || esz == 4 || esz == 8) && depth < 2) {
         UInt cnt = (UInt)(sz / esz);
         UInt lim = cnt < 8 ? cnt : 8;
         UInt pos = (UInt)VG_(snprintf)(buf, cap, "[");
         UInt k;
         for (k = 0; k < lim && pos + 8 < cap; k++) {
            if (k > 0) pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, ", ");
            pos += rw_fmt_typed_val(buf + pos, cap - pos,
                                    addr + k * esz, esz, td->elem_type, depth + 1);
         }
         if (cnt > lim && pos + 6 < cap)
            pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, ", ...");
         if (pos + 2 < cap)
            pos += (UInt)VG_(snprintf)(buf + pos, cap - pos, "]");
         return pos;
      }
   }

   if (td && td->kind == DI_TY_PTR) {
      SizeT psz = (sz == 4 || sz == 8) ? sz : 8;
      if (!read_mem_val(addr, psz, &v))
         return (UInt)VG_(snprintf)(buf, cap, "<unreadable>");
      if (v == 0)
         return (UInt)VG_(snprintf)(buf, cap, "0x0 (NULL)");
      {
         const DiTypeDesc* et = rw_get_type(td->elem_type);
         if (et && et->kind == DI_TY_BASE && et->sz == 1) {
            HChar preview[40];
            if (rw_read_cstr_preview((Addr)v, preview, sizeof(preview)))
               return (UInt)VG_(snprintf)(buf, cap, "0x%llx \"%s\"", v, preview);
         }
      }
      return (UInt)VG_(snprintf)(buf, cap, "0x%llx", v);
   }

   if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
      if (!read_mem_val(addr, sz, &v))
         return (UInt)VG_(snprintf)(buf, cap, "<unreadable>");
      if (td && td->kind == DI_TY_BASE && td->enc == 'U')
         return (UInt)VG_(snprintf)(buf, cap, "0x%llx (%llu)", v, v);
      {
         Long sv = (sz == 1) ? (Long)(Char)v
                 : (sz == 2) ? (Long)(Short)v
                 : (sz == 4) ? (Long)(Int)v : (Long)v;
         return (UInt)VG_(snprintf)(buf, cap, "0x%llx (%lld)", v, sv);
      }
   }

   return (UInt)VG_(snprintf)(buf, cap, "<%lluB @ 0x%lx>", (ULong)sz, addr);
}

static void rw_print_var_val_typed ( const HChar* name, Addr addr, SizeT sz,
                                     UInt tidx, Bool is_local )
{
   const DiTypeDesc* td = rw_get_type(tidx);
   if (td && (td->kind == DI_TY_STRUCT || td->kind == DI_TY_ARRAY || td->kind == DI_TY_PTR)) {
      HChar vbuf[320];
      rw_fmt_typed_val(vbuf, sizeof(vbuf), addr, sz, tidx, 0);
      VG_(umsg)("  %s (%s, %lluB @ 0x%lx) = %s\n",
                name, is_local ? "local" : "global", (ULong)sz, addr, vbuf);
      return;
   }
   {
      ULong v = 0;
      SizeT rsz = (sz == 1 || sz == 2 || sz == 4 || sz == 8) ? sz : 8;
      if (read_mem_val(addr, rsz, &v)) {
         if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
            Long sv = (sz == 1) ? (Long)(Char)v
                    : (sz == 2) ? (Long)(Short)v
                    : (sz == 4) ? (Long)(Int)v : (Long)v;
            VG_(umsg)("  %s (%s, %lluB @ 0x%lx) = 0x%llx (%lld)\n",
                      name, is_local ? "local" : "global",
                      (ULong)sz, addr, v, sv);
         } else {
            VG_(umsg)("  %s (%s, %lluB @ 0x%lx):\n",
                      name, is_local ? "local" : "global", (ULong)sz, addr);
            rw_cmd_x(addr, sz > 64 ? 64 : sz);
         }
      } else {
         VG_(umsg)("  %s (%s, %lluB @ 0x%lx) = <unreadable>\n",
                   name, is_local ? "local" : "global", (ULong)sz, addr);
      }
   }
}

typedef struct {
   const HChar* pat;
   UInt         count;
   UInt         limit;
} VarListCtx;

static Bool rw_var_list_cb ( const HChar* name, Addr addr, SizeT sz,
                             Bool is_local, void* opaque )
{
   VarListCtx* ctx = (VarListCtx*)opaque;
   if (!name || !name[0]) return True;
   if (ctx->pat && ctx->pat[0] && !VG_(strstr)(name, ctx->pat))
      return True;
   rw_print_var_val_typed(name, addr, sz, 0, is_local);
   ctx->count++;
   return ctx->count < ctx->limit;
}

static void rw_cmd_locals ( void )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const ExecRec* er = get_exec(cur_view_exec);
   Addr ip = er ? er->ip : (has_stop_regs ? (Addr)stop_regs.guest_IA : 0);
   Addr sp = er ? er->sp : (has_stop_regs ? (Addr)stop_regs.guest_r4 : 0);
   UInt count = 0;

   VG_(umsg)("Local variables at seq=%llu (ip=0x%lx, sp=0x%lx):\n",
             cur_view_exec, ip, sp);
   if (ip && rw_vars) {
      const HChar* seen[64];
      UInt n_seen = 0, i, j;
      for (i = 0; i < rw_n_vars && n_seen < 64; i++) {
         const DiVarDesc* v = &rw_vars[i];
         Bool dup = False;
         if (!v->is_local || !v->name || !v->name[0]) continue;
         if (ip < v->ip_lo || ip > v->ip_hi) continue;
         for (j = 0; j < n_seen; j++)
            if (VG_(strcmp)(seen[j], v->name) == 0) { dup = True; break; }
         if (dup) continue;
         seen[n_seen++] = v->name;
         /* Pick narrowest scope for this name */
         {
            const DiVarDesc* best = v;
            ULong bspan = v->ip_hi - v->ip_lo;
            for (j = i + 1; j < rw_n_vars; j++) {
               const DiVarDesc* w = &rw_vars[j];
               if (w->is_local && w->name && ip >= w->ip_lo && ip <= w->ip_hi
                   && VG_(strcmp)(w->name, v->name) == 0) {
                  ULong wsp = w->ip_hi - w->ip_lo;
                  if (wsp < bspan) { best = w; bspan = wsp; }
               }
            }
            rw_print_var_val_typed(best->name, (Addr)((Long)sp + best->sp_off),
                                   best->sz, best->type_idx, True);
            count++;
         }
      }
   }
   if (count == 0 && ip) {
      VarListCtx ctx = { NULL, 0, 64 };
      VG_(di_enum_vars)(ep, ip, sp, True, rw_var_list_cb, &ctx);
      count = ctx.count;
   }
   if (count == 0)
      VG_(umsg)("  (no DWARF local variables in scope)\n");
}

static void rw_cmd_vars ( const HChar* pat )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const ExecRec* er = get_exec(cur_view_exec);
   Addr ip = er ? er->ip : (has_stop_regs ? (Addr)stop_regs.guest_IA : 0);
   Addr sp = er ? er->sp : (has_stop_regs ? (Addr)stop_regs.guest_r4 : 0);
   const HChar* filter = (pat && pat[0]) ? pat : NULL;
   UInt count = 0;

   VG_(umsg)("Global variables%s%s:\n",
             filter ? " matching " : "", filter ? filter : "");
   if (rw_vars) {
      UInt i;
      for (i = 0; i < rw_n_vars && count < 64; i++) {
         const DiVarDesc* v = &rw_vars[i];
         if (v->is_local || !v->name || !v->name[0]) continue;
         if (filter && !VG_(strstr)(v->name, filter)) continue;
         rw_print_var_val_typed(v->name, v->addr, v->sz, v->type_idx, False);
         count++;
      }
   }
   if (count == 0) {
      VarListCtx ctx = { filter, 0, 64 };
      VG_(di_enum_vars)(ep, ip, sp, False, rw_var_list_cb, &ctx);
      count = ctx.count;
   }
   if (count == 0)
      VG_(umsg)("  (no matching DWARF global variables found)\n");
}

/*--------------------------------------------------------------------*/
/*--- Everyday TTD navigation: rn, rfin, marks, threads, syscalls  ---*/
/*--------------------------------------------------------------------*/

/* Reverse-next: step backward N source lines, skipping over calls */
static void rw_cmd_rnext ( ULong count )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   ULong lo = min_exec_seq();
   ULong seq = cur_view_exec;
   const ExecRec* start_er = get_exec(seq);
   const HChar *sfn = NULL, *sdir = NULL;
   UInt sln = 0;
   Addr start_sp;
   UInt start_tid;
   ULong rem = count ? count : 1;

   if (!start_er) return;
   start_sp  = start_er->sp;
   start_tid = start_er->tid;
   (void)VG_(get_filename_linenum)(ep, start_er->ip, &sfn, &sdir, &sln);

   while (rem > 0 && seq > lo) {
      const ExecRec* er;
      const HChar *fn = NULL, *dir = NULL;
      UInt ln = 0;
      seq--;
      er = get_exec(seq);
      if (!er) break;
      if (er->tid != start_tid) continue;
      /* On XPLINK-64 stack grows downward: callee frames have sp < start_sp */
      if (er->sp < start_sp) continue;
      if (VG_(get_filename_linenum)(ep, er->ip, &fn, &dir, &ln) && ln > 0) {
         if (!sfn || !fn || VG_(strcmp)(sfn, fn) != 0 || ln != sln) {
            sfn = fn;
            sln = ln;
            if (er->sp > start_sp) start_sp = er->sp;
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

/* Reverse-finish: rewind to the caller frame before current function entry */
static void rw_cmd_rfinish ( void )
{
   ULong lo = min_exec_seq();
   ULong seq = cur_view_exec;
   const ExecRec* start_er = get_exec(seq);
   Addr start_sp;
   UInt start_tid;
   Bool found = False;

   if (!start_er) return;
   start_sp  = start_er->sp;
   start_tid = start_er->tid;

   while (seq > lo) {
      const ExecRec* er;
      seq--;
      er = get_exec(seq);
      if (!er) break;
      if (er->tid == start_tid && er->sp > start_sp) {
         found = True;
         break;
      }
   }
   if (!found) {
      VG_(umsg)("rfin: caller frame not in recorded window (min seq=%llu).\n", lo);
      return;
   }
   rw_goto_exec(seq);
   start_er = get_exec(cur_view_exec);
   if (start_er) {
      VG_(umsg)("Reverse-finished to caller:\n");
      rw_print_loc(cur_view_exec, start_er);
      rw_print_source_lines(start_er->ip, 1);
   }
}

static void rw_cmd_mark ( const HChar* name )
{
   UInt i;
   if (!name || !name[0]) {
      VG_(umsg)("Usage: mark <name>\n");
      return;
   }
   for (i = 0; i < rw_n_marks; i++) {
      if (VG_(strcmp)(rw_marks[i].name, name) == 0) {
         rw_marks[i].exec_seq  = cur_view_exec;
         rw_marks[i].store_seq = mem_store_seq;
         VG_(umsg)("Updated bookmark '%s' -> seq=%llu store=%llu\n",
                   name, cur_view_exec, mem_store_seq);
         return;
      }
   }
   if (rw_n_marks >= RW_MAX_MARKS) {
      VG_(umsg)("Bookmark table full (%u max).\n", (UInt)RW_MAX_MARKS);
      return;
   }
   VG_(snprintf)(rw_marks[rw_n_marks].name, sizeof(rw_marks[0].name), "%s", name);
   rw_marks[rw_n_marks].exec_seq  = cur_view_exec;
   rw_marks[rw_n_marks].store_seq = mem_store_seq;
   rw_n_marks++;
   VG_(umsg)("Saved bookmark '%s' -> seq=%llu store=%llu\n",
             name, cur_view_exec, mem_store_seq);
}

static void rw_cmd_jump ( const HChar* name )
{
   UInt i;
   if (!name || !name[0]) {
      VG_(umsg)("Usage: jump <name>\n");
      return;
   }
   for (i = 0; i < rw_n_marks; i++) {
      if (VG_(strcmp)(rw_marks[i].name, name) == 0) {
         const ExecRec* er;
         rw_goto_exec(rw_marks[i].exec_seq);
         rw_sync_memory_to(rw_marks[i].store_seq);
         VG_(umsg)("Jumped to bookmark '%s' (seq=%llu, store=%llu):\n",
                   name, cur_view_exec, mem_store_seq);
         er = get_exec(cur_view_exec);
         if (er) rw_print_loc(cur_view_exec, er);
         return;
      }
   }
   VG_(umsg)("No bookmark named '%s'.\n", name);
}

static void rw_cmd_marks ( void )
{
   UInt i;
   if (rw_n_marks == 0) {
      VG_(umsg)("No bookmarks saved (use 'mark <name>').\n");
      return;
   }
   VG_(umsg)("Saved bookmarks:\n");
   for (i = 0; i < rw_n_marks; i++) {
      VG_(umsg)("  %-16s seq=%llu store=%llu\n",
                rw_marks[i].name, rw_marks[i].exec_seq, rw_marks[i].store_seq);
   }
}

typedef struct {
   UInt  tid;
   ULong insns;
   ULong stores;
   ULong first_seq;
   ULong last_seq;
   Addr  last_ip;
} ThreadStat;

static void rw_cmd_threads ( void )
{
   ThreadStat stats[32];
   UInt n_t = 0, i;
   ULong lo_e = min_exec_seq(), lo_s = min_store_seq(), s;
   DiEpoch ep = VG_(current_DiEpoch)();

   for (s = lo_e; s <= g_exec_seq && g_exec_seq > 0; s++) {
      const ExecRec* er = get_exec(s);
      if (!er) continue;
      for (i = 0; i < n_t; i++)
         if (stats[i].tid == er->tid) break;
      if (i == n_t) {
         if (n_t >= 32) continue;
         stats[n_t].tid       = er->tid;
         stats[n_t].insns     = 0;
         stats[n_t].stores    = 0;
         stats[n_t].first_seq = er->seq;
         stats[n_t].last_seq  = er->seq;
         stats[n_t].last_ip   = er->ip;
         n_t++;
      }
      stats[i].insns++;
      stats[i].last_seq = er->seq;
      stats[i].last_ip  = er->ip;
   }
   for (s = lo_s + 1; s <= g_store_seq; s++) {
      const StoreRec* sr = get_store(s);
      if (!sr) continue;
      for (i = 0; i < n_t; i++)
         if (stats[i].tid == sr->tid) { stats[i].stores++; break; }
      if (i == n_t && n_t < 32) {
         stats[n_t].tid       = sr->tid;
         stats[n_t].insns     = 0;
         stats[n_t].stores    = 1;
         stats[n_t].first_seq = sr->exec_seq;
         stats[n_t].last_seq  = sr->exec_seq;
         stats[n_t].last_ip   = sr->ip;
         n_t++;
      }
   }
   VG_(umsg)("Recorded threads (%u):\n", n_t);
   for (i = 0; i < n_t; i++) {
      VG_(umsg)("  T%-2u insns=%-8llu stores=%-8llu seq=%llu..%llu last=%s\n",
                stats[i].tid, stats[i].insns, stats[i].stores,
                stats[i].first_seq, stats[i].last_seq,
                VG_(describe_IP)(ep, stats[i].last_ip, NULL));
   }
}

static void rw_cmd_thread_jump ( UInt tid )
{
   ULong lo = min_exec_seq(), s;
   for (s = cur_view_exec; s >= lo && g_exec_seq > 0; s--) {
      const ExecRec* er = get_exec(s);
      if (er && er->tid == tid) {
         rw_goto_exec(s);
         rw_print_loc(s, er);
         rw_print_source_lines(er->ip, 0);
         return;
      }
      if (s == lo) break;
   }
   for (s = g_exec_seq; s > cur_view_exec; s--) {
      const ExecRec* er = get_exec(s);
      if (er && er->tid == tid) {
         rw_goto_exec(s);
         rw_print_loc(s, er);
         rw_print_source_lines(er->ip, 0);
         return;
      }
   }
   VG_(umsg)("No recorded execution events for T%u.\n", tid);
}

static void rw_print_sys_rec ( const SysRec* sy )
{
   const HChar* tag = (sy->kind == RW_EV_LOCK)   ? "LCK"
                    : (sy->kind == RW_EV_SIGNAL) ? "SIG"
                    : (sy->kind == RW_EV_ZOS)    ? "ZOS" : "SYS";
   HChar extra[256];
   UInt pos = 0;
   extra[0] = '\0';

   if (sy->kind == RW_EV_SIGNAL) {
      VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] %s(sig=%llu)%s%s\n",
                sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                sy->name, sy->arg0,
                sy->detail[0] ? " " : "", sy->detail);
      return;
   }
   if (sy->kind == RW_EV_ZOS) {
      if (VG_(strcmp)(sy->name, "DYNALLOC") == 0) {
         if (sy->ret_val != 0 || sy->err_rsn != 0) {
            const HChar* s99s = rw_zos_s99err_name(sy->err_rsn);
            VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] DYNALLOC %s rc=%lld s99err=0x%04x%s%s%s\n",
                      sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                      sy->detail, sy->ret_val, sy->err_rsn & 0xFFFFU,
                      s99s ? "(" : "", s99s ? s99s : "", s99s ? ")" : "");
         } else {
            VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] DYNALLOC %s rc=0\n",
                      sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                      sy->detail);
         }
         return;
      }
      VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] %s%s%s (arg0=0x%llx arg1=0x%llx)\n",
                sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                sy->name, sy->detail[0] ? " " : "", sy->detail,
                sy->arg0, sy->arg1);
      return;
   }
   if (sy->kind == RW_EV_LOCK) {
      if (sy->err_no) {
         const HChar* en = rw_zos_errno_name(sy->err_no);
         VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] %s(0x%llx) ret=%lld errno=%d%s%s%s\n",
                   sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                   sy->name, sy->arg0, sy->ret_val, sy->err_no,
                   en ? "(" : "", en ? en : "", en ? ")" : "");
      } else {
         VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] %s(0x%llx) ret=%lld\n",
                   sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                   sy->name, sy->arg0, sy->ret_val);
      }
      return;
   }

   /* RW_EV_SYSCALL */
   if (sy->detail[0])
      pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos, " \"%s\"", sy->detail);
   if (sy->arg1 > 0)
      pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos,
                                 " arg0=%llu len=%llu", sy->arg0, sy->arg1);
   else if (sy->arg0 != 0 || !sy->detail[0])
      pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos, " arg0=%llu", sy->arg0);

   pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos, " ret=%lld", sy->ret_val);
   if (sy->err_no != 0) {
      const HChar* en = rw_zos_errno_name(sy->err_no);
      if (en)
         pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos,
                                    " errno=%d(%s)", sy->err_no, en);
      else
         pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos,
                                    " errno=%d", sy->err_no);
   }
   if (sy->err_rsn != 0) {
      const HChar* jrn = rw_zos_jr_name(sy->err_rsn);
      if (jrn)
         pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos,
                                    " errno2=0x%08x(%s)", sy->err_rsn, jrn);
      else
         pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos,
                                    " errno2=0x%08x", sy->err_rsn);
   }

   if (sy->first8 != 0) {
      UChar raw[8];
      HChar asc[9], ebc[9];
      UInt j, m = (sy->arg1 > 0 && sy->arg1 < 8) ? (UInt)sy->arg1 : 8;
      VG_(memcpy)(raw, &sy->first8, 8);
      for (j = 0; j < m; j++) {
         asc[j] = (raw[j] >= 0x20 && raw[j] <= 0x7e) ? (HChar)raw[j] : '.';
         ebc[j] = rw_cp1047_to_ascii(raw[j]);
      }
      asc[m] = '\0';
      ebc[m] = '\0';
      pos += (UInt)VG_(snprintf)(extra + pos, sizeof(extra) - pos, " A|%s| E|%s|", asc, ebc);
   }
   VG_(umsg)("  #%llu [seq=%llu store=%llu T%u %s] %s%s\n",
             sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
             sy->name, extra);
}

static Bool rw_is_dsn_event ( const SysRec* sy )
{
   if (sy->kind != RW_EV_ZOS) return False;
   if (VG_(strcmp)(sy->name, "DYNALLOC") == 0) return True;
   if (VG_(strcmp)(sy->name, "SVC") == 0) {
      switch ((UInt)sy->arg0) {
         case 18: case 19: case 20: case 21: case 22: case 23:
         case 24: case 26: case 27: case 29: case 30: case 55: case 64:
            return True;
         default: break;
      }
   }
   return False;
}

static void rw_cmd_dsn ( ULong count )
{
   ULong lo, s;
   UInt max_c = (count == 0) ? 24 : (count > 64 ? 64 : (UInt)count);
   const SysRec* shown[64];
   UInt n = 0;
   Int k;
   if (!sys_ring || g_sys_seq == 0) { VG_(umsg)("No MVS dataset events recorded.\n"); return; }
   lo = (g_sys_seq > sys_cap) ? (g_sys_seq - sys_cap) : 0;
   for (s = g_sys_seq; s > lo && n < max_c; s--) {
      const SysRec* sy = &sys_ring[(s - 1) % sys_cap];
      if (sy->exec_seq > cur_view_exec) continue;
      if (!rw_is_dsn_event(sy)) continue;
      shown[n++] = sy;
   }
   VG_(umsg)("Recent MVS dataset events (up to seq=%llu, %u shown):\n", cur_view_exec, n);
   for (k = (Int)n - 1; k >= 0; k--) rw_print_sys_rec(shown[k]);
}

static void rw_cmd_rdsn ( const HChar* pat )
{
   ULong lo, s;
   Bool want_err = (pat && (VG_(strcmp)(pat, "err") == 0 || VG_(strcmp)(pat, "error") == 0));
   if (!sys_ring || g_sys_seq == 0) { VG_(umsg)("No MVS dataset events recorded.\n"); return; }
   lo = (g_sys_seq > sys_cap) ? (g_sys_seq - sys_cap) : 0;
   for (s = g_sys_seq; s > lo; s--) {
      const SysRec* sy = &sys_ring[(s - 1) % sys_cap];
      if (sy->exec_seq >= cur_view_exec) continue;
      if (!rw_is_dsn_event(sy)) continue;
      if (want_err) {
         if (sy->ret_val == 0 && sy->err_rsn == 0) continue;
      } else if (pat && pat[0]) {
         const HChar* hp = pat;
         HChar err_hex[16];
         if (hp[0] == '0' && (hp[1] == 'x' || hp[1] == 'X')) hp += 2;
         VG_(snprintf)(err_hex, sizeof(err_hex), "%04x", (UInt)(sy->err_rsn & 0xFFFFU));
         if (!VG_(strstr)(sy->name, pat) && !VG_(strstr)(sy->detail, pat)
             && !(sy->err_rsn && VG_(strcasecmp)(err_hex, hp) == 0))
            continue;
      }
      rw_goto_exec(sy->exec_seq);
      VG_(umsg)("Rewound to MVS dataset event:\n");
      rw_print_sys_rec(sy);
      {
         const ExecRec* er = get_exec(cur_view_exec);
         if (er) { rw_print_loc(cur_view_exec, er); rw_print_source_lines(er->ip, 1); }
      }
      return;
   }
   VG_(umsg)("No earlier matching MVS dataset event before seq=%llu.\n", cur_view_exec);
}

static void rw_cmd_pdec ( Addr a, SizeT len )
{
   UChar raw[16];
   HChar hex[64], pbuf[48], zbuf[48];
   UInt i, hp = 0, bad_off = 0;
   HChar bad_kind = 'D';
   if (len == 0) len = 8;
   if (len > 16) len = 16;
   if (!a || !VG_(zos_readable)(a, len)) {
      VG_(umsg)("pdec: unreadable address 0x%lx (%lluB)\n", a, (ULong)len);
      return;
   }
   VG_(memcpy)(raw, (const void*)a, len);
   for (i = 0; i < (UInt)len; i++)
      hp += (UInt)VG_(snprintf)(hex + hp, sizeof(hex) - hp, "%s%02x", i ? " " : "", raw[i]);
   if (rw_zos_decode_pdec(raw, (UInt)len, pbuf, sizeof(pbuf), &bad_off, &bad_kind)) {
      VG_(umsg)("  0x%lx (%uB) [%s] -> COMP-3 Packed Decimal: %s (valid)\n",
                a, (UInt)len, hex, pbuf);
   } else {
      VG_(umsg)("  0x%lx (%uB) [%s] -> INVALID COMP-3 at +%u (%s nibble 0x%02x -> S0C7 Data Exception!)\n",
                a, (UInt)len, hex, bad_off,
                bad_kind == 'S' ? "bad sign" : "bad digit", (UInt)raw[bad_off]);
   }
   if (rw_zos_decode_zoned(raw, (UInt)len, zbuf, sizeof(zbuf))) {
      VG_(umsg)("  0x%lx (%uB) -> EBCDIC Zoned Decimal (DISPLAY): %s\n",
                a, (UInt)len, zbuf);
   }
}

static void rw_cmd_events ( ULong count, UInt filter_kind )
{
   ULong lo, s;
   UInt max_c = (count == 0) ? 24 : (count > 64 ? 64 : (UInt)count);
   const SysRec* shown[64];
   UInt n = 0;
   Int k;
   const HChar* label = (filter_kind == RW_EV_SYSCALL) ? "syscalls"
                      : (filter_kind == RW_EV_LOCK)    ? "lock events"
                      : (filter_kind == RW_EV_SIGNAL)  ? "signals"
                      : (filter_kind == RW_EV_ZOS)     ? "z/OS events"
                      : "events (syscalls/locks/signals/zos)";

   if (!sys_ring || g_sys_seq == 0) {
      VG_(umsg)("No %s recorded.\n", label);
      return;
   }
   lo = (g_sys_seq > sys_cap) ? (g_sys_seq - sys_cap) : 0;
   for (s = g_sys_seq; s > lo && n < max_c; s--) {
      const SysRec* sy = &sys_ring[(s - 1) % sys_cap];
      if (sy->exec_seq > cur_view_exec) continue;
      if (filter_kind && sy->kind != filter_kind) continue;
      shown[n++] = sy;
   }
   VG_(umsg)("Recent %s (up to seq=%llu, %u shown, %llu total events):\n",
             label, cur_view_exec, n, g_sys_seq);
   for (k = (Int)n - 1; k >= 0; k--)
      rw_print_sys_rec(shown[k]);
}

static void rw_cmd_rev_event ( UInt filter_kind, const HChar* pat )
{
   ULong lo, s;
   Bool want_err = (pat && (VG_(strcmp)(pat, "err") == 0 || VG_(strcmp)(pat, "error") == 0));
   ULong want_addr = 0;
   Bool has_addr = False;

   if (!sys_ring || g_sys_seq == 0) {
      VG_(umsg)("No timeline events recorded.\n");
      return;
   }
   if (filter_kind == RW_EV_LOCK && pat && pat[0] == '0' && (pat[1] == 'x' || pat[1] == 'X')) {
      const HChar* q = pat + 2;
      while (*q) {
         if (*q >= '0' && *q <= '9')      { want_addr = (want_addr << 4) | (ULong)(*q - '0'); has_addr = True; }
         else if (*q >= 'a' && *q <= 'f') { want_addr = (want_addr << 4) | (ULong)(*q - 'a' + 10); has_addr = True; }
         else if (*q >= 'A' && *q <= 'F') { want_addr = (want_addr << 4) | (ULong)(*q - 'A' + 10); has_addr = True; }
         else break;
         q++;
      }
   }

   lo = (g_sys_seq > sys_cap) ? (g_sys_seq - sys_cap) : 0;
   for (s = g_sys_seq; s > lo; s--) {
      const SysRec* sy = &sys_ring[(s - 1) % sys_cap];
      if (sy->exec_seq >= cur_view_exec) continue;
      if (filter_kind && sy->kind != filter_kind) continue;
      if (want_err) {
         if (sy->err_no == 0 && sy->ret_val >= 0) continue;
      } else if (has_addr) {
         if (sy->arg0 != want_addr) continue;
      } else if (pat && pat[0]) {
         if (!VG_(strstr)(sy->name, pat) && !VG_(strstr)(sy->detail, pat)) continue;
      }
      rw_goto_exec(sy->exec_seq);
      VG_(umsg)("Rewound to event:\n");
      rw_print_sys_rec(sy);
      {
         const ExecRec* er = get_exec(cur_view_exec);
         if (er) {
            rw_print_loc(cur_view_exec, er);
            rw_print_source_lines(er->ip, 1);
         }
      }
      return;
   }
   VG_(umsg)("No earlier matching event before seq=%llu.\n", cur_view_exec);
}

static void rw_cmd_rheap ( Addr a, Bool want_free )
{
   const HeapRec* hr = rw_find_heap_rec(a);
   if (!hr && a) {
      ULong pv = 0;
      if (read_mem_val(a, 8, &pv) && pv >= 0x1000UL)
         hr = rw_find_heap_rec((Addr)pv);
   }
   if (!hr) {
      VG_(umsg)("%s: address 0x%lx is not inside (nor pointing to) any recorded heap block.\n",
                want_free ? "rfree" : "ralloc", a);
      return;
   }
   if (want_free && !hr->freed) {
      VG_(umsg)("rfree: heap block 0x%lx (%lluB) was never freed (still LIVE).\n",
                hr->ptr, (ULong)hr->sz);
      return;
   }
   {
      ULong target = want_free ? hr->free_seq : hr->alloc_seq;
      const ExecRec* er;
      rw_goto_exec(target);
      VG_(umsg)("Jumped to heap %s (seq=%llu):\n",
                want_free ? "FREE" : "ALLOC", cur_view_exec);
      (void)rw_print_heap_info(hr->ptr, True);
      er = get_exec(cur_view_exec);
      if (er) rw_print_loc(cur_view_exec, er);
   }
}

static void rw_expand_path ( const HChar* tmpl, HChar* out, SizeT cap )
{
   SizeT oi = 0;
   const HChar* p = tmpl;
   if (!out || cap == 0) return;
   if (!p) { out[0] = '\0'; return; }
   while (*p && oi + 1 < cap) {
      if (p[0] == '%' && p[1] == 'p') {
         oi += (SizeT)VG_(snprintf)(out + oi, cap - oi, "%d", VG_(getpid)());
         p += 2;
      } else if (p[0] == '%' && p[1] == '%') {
         out[oi++] = '%';
         p += 2;
      } else {
         out[oi++] = *p++;
      }
   }
   if (oi >= cap) oi = cap - 1;
   out[oi] = '\0';
}

/*--------------------------------------------------------------------*/
/*--- Persistent .rw trace writer (--save=<file> / save <file>)    ---*/
/*--------------------------------------------------------------------*/

static inline UInt rw_save_max_mem_chunks ( void )
{
   UInt mb = (clo_max_mem_mb < 1) ? 1 : (clo_max_mem_mb > 256 ? 256 : clo_max_mem_mb);
   return mb * (1024U * 1024U / RW_MEM_CHUNK_SZ);
}
#define RW_SAVE_MAX_MEM_CHUNKS rw_save_max_mem_chunks()
#define RW_SAVE_MAX_SRC_FILES  32U
#define RW_SAVE_MAX_SRC_BYTES  262144U
#define RW_SAVE_MAX_SRC_TOTAL  (2U << 20)

typedef struct {
   VgHashNode node;
   UInt       off;
} StrHashNode;

typedef struct {
   HChar*       buf;
   UInt         used;
   UInt         cap;
   VgHashTable* ht;
} RwStrTab;

static UWord rw_str_hash ( const HChar* s )
{
   UWord h = 1469598103934665603ULL;
   while (*s) {
      h ^= (UChar)*s++;
      h *= 1099511628211ULL;
   }
   return h;
}

static void rw_strtab_init ( RwStrTab* st )
{
   st->cap  = 8192;
   st->buf  = VG_(malloc)("rw.strtab", st->cap);
   st->buf[0] = '\0';
   st->used = 1;
   st->ht   = VG_(HT_construct)("rw.strtab_ht");
}

static void rw_strtab_free ( RwStrTab* st )
{
   if (st->ht) {
      VG_(HT_destruct)(st->ht, VG_(free));
      st->ht = NULL;
   }
   if (st->buf) { VG_(free)(st->buf); st->buf = NULL; }
}

static UInt rw_strtab_add ( RwStrTab* st, const HChar* s )
{
   UWord h;
   StrHashNode* hn;
   SizeT len;
   UInt off;
   if (!s || !s[0]) return 0;
   h = rw_str_hash(s);
   hn = VG_(HT_lookup)(st->ht, h);
   if (hn && VG_(strcmp)(st->buf + hn->off, s) == 0)
      return hn->off;
   len = VG_(strlen)(s) + 1;
   while ((SizeT)st->used + len > (SizeT)st->cap) {
      st->cap *= 2;
      st->buf = VG_(realloc)("rw.strtab", st->buf, st->cap);
   }
   off = st->used;
   VG_(memcpy)(st->buf + off, s, len);
   st->used += (UInt)len;
   if (!hn) {
      hn = VG_(malloc)("rw.strnode", sizeof(StrHashNode));
      hn->node.key = h;
      hn->off      = off;
      VG_(HT_add_node)(st->ht, hn);
   }
   return off;
}

typedef struct {
   VgHashNode node; /* key = ip */
} AddrSetNode;

static Bool rw_addrset_add ( VgHashTable* ht, Addr a, UInt* count, UInt limit )
{
   if (!a) return True;
   if (VG_(HT_lookup)(ht, (UWord)a)) return True;
   if (*count >= limit) return False;
   {
      AddrSetNode* n = VG_(malloc)("rw.aset", sizeof(AddrSetNode));
      n->node.key = (UWord)a;
      VG_(HT_add_node)(ht, n);
      (*count)++;
   }
   return True;
}

static void rw_save_add_range ( VgHashTable* mem_set, UInt* n_mems,
                                Addr a, SizeT sz )
{
   SizeT off;
   UInt max_c = RW_SAVE_MAX_MEM_CHUNKS;
   if (!a || sz == 0) return;
   if (sz > 4096) {
      sz = 4096;
      rw_save_range_clamped = True;
   }
   for (off = 0; off < sz; off += RW_MEM_CHUNK_SZ) {
      if (!rw_addrset_add(mem_set, (a + off) & (Addr)RW_MEM_CHUNK_MASK,
                          n_mems, max_c))
         rw_save_mem_capped = True;
   }
   if (!rw_addrset_add(mem_set, (a + sz - 1) & (Addr)RW_MEM_CHUNK_MASK,
                       n_mems, max_c))
      rw_save_mem_capped = True;
}

static void rw_save_chase_ptrs ( VgHashTable* mem_set, UInt* n_mems,
                                 Addr a, SizeT sz, UInt tidx,
                                 UInt depth, UInt* budget )
{
   const DiTypeDesc* td;
   if (!a || depth > 3 || *budget == 0) return;
   (*budget)--;
   rw_save_add_range(mem_set, n_mems, a, sz ? sz : 64);
   td = rw_get_type(tidx);
   if (!td) return;
   if (td->kind == DI_TY_PTR) {
      ULong pv = 0;
      SizeT psz = (td->sz == 4 || td->sz == 8) ? td->sz : 8;
      if (read_mem_val(a, psz, &pv) && pv >= 0x1000UL
          && VG_(zos_readable)((Addr)pv, 1)) {
         SizeT esz = rw_type_sz(td->elem_type);
         rw_save_chase_ptrs(mem_set, n_mems, (Addr)pv, esz ? esz : 128,
                            td->elem_type, depth + 1, budget);
      }
   } else if (td->kind == DI_TY_STRUCT) {
      UInt k, lim = td->n_fields < 24 ? td->n_fields : 24;
      for (k = 0; k < lim && *budget > 0; k++) {
         const DiFieldDesc* fd = &rw_fields[td->first_field + k];
         const DiTypeDesc* ft = rw_get_type(fd->type_idx);
         if (ft && (ft->kind == DI_TY_PTR || ft->kind == DI_TY_STRUCT))
            rw_save_chase_ptrs(mem_set, n_mems, a + fd->offset, ft->sz,
                               fd->type_idx, depth + 1, budget);
      }
   }
}

static void rw_sort_syms ( RwFileSym* a, UInt n )
{
   UInt gap, i, j;
   for (gap = n / 2; gap > 0; gap /= 2) {
      for (i = gap; i < n; i++) {
         RwFileSym tmp = a[i];
         for (j = i; j >= gap && a[j - gap].ip > tmp.ip; j -= gap)
            a[j] = a[j - gap];
         a[j] = tmp;
      }
   }
}

static void rw_sort_mem ( RwFileMemChunk* a, UInt n )
{
   UInt gap, i, j;
   for (gap = n / 2; gap > 0; gap /= 2) {
      for (i = gap; i < n; i++) {
         RwFileMemChunk tmp = a[i];
         for (j = i; j >= gap && a[j - gap].base_addr > tmp.base_addr; j -= gap)
            a[j] = a[j - gap];
         a[j] = tmp;
      }
   }
}

static Bool rw_write_all ( Int fd, const void* buf, SizeT len )
{
   const UChar* p = (const UChar*)buf;
   while (len > 0) {
      Int chunk = (len > 1048576) ? 1048576 : (Int)len;
      Int w = VG_(write)(fd, p, chunk);
      if (w <= 0) return False;
      p   += (SizeT)w;
      len -= (SizeT)w;
   }
   return True;
}

typedef struct {
   Int    fd;
   Bool   compress;
   UChar* inbuf;
   UChar* outbuf;
   UInt*  ht;
   UInt   in_used;
   ULong  written_bytes;
} RwZWriter;

static Bool rw_zw_flush ( RwZWriter* zw )
{
   UInt olen, clen;
   UChar bh[8];
   if (!zw->compress || zw->in_used == 0) return True;
   olen = zw->in_used;
   clen = rw_lz_compress_block(zw->inbuf, olen, zw->outbuf, olen, zw->ht);
   if (clen == 0 || clen >= olen) clen = olen;
   bh[0] = (UChar)((olen >> 24) & 0xFFU);
   bh[1] = (UChar)((olen >> 16) & 0xFFU);
   bh[2] = (UChar)((olen >>  8) & 0xFFU);
   bh[3] = (UChar)( olen        & 0xFFU);
   bh[4] = (UChar)((clen >> 24) & 0xFFU);
   bh[5] = (UChar)((clen >> 16) & 0xFFU);
   bh[6] = (UChar)((clen >>  8) & 0xFFU);
   bh[7] = (UChar)( clen        & 0xFFU);
   if (!rw_write_all(zw->fd, bh, 8)) return False;
   if (!rw_write_all(zw->fd, (clen == olen) ? zw->inbuf : zw->outbuf, clen))
      return False;
   zw->written_bytes += 8ULL + (ULong)clen;
   zw->in_used = 0;
   return True;
}

static Bool rw_zw_write ( RwZWriter* zw, const void* data, SizeT len )
{
   const UChar* p = (const UChar*)data;
   if (!len) return True;
   if (!zw->compress) {
      if (!rw_write_all(zw->fd, p, len)) return False;
      zw->written_bytes += (ULong)len;
      return True;
   }
   while (len > 0) {
      SizeT space = (SizeT)(RW_LZ_BLOCK_SZ - zw->in_used);
      SizeT take  = (len < space) ? len : space;
      VG_(memcpy)(zw->inbuf + zw->in_used, p, take);
      zw->in_used += (UInt)take;
      p   += take;
      len -= take;
      if (zw->in_used == RW_LZ_BLOCK_SZ) {
         if (!rw_zw_flush(zw)) return False;
      }
   }
   return True;
}

typedef struct {
   UInt   path_str;
   UInt   len;
   HChar* data;
} SrcBlob;

static void rw_save_trace ( const HChar* path )
{
   ULong saved_mem_seq = mem_store_seq;
   DiEpoch ep = VG_(current_DiEpoch)();
   RwStrTab st;
   VgHashTable* ip_set;
   VgHashTable* mem_set;
   VgHashTable* sp_set;
   UInt n_ips = 0, n_mems = 0, n_sps = 0;
   ULong lo_e, n_e, lo_s, n_s, spilled_s, total_s, lo_r, n_r, lo_h, n_h, lo_y, n_y, i;
   RwFileSym*      syms    = NULL;
   RwFileVar*      fvars   = NULL;
   RwFileType*     ftypes  = NULL;
   RwFileField*    ffields = NULL;
   UInt            n_fvars = 0, n_ftypes = 0, n_ffields = 0;
   RwFileExec*     fexec   = NULL;
   RwFileStore*    fstore  = NULL;
   RwFileReg*      freg    = NULL;
   RwFileHeap*     fheap   = NULL;
   RwFileSys*      fsys    = NULL;
   RwFileMemChunk* fmem    = NULL;
   SrcBlob         sblobs[RW_SAVE_MAX_SRC_FILES];
   UInt            n_src = 0, total_src_bytes = 0;
   RwFileHeader    hdr;
   HChar           cmdbuf[512];
   SysRes          sr;
   Int             fd;
   Bool            ok = True;

   if (!path || !path[0]) {
      VG_(umsg)("save: missing output file path.\n");
      return;
   }

   rw_save_mem_capped    = False;
   rw_save_range_clamped = False;
   rw_save_src_truncated = False;

   /* Sync live memory to final state so memory snapshots match g_store_seq */
   rw_sync_memory_to(g_store_seq);

   rw_strtab_init(&st);
   ip_set  = VG_(HT_construct)("rw.save_ips");
   mem_set = VG_(HT_construct)("rw.save_mem");
   sp_set  = VG_(HT_construct)("rw.save_sps");
   VG_(memset)(sblobs, 0, sizeof(sblobs));

   lo_e = (g_exec_seq > exec_cap) ? (g_exec_seq - exec_cap) : 0;
   n_e  = g_exec_seq - lo_e;
   spilled_s = (spill_fd >= 0 && spill_count > 0 && spill_count <= g_store_seq) ? spill_count : 0;
   if (spilled_s > 0) {
      lo_s = spilled_s;
      n_s  = g_store_seq - lo_s;
      if (n_s > store_cap) { lo_s = g_store_seq - store_cap; n_s = store_cap; }
      total_s = spilled_s + n_s;
   } else {
      lo_s = (g_store_seq > store_cap) ? (g_store_seq - store_cap) : 0;
      n_s  = g_store_seq - lo_s;
      total_s = n_s;
   }
   lo_r = (g_reg_seq > reg_cap) ? (g_reg_seq - reg_cap) : 0;
   n_r  = g_reg_seq - lo_r;
   lo_h = (g_heap_seq > heap_cap) ? (g_heap_seq - heap_cap) : 0;
   n_h  = g_heap_seq - lo_h;
   lo_y = (g_sys_seq > sys_cap) ? (g_sys_seq - sys_cap) : 0;
   n_y  = g_sys_seq - lo_y;

   /* Pass 1 (high priority): capture faulting instruction, S0C7 operands,
      active stop DSA stack frame, CAA, and DWARF globals/locals/pointers BEFORE
      store-touched cachelines so store-heavy traces never starve crash context. */
   if (has_stop_regs) {
      rw_addrset_add(ip_set, (Addr)stop_regs.guest_IA, &n_ips, 65536);
      rw_addrset_add(sp_set, (Addr)stop_regs.guest_r4, &n_sps, 512);
      if (stop_regs.guest_r4 >= 0x1000ULL)
         rw_save_add_range(mem_set, &n_mems, (Addr)stop_regs.guest_r4 + 2048 - 512, 4096);
      if (stop_regs.guest_r12 >= 0x1000ULL)
         rw_save_add_range(mem_set, &n_mems, (Addr)stop_regs.guest_r12, 256);
      if (stop_regs.guest_IA >= 0x1000UL) {
         rw_save_add_range(mem_set, &n_mems, stop_regs.guest_IA - 8, 24);
         if (rw_last_fatalsig == 8) {
            Addr cands[3] = { stop_regs.guest_IA, stop_regs.guest_IA - 6, stop_regs.guest_IA - 4 };
            UInt ci, rr;
            Int  a31 = VG_(zos_in_amode31)(stop_regs_tid) ? 1 : 0;
            unsigned long long gprs[16];
            for (rr = 0; rr < 16; rr++) gprs[rr] = (unsigned long long)get_stop_gpr(rr);
            for (ci = 0; ci < 3; ci++) {
               UChar insn[6];
               UInt  ilen = 0;
               RwZosDecInsn di;
               if (VG_(zos_readable)(cands[ci], 6))      ilen = 6;
               else if (VG_(zos_readable)(cands[ci], 4)) ilen = 4;
               else continue;
               VG_(memcpy)(insn, (const void*)cands[ci], ilen);
               if (rw_zos_decode_ss_decimal(insn, ilen, gprs, a31, &di)) {
                  if (di.op1_addr && di.op1_len)
                     rw_save_add_range(mem_set, &n_mems, (Addr)di.op1_addr, di.op1_len);
                  if (di.op2_addr && di.op2_len)
                     rw_save_add_range(mem_set, &n_mems, (Addr)di.op2_addr, di.op2_len);
                  break;
               }
            }
         }
      }
   }
   if (rw_n_vars > 0 && rw_vars) {
      UInt ptr_budget = 256;
      const ExecRec* er = get_exec(g_exec_seq);
      Addr stop_ip = has_stop_regs ? (Addr)stop_regs.guest_IA : (er ? er->ip : 0);
      Addr stop_sp = has_stop_regs ? (Addr)stop_regs.guest_r4 : (er ? er->sp : 0);
      for (i = 0; i < rw_n_vars; i++) {
         const DiVarDesc* v = &rw_vars[i];
         if (!v->is_local && v->addr) {
            rw_save_chase_ptrs(mem_set, &n_mems, v->addr, v->sz,
                               v->type_idx, 0, &ptr_budget);
         } else if (v->is_local && stop_ip && stop_ip >= v->ip_lo && stop_ip <= v->ip_hi) {
            Addr la = (Addr)((Long)stop_sp + v->sp_off);
            rw_save_chase_ptrs(mem_set, &n_mems, la, v->sz,
                               v->type_idx, 0, &ptr_budget);
         }
      }
   }

   if (n_e > 0) {
      fexec = VG_(malloc)("rw.fexec", (SizeT)n_e * sizeof(RwFileExec));
      for (i = 0; i < n_e; i++) {
         const ExecRec* er = &exec_ring[(lo_e + i) % exec_cap];
         fexec[i].seq       = er->seq;
         fexec[i].store_seq = er->store_seq;
         fexec[i].ip        = er->ip;
         fexec[i].sp        = er->sp;
         fexec[i].lr        = er->lr;
         fexec[i].tid       = er->tid;
         fexec[i]._pad      = 0;
         rw_addrset_add(ip_set, er->ip, &n_ips, 65536);
         rw_addrset_add(sp_set, er->sp, &n_sps, 512);
      }
   }

   if (spilled_s > 0) {
      RwFileStore sbuf[256];
      ULong rem = spilled_s;
      VG_(lseek)(spill_fd, 0, 0/*SEEK_SET*/);
      while (rem > 0) {
         UInt take = (rem > 256) ? 256 : (UInt)rem;
         Int want = (Int)(take * sizeof(RwFileStore));
         Int got  = VG_(read)(spill_fd, sbuf, want);
         UInt k, ngot;
         if (got <= 0) { spilled_s = 0; total_s = n_s; break; }
         ngot = (UInt)got / (UInt)sizeof(RwFileStore);
         for (k = 0; k < ngot; k++) {
            rw_addrset_add(ip_set, (Addr)sbuf[k].ip, &n_ips, 65536);
            rw_save_add_range(mem_set, &n_mems, (Addr)sbuf[k].addr, (SizeT)sbuf[k].sz);
         }
         rem -= ngot;
         if (ngot < take) break;
      }
      VG_(lseek)(spill_fd, 0, 2/*SEEK_END*/);
   }

   if (n_s > 0) {
      fstore = VG_(malloc)("rw.fstore", (SizeT)n_s * sizeof(RwFileStore));
      for (i = 0; i < n_s; i++) {
         const StoreRec* sr_rec = &store_ring[(lo_s + i) % store_cap];
         fstore[i].store_seq    = sr_rec->store_seq;
         fstore[i].exec_seq     = sr_rec->exec_seq;
         fstore[i].addr         = sr_rec->addr;
         fstore[i].old_val      = sr_rec->old_val;
         fstore[i].new_val      = sr_rec->new_val;
         fstore[i].ip           = sr_rec->ip;
         fstore[i].sp           = sr_rec->sp;
         fstore[i].lr           = sr_rec->lr;
         fstore[i].sys_name_str = rw_strtab_add(&st, sr_rec->sys_name);
         fstore[i].sz           = sr_rec->sz;
         fstore[i].flags        = sr_rec->flags;
         fstore[i]._pad         = 0;
         fstore[i].tid          = sr_rec->tid;
         fstore[i]._pad2        = 0;
         rw_addrset_add(ip_set, sr_rec->ip, &n_ips, 65536);
         if (!rw_addrset_add(mem_set, sr_rec->addr & (Addr)RW_MEM_CHUNK_MASK,
                             &n_mems, RW_SAVE_MAX_MEM_CHUNKS))
            rw_save_mem_capped = True;
         if (sr_rec->sz > 1 &&
             !rw_addrset_add(mem_set, (sr_rec->addr + sr_rec->sz - 1) & (Addr)RW_MEM_CHUNK_MASK,
                             &n_mems, RW_SAVE_MAX_MEM_CHUNKS))
            rw_save_mem_capped = True;
      }
   }

   if (n_r > 0) {
      freg = VG_(malloc)("rw.freg", (SizeT)n_r * sizeof(RwFileReg));
      for (i = 0; i < n_r; i++) {
         const RegSnap* rs = &reg_ring[(lo_r + i) % reg_cap];
         freg[i].exec_seq = rs->exec_seq;
         freg[i].ip       = rs->ip;
         freg[i].tid      = rs->tid;
         freg[i]._pad     = 0;
         VG_(memcpy)(freg[i].gpr, rs->gpr, 16 * sizeof(rw_u64));
         rw_addrset_add(ip_set, rs->ip, &n_ips, 65536);
      }
   }

   if (n_h > 0) {
      fheap = VG_(malloc)("rw.fheap", (SizeT)n_h * sizeof(RwFileHeap));
      for (i = 0; i < n_h; i++) {
         const HeapRec* hr = &heap_ring[(lo_h + i) % heap_cap];
         SizeT span = hr->sz > 512 ? 512 : hr->sz;
         fheap[i].ptr       = hr->ptr;
         fheap[i].sz        = hr->sz;
         fheap[i].seq       = hr->seq;
         fheap[i].alloc_seq = hr->alloc_seq;
         fheap[i].free_seq  = hr->free_seq;
         fheap[i].alloc_ip  = hr->alloc_ip;
         fheap[i].free_ip   = hr->free_ip;
         fheap[i].alloc_tid = hr->alloc_tid;
         fheap[i].free_tid  = hr->free_tid;
         fheap[i].freed     = hr->freed ? 1U : 0U;
         fheap[i]._pad      = 0;
         rw_addrset_add(ip_set, hr->alloc_ip, &n_ips, 65536);
         rw_addrset_add(ip_set, hr->free_ip,  &n_ips, 65536);
         rw_save_add_range(mem_set, &n_mems, hr->ptr, span);
      }
   }

   if (n_y > 0) {
      fsys = VG_(malloc)("rw.fsys", (SizeT)n_y * sizeof(RwFileSys));
      for (i = 0; i < n_y; i++) {
         const SysRec* sy = &sys_ring[(lo_y + i) % sys_cap];
         fsys[i].sys_seq    = sy->sys_seq;
         fsys[i].exec_seq   = sy->exec_seq;
         fsys[i].store_seq  = sy->store_seq;
         fsys[i].arg0       = sy->arg0;
         fsys[i].arg1       = sy->arg1;
         fsys[i].ret_val    = sy->ret_val;
         fsys[i].first8     = sy->first8;
         fsys[i].name_str   = rw_strtab_add(&st, sy->name);
         fsys[i].detail_str = rw_strtab_add(&st, sy->detail);
         fsys[i].tid        = sy->tid;
         fsys[i].kind       = sy->kind;
         fsys[i].err_no     = sy->err_no;
         fsys[i].err_rsn    = sy->err_rsn;
      }
   }

   /* Snapshot XPLINK stack frame bytes around each distinct recorded SP so
      offline per-frame locals work even if initialized before recording. */
   if (n_sps > 0) {
      AddrSetNode* sn;
      VG_(HT_ResetIter)(sp_set);
      while ((sn = VG_(HT_Next)(sp_set)) != NULL) {
         Addr sp = (Addr)sn->node.key;
         if (sp > 0x1000UL)
            rw_save_add_range(mem_set, &n_mems, sp + 2048, 512);
      }
   }

   /* Resolve all unique IPs into sorted RwFileSym array + collect source files */
   if (n_ips > 0) {
      AddrSetNode* an;
      UInt si = 0;
      syms = VG_(malloc)("rw.fsyms", (SizeT)n_ips * sizeof(RwFileSym));
      VG_(HT_ResetIter)(ip_set);
      while ((an = VG_(HT_Next)(ip_set)) != NULL && si < n_ips) {
         Addr ip = (Addr)an->node.key;
         const HChar *fn = NULL, *sfn = NULL, *sdir = NULL, *obj = NULL;
         UInt ln = 0;
         HChar fpath[512];
         fpath[0] = '\0';
         (void)VG_(get_fnname)(ep, ip, &fn);
         if (VG_(get_filename_linenum)(ep, ip, &sfn, &sdir, &ln) && sfn && sfn[0]) {
            if (sfn[0] == '/' || !sdir || !sdir[0])
               VG_(snprintf)(fpath, sizeof(fpath), "%s", sfn);
            else
               VG_(snprintf)(fpath, sizeof(fpath), "%s/%s", sdir, sfn);
         }
         (void)VG_(get_objname)(ep, ip, &obj);
         syms[si].ip       = (rw_u64)ip;
         syms[si].fn_str   = rw_strtab_add(&st, fn);
         syms[si].file_str = rw_strtab_add(&st, fpath);
         syms[si].obj_str  = rw_strtab_add(&st, obj);
         syms[si].line     = ln;
         /* Cache source file text once per unique file path */
         if (syms[si].file_str) {
            UInt k;
            Bool seen = False;
            for (k = 0; k < n_src; k++)
               if (sblobs[k].path_str == syms[si].file_str) { seen = True; break; }
            if (!seen) {
               if (n_src >= RW_SAVE_MAX_SRC_FILES || total_src_bytes >= RW_SAVE_MAX_SRC_TOTAL) {
                  rw_save_src_truncated = True;
               } else {
                  SysRes fsr = VG_(open)(fpath, VKI_O_RDONLY, 0);
                  if (sr_isError(fsr) && sfn && sfn[0] != '/')
                     fsr = VG_(open)(sfn, VKI_O_RDONLY, 0);
                  if (!sr_isError(fsr)) {
                     Int sfd = (Int)sr_Res(fsr);
                     UChar* sb = VG_(malloc)("rw.srcblob", RW_SAVE_MAX_SRC_BYTES);
                     SizeT got = 0;
                     while (got < RW_SAVE_MAX_SRC_BYTES) {
                        Int rr = VG_(read)(sfd, sb + got, (Int)(RW_SAVE_MAX_SRC_BYTES - got));
                        if (rr <= 0) break;
                        got += (SizeT)rr;
                     }
                     if (got == RW_SAVE_MAX_SRC_BYTES) {
                        UChar extra;
                        if (VG_(read)(sfd, &extra, 1) > 0)
                           rw_save_src_truncated = True;
                     }
                     VG_(close)(sfd);
                     if (got > 0 && total_src_bytes + (UInt)got <= RW_SAVE_MAX_SRC_TOTAL) {
                        /* Convert EBCDIC source files to ASCII for portable offline viewing */
                        SizeT scan = got < 256 ? got : 256, j;
                        Bool has_lf = False, has_nl = False;
                        for (j = 0; j < scan; j++) {
                           if (sb[j] == 0x0A) has_lf = True;
                           if (sb[j] == 0x15) has_nl = True;
                        }
                        if (!has_lf && has_nl) {
                           for (j = 0; j < got; j++) {
                              if (sb[j] == 0x15) sb[j] = '\n';
                              else sb[j] = (UChar)rw_cp1047_to_ascii(sb[j]);
                           }
                        }
                        sblobs[n_src].path_str = syms[si].file_str;
                        sblobs[n_src].len      = (UInt)got;
                        sblobs[n_src].data     = (HChar*)sb;
                        n_src++;
                        total_src_bytes += (UInt)got;
                     } else {
                        if (got > 0) rw_save_src_truncated = True;
                        VG_(free)(sb);
                     }
                  }
               }
            }
         }
         si++;
      }
      n_ips = si;
      rw_sort_syms(syms, n_ips);
   }

   /* Now that resolving all trace IPs has triggered lazy z/OS DWARF loading for
      every executed module (including pre-exec/fork children), refresh & export
      DWARF variables and types, chasing their pointers into mem_set. */
   rw_refresh_dwarf_cache();
   if (rw_n_types > 0 && rw_types) {
      n_ftypes = rw_n_types;
      ftypes = VG_(malloc)("rw.ftypes", (SizeT)n_ftypes * sizeof(RwFileType));
      for (i = 0; i < n_ftypes; i++) {
         ftypes[i].kind        = rw_types[i].kind;
         ftypes[i].sz          = rw_types[i].sz;
         ftypes[i].enc         = rw_types[i].enc;
         ftypes[i].elem_type   = rw_types[i].elem_type;
         ftypes[i].first_field = rw_types[i].first_field;
         ftypes[i].n_fields    = rw_types[i].n_fields;
         ftypes[i].name_str    = rw_strtab_add(&st, rw_types[i].name);
         ftypes[i]._pad        = 0;
      }
   }
   if (rw_n_fields > 0 && rw_fields) {
      n_ffields = rw_n_fields;
      ffields = VG_(malloc)("rw.ffields", (SizeT)n_ffields * sizeof(RwFileField));
      for (i = 0; i < n_ffields; i++) {
         ffields[i].name_str = rw_strtab_add(&st, rw_fields[i].name);
         ffields[i].offset   = rw_fields[i].offset;
         ffields[i].type_idx = rw_fields[i].type_idx;
         ffields[i]._pad     = 0;
      }
   }
   if (rw_n_vars > 0 && rw_vars) {
      UInt ptr_budget = 256;
      const ExecRec* er = get_exec(g_exec_seq);
      Addr stop_ip = has_stop_regs ? (Addr)stop_regs.guest_IA : (er ? er->ip : 0);
      Addr stop_sp = has_stop_regs ? (Addr)stop_regs.guest_r4 : (er ? er->sp : 0);
      n_fvars = rw_n_vars;
      fvars = VG_(malloc)("rw.fvars", (SizeT)n_fvars * sizeof(RwFileVar));
      for (i = 0; i < n_fvars; i++) {
         const DiVarDesc* v = &rw_vars[i];
         fvars[i].addr     = (rw_u64)v->addr;
         fvars[i].ip_lo    = (rw_u64)v->ip_lo;
         fvars[i].ip_hi    = (rw_u64)v->ip_hi;
         fvars[i].sp_off   = (rw_i64)v->sp_off;
         fvars[i].sz       = (rw_u64)v->sz;
         fvars[i].name_str = rw_strtab_add(&st, v->name);
         fvars[i].type_idx = v->type_idx;
         fvars[i].flags    = v->is_local ? 1U : 0U;
         fvars[i]._pad     = 0;
         if (!v->is_local && v->addr) {
            rw_save_chase_ptrs(mem_set, &n_mems, v->addr, v->sz,
                               v->type_idx, 0, &ptr_budget);
         } else if (v->is_local && stop_ip && stop_ip >= v->ip_lo && stop_ip <= v->ip_hi) {
            Addr la = (Addr)((Long)stop_sp + v->sp_off);
            rw_save_chase_ptrs(mem_set, &n_mems, la, v->sz,
                               v->type_idx, 0, &ptr_budget);
         }
      }
   }

   /* Snapshot faulting instruction bytes (e.g. S0C7 decimal insn & operands) */
   if (has_stop_regs && stop_regs.guest_IA >= 0x1000UL) {
      rw_save_add_range(mem_set, &n_mems, stop_regs.guest_IA - 8, 24);
      if (rw_last_fatalsig == 8) {
         Addr cands[3] = { stop_regs.guest_IA, stop_regs.guest_IA - 6, stop_regs.guest_IA - 4 };
         UInt ci, rr;
         Int  a31 = VG_(zos_in_amode31)(stop_regs_tid) ? 1 : 0;
         unsigned long long gprs[16];
         for (rr = 0; rr < 16; rr++) gprs[rr] = (unsigned long long)get_stop_gpr(rr);
         for (ci = 0; ci < 3; ci++) {
            UChar insn[6];
            UInt  ilen = 0;
            RwZosDecInsn di;
            if (VG_(zos_readable)(cands[ci], 6))      ilen = 6;
            else if (VG_(zos_readable)(cands[ci], 4)) ilen = 4;
            else continue;
            VG_(memcpy)(insn, (const void*)cands[ci], ilen);
            if (rw_zos_decode_ss_decimal(insn, ilen, gprs, a31, &di)) {
               if (di.op1_addr && di.op1_len)
                  rw_save_add_range(mem_set, &n_mems, (Addr)di.op1_addr, di.op1_len);
               if (di.op2_addr && di.op2_len)
                  rw_save_add_range(mem_set, &n_mems, (Addr)di.op2_addr, di.op2_len);
               break;
            }
         }
      }
   }

   /* Snapshot final 64B memory chunks for all readable touched cachelines */
   if (n_mems >= RW_SAVE_MAX_MEM_CHUNKS)
      VG_(umsg)("Rewind save: memory snapshot reached --max-mem-mb=%u MiB cap (%u chunks); "
                "raise --max-mem-mb= to capture more memory.\n",
                clo_max_mem_mb, n_mems);
   if (n_mems > 0) {
      AddrSetNode* mn;
      UInt mi = 0;
      fmem = VG_(malloc)("rw.fmem", (SizeT)n_mems * sizeof(RwFileMemChunk));
      VG_(HT_ResetIter)(mem_set);
      while ((mn = VG_(HT_Next)(mem_set)) != NULL && mi < n_mems) {
         Addr ba = (Addr)mn->node.key;
         if (VG_(zos_readable)(ba, RW_MEM_CHUNK_SZ)) {
            fmem[mi].base_addr = (rw_u64)ba;
            VG_(memcpy)(fmem[mi].data, (const void*)ba, RW_MEM_CHUNK_SZ);
            mi++;
         }
      }
      n_mems = mi;
      rw_sort_mem(fmem, n_mems);
   }

   /* Build command line string */
   cmdbuf[0] = '\0';
   if (VG_(args_the_exename)) {
      UInt pos = (UInt)VG_(snprintf)(cmdbuf, sizeof(cmdbuf), "%s", VG_(args_the_exename));
      if (VG_(args_for_client)) {
         Word ac = VG_(sizeXA)(VG_(args_for_client)), k;
         for (k = 0; k < ac && pos + 2 < sizeof(cmdbuf); k++) {
            const HChar* a = *(const HChar**)VG_(indexXA)(VG_(args_for_client), k);
            if (a) pos += (UInt)VG_(snprintf)(cmdbuf + pos, sizeof(cmdbuf) - pos, " %s", a);
         }
      }
   }

   VG_(memset)(&hdr, 0, sizeof(hdr));
   hdr.magic        = RW_FILE_MAGIC_0;
   hdr.version      = RW_FILE_VERSION;
   hdr.endian_magic = RW_ENDIAN_MAGIC;
   hdr.flags        = RW_HDR_FLAG_GUEST_BE;
   if (lo_e > 0)                 hdr.flags |= RW_HDR_FLAG_EXEC_WRAPPED;
   if (total_s < g_store_seq)    hdr.flags |= RW_HDR_FLAG_STORE_WRAPPED;
   if (lo_r > 0)                 hdr.flags |= RW_HDR_FLAG_REG_WRAPPED;
   if (lo_h > 0)                 hdr.flags |= RW_HDR_FLAG_HEAP_WRAPPED;
   if (lo_y > 0)                 hdr.flags |= RW_HDR_FLAG_SYS_WRAPPED;
   if (rw_save_mem_capped || n_mems >= RW_SAVE_MAX_MEM_CHUNKS)
                                 hdr.flags |= RW_HDR_FLAG_MEM_CAPPED;
   if (rw_save_range_clamped)    hdr.flags |= RW_HDR_FLAG_RANGE_CLAMPED;
   if (rw_save_src_truncated)    hdr.flags |= RW_HDR_FLAG_SRC_TRUNCATED;
   if (rw_spill_capped)          hdr.flags |= RW_HDR_FLAG_SPILL_CAPPED;
   if (rw_spill_failed)          hdr.flags |= RW_HDR_FLAG_SPILL_FAILED;
   if (rw_sys_staged_trunc)      hdr.flags |= RW_HDR_FLAG_SYS_STAGED_TRUNC;
   hdr.fatalsig     = (rw_u32)rw_last_fatalsig;
   hdr.stop_tid     = (rw_u32)stop_regs_tid;
   hdr.exit_rc      = (rw_i64)rw_last_exit_rc;
   hdr.cmd_str      = rw_strtab_add(&st, cmdbuf);
   hdr.reason_str   = rw_strtab_add(&st, rw_last_reason);
   hdr.g_exec_seq   = g_exec_seq;
   hdr.g_store_seq  = g_store_seq;
   hdr.g_noop_elided = g_noop_elided;
   hdr.g_reg_seq    = g_reg_seq;
   hdr.g_heap_seq   = g_heap_seq;
   hdr.g_sys_seq    = g_sys_seq;
   if (has_stop_regs) {
      hdr.stop_ia = stop_regs.guest_IA;
      VG_(memcpy)(hdr.stop_gpr, &stop_regs.guest_r0, 16 * sizeof(rw_u64));
   }
   hdr.strtab_bytes = st.used;
   hdr.n_syms       = n_ips;
   hdr.n_vars       = n_fvars;
   hdr.n_types      = n_ftypes;
   hdr.n_fields     = n_ffields;
   hdr.n_exec       = (rw_u32)n_e;
   hdr.n_store      = (rw_u32)total_s;
   hdr.n_reg        = (rw_u32)n_r;
   hdr.n_heap       = (rw_u32)n_h;
   hdr.n_sys        = (rw_u32)n_y;
   hdr.n_mem        = n_mems;
   hdr.n_src        = n_src;

   {
      HChar xpath[512];
      ULong total_raw = (ULong)sizeof(hdr) + (ULong)st.used
                      + (ULong)n_ips * sizeof(RwFileSym)
                      + (ULong)n_fvars * sizeof(RwFileVar)
                      + (ULong)n_ftypes * sizeof(RwFileType)
                      + (ULong)n_ffields * sizeof(RwFileField)
                      + (ULong)n_e * sizeof(RwFileExec)
                      + (ULong)total_s * sizeof(RwFileStore)
                      + (ULong)n_r * sizeof(RwFileReg)
                      + (ULong)n_h * sizeof(RwFileHeap)
                      + (ULong)n_y * sizeof(RwFileSys)
                      + (ULong)n_mems * sizeof(RwFileMemChunk);
      Bool want_comp;
      for (i = 0; i < n_src; i++)
         total_raw += (ULong)sizeof(RwFileSrc) + (ULong)sblobs[i].len;
      want_comp = (clo_compress == 1) || (clo_compress == 2 && total_raw >= 262144ULL);

      rw_expand_path(path, xpath, sizeof(xpath));
      sr = VG_(open)(xpath, VKI_O_WRONLY | VKI_O_CREAT | VKI_O_TRUNC, 0600);
      if (sr_isError(sr)) {
         VG_(umsg)("Rewind: failed to open '%s' for writing.\n", xpath);
         ok = False;
      } else {
         RwZWriter zw;
         VG_(memset)(&zw, 0, sizeof(zw));
         fd = (Int)sr_Res(sr);
         zw.fd = fd;
         zw.compress = want_comp;
         ok = True;
         if (want_comp) {
            UChar zhdr[12];
            zw.inbuf  = VG_(malloc)("rw.lzin",  RW_LZ_BLOCK_SZ);
            zw.outbuf = VG_(malloc)("rw.lzout", RW_LZ_BLOCK_SZ);
            zw.ht     = VG_(malloc)("rw.lzht",  RW_LZ_HT_SIZE * sizeof(UInt));
            zhdr[0] = RW_LZ_MAGIC_0; zhdr[1] = RW_LZ_MAGIC_1;
            zhdr[2] = RW_LZ_MAGIC_2; zhdr[3] = RW_LZ_MAGIC_3;
            zhdr[4]  = (UChar)((total_raw >> 56) & 0xFFU);
            zhdr[5]  = (UChar)((total_raw >> 48) & 0xFFU);
            zhdr[6]  = (UChar)((total_raw >> 40) & 0xFFU);
            zhdr[7]  = (UChar)((total_raw >> 32) & 0xFFU);
            zhdr[8]  = (UChar)((total_raw >> 24) & 0xFFU);
            zhdr[9]  = (UChar)((total_raw >> 16) & 0xFFU);
            zhdr[10] = (UChar)((total_raw >>  8) & 0xFFU);
            zhdr[11] = (UChar)( total_raw        & 0xFFU);
            ok = rw_write_all(fd, zhdr, 12);
            zw.written_bytes = 12;
         }
         if (ok)              ok = rw_zw_write(&zw, &hdr, sizeof(hdr));
         if (ok && st.used)   ok = rw_zw_write(&zw, st.buf,   st.used);
         if (ok && n_ips)     ok = rw_zw_write(&zw, syms,     (SizeT)n_ips * sizeof(RwFileSym));
         if (ok && n_fvars)   ok = rw_zw_write(&zw, fvars,    (SizeT)n_fvars * sizeof(RwFileVar));
         if (ok && n_ftypes)  ok = rw_zw_write(&zw, ftypes,   (SizeT)n_ftypes * sizeof(RwFileType));
         if (ok && n_ffields) ok = rw_zw_write(&zw, ffields,  (SizeT)n_ffields * sizeof(RwFileField));
         if (ok && n_e)       ok = rw_zw_write(&zw, fexec,    (SizeT)n_e * sizeof(RwFileExec));
         if (ok && spilled_s) {
            RwFileStore sbuf[256];
            ULong rem = spilled_s;
            VG_(lseek)(spill_fd, 0, 0/*SEEK_SET*/);
            while (ok && rem > 0) {
               UInt take = (rem > 256) ? 256 : (UInt)rem;
               Int want = (Int)(take * sizeof(RwFileStore));
               Int got  = VG_(read)(spill_fd, sbuf, want);
               if (got != want) { ok = False; break; }
               ok = rw_zw_write(&zw, sbuf, (SizeT)got);
               rem -= take;
            }
            VG_(lseek)(spill_fd, 0, 2/*SEEK_END*/);
         }
         if (ok && n_s)       ok = rw_zw_write(&zw, fstore,   (SizeT)n_s * sizeof(RwFileStore));
         if (ok && n_r)       ok = rw_zw_write(&zw, freg,     (SizeT)n_r * sizeof(RwFileReg));
         if (ok && n_h)       ok = rw_zw_write(&zw, fheap,    (SizeT)n_h * sizeof(RwFileHeap));
         if (ok && n_y)       ok = rw_zw_write(&zw, fsys,     (SizeT)n_y * sizeof(RwFileSys));
         if (ok && n_mems)    ok = rw_zw_write(&zw, fmem,     (SizeT)n_mems * sizeof(RwFileMemChunk));
         for (i = 0; ok && i < n_src; i++) {
            RwFileSrc sh;
            sh.path_str = sblobs[i].path_str;
            sh.len      = sblobs[i].len;
            ok = rw_zw_write(&zw, &sh, sizeof(sh))
                 && rw_zw_write(&zw, sblobs[i].data, sblobs[i].len);
         }
         if (ok && want_comp) ok = rw_zw_flush(&zw);
         if (zw.ht)     VG_(free)(zw.ht);
         if (zw.outbuf) VG_(free)(zw.outbuf);
         if (zw.inbuf)  VG_(free)(zw.inbuf);
         VG_(close)(fd);
         if (ok) {
            if (want_comp) {
               VG_(umsg)("Rewind: saved trace '%s' [compressed %lluB -> %lluB] (%llu insns, %llu stores%s, %u syms, %u vars, %u types, %u mem64, %u src)\n",
                         xpath, total_raw, zw.written_bytes, n_e, total_s,
                         spilled_s ? "+spill" : "", n_ips, n_fvars, n_ftypes, n_mems, n_src);
            } else {
               VG_(umsg)("Rewind: saved trace '%s' (%llu insns, %llu stores%s, %u syms, %u vars, %u types, %u mem64, %u src)\n",
                         xpath, n_e, total_s, spilled_s ? "+spill" : "",
                         n_ips, n_fvars, n_ftypes, n_mems, n_src);
            }
         } else {
            VG_(umsg)("Rewind: I/O error writing trace '%s'.\n", xpath);
         }
      }
   }

   for (i = 0; i < n_src; i++) VG_(free)(sblobs[i].data);
   if (fmem)    VG_(free)(fmem);
   if (fsys)    VG_(free)(fsys);
   if (fheap)   VG_(free)(fheap);
   if (freg)    VG_(free)(freg);
   if (fstore)  VG_(free)(fstore);
   if (fexec)   VG_(free)(fexec);
   if (ffields) VG_(free)(ffields);
   if (ftypes)  VG_(free)(ftypes);
   if (fvars)   VG_(free)(fvars);
   if (syms)    VG_(free)(syms);
   VG_(HT_destruct)(sp_set,  VG_(free));
   VG_(HT_destruct)(mem_set, VG_(free));
   VG_(HT_destruct)(ip_set,  VG_(free));
   rw_strtab_free(&st);

   /* Restore caller's rewound memory view */
   rw_sync_memory_to(saved_mem_seq);
}

static void rw_cmd_abend ( void )
{
   const HChar* ab = NULL;
   const HChar* ce = NULL;
   const HChar* ds = NULL;
   const ExecRec* er = get_exec(cur_view_exec);
   Addr ia = er ? er->ip : (has_stop_regs ? (Addr)stop_regs.guest_IA : 0);
   Addr sp = er ? er->sp : (has_stop_regs ? (Addr)stop_regs.guest_r4 : 0);
   Addr lr = er ? er->lr : (has_stop_regs ? (Addr)stop_regs.guest_r7 : 0);
   DiEpoch ep = VG_(current_DiEpoch)();
   UInt i;

   rw_zos_abend_info((UInt)(rw_last_fatalsig > 0 ? rw_last_fatalsig : 0),
                     &ab, &ce, &ds);
   VG_(umsg)("z/OS Abend / LE Condition Analysis:\n");
   VG_(umsg)("  System Abend : %s   LE Condition: %s\n", ab, ce);
   VG_(umsg)("  Description  : %s\n", ds);
   VG_(umsg)("  Signal/Exit  : sig=%d  exit_rc=%lld  tid=T%u  seq=%llu/%llu\n",
             rw_last_fatalsig, rw_last_exit_rc,
             er ? er->tid : (UInt)stop_regs_tid, cur_view_exec, g_exec_seq);
   VG_(umsg)("  Location     : IA=0x%016lx  SP(r4)=0x%016lx  LR(r7)=0x%016lx\n",
             ia, sp, lr);
   if (ia)
      VG_(umsg)("  Instruction  : %s\n", VG_(describe_IP)(ep, ia, NULL));
   for (i = 0; i < 16; i++) {
      ULong rv = get_active_gpr(i);
      if (rv == 0 && (i == 1 || i == 2 || i == 3))
         continue;
      if (rv >= 0x1000ULL && (rv & 0xFFFFFFFF00000000ULL) == 0
          && !VG_(zos_readable)((Addr)rv, 1)) {
         VG_(umsg)("  Suspect GPR  : r%u=0x%016llx (non-addressable / low-32 or poisoned)\n",
                   i, rv);
      }
   }
   if (rw_last_fatalsig > 0)
      rw_auto_blame();
}

static void rw_cee_emit ( Int fd, const HChar* s )
{
   if (fd >= 0) {
      SizeT n = VG_(strlen)(s);
      if (n > 0) (void)rw_write_all(fd, s, n);
   } else {
      VG_(umsg)("%s", s);
   }
}

static void rw_cmd_ceedump ( const HChar* path )
{
   Int fd = -1;
   HChar xpath[512];
   HChar line[512];
   const HChar* ab = NULL;
   const HChar* ce = NULL;
   const HChar* ds = NULL;
   const ExecRec* er = get_exec(cur_view_exec);
   Addr ia = er ? er->ip : (has_stop_regs ? (Addr)stop_regs.guest_IA : 0);
   Addr sp = er ? er->sp : (has_stop_regs ? (Addr)stop_regs.guest_r4 : 0);
   Addr lr = er ? er->lr : (has_stop_regs ? (Addr)stop_regs.guest_r7 : 0);
   ThreadId tid = er ? (ThreadId)er->tid : stop_regs_tid;
   DiEpoch ep = VG_(current_DiEpoch)();
   const HChar* fn = NULL;
   const HChar* sfn = NULL;
   const HChar* sdir = NULL;
   UInt sln = 0;
   UInt i;

   if (path && path[0]) {
      SysRes sr;
      rw_expand_path(path, xpath, sizeof(xpath));
      sr = VG_(open)(xpath, VKI_O_WRONLY | VKI_O_CREAT | VKI_O_TRUNC, 0600);
      if (sr_isError(sr)) {
         VG_(umsg)("ceedump: failed to open '%s' for writing.\n", xpath);
         return;
      }
      fd = (Int)sr_Res(sr);
   }

   rw_zos_abend_info((UInt)(rw_last_fatalsig > 0 ? rw_last_fatalsig : 0),
                     &ab, &ce, &ds);
   if (ia) {
      (void)VG_(get_fnname)(ep, ia, &fn);
      (void)VG_(get_filename_linenum)(ep, ia, &sfn, &sdir, &sln);
   }

   VG_(snprintf)(line, sizeof(line),
      "CEE3DMP V2 R5.0: Rewind Time-Travel CEEDUMP (seq=%llu/%llu, store=%llu/%llu)\n"
      "Information for enclave %s\n\n"
      "Condition Information for Active Routines\n"
      "  Condition Information for %s (DSA address 0x%016lx)\n"
      "    Current Condition:\n"
      "      %s %s (System Abend %s, signal=%d, exit_rc=%lld)\n"
      "    Location:\n"
      "      Program Unit: %s  Entry: %s  Statement: %u  IA: 0x%016lx\n\n",
      cur_view_exec, g_exec_seq, mem_store_seq, g_store_seq,
      VG_(args_the_exename) ? VG_(args_the_exename) : "<unknown>",
      fn ? fn : "<unknown>", sp,
      ce, ds, ab, rw_last_fatalsig, rw_last_exit_rc,
      sfn ? sfn : "<unknown>", fn ? fn : "<unknown>", sln, ia);
   rw_cee_emit(fd, line);

   /* Traceback */
   rw_cee_emit(fd, "Traceback:\n");
   {
      UnwindStartRegs uregs;
      Addr ips[32];
      UInt n;
      Addr fp_max = 0;
      VG_(memset)(&uregs, 0, sizeof(uregs));
      uregs.r_pc = ia;
      uregs.r_sp = sp;
      uregs.misc.S390X.r_lr = lr;
      if (tid >= 1 && tid < VG_N_THREADS)
         fp_max = VG_(get_ThreadState)(tid)->client_stack_highest_byte;
      if (!fp_max) fp_max = sp + (4UL << 20);
      n = VG_(get_StackTrace_wrk)(tid, ips, 32, NULL, NULL, &uregs, fp_max);
      for (i = 0; i < n; i++) {
         VG_(snprintf)(line, sizeof(line), "  #%u  0x%016lx  %s\n",
                       i, ips[i], VG_(describe_IP)(ep, ips[i], NULL));
         rw_cee_emit(fd, line);
      }
   }

   /* 64-bit Saved Registers in LE CEEDUMP GPR format */
   rw_cee_emit(fd, "\nMachine State:\n  Saved Registers:\n");
   for (i = 0; i < 16; i += 2) {
      ULong v0 = get_active_gpr(i);
      ULong v1 = get_active_gpr(i + 1);
      VG_(snprintf)(line, sizeof(line),
         "    GPR%-2u.... %08llx_%08llx   GPR%-2u.... %08llx_%08llx\n",
         i, (v0 >> 32) & 0xFFFFFFFFULL, v0 & 0xFFFFFFFFULL,
         i + 1, (v1 >> 32) & 0xFFFFFFFFULL, v1 & 0xFFFFFFFFULL);
      rw_cee_emit(fd, line);
   }

   /* Dual-encoding (Hex + ASCII + EBCDIC) storage around distinct readable GPRs */
   rw_cee_emit(fd, "\nStorage around active registers (rewound memory state):\n");
   {
      Addr dumped[16];
      UInt nd = 0;
      const UInt order[6] = { 4, 1, 2, 3, 7, 15 };
      UInt oi;
      for (oi = 0; oi < 6; oi++) {
         UInt r = order[oi];
         Addr base = (Addr)(get_active_gpr(r) & ~(ULong)0xFULL);
         Bool dup = False;
         UInt d, row;
         if (base < 0x1000UL || !VG_(zos_readable)(base, 64)) continue;
         for (d = 0; d < nd; d++) if (dumped[d] == base) { dup = True; break; }
         if (dup) continue;
         dumped[nd++] = base;
         VG_(snprintf)(line, sizeof(line), "  Storage around GPR%u (0x%016lx):\n", r, base);
         rw_cee_emit(fd, line);
         for (row = 0; row < 4; row++) {
            Addr ra = base + row * 16;
            const UChar* bp = (const UChar*)ra;
            UInt w0 = ((UInt)bp[0]<<24)|((UInt)bp[1]<<16)|((UInt)bp[2]<<8)|bp[3];
            UInt w1 = ((UInt)bp[4]<<24)|((UInt)bp[5]<<16)|((UInt)bp[6]<<8)|bp[7];
            UInt w2 = ((UInt)bp[8]<<24)|((UInt)bp[9]<<16)|((UInt)bp[10]<<8)|bp[11];
            UInt w3 = ((UInt)bp[12]<<24)|((UInt)bp[13]<<16)|((UInt)bp[14]<<8)|bp[15];
            HChar asc[17], ebc[17];
            UInt j;
            for (j = 0; j < 16; j++) {
               asc[j] = (bp[j] >= 0x20 && bp[j] <= 0x7e) ? (HChar)bp[j] : '.';
               ebc[j] = rw_cp1047_to_ascii(bp[j]);
            }
            asc[16] = '\0';
            ebc[16] = '\0';
            VG_(snprintf)(line, sizeof(line),
               "    %016lx  %08x %08x %08x %08x  *%s*  E*%s*\n",
               ra, w0, w1, w2, w3, asc, ebc);
            rw_cee_emit(fd, line);
         }
      }
   }

   /* Recent timeline events */
   if (sys_ring && g_sys_seq > 0) {
      ULong lo = (g_sys_seq > sys_cap) ? (g_sys_seq - sys_cap) : 0;
      const SysRec* rec[16];
      UInt n = 0;
      ULong s;
      Int k;
      for (s = g_sys_seq; s > lo && n < 16; s--) {
         const SysRec* sy = &sys_ring[(s - 1) % sys_cap];
         if (sy->exec_seq <= cur_view_exec) rec[n++] = sy;
      }
      if (n > 0) {
         rw_cee_emit(fd, "\nRecent z/OS & Syscall Timeline:\n");
         for (k = (Int)n - 1; k >= 0; k--) {
            const SysRec* sy = rec[k];
            const HChar* tag = (sy->kind == RW_EV_LOCK)   ? "LCK"
                             : (sy->kind == RW_EV_SIGNAL) ? "SIG"
                             : (sy->kind == RW_EV_ZOS)    ? "ZOS" : "SYS";
            const HChar* en  = sy->err_no ? rw_zos_errno_name(sy->err_no) : NULL;
            const HChar* jrn = sy->err_rsn ? rw_zos_jr_name(sy->err_rsn) : NULL;
            HChar ebuf[160];
            UInt ep2 = 0;
            ebuf[0] = '\0';
            if (sy->err_no) {
               if (en)
                  ep2 += (UInt)VG_(snprintf)(ebuf + ep2, sizeof(ebuf) - ep2,
                                             " errno=%d(%s)", sy->err_no, en);
               else
                  ep2 += (UInt)VG_(snprintf)(ebuf + ep2, sizeof(ebuf) - ep2,
                                             " errno=%d", sy->err_no);
            }
            if (sy->err_rsn) {
               if (jrn)
                  ep2 += (UInt)VG_(snprintf)(ebuf + ep2, sizeof(ebuf) - ep2,
                                             " errno2=0x%08x(%s)", sy->err_rsn, jrn);
               else
                  ep2 += (UInt)VG_(snprintf)(ebuf + ep2, sizeof(ebuf) - ep2,
                                             " errno2=0x%08x", sy->err_rsn);
            }
            VG_(snprintf)(line, sizeof(line),
               "  #%llu [seq=%llu T%u %s] %s%s%s ret=%lld%s\n",
               sy->sys_seq, sy->exec_seq, sy->tid, tag, sy->name,
               sy->detail[0] ? " " : "", sy->detail,
               sy->ret_val, ebuf);
            rw_cee_emit(fd, line);
         }
      }
   }

   rw_cee_emit(fd, "\nEnd of Rewind CEEDUMP.\n");
   if (fd >= 0) {
      VG_(close)(fd);
      VG_(umsg)("Rewind: wrote LE CEEDUMP to '%s' (at seq=%llu, %s / %s)\n",
                xpath, cur_view_exec, ab, ce);
   }
}

static void rw_cmd_cdump ( const HChar* title )
{
   const HChar* t = (title && title[0]) ? title : "VALGRIND REWIND CDUMP";
   Int rc;
   VG_(umsg)("Invoking z/OS LE cdump(\"%s\") at rewound state (seq=%llu, store=%llu)...\n",
             t, cur_view_exec, mem_store_seq);
   rc = VG_(zos_trigger_cdump)(t);
   VG_(umsg)("z/OS LE cdump() returned %d.\n", rc);
}

/*--------------------------------------------------------------------*/
/*--- Command parser ($r0..$r15 / $sp / $lr / $ia supported)       ---*/
/*--------------------------------------------------------------------*/

static const HChar* skip_ws ( const HChar* s )
{
   while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
   return s;
}

static ULong parse_val_checked ( const HChar* s, const HChar** endp, Bool* ok )
{
   ULong v = 0;
   Bool valid = False;
   s = skip_ws(s);
   if (*s == '$') {
      s++;
      if ((s[0] == 'r' || s[0] == 'R') && s[1] >= '0' && s[1] <= '9') {
         UInt r = (UInt)(s[1] - '0');
         s += 2;
         if (*s >= '0' && *s <= '9') { r = r * 10 + (UInt)(*s - '0'); s++; }
         if (r < 16) {
            v = get_active_gpr(r);
            valid = True;
         }
      } else if (VG_(strncmp)(s, "sp", 2) == 0) {
         const ExecRec* er = get_exec(cur_view_exec);
         v = er ? er->sp : (has_stop_regs ? stop_regs.guest_r4 : 0);
         s += 2;
         valid = True;
      } else if (VG_(strncmp)(s, "lr", 2) == 0) {
         const ExecRec* er = get_exec(cur_view_exec);
         v = er ? er->lr : (has_stop_regs ? stop_regs.guest_r7 : 0);
         s += 2;
         valid = True;
      } else if (VG_(strncmp)(s, "ia", 2) == 0 || VG_(strncmp)(s, "pc", 2) == 0) {
         const ExecRec* er = get_exec(cur_view_exec);
         v = er ? er->ip : (has_stop_regs ? stop_regs.guest_IA : 0);
         s += 2;
         valid = True;
      }
      if (endp) *endp = s;
      if (ok) *ok = valid;
      return v;
   }
   if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
      s += 2;
      while (True) {
         if (*s >= '0' && *s <= '9')      { v = (v << 4) | (ULong)(*s - '0'); valid = True; }
         else if (*s >= 'a' && *s <= 'f') { v = (v << 4) | (ULong)(*s - 'a' + 10); valid = True; }
         else if (*s >= 'A' && *s <= 'F') { v = (v << 4) | (ULong)(*s - 'A' + 10); valid = True; }
         else break;
         s++;
      }
   } else {
      while (*s >= '0' && *s <= '9') {
         v = v * 10 + (ULong)(*s - '0');
         valid = True;
         s++;
      }
   }
   if (endp) *endp = s;
   if (ok) *ok = valid;
   return v;
}

static Bool rw_is_ident_start ( HChar c )
{
   return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static Bool rw_is_ident_char ( HChar c )
{
   return rw_is_ident_start(c) || (c >= '0' && c <= '9');
}

typedef struct {
   Addr  addr;
   SizeT sz;
   UInt  type_idx;
   Bool  is_local;
   Bool  is_addr_of;
} CExprRes;

static Bool rw_eval_cexpr_rec ( const HChar* s, const HChar** endp,
                                CExprRes* out, HChar* err, SizeT err_cap,
                                UInt depth )
{
   HChar ops[8];
   UInt n_ops = 0;
   if (depth > 8) {
      VG_(snprintf)(err, err_cap, "expression too deeply nested");
      return False;
   }
   VG_(memset)(out, 0, sizeof(*out));
   s = skip_ws(s);
   while ((*s == '*' || *s == '&') && n_ops < 8) {
      ops[n_ops++] = *s++;
      s = skip_ws(s);
   }

   if (*s == '(') {
      const HChar* q = NULL;
      if (!rw_eval_cexpr_rec(s + 1, &q, out, err, err_cap, depth + 1))
         return False;
      s = skip_ws(q);
      if (*s != ')') {
         VG_(snprintf)(err, err_cap, "missing ')'");
         return False;
      }
      s++;
   } else if (rw_is_ident_start(*s)) {
      HChar name[128];
      UInt ni = 0;
      while (rw_is_ident_char(*s) && ni < sizeof(name) - 1)
         name[ni++] = *s++;
      name[ni] = '\0';
      if (!rw_resolve_var_typed(name, &out->addr, &out->sz,
                                &out->type_idx, &out->is_local)) {
         VG_(snprintf)(err, err_cap,
                       "variable '%s' not found in DWARF locals or globals", name);
         return False;
      }
   } else {
      return False;
   }

   /* Postfix chain: .field, ->field, [idx] */
   while (True) {
      if (*s == '.' || (s[0] == '-' && s[1] == '>')) {
         Bool is_arrow = (s[0] == '-');
         HChar fname[128];
         UInt fi = 0, k;
         const DiTypeDesc* td;
         const DiFieldDesc* found_f = NULL;

         s += is_arrow ? 2 : 1;
         s = skip_ws(s);
         while (rw_is_ident_char(*s) && fi < sizeof(fname) - 1)
            fname[fi++] = *s++;
         fname[fi] = '\0';
         if (fi == 0) {
            VG_(snprintf)(err, err_cap, "expected field name after '%s'",
                          is_arrow ? "->" : ".");
            return False;
         }
         if (is_arrow) {
            ULong pv = 0;
            SizeT psz = (out->sz == 4 || out->sz == 8) ? out->sz : 8;
            if (!read_mem_val(out->addr, psz, &pv) || pv == 0) {
               VG_(snprintf)(err, err_cap, "cannot dereference %s pointer for '->%s'",
                             pv == 0 ? "NULL" : "unreadable", fname);
               return False;
            }
            out->addr = (Addr)pv;
            td = rw_get_type(out->type_idx);
            if (td && td->kind == DI_TY_PTR)
               out->type_idx = td->elem_type;
         }
         td = rw_get_type(out->type_idx);
         if (!td || td->kind != DI_TY_STRUCT) {
            VG_(snprintf)(err, err_cap, "cannot access field '%s' on non-struct type", fname);
            return False;
         }
         for (k = 0; k < td->n_fields; k++) {
            const DiFieldDesc* fd = &rw_fields[td->first_field + k];
            if (fd->name && VG_(strcmp)(fd->name, fname) == 0) {
               found_f = fd;
               break;
            }
         }
         if (!found_f) {
            VG_(snprintf)(err, err_cap, "struct has no field '%s'", fname);
            return False;
         }
         out->addr    += found_f->offset;
         out->type_idx = found_f->type_idx;
         out->sz       = rw_type_sz(found_f->type_idx);
         if (out->sz == 0) out->sz = 8;
      } else if (*s == '[') {
         Bool neg = False, iok = False;
         const HChar* q = NULL;
         ULong uval;
         Long idx;
         const DiTypeDesc* td;
         UInt et = 0;
         SizeT esz = 0;

         s = skip_ws(s + 1);
         if (*s == '-') { neg = True; s++; }
         uval = parse_val_checked(s, &q, &iok);
         if (!iok) {
            VG_(snprintf)(err, err_cap, "invalid array index");
            return False;
         }
         s = skip_ws(q);
         if (*s != ']') {
            VG_(snprintf)(err, err_cap, "missing ']'");
            return False;
         }
         s++;
         idx = neg ? -(Long)uval : (Long)uval;
         td = rw_get_type(out->type_idx);
         if (td && td->kind == DI_TY_ARRAY) {
            et  = td->elem_type;
            esz = rw_type_sz(et);
            if (esz == 0) esz = 1;
            out->addr     = (Addr)((Long)out->addr + idx * (Long)esz);
            out->type_idx = et;
            out->sz       = esz;
         } else if (td && td->kind == DI_TY_PTR) {
            ULong pv = 0;
            SizeT psz = (out->sz == 4 || out->sz == 8) ? out->sz : 8;
            if (!read_mem_val(out->addr, psz, &pv) || pv == 0) {
               VG_(snprintf)(err, err_cap, "cannot index NULL/unreadable pointer");
               return False;
            }
            et  = td->elem_type;
            esz = rw_type_sz(et);
            if (esz == 0) esz = 1;
            out->addr     = (Addr)((Long)pv + idx * (Long)esz);
            out->type_idx = et;
            out->sz       = esz;
         } else {
            VG_(snprintf)(err, err_cap, "cannot subscript non-array/pointer");
            return False;
         }
      } else {
         break;
      }
   }

   /* Apply unary prefix ops innermost-first */
   while (n_ops > 0) {
      HChar op = ops[--n_ops];
      if (op == '*') {
         if (out->is_addr_of) {
            out->is_addr_of = False;
         } else {
            ULong pv = 0;
            SizeT psz = (out->sz == 4 || out->sz == 8) ? out->sz : 8;
            const DiTypeDesc* td = rw_get_type(out->type_idx);
            if (!read_mem_val(out->addr, psz, &pv) || pv == 0) {
               VG_(snprintf)(err, err_cap, "cannot dereference %s pointer",
                             pv == 0 ? "NULL" : "unreadable");
               return False;
            }
            out->addr = (Addr)pv;
            if (td && (td->kind == DI_TY_PTR || td->kind == DI_TY_ARRAY)) {
               out->type_idx = td->elem_type;
               out->sz       = rw_type_sz(out->type_idx);
            } else {
               out->type_idx = 0;
               out->sz       = 8;
            }
            if (out->sz == 0) out->sz = 8;
         }
      } else if (op == '&') {
         out->is_addr_of = True;
      }
   }

   if (depth == 0 && *s == '+') {
      Bool off_ok = False;
      const HChar* q = NULL;
      ULong off = parse_val_checked(s + 1, &q, &off_ok);
      if (off_ok) { out->addr += (Addr)off; s = q; }
   }

   if (endp) *endp = s;
   return True;
}

static ULong parse_expr_checked ( const HChar* s, const HChar** endp,
                                  Bool* ok, SizeT* sym_sz_out )
{
   if (sym_sz_out) *sym_sz_out = 0;
   s = skip_ws(s);
   if (*s == '&' || *s == '*' || *s == '(' || rw_is_ident_start(*s)) {
      CExprRes res;
      HChar err[128];
      err[0] = '\0';
      if (rw_eval_cexpr_rec(s, endp, &res, err, sizeof(err), 0)) {
         if (sym_sz_out) *sym_sz_out = res.sz;
         if (ok) *ok = True;
         return (ULong)res.addr;
      }
      if (ok) *ok = False;
      return 0;
   }
   return parse_val_checked(s, endp, ok);
}

static ULong parse_val ( const HChar* s, const HChar** endp )
{
   return parse_val_checked(s, endp, NULL);
}

static void rw_cmd_vsam ( const HChar* arg )
{
   const HChar* p = skip_ws(arg ? arg : "");
   UInt funcd = 0, rc = 0, fdbk = 0, word = 0, comp = 0;
   const HChar* rcn;
   const HChar* fbn;
   if (!*p) {
      VG_(umsg)("Usage: vsam <0xRPLFDBWD | 8hex | rc fdbk | acb <code> | @addr | &var>\n");
      return;
   }
   if ((p[0] == 'a' || p[0] == 'A') && (p[1] == 'c' || p[1] == 'C')
       && (p[2] == 'b' || p[2] == 'B') && (p[3] == ' ' || p[3] == '\t')) {
      Bool ok = False;
      const HChar* ap = skip_ws(p + 3);
      UInt err = (UInt)parse_val_checked(ap, NULL, &ok) & 0xFFU;
      const HChar* an;
      if (!ok) {
         VG_(umsg)("vsam: invalid ACBERFLG value '%s'\n", ap);
         return;
      }
      an = rw_zos_vsam_acberflg_name(err);
      VG_(umsg)("  VSAM ACBERFLG 0x%02x (%u): %s\n",
                err, err, an ? an : "unknown OPEN/CLOSE ACB error code");
      return;
   }
   if (*p == '@') {
      Bool ok = False;
      Addr a = (Addr)parse_val_checked(skip_ws(p + 1), NULL, &ok);
      UChar raw[4];
      if (!ok || !a || !VG_(zos_readable)(a, 4)) {
         VG_(umsg)("vsam: unreadable RPLFDBWD address '%s'\n", p);
         return;
      }
      VG_(memcpy)(raw, (const void*)a, 4);
      word = ((UInt)raw[0] << 24) | ((UInt)raw[1] << 16)
           | ((UInt)raw[2] << 8)  | (UInt)raw[3];
      VG_(umsg)("  RPLFDBWD @ 0x%lx = 0x%08x\n", a, word);
   } else if (*p == '&' || (rw_is_ident_start(*p) && !rw_zos_parse_hex8(p, NULL))) {
      Bool ok = True;
      SizeT ssz = 0;
      Addr a = (Addr)parse_expr_checked(p, NULL, &ok, &ssz);
      UChar raw[4];
      if (!ok || !a || !VG_(zos_readable)(a, 4)) {
         VG_(umsg)("vsam: unreadable RPLFDBWD expression '%s'\n", p);
         return;
      }
      VG_(memcpy)(raw, (const void*)a, 4);
      word = ((UInt)raw[0] << 24) | ((UInt)raw[1] << 16)
           | ((UInt)raw[2] << 8)  | (UInt)raw[3];
      VG_(umsg)("  RPLFDBWD @ 0x%lx = 0x%08x\n", a, word);
   } else {
      unsigned int h8 = 0;
      if (rw_zos_parse_hex8(p, &h8)) {
         word = (UInt)h8;
      } else {
         Bool ok1 = False;
         const HChar* q = NULL;
         ULong v1 = parse_val_checked(p, &q, &ok1);
         const HChar* r = q ? skip_ws(q) : "";
         if (!ok1) {
            VG_(umsg)("vsam: invalid RPLFDBWD value '%s'\n", p);
            return;
         }
         if (*r) {
            Bool ok2 = False;
            ULong v2 = parse_val_checked(r, NULL, &ok2);
            if (!ok2) {
               VG_(umsg)("vsam: invalid RPLERRCD value '%s'\n", r);
               return;
            }
            rc   = (UInt)(v1 & 0xFFU);
            fdbk = (UInt)(v2 & 0xFFU);
            word = (rc << 16) | fdbk;
         } else if (v1 > 0xFFFFFFFFULL && VG_(zos_readable)((Addr)v1, 4)) {
            UChar raw[4];
            VG_(memcpy)(raw, (const void*)(Addr)v1, 4);
            word = ((UInt)raw[0] << 24) | ((UInt)raw[1] << 16)
                 | ((UInt)raw[2] << 8)  | (UInt)raw[3];
            VG_(umsg)("  RPLFDBWD @ 0x%llx = 0x%08x\n", v1, word);
         } else {
            word = (UInt)v1;
         }
      }
   }
   /* IBM IFGRPL RPLFDBWD (+0x0C): Byte 0=RPLFUNCD, Byte 1=RPLRTNCD, Byte 2=RPLCMPON, Byte 3=RPLERRCD */
   funcd = (word >> 24) & 0xFFU;
   rc    = (word >> 16) & 0xFFU;
   comp  = (word >> 8)  & 0xFFU;
   fdbk  = word & 0xFFU;
   rcn   = rw_zos_vsam_rc_name(rc);
   fbn   = rw_zos_vsam_fdbk_name(rc, fdbk);
   VG_(umsg)("  VSAM RPLFDBWD 0x%08x: func=0x%02x, RPLRTNCD=0x%02x (%u: %s), comp=0x%02x, RPLERRCD=0x%02x (%u: %s)\n",
             word, funcd, rc, rc, rcn ? rcn : "unknown", comp,
             fdbk, fdbk, fbn ? fbn : "unknown reason code");
}

static void rw_cmd_print ( const HChar* arg )
{
   const HChar* s = skip_ws(arg);
   if (!*s) {
      VG_(umsg)("Usage: p|print <var|&var|*ptr|ptr->field|s.field|arr[i]|$reg|0xADDR>\n");
      return;
   }
   if (*s == '&' || *s == '*' || *s == '(' || rw_is_ident_start(*s)) {
      CExprRes res;
      HChar err[128];
      HChar label[128];
      const HChar* q = NULL;
      SizeT llen;
      err[0] = '\0';
      if (!rw_eval_cexpr_rec(s, &q, &res, err, sizeof(err), 0)) {
         VG_(umsg)("p: %s\n", err[0] ? err : "invalid expression");
         return;
      }
      llen = (q && q > s) ? (SizeT)(q - s) : VG_(strlen)(s);
      if (llen >= sizeof(label)) llen = sizeof(label) - 1;
      VG_(memcpy)(label, s, llen);
      label[llen] = '\0';
      if (res.is_addr_of) {
         VG_(umsg)("  %s (%s, %lluB) = 0x%lx\n",
                   label, res.is_local ? "local" : "global",
                   (ULong)res.sz, res.addr);
      } else {
         rw_print_var_val_typed(label, res.addr, res.sz, res.type_idx, res.is_local);
      }
      return;
   }
   {
      Bool ok = False;
      ULong v = parse_val_checked(s, NULL, &ok);
      if (!ok) {
         VG_(umsg)("p: invalid expression '%s'\n", s);
         return;
      }
      VG_(umsg)("  %s = 0x%llx (%lld)\n", s, v, (Long)v);
   }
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
      VG_(umsg)("Rewind commands (accepts variable names, $r0..$r15/$sp/$lr/$ia, or 0xADDR):\n"
                "  status              show current seq, store_seq, location\n"
                "  regs                show current IA/SP/LR and GPRs (historical when rewound)\n"
                "  list [N]            show +/-N lines of source around current location [3]\n"
                "  p|print <expr>      print DWARF var/*ptr/ptr->f/s.f/arr[i]/$reg\n"
                "  locals              list all DWARF local variables in scope\n"
                "  vars [pat]          list DWARF global variables (optional substring)\n"
                "  b|back [N]          rewind N instructions (default 1)\n"
                "  f|fwd  [N]          step forward N instructions (default 1)\n"
                "  bl [N] / fl [N]     rewind / advance N source lines\n"
                "  rn [N]              reverse-next: rewind N source lines over calls\n"
                "  rfin                reverse-finish: rewind to caller before current function\n"
                "  rw [expr [==|!= V]] reverse watchpoint (optional value condition)\n"
                "  fw [expr [==|!= V]] forward watchpoint (optional value condition)\n"
                "  who [expr [sz]]     list all recorded writes to expr or [addr, addr+sz)\n"
                "  find <val>          find & rewind before store that wrote <val>\n"
                "  blame <expr|val>    multi-hop data-flow & heap blame chain\n"
                "  heap [addr|$reg]    show heap block alloc/free history (or recent)\n"
                "  ralloc|rfree <expr> jump directly to heap block's malloc() or free()\n"
                "  calls [N]           recent function calls with XPLINK args r1..r3\n"
                "  gf|goto-fn <pat>    rewind to previous call matching <pat>\n"
                "  events [N]          unified syscall, lock, signal, and z/OS timeline\n"
                "  syscalls [N]        recent native syscalls (args, ret, errno/errno2, path)\n"
                "  locks [N]           recent pthread mutex/cond/rwlock/thread events\n"
                "  signals [N]         recent delivered and fatal signals\n"
                "  zos [N]             recent z/OS events (AMODE31/64, PC/SVC, DYNALLOC)\n"
                "  dsn [N] / rdsn [p]  MVS dataset DYNALLOC/OPEN/CLOSE timeline / reverse\n"
                "  pdec <expr> [len]   decode IBM COMP-3 packed & EBCDIC zoned decimal (S0C7 check)\n"
                "  vsam <fdbwd|rc err> decode IBM VSAM RPLFDBWD (or 'vsam acb <code>')\n"
                "  rsys [pat|err]      rewind to prev matching or failing syscall\n"
                "  rlock [addr|pat]    rewind to prev pthread lock/sync event\n"
                "  rsig [pat]          rewind to prev delivered signal\n"
                "  rzos [pat]          rewind to prev z/OS AMODE/PC/SVC/tag event\n"
                "  abend               z/OS S0Cx/CEE32xx abend analysis & auto-blame\n"
                "  ceedump [file]      generate LE CEEDUMP report at rewound state\n"
                "  cdump [title]       invoke native z/OS LE cdump() at rewound state\n"
                "  threads             summarize all recorded threads\n"
                "  thread <tid>        jump to thread <tid>'s nearest execution event\n"
                "  mark|jump <name>    save / jump to a named bookmark (marks lists all)\n"
                "  diff [s1] [s2] [ns] net memory changes from seq s1 to s2 (ns=non-stack)\n"
                "  goto <seq>          jump to instruction sequence number\n"
                "  bt                  print DWARF stack trace at current rewound state\n"
                "  x [var|addr [len]]  hex + ASCII + EBCDIC dump at rewound memory state\n"
                "  hist [N]            recent source-line execution history\n"
                "  stores [N]          recent memory stores up to current point\n"
                "  save <file.rw>      save self-contained trace for offline valgrind-rewind\n"
                "  c|continue          resume execution (when stopped via --stop-at)\n"
                "  q|quit              exit\n");
   } else if (VG_(strcmp)(cmd, "status") == 0 || VG_(strcmp)(cmd, "info") == 0) {
      const ExecRec* er = get_exec(cur_view_exec);
      VG_(umsg)("Position: seq=%llu/%llu (min=%llu), mem_store=%llu/%llu (min=%llu), "
                "reg_snaps=%llu, heap=%llu, syscalls=%llu, noop_elided=%llu\n",
                cur_view_exec, g_exec_seq, min_exec_seq(),
                mem_store_seq, g_store_seq, min_store_seq(),
                g_reg_seq, g_heap_seq, g_sys_seq, g_noop_elided);
      if (er) rw_print_loc(cur_view_exec, er);
   } else if (VG_(strcmp)(cmd, "regs") == 0) {
      rw_cmd_regs();
   } else if (VG_(strcmp)(cmd, "p") == 0 || VG_(strcmp)(cmd, "print") == 0) {
      rw_cmd_print(p);
   } else if (VG_(strcmp)(cmd, "locals") == 0) {
      rw_cmd_locals();
   } else if (VG_(strcmp)(cmd, "vars") == 0) {
      HChar pat[128];
      UInt pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      rw_cmd_vars(pat);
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
   } else if (VG_(strcmp)(cmd, "rn") == 0 || VG_(strcmp)(cmd, "rnext") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 1;
      rw_cmd_rnext(n ? n : 1);
   } else if (VG_(strcmp)(cmd, "rfin") == 0 || VG_(strcmp)(cmd, "rfinish") == 0) {
      rw_cmd_rfinish();
   } else if (VG_(strcmp)(cmd, "mark") == 0) {
      HChar nm[32];
      UInt ni = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && ni < sizeof(nm) - 1)
         nm[ni++] = *p++;
      nm[ni] = '\0';
      rw_cmd_mark(nm);
   } else if (VG_(strcmp)(cmd, "jump") == 0) {
      HChar nm[32];
      UInt ni = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && ni < sizeof(nm) - 1)
         nm[ni++] = *p++;
      nm[ni] = '\0';
      rw_cmd_jump(nm);
   } else if (VG_(strcmp)(cmd, "marks") == 0) {
      rw_cmd_marks();
   } else if (VG_(strcmp)(cmd, "threads") == 0) {
      rw_cmd_threads();
   } else if (VG_(strcmp)(cmd, "thread") == 0) {
      Bool ok = False;
      ULong t = parse_val_checked(p, NULL, &ok);
      if (!ok || t == 0) VG_(umsg)("thread: invalid thread id '%s'\n", p);
      else               rw_cmd_thread_jump((UInt)t);
   } else if (VG_(strcmp)(cmd, "events") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 24;
      rw_cmd_events(n, 0);
   } else if (VG_(strcmp)(cmd, "syscalls") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 24;
      rw_cmd_events(n, RW_EV_SYSCALL);
   } else if (VG_(strcmp)(cmd, "locks") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 24;
      rw_cmd_events(n, RW_EV_LOCK);
   } else if (VG_(strcmp)(cmd, "signals") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 24;
      rw_cmd_events(n, RW_EV_SIGNAL);
   } else if (VG_(strcmp)(cmd, "zos") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 24;
      rw_cmd_events(n, RW_EV_ZOS);
   } else if (VG_(strcmp)(cmd, "dsn") == 0 || VG_(strcmp)(cmd, "dynalloc") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 24;
      rw_cmd_dsn(n);
   } else if (VG_(strcmp)(cmd, "rdsn") == 0 || VG_(strcmp)(cmd, "rdynalloc") == 0) {
      HChar pat[128];
      UInt pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      rw_cmd_rdsn(pat);
   } else if (VG_(strcmp)(cmd, "pdec") == 0) {
      const HChar* q = NULL;
      Bool ok = True;
      SizeT ssz = 0;
      Addr a = *p ? (Addr)parse_expr_checked(p, &q, &ok, &ssz) : last_watch_a;
      if (!ok || !a) VG_(umsg)("pdec: invalid variable/address '%s'\n", p);
      else {
         SizeT len = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL) : (ssz ? ssz : 8);
         rw_cmd_pdec(a, len);
      }
   } else if (VG_(strcmp)(cmd, "vsam") == 0) {
      rw_cmd_vsam(p);
   } else if (VG_(strcmp)(cmd, "rsys") == 0 || VG_(strcmp)(cmd, "rlock") == 0
              || VG_(strcmp)(cmd, "rsig") == 0 || VG_(strcmp)(cmd, "rzos") == 0) {
      UInt fk = (VG_(strcmp)(cmd, "rsys") == 0) ? RW_EV_SYSCALL
              : (VG_(strcmp)(cmd, "rlock") == 0) ? RW_EV_LOCK
              : (VG_(strcmp)(cmd, "rzos") == 0)  ? RW_EV_ZOS : RW_EV_SIGNAL;
      HChar pat[128];
      UInt pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      rw_cmd_rev_event(fk, pat);
   } else if (VG_(strcmp)(cmd, "abend") == 0) {
      rw_cmd_abend();
   } else if (VG_(strcmp)(cmd, "ceedump") == 0) {
      HChar fpath[256];
      UInt fi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && fi < sizeof(fpath) - 1)
         fpath[fi++] = *p++;
      fpath[fi] = '\0';
      rw_cmd_ceedump(fpath);
   } else if (VG_(strcmp)(cmd, "cdump") == 0) {
      HChar title[128];
      UInt ti = 0;
      while (*p && *p != '\r' && *p != '\n' && ti < sizeof(title) - 1)
         title[ti++] = *p++;
      while (ti > 0 && (title[ti - 1] == ' ' || title[ti - 1] == '\t')) ti--;
      title[ti] = '\0';
      rw_cmd_cdump(title);
   } else if (VG_(strcmp)(cmd, "ralloc") == 0 || VG_(strcmp)(cmd, "rfree") == 0) {
      Bool want_free = (VG_(strcmp)(cmd, "rfree") == 0);
      Bool ok = True;
      SizeT ssz = 0;
      Addr a = *p ? (Addr)parse_expr_checked(p, NULL, &ok, &ssz) : last_watch_a;
      if (!ok || !a) VG_(umsg)("%s: invalid variable/address '%s'\n", cmd, p);
      else           rw_cmd_rheap(a, want_free);
   } else if (VG_(strcmp)(cmd, "save") == 0) {
      HChar fpath[256];
      UInt fi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && fi < sizeof(fpath) - 1)
         fpath[fi++] = *p++;
      fpath[fi] = '\0';
      rw_save_trace(fpath);
   } else if (VG_(strcmp)(cmd, "goto") == 0) {
      Bool ok = False;
      ULong seq = parse_val_checked(p, NULL, &ok);
      if (!ok) {
         VG_(umsg)("goto: invalid sequence number '%s'\n", p);
      } else {
         rw_goto_exec(seq);
         const ExecRec* er = get_exec(cur_view_exec);
         if (er) rw_print_loc(cur_view_exec, er);
      }
   } else if (VG_(strcmp)(cmd, "bt") == 0) {
      const ExecRec* er = get_exec(cur_view_exec);
      if (er) {
         VG_(umsg)("Backtrace at seq=%llu (mem_store=%llu):\n",
                   cur_view_exec, mem_store_seq);
         rw_print_bt_at(er->ip, er->sp, er->lr, er->tid);
      }
   } else if (VG_(strcmp)(cmd, "x") == 0) {
      const HChar* q = NULL;
      Bool ok = True;
      SizeT ssz = 0;
      Addr a = *p ? (Addr)parse_expr_checked(p, &q, &ok, &ssz) : last_watch_a;
      if (!ok) {
         VG_(umsg)("x: invalid variable/address/register '%s'\n", p);
      } else {
         SizeT n = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL)
                   : (ssz ? ssz : (*p ? 16 : last_watch_sz));
         rw_cmd_x(a, n);
      }
   } else if (VG_(strcmp)(cmd, "rw") == 0 || VG_(strcmp)(cmd, "fw") == 0
              || VG_(strcmp)(cmd, "rwatch") == 0 || VG_(strcmp)(cmd, "fwatch") == 0) {
      Bool is_fwd = (VG_(strcmp)(cmd, "fw") == 0 || VG_(strcmp)(cmd, "fwatch") == 0);
      const HChar* q = NULL;
      Bool ok = True, has_cond = False, cond_eq = True;
      ULong cond_val = 0;
      SizeT ssz = 0, sz;
      Addr a = *p ? (Addr)parse_expr_checked(p, &q, &ok, &ssz) : last_watch_a;
      if (!ok) {
         VG_(umsg)("%s: invalid variable/address/register '%s'\n", cmd, p);
      } else {
         const HChar* r = q ? skip_ws(q) : "";
         sz = ssz ? ssz : last_watch_sz;
         if (*r && !(r[0] == '=' && r[1] == '=') && !(r[0] == '!' && r[1] == '=')) {
            Bool sz_ok = False;
            const HChar* r2 = NULL;
            ULong parsed_sz = parse_val_checked(r, &r2, &sz_ok);
            if (sz_ok && parsed_sz > 0) { sz = (SizeT)parsed_sz; r = r2 ? skip_ws(r2) : ""; }
         }
         if ((r[0] == '=' && r[1] == '=') || (r[0] == '!' && r[1] == '=')) {
            Bool cok = False;
            cond_eq  = (r[0] == '=');
            cond_val = parse_val_checked(r + 2, NULL, &cok);
            if (!cok) {
               VG_(umsg)("%s: invalid condition value '%s'\n", cmd, r);
               return True;
            }
            has_cond = True;
         }
         if (is_fwd) rw_cmd_fwatch_cond(a, sz ? sz : 8, has_cond, cond_eq, cond_val);
         else        rw_cmd_rwatch_cond(a, sz ? sz : 8, has_cond, cond_eq, cond_val);
      }
   } else if (VG_(strcmp)(cmd, "who") == 0 || VG_(strcmp)(cmd, "writes") == 0) {
      const HChar* q = NULL;
      Bool ok = True;
      SizeT ssz = 0;
      Addr a = *p ? (Addr)parse_expr_checked(p, &q, &ok, &ssz) : last_watch_a;
      if (!ok) {
         VG_(umsg)("who: invalid variable/address/register '%s'\n", p);
      } else {
         SizeT sz = (q && *skip_ws(q)) ? (SizeT)parse_val(q, NULL)
                    : (ssz ? ssz : last_watch_sz);
         last_watch_a = a; last_watch_sz = sz ? sz : 8;
         rw_cmd_who(a, last_watch_sz, 20);
      }
   } else if (VG_(strcmp)(cmd, "find") == 0) {
      Bool ok = False;
      ULong needle = parse_val_checked(p, NULL, &ok);
      if (!ok) VG_(umsg)("find: invalid value/register '%s'\n", p);
      else     rw_cmd_find(needle);
   } else if (VG_(strcmp)(cmd, "blame") == 0 || VG_(strcmp)(cmd, "origin") == 0) {
      Bool ok = True;
      SizeT ssz = 0;
      ULong v = *p ? parse_expr_checked(p, NULL, &ok, &ssz) : (ULong)last_watch_a;
      if (!ok) VG_(umsg)("blame: invalid variable/address/value '%s'\n", p);
      else     rw_cmd_blame(v);
   } else if (VG_(strcmp)(cmd, "heap") == 0) {
      if (*p) {
         Bool ok = False;
         SizeT ssz = 0;
         Addr a = (Addr)parse_expr_checked(p, NULL, &ok, &ssz);
         if (!ok) VG_(umsg)("heap: invalid variable/address/register '%s'\n", p);
         else     rw_cmd_heap(a, True);
      } else {
         rw_cmd_heap(0, False);
      }
   } else if (VG_(strcmp)(cmd, "calls") == 0) {
      ULong n = *p ? parse_val(p, NULL) : 16;
      rw_cmd_calls(n);
   } else if (VG_(strcmp)(cmd, "goto-fn") == 0 || VG_(strcmp)(cmd, "gf") == 0) {
      HChar pat[128];
      UInt pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
             && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      rw_cmd_goto_fn(pat);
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
      UChar c = 0;
      Int r = 0;
      Bool is_ebcdic = False;
      VG_(umsg)("rewind> ");
      while (n < sizeof(line) - 1) {
         r = VG_(read)(fd, &c, 1);
         if (r <= 0) break;
         if (c == 0x0A) break;
         if (c == 0x15) { is_ebcdic = True; break; }
         line[n++] = (HChar)c;
      }
      line[n] = '\0';
      if (n == 0 && r <= 0) break;
      if (!is_ebcdic && n > 0 && (UChar)line[0] >= 0x80)
         is_ebcdic = True;
      if (is_ebcdic) {
         UInt j;
         for (j = 0; j < n; j++)
            line[j] = rw_cp1047_to_ascii((UChar)line[j]);
      }
      if (!rw_exec_cmd(line)) break;
   }
   if (fd != 0) VG_(close)(fd);
}

/* Ensure lazy z/OS DWARF DebugInfo is loaded for the main executable
   and recently executed modules before symbolic var/save queries run.
   (VG_(get_filename_linenum) triggers zos_maybe_load_di, whereas
   VG_(get_fnname) resolves XPLINK markers without loading DWARF.) */
static void rw_ensure_debuginfo_loaded ( void )
{
   DiEpoch ep = VG_(current_DiEpoch)();
   const HChar *sfn = NULL, *sdir = NULL;
   UInt ln = 0;
   if (has_stop_regs) {
      UnwindStartRegs uregs;
      Addr ips[32];
      UInt n, k;
      Addr fp_max = 0;
      VG_(memset)(&uregs, 0, sizeof(uregs));
      uregs.r_pc = (Addr)stop_regs.guest_IA;
      uregs.r_sp = (Addr)stop_regs.guest_r4;
      uregs.misc.S390X.r_lr = (Addr)stop_regs.guest_r7;
      if (stop_regs_tid >= 1 && stop_regs_tid < VG_N_THREADS)
         fp_max = VG_(get_ThreadState)(stop_regs_tid)->client_stack_highest_byte;
      if (!fp_max) fp_max = uregs.r_sp + (4UL << 20);
      n = VG_(get_StackTrace_wrk)(stop_regs_tid ? stop_regs_tid : 1,
                                  ips, 32, NULL, NULL, &uregs, fp_max);
      for (k = 0; k < n; k++) {
         if (ips[k]) (void)VG_(get_filename_linenum)(ep, ips[k], &sfn, &sdir, &ln);
      }
   }
   if (reg_ring && g_reg_seq > 0) {
      ULong lo = (g_reg_seq > reg_cap) ? (g_reg_seq - reg_cap) : 0;
      ULong n = g_reg_seq - lo;
      ULong step = (n > 32) ? (n / 32) : 1;
      ULong i;
      for (i = 0; i < n; i += step) {
         const RegSnap* rs = &reg_ring[(lo + i) % reg_cap];
         if (rs->ip) (void)VG_(get_filename_linenum)(ep, rs->ip, &sfn, &sdir, &ln);
      }
      (void)VG_(get_filename_linenum)(ep, reg_ring[(g_reg_seq - 1) % reg_cap].ip,
                                      &sfn, &sdir, &ln);
   }
   if (exec_ring && g_exec_seq > 0) {
      ULong lo = (g_exec_seq > exec_cap) ? (g_exec_seq - exec_cap) : 0;
      ULong n  = g_exec_seq - lo;
      ULong step = (n > 32) ? (n / 32) : 1;
      ULong i;
      for (i = 0; i < n; i += step) {
         Addr ip = exec_ring[(lo + i) % exec_cap].ip;
         if (ip) (void)VG_(get_filename_linenum)(ep, ip, &sfn, &sdir, &ln);
      }
   }
   if (store_ring && g_store_seq > 0) {
      ULong lo = (g_store_seq > store_cap) ? (g_store_seq - store_cap) : 0;
      ULong n  = g_store_seq - lo;
      ULong step = (n > 32) ? (n / 32) : 1;
      ULong i;
      for (i = 0; i < n; i += step) {
         Addr ip = store_ring[(lo + i) % store_cap].ip;
         if (ip) (void)VG_(get_filename_linenum)(ep, ip, &sfn, &sdir, &ln);
      }
      /* Also check the first few execs after fork (where child returns to app) */
      if (exec_ring && g_exec_seq > 0) {
         ULong lo_e = (g_exec_seq > exec_cap) ? (g_exec_seq - exec_cap) : 0;
         ULong k, lim = (g_exec_seq - lo_e < 64) ? (g_exec_seq - lo_e) : 64;
         for (k = 0; k < lim; k++) {
            Addr ip = exec_ring[(lo_e + k) % exec_cap].ip;
            if (ip) (void)VG_(get_filename_linenum)(ep, ip, &sfn, &sdir, &ln);
         }
      }
   }
}

static void rw_take_live_snapshot ( ThreadId tid, const HChar* path_override,
                                    const HChar* reason )
{
   Bool prev_rec    = rw_recording;
   ULong prev_view  = cur_view_exec;
   ULong prev_mseq  = mem_store_seq;
   const HChar* prev_reason = rw_last_reason;
   HChar pbuf[512];

   rw_recording = False;
   rw_invalidate_page_cache();
   if (tid >= 1 && tid < VG_N_THREADS) {
      stop_regs     = VG_(threads)[tid].arch.vex;
      stop_regs_tid = tid;
      has_stop_regs = True;
   }
   rw_ensure_debuginfo_loaded();
   rw_refresh_dwarf_cache();
   cur_view_exec = g_exec_seq;
   mem_store_seq = g_store_seq;
   rw_last_reason = reason ? reason : "snapshot";
   rw_snap_count++;
   if (path_override && path_override[0]) {
      VG_(snprintf)(pbuf, sizeof(pbuf), "%s", path_override);
   } else if (clo_save_file && clo_save_file[0]) {
      VG_(snprintf)(pbuf, sizeof(pbuf), "%s.snap%u.rw", clo_save_file, rw_snap_count);
   } else {
      VG_(snprintf)(pbuf, sizeof(pbuf), "rewind.%%p.snap%u.rw", rw_snap_count);
   }
   rw_save_trace(pbuf);

   rw_last_reason = prev_reason;
   cur_view_exec  = prev_view;
   mem_store_seq  = prev_mseq;
   rw_recording   = prev_rec;
}

static Bool rw_handle_client_request ( ThreadId tid, UWord* arg, UWord* ret )
{
   switch ((UInt)arg[0]) {
      case VG_USERREQ__REWIND_START:
         rw_recording = True;
         *ret = 1;
         return True;
      case VG_USERREQ__REWIND_STOP:
         rw_recording = False;
         *ret = 1;
         return True;
      case VG_USERREQ__REWIND_SAVE: {
         const HChar* u_path = (const HChar*)arg[1];
         HChar kpath[256];
         UInt k = 0;
         kpath[0] = '\0';
         if (u_path) {
            while (k + 1 < sizeof(kpath) && VG_(zos_readable)((Addr)(u_path + k), 1)) {
               HChar c = u_path[k];
               if (c == '\0') break;
               kpath[k++] = c;
            }
            kpath[k] = '\0';
         }
         rw_take_live_snapshot(tid, kpath[0] ? kpath : NULL, "VALGRIND_REWIND_SAVE");
         *ret = 1;
         return True;
      }
      case VG_USERREQ__REWIND_MARK: {
         const HChar* u_name = (const HChar*)arg[1];
         HChar kname[32];
         UInt k = 0;
         kname[0] = '\0';
         if (u_name) {
            while (k + 1 < sizeof(kname) && VG_(zos_readable)((Addr)(u_name + k), 1)) {
               HChar c = u_name[k];
               if (c == '\0') break;
               kname[k++] = c;
            }
            kname[k] = '\0';
         }
         if (kname[0]) {
            ULong prev_view = cur_view_exec, prev_ms = mem_store_seq;
            cur_view_exec = g_exec_seq;
            mem_store_seq = g_store_seq;
            rw_cmd_mark(kname);
            cur_view_exec = prev_view;
            mem_store_seq = prev_ms;
         }
         *ret = 1;
         return True;
      }
      default:
         return False;
   }
}

static void rw_atfork_child ( ThreadId tid )
{
   UInt i;
   (void)tid;
   rw_invalidate_page_cache();
   if (spill_fd >= 0) { VG_(close)(spill_fd); spill_fd = -1; }
   spill_path[0]   = '\0';
   spill_count     = 0;
   g_exec_seq      = 0;
   g_store_seq     = 0;
   g_noop_elided   = 0;
   g_reg_seq       = 0;
   g_sys_seq       = 0;
   rw_session_ran  = False;
   rw_stop_at_done = False;
   rw_stop_at_hits = 0;
   rw_snap_count   = 0;
   cur_view_exec   = 0;
   mem_store_seq   = 0;
   for (i = 0; i < VG_N_THREADS; i++) {
      if (t_exec_seq) t_exec_seq[i] = 0;
      if (sys_stage) { sys_stage[i].addr = 0; sys_stage[i].len = 0; sys_stage[i].name = NULL; }
   }
   if (sys_ring) {
      Bool prev_rec = rw_recording;
      rw_recording = True;
      rw_record_event(tid, RW_EV_ZOS, "PROC",
                      (ULong)(UInt)VG_(getpid)(), (ULong)(UInt)VG_(getppid)(),
                      0, 0, 0U, "fork child", 0);
      rw_recording = prev_rec;
   }
}

static void rw_enter_session ( Int fatalsig, Long exit_rc, ThreadId stop_tid,
                               const HChar* reason )
{
   UInt i;
   if (fatalsig > 0 && rw_recording) {
      const HChar* sn = VG_(signame)(fatalsig);
      rw_record_event(stop_tid, RW_EV_SIGNAL, sn ? sn : "SIG",
                      (ULong)(UInt)fatalsig, 0, 0, 0, 0, "fatal", 0);
   }
   rw_recording    = False;
   rw_invalidate_page_cache();
   rw_live_backup_begin();
   rw_ensure_debuginfo_loaded();
   rw_refresh_dwarf_cache();
   rw_session_ran  = True;
   rw_in_stop_at    = (reason != NULL);
   rw_continue_req  = False;
   rw_quit_req      = False;
   rw_last_fatalsig = fatalsig;
   rw_last_exit_rc  = exit_rc;
   rw_last_reason   = reason;
   cur_view_exec    = g_exec_seq;
   mem_store_seq    = g_store_seq;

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
      if (reason && has_stop_regs && (!er || er->ip != (Addr)stop_regs.guest_IA)) {
         DiEpoch ep = VG_(current_DiEpoch)();
         VG_(umsg)("Stop location:\n");
         VG_(umsg)("  [seq=%llu store=%llu T%u] %s\n",
                   cur_view_exec, g_store_seq, (UInt)stop_regs_tid,
                   VG_(describe_IP)(ep, (Addr)stop_regs.guest_IA, NULL));
         rw_print_source_lines((Addr)stop_regs.guest_IA, 2);
         rw_print_bt_at((Addr)stop_regs.guest_IA, (Addr)stop_regs.guest_r4,
                        (Addr)stop_regs.guest_r7, stop_regs_tid);
      } else if (er) {
         VG_(umsg)("Stop location:\n");
         rw_print_loc(cur_view_exec, er);
         rw_print_source_lines(er->ip, 2);
         rw_print_bt_at(er->ip, er->sp, er->lr, er->tid);
      }
      if (fatalsig == VKI_SIGSEGV || fatalsig == VKI_SIGBUS || fatalsig == VKI_SIGFPE)
         rw_auto_blame();
      if (clo_dump_last > 0)
         rw_cmd_hist(clo_dump_last);
      if (fatalsig > 0)
         rw_cmd_stores(8);
   }

   for (i = 0; i < clo_n_watches; i++) {
      Addr wa = clo_watches[i].addr;
      SizeT wsz = clo_watches[i].sz;
      if (clo_watches[i].sym) {
         SizeT vsz = 0;
         if (!rw_resolve_var(clo_watches[i].sym, &wa, &vsz, NULL)) {
            VG_(umsg)("watch: variable '%s' not found.\n", clo_watches[i].sym);
            continue;
         }
         if (!wsz) wsz = vsz ? vsz : 8;
      }
      rw_cmd_who(wa, wsz ? wsz : 8, 20);
   }

   if (clo_save_file && !reason) {
      rw_save_trace(clo_save_file);
      clo_save_file = NULL;
   }

   if (clo_commands)
      rw_run_scripted(clo_commands);
   if (clo_interactive)
      rw_run_repl();

   /* Restore EVERY byte modified during rewind back to its exact live value
      at session entry (preserves LE stdout/latches mutated natively after the
      last logged VEX store). */
   rw_live_backup_restore();
   mem_store_seq = g_store_seq;

   if (reason) {
      if (clo_save_file && rw_quit_req) {
         rw_save_trace(clo_save_file);
         clo_save_file = NULL;
      }
      rw_in_stop_at = False;
      if (rw_continue_req || (!rw_quit_req && !clo_interactive)) {
         VG_(umsg)("Resuming execution from '%s'...\n", reason);
         if (clo_stop_at_target > 0) clo_commands = NULL;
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

static void emit_sync_splr ( IRSB* sbOut )
{
   IRTemp t_sp = newIRTemp(sbOut->tyenv, Ity_I64);
   IRTemp t_lr = newIRTemp(sbOut->tyenv, Ity_I64);
   IRDirty* ds;
   addStmtToIRSB(sbOut, IRStmt_WrTmp(
      t_sp, IRExpr_Get(offsetof(VexGuestS390XState, guest_r4), Ity_I64)));
   addStmtToIRSB(sbOut, IRStmt_WrTmp(
      t_lr, IRExpr_Get(offsetof(VexGuestS390XState, guest_r7), Ity_I64)));
   ds = unsafeIRDirty_0_N(
           2, "rw_sync_splr",
           VG_(fnptr_to_fnentry)(&rw_sync_splr),
           mkIRExprVec_2(IRExpr_RdTmp(t_sp), IRExpr_RdTmp(t_lr)));
   addStmtToIRSB(sbOut, IRStmt_Dirty(ds));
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
   Addr   cur_sb_cia = 0;
   Bool   bb_logged = False;
   Bool   splr_synced = False;
   const HChar* last_src_fn = NULL;
   UInt   last_src_ln = 0;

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
            Bool is_stop_hit = (clo_stop_at_fn[0] && is_fn_entry
                                && VG_(strcmp)(fn, clo_stop_at_fn) == 0);
            Bool log_this_imark = False;

            cur_sb_cia = cia;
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

            if (is_stop_hit) {
               log_this_imark = True;
            } else if (is_app) {
               if (clo_trace_mode == RW_TRACE_INSN) {
                  log_this_imark = True;
               } else {
                  const HChar *sfn = NULL, *sdir = NULL;
                  UInt sln = 0;
                  Bool has_line = VG_(get_filename_linenum)(ep, cia, &sfn, &sdir, &sln)
                                  && sln > 0;
                  Bool line_changed = has_line
                                      && (!last_src_fn || !sfn
                                          || VG_(strcmp)(last_src_fn, sfn) != 0
                                          || sln != last_src_ln);
                  if (has_line) {
                     last_src_fn = sfn;
                     last_src_ln = sln;
                  }
                  if (clo_trace_mode == RW_TRACE_BB)
                     log_this_imark = (!bb_logged || is_fn_entry || line_changed);
                  else
                     log_this_imark = (is_fn_entry || line_changed || (!bb_logged && !has_line));
               }
            }

            if (log_this_imark) {
               IRTemp t_sp = newIRTemp(sbOut->tyenv, Ity_I64);
               IRTemp t_lr = newIRTemp(sbOut->tyenv, Ity_I64);
               IRDirty* di;
               bb_logged   = True;
               splr_synced = True;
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
            }

            /* Snapshot all 16 GPRs at function entries for historical regs & calls */
            if (is_app && is_fn_entry) {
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

            if (is_stop_hit) {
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

         case Ist_Put: {
            Int off = st->Ist.Put.offset;
            if (off == offsetof(VexGuestS390XState, guest_r4)
                || off == offsetof(VexGuestS390XState, guest_r7))
               splr_synced = False;
            addStmtToIRSB(sbOut, st);
            break;
         }

         case Ist_Store: {
            IRExpr* addr = st->Ist.Store.addr;
            IRExpr* data = st->Ist.Store.data;
            IRType  ty   = typeOfIRExpr(tyenv, data);
            SizeT   sz   = (SizeT)sizeofIRType(ty);
            IRExpr* val64 = expr_to_u64(sbOut, data, ty);
            if (!splr_synced) {
               emit_sync_splr(sbOut);
               splr_synced = True;
            }
            if (val64) {
               IRDirty* di = unsafeIRDirty_0_N(
                  0, "rw_log_store",
                  VG_(fnptr_to_fnentry)(&rw_log_store),
                  mkIRExprVec_4(addr, val64, mkIRExpr_HWord(sz),
                                mkIRExpr_HWord(cur_sb_cia)));
               addStmtToIRSB(sbOut, IRStmt_Dirty(di));
               addStmtToIRSB(sbOut, st);
            } else if (sz == 16) {
               IRDirty* dpre = unsafeIRDirty_0_N(
                  3, "rw_log_mem_pre",
                  VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
                  mkIRExprVec_3(addr, mkIRExpr_HWord(16),
                                mkIRExpr_HWord(cur_sb_cia)));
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
            if (!splr_synced) {
               emit_sync_splr(sbOut);
               splr_synced = True;
            }
            IRDirty* dpre = unsafeIRDirty_0_N(
               3, "rw_log_mem_pre",
               VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
               mkIRExprVec_3(sg->addr, mkIRExpr_HWord(sz),
                             mkIRExpr_HWord(cur_sb_cia)));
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
            if (!splr_synced) {
               emit_sync_splr(sbOut);
               splr_synced = True;
            }
            IRDirty* dpre = unsafeIRDirty_0_N(
               3, "rw_log_mem_pre",
               VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
               mkIRExprVec_3(cas->addr, mkIRExpr_HWord(sz),
                             mkIRExpr_HWord(cur_sb_cia)));
            IRDirty* dpost = unsafeIRDirty_0_N(
               0, "rw_log_mem_post",
               VG_(fnptr_to_fnentry)(&rw_log_mem_post),
               mkIRExprVec_0());
            addStmtToIRSB(sbOut, IRStmt_Dirty(dpre));
            addStmtToIRSB(sbOut, st);
            addStmtToIRSB(sbOut, IRStmt_Dirty(dpost));
            break;
         }

         case Ist_Dirty: {
            /* Log writes performed by VEX dirty helpers (notably z/OS native
               decimal instructions AP/SP/MP/DP/ZAP/PACK/UNPK/MVO/SRP/ED/PKA)
               so COBOL packed-decimal mutations are recorded in the undo log. */
            IRDirty* d = st->Ist.Dirty.details;
            if (d->mAddr && d->mSize > 0 && d->mSize <= 32
                && (d->mFx == Ifx_Write || d->mFx == Ifx_Modify)) {
               if (!splr_synced) {
                  emit_sync_splr(sbOut);
                  splr_synced = True;
               }
               IRDirty* dpre = unsafeIRDirty_0_N(
                  3, "rw_log_mem_pre",
                  VG_(fnptr_to_fnentry)(&rw_log_mem_pre),
                  mkIRExprVec_3(d->mAddr, mkIRExpr_HWord((SizeT)d->mSize),
                                mkIRExpr_HWord(cur_sb_cia)));
               IRDirty* dpost = unsafeIRDirty_0_N(
                  0, "rw_log_mem_post",
                  VG_(fnptr_to_fnentry)(&rw_log_mem_post),
                  mkIRExprVec_0());
               if (d->guard) {
                  dpre->guard  = d->guard;
                  dpost->guard = d->guard;
               }
               addStmtToIRSB(sbOut, IRStmt_Dirty(dpre));
               addStmtToIRSB(sbOut, st);
               addStmtToIRSB(sbOut, IRStmt_Dirty(dpost));
            } else {
               addStmtToIRSB(sbOut, st);
            }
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
   const HChar* optval = NULL;
   Bool fast_mode = False;
   if      VG_BINT_CLO(arg, "--exec-log",        clo_exec_log,  1024, 16777216) {}
   else if VG_BINT_CLO(arg, "--store-log",       clo_store_log, 1024, 33554432) {}
   else if VG_BINT_CLO(arg, "--reg-log",         clo_reg_log,   256,  1048576)  {}
   else if VG_BINT_CLO(arg, "--heap-log",        clo_heap_log,  256,  1048576)  {}
   else if VG_BINT_CLO(arg, "--sys-log",         clo_sys_log,   256,  262144)   {}
   else if VG_BINT_CLO(arg, "--dump-last",       clo_dump_last, 0,    64)       {}
   else if VG_BOOL_CLO(arg, "--dump-on-exit",    clo_dump_on_exit)              {}
   else if VG_BOOL_CLO(arg, "--dump-on-nonzero", clo_dump_on_nonzero)           {}
   else if VG_BOOL_CLO(arg, "--app-only",        clo_app_only)                  {}
   else if VG_BOOL_CLO(arg, "--fast",            fast_mode) {
      if (fast_mode) {
         clo_trace_mode = RW_TRACE_BB;
         clo_app_only   = True;
      } else {
         clo_trace_mode = RW_TRACE_INSN;
         clo_app_only   = False;
      }
   }
   else if VG_STR_CLO (arg, "--trace-mode",      optval) {
      if (VG_(strcmp)(optval, "insn") == 0)      clo_trace_mode = RW_TRACE_INSN;
      else if (VG_(strcmp)(optval, "bb") == 0)   clo_trace_mode = RW_TRACE_BB;
      else if (VG_(strcmp)(optval, "line") == 0) clo_trace_mode = RW_TRACE_LINE;
      else return False;
   }
   else if VG_BOOL_CLO(arg, "--interactive",     clo_interactive)               {}
   else if VG_STR_CLO (arg, "--commands",        clo_commands)                  {}
   else if VG_STR_CLO (arg, "--save",            clo_save_file)                 {}
   else if VG_STR_CLO (arg, "--compress",        optval) {
      if (!optval || VG_(strcmp)(optval, "auto") == 0)     clo_compress = 2;
      else if (VG_(strcmp)(optval, "yes") == 0)            clo_compress = 1;
      else if (VG_(strcmp)(optval, "no") == 0)             clo_compress = 0;
      else return False;
   }
   else if VG_STR_CLO (arg, "--spill-dir",       clo_spill_dir)                 {}
   else if VG_BINT_CLO (arg, "--spill-max",      clo_spill_max_mb, 0, 1048576)  {}
   else if VG_BINT_CLO (arg, "--max-mem-mb",     clo_max_mem_mb, 1, 256)        {}
   else if VG_STR_CLO (arg, "--spill",           optval) {
      if (optval && VG_(strcmp)(optval, "yes") == 0)      clo_spill_dir = "/tmp";
      else if (optval && VG_(strcmp)(optval, "no") == 0)  clo_spill_dir = NULL;
      else return False;
   }
   else if VG_STR_CLO (arg, "--snapshot-sig",    optval) {
      if (optval) {
         Int sv = 0;
         if (VG_(strcmp)(optval, "USR1") == 0 || VG_(strcmp)(optval, "SIGUSR1") == 0)
            sv = VKI_SIGUSR1;
         else if (VG_(strcmp)(optval, "USR2") == 0 || VG_(strcmp)(optval, "SIGUSR2") == 0)
            sv = VKI_SIGUSR2;
         else
            sv = (Int)parse_val(optval, NULL);
         if (sv > 0 && sv <= 64) clo_snapshot_sig = sv;
      }
   }
   else if (VG_STR_CLO (arg, "--record-sig", optval)
            || VG_STR_CLO (arg, "--record-on-signal", optval)) {
      if (optval) {
         Int sv = 0;
         if (VG_(strcmp)(optval, "USR1") == 0 || VG_(strcmp)(optval, "SIGUSR1") == 0)
            sv = VKI_SIGUSR1;
         else if (VG_(strcmp)(optval, "USR2") == 0 || VG_(strcmp)(optval, "SIGUSR2") == 0)
            sv = VKI_SIGUSR2;
         else
            sv = (Int)parse_val(optval, NULL);
         if (sv > 0 && sv <= 64) clo_record_sig = sv;
      }
   }
   else if VG_STR_CLO (arg, "--stop-at",         clo_stop_at) {
      if (clo_stop_at) {
         const HChar* colon = VG_(strchr)(clo_stop_at, ':');
         if (colon) {
            SizeT n = (SizeT)(colon - clo_stop_at);
            if (n >= sizeof(clo_stop_at_fn)) n = sizeof(clo_stop_at_fn) - 1;
            VG_(memcpy)(clo_stop_at_fn, clo_stop_at, n);
            clo_stop_at_fn[n] = '\0';
            clo_stop_at_target = parse_val(colon + 1, NULL);
         } else {
            VG_(snprintf)(clo_stop_at_fn, sizeof(clo_stop_at_fn), "%s", clo_stop_at);
            clo_stop_at_target = 1;
         }
      }
   }
   else if VG_STR_CLO (arg, "--record-from",     clo_record_from)               {}
   else if VG_STR_CLO (arg, "--watch",           optval) {
      if (clo_n_watches < MAX_WATCHES && optval) {
         const HChar* q = NULL;
         Bool ok = False;
         if (rw_is_ident_start(*optval)) {
            clo_watches[clo_n_watches].addr = 0;
            clo_watches[clo_n_watches].sz   = 0;
            clo_watches[clo_n_watches].sym  = optval;
            clo_n_watches++;
         } else {
            Addr  a  = (Addr)parse_val_checked(optval, &q, &ok);
            SizeT sz;
            if (!ok) return False;
            sz = (q && *q == ':') ? (SizeT)parse_val(q + 1, NULL) : 8;
            if (sz == 0) sz = 8;
            clo_watches[clo_n_watches].addr = a;
            clo_watches[clo_n_watches].sz   = sz;
            clo_watches[clo_n_watches].sym  = NULL;
            clo_n_watches++;
         }
      }
   }
   else
      return VG_(replacement_malloc_process_cmd_line_option)(arg);
   return True;
}

static void rw_print_usage ( void )
{
   VG_(printf)(
"    --exec-log=<N>            exec events to retain in ring buffer [262144]\n"
"    --store-log=<N>           memory stores to retain in undo log [1048576]\n"
"    --reg-log=<N>             function-entry GPR snapshots to retain [65536]\n"
"    --heap-log=<N>            heap alloc/free records to retain [65536]\n"
"    --sys-log=<N>             syscall write events to retain [16384]\n"
"    --trace-mode=insn|bb|line execution logging granularity [insn]\n"
"    --fast=no|yes             shortcut for --trace-mode=bb --app-only=yes [no]\n"
"    --app-only=no|yes         skip logging LE/system insns (all stores kept) [no]\n"
"    --record-from=<func>      defer recording until first entry to <func>\n"
"    --save=<file.rw>          write self-contained trace (%%p expands to PID)\n"
"    --compress=auto|yes|no    compress .rw trace blocks [auto (>=256KB)]\n"
"    --spill-dir=<dir>         spill wrapped stores to disk for unbounded recording\n"
"    --spill-max=<MB>          cap spill file size in MiB [0 = unlimited]\n"
"    --max-mem-mb=<MB>         max memory snapshot size in .rw [8, max 256]\n"
"    --spill=no|yes            shortcut for --spill-dir=/tmp [no]\n"
"    --snapshot-sig=USR1|USR2  dump non-stopping .rw flight snapshot on signal\n"
"    --record-on-signal=SIG    standby daemon mode: start paused, toggle recording on SIG\n"
"    --dump-last=<N>           source lines to show on crash/stop [16]\n"
"    --dump-on-exit=no|yes     print rewind summary on normal exit [no]\n"
"    --dump-on-nonzero=no|yes  print rewind summary on non-zero exit [no]\n"
"    --watch=<var|0xADDR[:SZ]> dump reverse write history for var/ADDR on stop\n"
"    --stop-at=<func>[:N]      stop on Nth entry to <func> (0=every hit, c resumes)\n"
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
   exec_cap     = clo_exec_log;
   store_cap    = clo_store_log;
   reg_cap      = clo_reg_log;
   heap_cap     = clo_heap_log;
   sys_cap      = clo_sys_log;
   exec_ring    = VG_(calloc)("rw.exec_ring",  exec_cap,  sizeof(ExecRec));
   store_ring   = VG_(calloc)("rw.store_ring", store_cap, sizeof(StoreRec));
   reg_ring     = VG_(calloc)("rw.reg_ring",   reg_cap,   sizeof(RegSnap));
   heap_ring    = VG_(calloc)("rw.heap_ring",  heap_cap,  sizeof(HeapRec));
   sys_ring     = VG_(calloc)("rw.sys_ring",   sys_cap,   sizeof(SysRec));
   live_heap_ht = VG_(HT_construct)("rw.live_heap");
   quar_ring    = VG_(calloc)("rw.quar_ring",  RW_QUAR_MAX_BLOCKS, sizeof(QuarEnt));
   t_exec_seq   = VG_(calloc)("rw.t_exec_seq", VG_N_THREADS, sizeof(ULong));
   t_ip         = VG_(calloc)("rw.t_ip",       VG_N_THREADS, sizeof(Addr));
   t_sp         = VG_(calloc)("rw.t_sp",       VG_N_THREADS, sizeof(Addr));
   t_lr         = VG_(calloc)("rw.t_lr",       VG_N_THREADS, sizeof(Addr));
   sys_stage    = VG_(calloc)("rw.sys_stage",  VG_N_THREADS, sizeof(SysStage));
   if (clo_record_from || clo_record_sig > 0)
      rw_recording = False;
   if (clo_record_sig > 0) {
      const HChar* sn = VG_(signame)(clo_record_sig);
      VG_(umsg)("Rewind standby mode: recording paused until %s toggles capture ON/OFF.\n",
                sn ? sn : "signal");
   }
   VG_(track_pre_mem_write)      (rw_pre_mem_write);
   VG_(track_post_mem_write)     (rw_post_mem_write);
   VG_(track_die_mem_munmap)     (rw_die_mem_munmap);
   VG_(track_change_mem_mprotect)(rw_change_mem_mprotect);
   VG_(track_new_mem_mmap)       (rw_new_mem_mmap);
   VG_(track_zos_native_post)    (rw_zos_native_post);
   VG_(track_pre_deliver_signal) (rw_on_signal);
   VG_(zos_set_sig_intercept_cb) (rw_on_signal_intercept);
   VG_(zos_set_event_cb)         (rw_on_zos_event);
   VG_(atfork)                   (NULL, NULL, rw_atfork_child);
   if (sys_ring) {
      Bool prev_rec = rw_recording;
      rw_recording = True;
      rw_record_event(1, RW_EV_ZOS, "PROC",
                      (ULong)(UInt)VG_(getpid)(), (ULong)(UInt)VG_(getppid)(),
                      0, 0, 0U, "process start", 0);
      rw_recording = prev_rec;
   }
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
           || clo_commands || clo_save_file || clo_n_watches > 0)) {
      rw_enter_session(fatalsig, exit_rc, stop_tid, NULL);
   } else if (!rw_session_ran && VG_(clo_verbosity) >= 1) {
      VG_(umsg)("Recorded %llu insns, %llu stores (pass --interactive=yes or "
                "--dump-on-exit=yes to inspect).\n",
                g_exec_seq, g_store_seq);
   }
   if (spill_fd >= 0) {
      VG_(close)(spill_fd);
      spill_fd = -1;
      if (spill_path[0]) VG_(unlink)(spill_path);
   }
}

static void rw_pre_clo_init ( void )
{
   VG_(details_name)            ("Rewind");
   VG_(details_version)         ("0.15");
   VG_(details_description)     ("a VEX time-travel & reverse-watchpoint debugger for z/OS");
   VG_(details_copyright_author)("Copyright (C) 2026 zopencommunity/valgrindport, GNU GPL'd.");
   VG_(details_bug_reports_to)  (VG_BUGS_TO);
   VG_(details_avg_translation_sizeB)(400);

   VG_(basic_tool_funcs)        (rw_post_clo_init,
                                 rw_instrument,
                                 rw_fini);
   VG_(needs_var_info)          ();
   VG_(needs_client_requests)   (rw_handle_client_request);
   VG_(needs_command_line_options)(rw_process_cmd_line_option,
                                   rw_print_usage,
                                   rw_print_debug_usage);
   VG_(needs_malloc_replacement)(rw_malloc,
                                 rw___builtin_new,
                                 rw___builtin_new_aligned,
                                 rw___builtin_vec_new,
                                 rw___builtin_vec_new_aligned,
                                 rw_memalign,
                                 rw_calloc,
                                 rw_free,
                                 rw___builtin_delete,
                                 rw___builtin_delete_aligned,
                                 rw___builtin_vec_delete,
                                 rw___builtin_vec_delete_aligned,
                                 rw_realloc,
                                 rw_malloc_usable_size,
                                 0);
}

VG_DETERMINE_INTERFACE_VERSION(rw_pre_clo_init)
