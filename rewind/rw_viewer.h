/*--------------------------------------------------------------------*/
/*--- Internal shared interface for valgrind-rewind, DAP, and GDB  ---*/
/*---                                                  rw_viewer.h ---*/
/*--------------------------------------------------------------------*/

#ifndef RW_VIEWER_H
#define RW_VIEWER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "rw_format.h"

#define RW_STORE_SYSCALL 0x01U
#define RW_MAX_MARKS     32
#define RW_MAX_FRAMES    32
#define RW_DIFF_MAX      512

typedef struct {
   uint64_t exec_seq;
   uint64_t ip;
   uint64_t sp;
   uint64_t lr;
   uint32_t tid;
} RwFrame;

typedef struct {
   char     name[32];
   uint64_t exec_seq;
   uint64_t store_seq;
} Bookmark;

typedef struct {
   uint32_t path_str;
   uint32_t len;
   char*    data;
} SrcEntry;

typedef struct {
   uint64_t addr;
   uint64_t sz;
   uint32_t type_idx;
   bool     is_local;
   bool     is_addr_of;
} RwEvalRes;

typedef struct {
   RwFileHeader    hdr;
   bool            swap_endian;
   bool            guest_be;
   char*           strtab;
   RwFileSym*      syms;
   RwFileVar*      vars;
   RwFileType*     types;
   RwFileField*    fields;
   RwFileExec*     execs;
   RwFileStore*    stores;
   RwFileReg*      regs;
   RwFileHeap*     heaps;
   RwFileSys*      syss;
   RwFileMemChunk* mems;
   SrcEntry*       srcs;

   /* On-load O(hits) 64-byte-line store index (not persisted in .rw) */
   uint32_t*       store_line_head; /* 65536 hash buckets -> latest store idx or UINT32_MAX */
   uint32_t*       store_prev_line; /* n_store entries -> previous store idx in bucket */

   uint64_t        cur_view_exec;
   uint64_t        mem_store_seq;
   uint64_t        last_watch_a;
   uint64_t        last_watch_sz;
   Bookmark        marks[RW_MAX_MARKS];
   uint32_t        n_marks;
   RwFrame         frames[RW_MAX_FRAMES];
   uint32_t        n_frames;
   uint32_t        cur_frame;
   uint64_t        frames_exec_seq;
   char            loaded_path[512];
} Trace;

/* Output stream for CLI commands (stdout normally; redirected to tmpfile
   when capturing output for DAP Debug Console or GDB 'monitor'). */
extern FILE* rw_out;

/* Core trace lifecycle & queries */
bool              rw_trace_load      ( Trace* t, const char* path );
void              rw_trace_free      ( Trace* t );
const char*       rw_tstr            ( const Trace* t, uint32_t off );
const char*       rw_basename        ( const char* p );
const RwFileSym*  rw_find_sym        ( const Trace* t, uint64_t ip );
void              rw_describe_ip     ( const Trace* t, uint64_t ip, char* out, size_t cap );
uint64_t          rw_min_exec_seq    ( const Trace* t );
uint64_t          rw_min_store_seq   ( const Trace* t );
const RwFileExec* rw_get_exec        ( const Trace* t, uint64_t seq );
const RwFileStore* rw_get_store      ( const Trace* t, uint64_t sseq );
const RwFileStore* rw_find_prev_write( const Trace* t, uint64_t addr, uint64_t sz,
                                       uint64_t from_seq, bool has_cond,
                                       bool cond_eq, uint64_t cond_val );
bool              rw_vmem_read_byte  ( Trace* t, uint64_t addr, uint8_t* out );
bool              rw_vmem_read_val   ( Trace* t, uint64_t addr, size_t sz, uint64_t* out );
void              rw_sync_memory_to  ( Trace* t, uint64_t target );
void              rw_goto_exec       ( Trace* t, uint64_t seq );
bool              rw_ranges_overlap  ( uint64_t a1, uint64_t n1, uint64_t a2, uint64_t n2 );
uint64_t          rw_get_active_gpr  ( const Trace* t, uint32_t r );
const RwFileVar*  rw_find_var        ( const Trace* t, const char* name );
const RwFileType* rw_get_type        ( const Trace* t, uint32_t tidx );
uint32_t          rw_build_frames    ( Trace* t );
const RwFrame*    rw_active_frame    ( Trace* t );
bool              rw_resolve_var_at  ( const Trace* t, const char* name,
                                       uint64_t ip, uint64_t sp,
                                       uint64_t* addr_out, uint64_t* sz_out,
                                       uint32_t* type_out, bool* is_local_out );
bool              rw_eval_cexpr      ( Trace* t, const char* expr, const char** endp,
                                       RwEvalRes* out, char* err, size_t err_cap );
bool              rw_eval_cexpr_at   ( Trace* t, const char* expr, const char** endp,
                                       uint64_t ip, uint64_t sp,
                                       RwEvalRes* out, char* err, size_t err_cap );
void              rw_fmt_typed_val   ( Trace* t, char* buf, size_t cap,
                                       uint64_t addr, uint64_t sz,
                                       uint32_t type_idx, uint32_t depth );
void              rw_step_lines      ( Trace* t, int64_t delta, bool skip_callees );
bool              rw_step_out_fwd    ( Trace* t );
bool              rw_step_out_rev    ( Trace* t );
uint32_t          rw_list_tids       ( const Trace* t, uint32_t* out, uint32_t max_t );

/* Execute any rewind> command and capture its text output into a malloc'd string */
char*             rw_exec_cmd_capture( Trace* t, const char* cmdline );

/* Protocol servers */
int               rw_run_dap         ( const char* initial_trace_path );
int               rw_run_gdb         ( const char* trace_path, int port );

#endif /* RW_VIEWER_H */
