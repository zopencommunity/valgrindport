/* SPDX-License-Identifier: GPL-2.0-or-later */
/*--------------------------------------------------------------------*/
/*--- Rewind persistent trace file format (.rw)        rw_format.h ---*/
/*--- Shared by rewind/rw_main.c and standalone valgrind-rewind.   ---*/
/*--------------------------------------------------------------------*/

#ifndef RW_FORMAT_H
#define RW_FORMAT_H

#define RW_FILE_MAGIC_0  0x5A525731U  /* "ZRW1" */
#define RW_FILE_VERSION  2U
#define RW_ENDIAN_MAGIC  0x01020304U
#define RW_MEM_CHUNK_SZ  64U
#define RW_MEM_CHUNK_MASK (~(unsigned long long)(RW_MEM_CHUNK_SZ - 1U))

/* RwFileHeader.flags bits (format v2 backward-compatible) */
#define RW_HDR_FLAG_GUEST_BE         (1U << 0)  /* big-endian guest (s390x-zos) */
#define RW_HDR_FLAG_STATIC_DUMP      (1U << 1)  /* loaded from static CEEDUMP / IPCS dump */
#define RW_HDR_FLAG_EXEC_WRAPPED     (1U << 2)  /* exec ring wrapped (oldest execs lost) */
#define RW_HDR_FLAG_STORE_WRAPPED    (1U << 3)  /* store log wrapped (oldest stores lost) */
#define RW_HDR_FLAG_MEM_CAPPED       (1U << 4)  /* --max-mem-mb cap dropped memory chunks */
#define RW_HDR_FLAG_RANGE_CLAMPED    (1U << 5)  /* saved range exceeded 4 KiB per-range clamp */
#define RW_HDR_FLAG_SRC_TRUNCATED    (1U << 6)  /* embedded source hit file or byte cap */
#define RW_HDR_FLAG_SPILL_CAPPED     (1U << 7)  /* --spill-max quota reached */
#define RW_HDR_FLAG_SPILL_FAILED     (1U << 8)  /* spill file open or write failed */
#define RW_HDR_FLAG_SYS_STAGED_TRUNC (1U << 9)  /* native syscall write > 64 KiB stage cap */
#define RW_HDR_FLAG_MISSING_SP       (1U << 10) /* static dump lacked SP for >=1 frame */
#define RW_HDR_FLAG_REG_WRAPPED      (1U << 11) /* function-entry reg ring wrapped */
#define RW_HDR_FLAG_HEAP_WRAPPED     (1U << 12) /* heap alloc ring wrapped */
#define RW_HDR_FLAG_SYS_WRAPPED      (1U << 13) /* syscall/event ring wrapped */

#define RW_HDR_INCOMPLETE_MASK \
   (RW_HDR_FLAG_EXEC_WRAPPED | RW_HDR_FLAG_STORE_WRAPPED | \
    RW_HDR_FLAG_MEM_CAPPED | RW_HDR_FLAG_RANGE_CLAMPED | \
    RW_HDR_FLAG_SRC_TRUNCATED | RW_HDR_FLAG_SPILL_CAPPED | \
    RW_HDR_FLAG_SPILL_FAILED | RW_HDR_FLAG_SYS_STAGED_TRUNC | \
    RW_HDR_FLAG_REG_WRAPPED | RW_HDR_FLAG_HEAP_WRAPPED | \
    RW_HDR_FLAG_SYS_WRAPPED)

/* Type kind constants (matching DI_TY_* in Coregrind) */
#define RW_TY_BASE   1U
#define RW_TY_PTR    2U
#define RW_TY_STRUCT 3U
#define RW_TY_ARRAY  4U

/* Timeline event kind constants (matching ZOS_EV_* in Coregrind) */
#define RW_EV_SYSCALL 1U
#define RW_EV_LOCK    2U
#define RW_EV_SIGNAL  3U
#define RW_EV_ZOS     4U

/* Uses only fixed-width integer types; callers define RW_U64 and
   rw_u8/u16/u32/i32/u64/i64 before including this header (or standard
   <stdint.h> types are used). */
#ifndef RW_U64
#include <stdint.h>
typedef uint8_t  rw_u8;
typedef uint16_t rw_u16;
typedef uint32_t rw_u32;
typedef int32_t  rw_i32;
typedef uint64_t rw_u64;
typedef int64_t  rw_i64;
#endif

typedef struct {
   rw_u32 magic;          /* RW_FILE_MAGIC_0 */
   rw_u32 version;        /* RW_FILE_VERSION */
   rw_u32 endian_magic;   /* RW_ENDIAN_MAGIC (0x01020304 in writer endian) */
   rw_u32 flags;          /* bit 0: guest is big-endian (1 for s390x-zos) */

   rw_u32 fatalsig;       /* fatal signal number (0 if none) */
   rw_u32 stop_tid;       /* ThreadId at stop */
   rw_i64 exit_rc;        /* exit code if normal/nonzero exit */

   rw_u32 cmd_str;        /* strtab offset: command line */
   rw_u32 reason_str;     /* strtab offset: --stop-at func name (or 0) */

   rw_u64 g_exec_seq;     /* total exec events recorded */
   rw_u64 g_store_seq;    /* total stores recorded */
   rw_u64 g_noop_elided;  /* no-op stores elided */
   rw_u64 g_reg_seq;      /* total function-entry reg snapshots */
   rw_u64 g_heap_seq;     /* total heap allocs */
   rw_u64 g_sys_seq;      /* total syscall/lock/signal events */

   rw_u64 stop_ia;        /* guest IA at stop */
   rw_u64 stop_gpr[16];   /* guest r0..r15 at stop */

   rw_u32 strtab_bytes;   /* byte length of string table */
   rw_u32 n_syms;         /* number of RwFileSym entries */
   rw_u32 n_vars;         /* number of RwFileVar entries */
   rw_u32 n_types;        /* number of RwFileType entries */
   rw_u32 n_fields;       /* number of RwFileField entries */
   rw_u32 n_exec;         /* number of RwFileExec entries */
   rw_u32 n_store;        /* number of RwFileStore entries */
   rw_u32 n_reg;          /* number of RwFileReg entries */
   rw_u32 n_heap;         /* number of RwFileHeap entries */
   rw_u32 n_sys;          /* number of RwFileSys entries */
   rw_u32 n_mem;          /* number of RwFileMemChunk entries */
   rw_u32 n_src;          /* number of RwFileSrc entries */
} RwFileHeader;

typedef struct {
   rw_u64 ip;
   rw_u32 fn_str;         /* function name (or 0) */
   rw_u32 file_str;       /* source file path (or 0) */
   rw_u32 obj_str;        /* module/object name (or 0) */
   rw_u32 line;           /* source line number (or 0) */
} RwFileSym;

typedef struct {
   rw_u64 addr;           /* global address (or 0 for frame-local) */
   rw_u64 ip_lo;          /* code range [ip_lo, ip_hi] for frame-local */
   rw_u64 ip_hi;
   rw_i64 sp_off;         /* SP-relative offset for frame-local */
   rw_u64 sz;
   rw_u32 name_str;
   rw_u32 type_idx;       /* 1-based index into RwFileType[] (0=unknown) */
   rw_u32 flags;          /* bit 0: is_local */
   rw_u32 _pad;
} RwFileVar;

typedef struct {
   rw_u32 kind;           /* RW_TY_* */
   rw_u32 sz;             /* byte size */
   rw_u32 enc;            /* 'S','U','F' for BASE */
   rw_u32 elem_type;      /* 1-based index into RwFileType[] (PTR/ARRAY) */
   rw_u32 first_field;    /* 0-based start in RwFileField[] (STRUCT) */
   rw_u32 n_fields;       /* count in RwFileField[] (STRUCT) */
   rw_u32 name_str;
   rw_u32 _pad;
} RwFileType;

typedef struct {
   rw_u32 name_str;
   rw_u32 offset;         /* byte offset inside struct/union */
   rw_u32 type_idx;       /* 1-based index into RwFileType[] */
   rw_u32 _pad;
} RwFileField;

typedef struct {
   rw_u64 seq;
   rw_u64 store_seq;
   rw_u64 ip;
   rw_u64 sp;
   rw_u64 lr;
   rw_u32 tid;
   rw_u32 _pad;
} RwFileExec;

typedef struct {
   rw_u64 store_seq;
   rw_u64 exec_seq;
   rw_u64 addr;
   rw_u64 old_val;
   rw_u64 new_val;
   rw_u64 ip;
   rw_u64 sp;
   rw_u64 lr;
   rw_u32 sys_name_str;   /* strtab offset (or 0) */
   rw_u16 sz;
   rw_u8  flags;          /* RW_STORE_SYSCALL = 0x01 */
   rw_u8  _pad;
   rw_u32 tid;
   rw_u32 _pad2;
} RwFileStore;

typedef struct {
   rw_u64 exec_seq;
   rw_u64 ip;
   rw_u32 tid;
   rw_u32 _pad;
   rw_u64 gpr[16];
} RwFileReg;

typedef struct {
   rw_u64 ptr;
   rw_u64 sz;
   rw_u64 seq;
   rw_u64 alloc_seq;
   rw_u64 free_seq;
   rw_u64 alloc_ip;
   rw_u64 free_ip;
   rw_u32 alloc_tid;
   rw_u32 free_tid;
   rw_u32 freed;
   rw_u32 _pad;
} RwFileHeap;

typedef struct {
   rw_u64 sys_seq;
   rw_u64 exec_seq;
   rw_u64 store_seq;
   rw_u64 arg0;           /* fd / addr / mutex / signo */
   rw_u64 arg1;           /* len / prot / count */
   rw_i64 ret_val;        /* return value (-1 on error, or bytes/fd) */
   rw_u64 first8;         /* first up to 8 bytes written (BE, if buffer write) */
   rw_u32 name_str;       /* syscall / lock / signal name */
   rw_u32 detail_str;     /* path / extra info (or 0) */
   rw_u32 tid;
   rw_u32 kind;           /* RW_EV_SYSCALL / LOCK / SIGNAL / ZOS */
   rw_i32 err_no;         /* errno (0 if success) */
   rw_u32 err_rsn;        /* z/OS BPX4 errno2 / JR reason code (0 if none) */
} RwFileSys;

typedef struct {
   rw_u64 base_addr;      /* 64-byte aligned guest address */
   rw_u8  data[RW_MEM_CHUNK_SZ];
} RwFileMemChunk;

typedef struct {
   rw_u32 path_str;       /* matches RwFileSym.file_str */
   rw_u32 len;            /* byte length of ASCII source text following header */
} RwFileSrc;

#endif /* RW_FORMAT_H */
