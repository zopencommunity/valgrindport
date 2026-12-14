/*--------------------------------------------------------------------*/
/*--- Rewind persistent trace file format (.rw)        rw_format.h ---*/
/*--- Shared by rewind/rw_main.c and standalone valgrind-rewind.   ---*/
/*--------------------------------------------------------------------*/

#ifndef RW_FORMAT_H
#define RW_FORMAT_H

#define RW_FILE_MAGIC_0  0x5A525731U  /* "ZRW1" */
#define RW_FILE_VERSION  1U
#define RW_ENDIAN_MAGIC  0x01020304U
#define RW_MEM_CHUNK_SZ  64U
#define RW_MEM_CHUNK_MASK (~(unsigned long long)(RW_MEM_CHUNK_SZ - 1U))

/* Uses only fixed-width integer types; callers define RW_U8/U16/U32/U64/I64
   before including this header (or standard <stdint.h> types are used). */
#ifndef RW_U64
#include <stdint.h>
typedef uint8_t  rw_u8;
typedef uint16_t rw_u16;
typedef uint32_t rw_u32;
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
   rw_u64 g_sys_seq;      /* total syscall events */

   rw_u64 stop_ia;        /* guest IA at stop */
   rw_u64 stop_gpr[16];   /* guest r0..r15 at stop */

   rw_u32 strtab_bytes;   /* byte length of string table */
   rw_u32 n_syms;         /* number of RwFileSym entries */
   rw_u32 n_vars;         /* number of RwFileVar entries */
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
   rw_u64 addr;
   rw_u64 sz;
   rw_u32 name_str;
   rw_u32 flags;          /* bit 0: is_local */
} RwFileVar;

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
   rw_u64 addr;
   rw_u64 len;
   rw_u64 first8;         /* first up to 8 bytes written (BE) */
   rw_u32 name_str;
   rw_u32 tid;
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
