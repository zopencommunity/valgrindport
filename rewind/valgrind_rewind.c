/*--------------------------------------------------------------------*/
/*--- valgrind-rewind: standalone offline time-travel debugger     ---*/
/*--- Reads .rw traces saved by `valgrind --tool=rewind --save=`   ---*/
/*--- Works natively on z/OS, Linux, and macOS (cross-endian).     ---*/
/*--------------------------------------------------------------------*/

/*
   This file is part of zopencommunity/valgrindport (Valgrind on z/OS).
   Licensed under the GNU General Public License v3 or later.
*/

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rw_viewer.h"
#include "rw_zos.h"
#include "rw_lz.h"

FILE* rw_out = NULL;
#define printf(...) fprintf(rw_out ? rw_out : stdout, __VA_ARGS__)

/*--------------------------------------------------------------------*/
/*--- Endian swapping & EBCDIC CP1047 -> ASCII                     ---*/
/*--------------------------------------------------------------------*/

static uint16_t bswap16 ( uint16_t x )
{
   return (uint16_t)((x >> 8) | (x << 8));
}

static uint32_t bswap32 ( uint32_t x )
{
   return ((x & 0x000000FFU) << 24) | ((x & 0x0000FF00U) << 8)
        | ((x & 0x00FF0000U) >> 8)  | ((x & 0xFF000000U) >> 24);
}

static uint64_t bswap64 ( uint64_t x )
{
   return ((uint64_t)bswap32((uint32_t)(x & 0xFFFFFFFFULL)) << 32)
        | (uint64_t)bswap32((uint32_t)(x >> 32));
}

static char cp1047_to_ascii ( uint8_t c )
{
   if (c >= 0x81 && c <= 0x89) return (char)('a' + c - 0x81);
   if (c >= 0x91 && c <= 0x99) return (char)('j' + c - 0x91);
   if (c >= 0xA2 && c <= 0xA9) return (char)('s' + c - 0xA2);
   if (c >= 0xC1 && c <= 0xC9) return (char)('A' + c - 0xC1);
   if (c >= 0xD1 && c <= 0xD9) return (char)('J' + c - 0xD1);
   if (c >= 0xE2 && c <= 0xE9) return (char)('S' + c - 0xE2);
   if (c >= 0xF0 && c <= 0xF9) return (char)('0' + c - 0xF0);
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

static const char* tstr ( const Trace* t, uint32_t off )
{
   if (!t->strtab || off >= t->hdr.strtab_bytes) return "";
   return t->strtab + off;
}

static bool read_exact ( FILE* f, void* dst, size_t n )
{
   return n == 0 || fread(dst, 1, n, f) == n;
}

typedef struct {
   FILE*          f;
   uint8_t*       buf;
   size_t         pos;
   size_t         len;
} RwSrc;

static bool src_read ( RwSrc* s, void* dst, size_t n )
{
   if (n == 0) return true;
   if (s->buf) {
      if (s->pos + n > s->len) return false;
      memcpy(dst, s->buf + s->pos, n);
      s->pos += n;
      return true;
   }
   return fread(dst, 1, n, s->f) == n;
}

static void src_close ( RwSrc* s )
{
   if (s->f)   { fclose(s->f); s->f = NULL; }
   if (s->buf) { free(s->buf); s->buf = NULL; }
}

static bool decompress_zrwz ( FILE* f, uint8_t** out_buf, size_t* out_len )
{
   uint8_t hdr8[8];
   uint64_t total = 0;
   uint8_t* dst;
   size_t got = 0;
   uint8_t* cbuf = NULL;
   size_t ccap = 0;
   if (!read_exact(f, hdr8, 8)) return false;
   total = ((uint64_t)hdr8[0] << 56) | ((uint64_t)hdr8[1] << 48)
         | ((uint64_t)hdr8[2] << 40) | ((uint64_t)hdr8[3] << 32)
         | ((uint64_t)hdr8[4] << 24) | ((uint64_t)hdr8[5] << 16)
         | ((uint64_t)hdr8[6] << 8)  |  (uint64_t)hdr8[7];
   if (total < sizeof(RwFileHeader) || total > (1024ULL << 20)) return false;
   dst = (uint8_t*)malloc((size_t)total);
   if (!dst) return false;
   while (got < (size_t)total) {
      uint8_t bh[8];
      uint32_t olen, clen;
      if (!read_exact(f, bh, 8)) goto zfail;
      olen = ((uint32_t)bh[0]<<24)|((uint32_t)bh[1]<<16)|((uint32_t)bh[2]<<8)|bh[3];
      clen = ((uint32_t)bh[4]<<24)|((uint32_t)bh[5]<<16)|((uint32_t)bh[6]<<8)|bh[7];
      if (olen == 0 || got + olen > (size_t)total || clen > olen) goto zfail;
      if (clen == olen) {
         if (!read_exact(f, dst + got, olen)) goto zfail;
      } else {
         if (clen > ccap) {
            cbuf = (uint8_t*)realloc(cbuf, clen);
            if (!cbuf) goto zfail;
            ccap = clen;
         }
         if (!read_exact(f, cbuf, clen)) goto zfail;
         if (!rw_lz_decompress_block(cbuf, clen, dst + got, olen)) goto zfail;
      }
      got += olen;
   }
   free(cbuf);
   *out_buf = dst;
   *out_len = (size_t)total;
   return true;
zfail:
   free(cbuf);
   free(dst);
   return false;
}

/*--------------------------------------------------------------------*/
/*--- Trace loader                                                 ---*/
/*--------------------------------------------------------------------*/

static bool is_static_dump ( const Trace* t )
{
   return ((t->hdr.flags & RW_HDR_FLAG_STATIC_DUMP) != 0)
          || (t->hdr.g_exec_seq == 0 && t->hdr.g_store_seq == 0);
}

static size_t format_completeness_flags ( uint32_t flags, char* buf, size_t bufsz )
{
   static const struct { uint32_t bit; const char* name; } kFlags[] = {
      { RW_HDR_FLAG_EXEC_WRAPPED,     "EXEC_WRAPPED" },
      { RW_HDR_FLAG_STORE_WRAPPED,    "STORE_WRAPPED" },
      { RW_HDR_FLAG_REG_WRAPPED,      "REG_WRAPPED" },
      { RW_HDR_FLAG_HEAP_WRAPPED,     "HEAP_WRAPPED" },
      { RW_HDR_FLAG_SYS_WRAPPED,      "SYS_WRAPPED" },
      { RW_HDR_FLAG_MEM_CAPPED,       "MEM_CAPPED" },
      { RW_HDR_FLAG_RANGE_CLAMPED,    "RANGE_CLAMPED" },
      { RW_HDR_FLAG_SRC_TRUNCATED,    "SRC_TRUNCATED" },
      { RW_HDR_FLAG_SPILL_CAPPED,     "SPILL_CAPPED" },
      { RW_HDR_FLAG_SPILL_FAILED,     "SPILL_FAILED" },
      { RW_HDR_FLAG_SYS_STAGED_TRUNC, "SYS_STAGED_TRUNC" },
   };
   size_t pos = 0, i;
   buf[0] = '\0';
   for (i = 0; i < sizeof(kFlags) / sizeof(kFlags[0]); i++) {
      if (flags & kFlags[i].bit) {
         int w = snprintf(buf + pos, bufsz - pos, "%s%s",
                          pos ? ", " : "", kFlags[i].name);
         if (w > 0 && (size_t)w < bufsz - pos) pos += (size_t)w;
      }
   }
   return pos;
}

static void trace_free ( Trace* t )
{
   uint32_t i;
   if (t->srcs) {
      for (i = 0; i < t->hdr.n_src; i++) free(t->srcs[i].data);
      free(t->srcs);
   }
   free(t->mems);
   free(t->store_line_head);
   free(t->store_prev_line);
   free(t->syss);
   free(t->heaps);
   free(t->regs);
   free(t->stores);
   free(t->execs);
   free(t->fields);
   free(t->types);
   free(t->vars);
   free(t->syms);
   free(t->strtab);
   memset(t, 0, sizeof(*t));
}

#define RW_STORE_IDX_BUCKETS 65536U
static inline uint32_t rw_line_hash ( uint64_t line )
{
   return (uint32_t)((line ^ (line >> 16) ^ (line >> 32)) & (RW_STORE_IDX_BUCKETS - 1U));
}

static void trace_build_store_index ( Trace* t )
{
   uint32_t i;
   if (!t->stores || t->hdr.n_store == 0) return;
   t->store_line_head = (uint32_t*)malloc(RW_STORE_IDX_BUCKETS * sizeof(uint32_t));
   t->store_prev_line = (uint32_t*)malloc(t->hdr.n_store * sizeof(uint32_t));
   if (!t->store_line_head || !t->store_prev_line) {
      free(t->store_line_head); t->store_line_head = NULL;
      free(t->store_prev_line); t->store_prev_line = NULL;
      return;
   }
   for (i = 0; i < RW_STORE_IDX_BUCKETS; i++) t->store_line_head[i] = UINT32_MAX;
   for (i = 0; i < t->hdr.n_store; i++) {
      uint32_t h = rw_line_hash(t->stores[i].addr >> 6);
      t->store_prev_line[i] = t->store_line_head[h];
      t->store_line_head[h] = i;
   }
}

static bool trace_load_static_dump ( Trace* t, const char* path );

static bool trace_load ( Trace* t, const char* path )
{
   RwSrc src;
   uint8_t m4[4];
   uint32_t i, j;
   memset(&src, 0, sizeof(src));
   memset(t, 0, sizeof(*t));
   snprintf(t->loaded_path, sizeof(t->loaded_path), "%s", path);
   src.f = fopen(path, "rb");
   if (!src.f) {
      fprintf(stderr, "valgrind-rewind: cannot open '%s'\n", path);
      return false;
   }
   if (!read_exact(src.f, m4, 4)) {
      src_close(&src);
      return trace_load_static_dump(t, path);
   }
   if (m4[0] == RW_LZ_MAGIC_0 && m4[1] == RW_LZ_MAGIC_1
       && m4[2] == RW_LZ_MAGIC_2 && m4[3] == RW_LZ_MAGIC_3) {
      if (!decompress_zrwz(src.f, &src.buf, &src.len)) {
         fprintf(stderr, "valgrind-rewind: corrupt compressed trace '%s'\n", path);
         src_close(&src);
         return false;
      }
      fclose(src.f);
      src.f = NULL;
      src.pos = 0;
   } else {
      fseek(src.f, 0, SEEK_SET);
   }
   if (!src_read(&src, &t->hdr, sizeof(t->hdr))) {
      src_close(&src);
      return trace_load_static_dump(t, path);
   }
   if (t->hdr.endian_magic == RW_ENDIAN_MAGIC) {
      t->swap_endian = false;
   } else if (bswap32(t->hdr.endian_magic) == RW_ENDIAN_MAGIC) {
      t->swap_endian = true;
   } else {
      src_close(&src);
      return trace_load_static_dump(t, path);
   }
   if (t->swap_endian) {
      RwFileHeader* h = &t->hdr;
      h->magic         = bswap32(h->magic);
      h->version       = bswap32(h->version);
      h->endian_magic  = bswap32(h->endian_magic);
      h->flags         = bswap32(h->flags);
      h->fatalsig      = bswap32(h->fatalsig);
      h->stop_tid      = bswap32(h->stop_tid);
      h->exit_rc       = (int64_t)bswap64((uint64_t)h->exit_rc);
      h->cmd_str       = bswap32(h->cmd_str);
      h->reason_str    = bswap32(h->reason_str);
      h->g_exec_seq    = bswap64(h->g_exec_seq);
      h->g_store_seq   = bswap64(h->g_store_seq);
      h->g_noop_elided = bswap64(h->g_noop_elided);
      h->g_reg_seq     = bswap64(h->g_reg_seq);
      h->g_heap_seq    = bswap64(h->g_heap_seq);
      h->g_sys_seq     = bswap64(h->g_sys_seq);
      h->stop_ia       = bswap64(h->stop_ia);
      for (i = 0; i < 16; i++) h->stop_gpr[i] = bswap64(h->stop_gpr[i]);
      h->strtab_bytes  = bswap32(h->strtab_bytes);
      h->n_syms        = bswap32(h->n_syms);
      h->n_vars        = bswap32(h->n_vars);
      h->n_types       = bswap32(h->n_types);
      h->n_fields      = bswap32(h->n_fields);
      h->n_exec        = bswap32(h->n_exec);
      h->n_store       = bswap32(h->n_store);
      h->n_reg         = bswap32(h->n_reg);
      h->n_heap        = bswap32(h->n_heap);
      h->n_sys         = bswap32(h->n_sys);
      h->n_mem         = bswap32(h->n_mem);
      h->n_src         = bswap32(h->n_src);
   }
   if (t->hdr.magic != RW_FILE_MAGIC_0 || t->hdr.version != RW_FILE_VERSION) {
      fprintf(stderr, "valgrind-rewind: unsupported magic/version (0x%x v%u)\n",
              t->hdr.magic, t->hdr.version);
      if (t->hdr.magic == 0xEFBBBF5AU || (t->hdr.magic & 0xFFFFU) == 0x0D0AU
          || ((t->hdr.magic >> 16) == 0x5A52U))
         fprintf(stderr, "  Hint: .rw traces are binary â transfer with scp/sftp or FTP BINARY (not ASCII text mode).\n");
      src_close(&src);
      return false;
   }
   t->guest_be = (t->hdr.flags & 1U) != 0;

   if (t->hdr.strtab_bytes) {
      t->strtab = (char*)malloc(t->hdr.strtab_bytes + 1);
      if (!t->strtab || !src_read(&src, t->strtab, t->hdr.strtab_bytes)) goto fail;
      t->strtab[t->hdr.strtab_bytes] = '\0';
   }
   if (t->hdr.n_syms) {
      t->syms = (RwFileSym*)malloc(t->hdr.n_syms * sizeof(RwFileSym));
      if (!t->syms || !src_read(&src, t->syms, t->hdr.n_syms * sizeof(RwFileSym))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_syms; i++) {
            t->syms[i].ip       = bswap64(t->syms[i].ip);
            t->syms[i].fn_str   = bswap32(t->syms[i].fn_str);
            t->syms[i].file_str = bswap32(t->syms[i].file_str);
            t->syms[i].obj_str  = bswap32(t->syms[i].obj_str);
            t->syms[i].line     = bswap32(t->syms[i].line);
         }
      }
   }
   if (t->hdr.n_vars) {
      t->vars = (RwFileVar*)malloc(t->hdr.n_vars * sizeof(RwFileVar));
      if (!t->vars || !src_read(&src, t->vars, t->hdr.n_vars * sizeof(RwFileVar))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_vars; i++) {
            t->vars[i].addr     = bswap64(t->vars[i].addr);
            t->vars[i].ip_lo    = bswap64(t->vars[i].ip_lo);
            t->vars[i].ip_hi    = bswap64(t->vars[i].ip_hi);
            t->vars[i].sp_off   = (int64_t)bswap64((uint64_t)t->vars[i].sp_off);
            t->vars[i].sz       = bswap64(t->vars[i].sz);
            t->vars[i].name_str = bswap32(t->vars[i].name_str);
            t->vars[i].type_idx = bswap32(t->vars[i].type_idx);
            t->vars[i].flags    = bswap32(t->vars[i].flags);
         }
      }
   }
   if (t->hdr.n_types) {
      t->types = (RwFileType*)malloc(t->hdr.n_types * sizeof(RwFileType));
      if (!t->types || !src_read(&src, t->types, t->hdr.n_types * sizeof(RwFileType))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_types; i++) {
            t->types[i].kind        = bswap32(t->types[i].kind);
            t->types[i].sz          = bswap32(t->types[i].sz);
            t->types[i].enc         = bswap32(t->types[i].enc);
            t->types[i].elem_type   = bswap32(t->types[i].elem_type);
            t->types[i].first_field = bswap32(t->types[i].first_field);
            t->types[i].n_fields    = bswap32(t->types[i].n_fields);
            t->types[i].name_str    = bswap32(t->types[i].name_str);
         }
      }
   }
   if (t->hdr.n_fields) {
      t->fields = (RwFileField*)malloc(t->hdr.n_fields * sizeof(RwFileField));
      if (!t->fields || !src_read(&src, t->fields, t->hdr.n_fields * sizeof(RwFileField))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_fields; i++) {
            t->fields[i].name_str = bswap32(t->fields[i].name_str);
            t->fields[i].offset   = bswap32(t->fields[i].offset);
            t->fields[i].type_idx = bswap32(t->fields[i].type_idx);
         }
      }
   }
   if (t->hdr.n_exec) {
      t->execs = (RwFileExec*)malloc(t->hdr.n_exec * sizeof(RwFileExec));
      if (!t->execs || !src_read(&src, t->execs, t->hdr.n_exec * sizeof(RwFileExec))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_exec; i++) {
            t->execs[i].seq       = bswap64(t->execs[i].seq);
            t->execs[i].store_seq = bswap64(t->execs[i].store_seq);
            t->execs[i].ip        = bswap64(t->execs[i].ip);
            t->execs[i].sp        = bswap64(t->execs[i].sp);
            t->execs[i].lr        = bswap64(t->execs[i].lr);
            t->execs[i].tid       = bswap32(t->execs[i].tid);
         }
      }
   }
   if (t->hdr.n_store) {
      t->stores = (RwFileStore*)malloc(t->hdr.n_store * sizeof(RwFileStore));
      if (!t->stores || !src_read(&src, t->stores, t->hdr.n_store * sizeof(RwFileStore))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_store; i++) {
            t->stores[i].store_seq    = bswap64(t->stores[i].store_seq);
            t->stores[i].exec_seq     = bswap64(t->stores[i].exec_seq);
            t->stores[i].addr         = bswap64(t->stores[i].addr);
            t->stores[i].old_val      = bswap64(t->stores[i].old_val);
            t->stores[i].new_val      = bswap64(t->stores[i].new_val);
            t->stores[i].ip           = bswap64(t->stores[i].ip);
            t->stores[i].sp           = bswap64(t->stores[i].sp);
            t->stores[i].lr           = bswap64(t->stores[i].lr);
            t->stores[i].sys_name_str = bswap32(t->stores[i].sys_name_str);
            t->stores[i].sz           = bswap16(t->stores[i].sz);
            t->stores[i].tid          = bswap32(t->stores[i].tid);
         }
      }
   }
   if (t->hdr.n_reg) {
      t->regs = (RwFileReg*)malloc(t->hdr.n_reg * sizeof(RwFileReg));
      if (!t->regs || !src_read(&src, t->regs, t->hdr.n_reg * sizeof(RwFileReg))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_reg; i++) {
            t->regs[i].exec_seq = bswap64(t->regs[i].exec_seq);
            t->regs[i].ip       = bswap64(t->regs[i].ip);
            t->regs[i].tid      = bswap32(t->regs[i].tid);
            for (j = 0; j < 16; j++) t->regs[i].gpr[j] = bswap64(t->regs[i].gpr[j]);
         }
      }
   }
   if (t->hdr.n_heap) {
      t->heaps = (RwFileHeap*)malloc(t->hdr.n_heap * sizeof(RwFileHeap));
      if (!t->heaps || !src_read(&src, t->heaps, t->hdr.n_heap * sizeof(RwFileHeap))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_heap; i++) {
            t->heaps[i].ptr       = bswap64(t->heaps[i].ptr);
            t->heaps[i].sz        = bswap64(t->heaps[i].sz);
            t->heaps[i].seq       = bswap64(t->heaps[i].seq);
            t->heaps[i].alloc_seq = bswap64(t->heaps[i].alloc_seq);
            t->heaps[i].free_seq  = bswap64(t->heaps[i].free_seq);
            t->heaps[i].alloc_ip  = bswap64(t->heaps[i].alloc_ip);
            t->heaps[i].free_ip   = bswap64(t->heaps[i].free_ip);
            t->heaps[i].alloc_tid = bswap32(t->heaps[i].alloc_tid);
            t->heaps[i].free_tid  = bswap32(t->heaps[i].free_tid);
            t->heaps[i].freed     = bswap32(t->heaps[i].freed);
         }
      }
   }
   if (t->hdr.n_sys) {
      t->syss = (RwFileSys*)malloc(t->hdr.n_sys * sizeof(RwFileSys));
      if (!t->syss || !src_read(&src, t->syss, t->hdr.n_sys * sizeof(RwFileSys))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_sys; i++) {
            t->syss[i].sys_seq    = bswap64(t->syss[i].sys_seq);
            t->syss[i].exec_seq   = bswap64(t->syss[i].exec_seq);
            t->syss[i].store_seq  = bswap64(t->syss[i].store_seq);
            t->syss[i].arg0       = bswap64(t->syss[i].arg0);
            t->syss[i].arg1       = bswap64(t->syss[i].arg1);
            t->syss[i].ret_val    = (int64_t)bswap64((uint64_t)t->syss[i].ret_val);
            t->syss[i].first8     = bswap64(t->syss[i].first8);
            t->syss[i].name_str   = bswap32(t->syss[i].name_str);
            t->syss[i].detail_str = bswap32(t->syss[i].detail_str);
            t->syss[i].tid        = bswap32(t->syss[i].tid);
            t->syss[i].kind       = bswap32(t->syss[i].kind);
            t->syss[i].err_no     = (int32_t)bswap32((uint32_t)t->syss[i].err_no);
            t->syss[i].err_rsn    = bswap32(t->syss[i].err_rsn);
         }
      }
   }
   if (t->hdr.n_mem) {
      t->mems = (RwFileMemChunk*)malloc(t->hdr.n_mem * sizeof(RwFileMemChunk));
      if (!t->mems || !src_read(&src, t->mems, t->hdr.n_mem * sizeof(RwFileMemChunk))) goto fail;
      if (t->swap_endian) {
         for (i = 0; i < t->hdr.n_mem; i++)
            t->mems[i].base_addr = bswap64(t->mems[i].base_addr);
      }
   }
   if (t->hdr.n_src) {
      t->srcs = (SrcEntry*)calloc(t->hdr.n_src, sizeof(SrcEntry));
      if (!t->srcs) goto fail;
      for (i = 0; i < t->hdr.n_src; i++) {
         RwFileSrc sh;
         if (!src_read(&src, &sh, sizeof(sh))) goto fail;
         if (t->swap_endian) {
            sh.path_str = bswap32(sh.path_str);
            sh.len      = bswap32(sh.len);
         }
         t->srcs[i].path_str = sh.path_str;
         t->srcs[i].len      = sh.len;
         t->srcs[i].data     = (char*)malloc(sh.len + 1);
         if (!t->srcs[i].data || !src_read(&src, t->srcs[i].data, sh.len)) goto fail;
         t->srcs[i].data[sh.len] = '\0';
      }
   }
   src_close(&src);
   trace_build_store_index(t);
   t->cur_view_exec = t->hdr.g_exec_seq;
   t->mem_store_seq = t->hdr.g_store_seq;
   t->last_watch_sz = 8;
   return true;

fail:
   fprintf(stderr, "valgrind-rewind: failed reading '%s'\n", path);
   src_close(&src);
   trace_free(t);
   return false;
}

/*--------------------------------------------------------------------*/
/*--- Static z/OS dump loader: LE CEEDUMP text & IPCS 4160B FBS    ---*/
/*--------------------------------------------------------------------*/

typedef struct {
   char*    buf;
   uint32_t used;
   uint32_t cap;
} DumpStrBuf;

static uint32_t dsb_add ( DumpStrBuf* sb, const char* s )
{
   uint32_t off, n;
   if (!s || !s[0]) return 0;
   if (!sb->buf) {
      sb->cap = 4096;
      sb->buf = (char*)calloc(1, sb->cap);
      sb->used = 1; /* offset 0 = empty string */
   }
   n = (uint32_t)strlen(s) + 1;
   while (sb->used + n > sb->cap) {
      sb->cap *= 2;
      sb->buf = (char*)realloc(sb->buf, sb->cap);
   }
   off = sb->used;
   memcpy(sb->buf + off, s, n);
   sb->used += n;
   return off;
}

typedef struct {
   RwFileMemChunk* chunks;
   uint32_t        n;
   uint32_t        cap;
} DumpMemBuf;

static void dmb_put ( DumpMemBuf* mb, uint64_t addr, const uint8_t* data, size_t len )
{
   size_t off = 0;
   while (off < len) {
      uint64_t a = addr + off;
      uint64_t ba = a & RW_MEM_CHUNK_MASK;
      uint32_t coff = (uint32_t)(a - ba);
      size_t take = RW_MEM_CHUNK_SZ - coff;
      RwFileMemChunk* mc = NULL;
      uint32_t i;
      if (take > len - off) take = len - off;
      for (i = 0; i < mb->n; i++) {
         if (mb->chunks[i].base_addr == ba) { mc = &mb->chunks[i]; break; }
      }
      if (!mc) {
         if (mb->n == mb->cap) {
            mb->cap = mb->cap ? mb->cap * 2 : 128;
            mb->chunks = (RwFileMemChunk*)realloc(mb->chunks, mb->cap * sizeof(RwFileMemChunk));
         }
         mc = &mb->chunks[mb->n++];
         memset(mc, 0, sizeof(*mc));
         mc->base_addr = ba;
      }
      memcpy(mc->data + coff, data + off, take);
      off += take;
   }
}

static int cmp_mem_chunk ( const void* a, const void* b )
{
   uint64_t ba = ((const RwFileMemChunk*)a)->base_addr;
   uint64_t bb = ((const RwFileMemChunk*)b)->base_addr;
   return (ba < bb) ? -1 : (ba > bb) ? 1 : 0;
}

static int cmp_sym_ip ( const void* a, const void* b )
{
   uint64_t ia = ((const RwFileSym*)a)->ip;
   uint64_t ib = ((const RwFileSym*)b)->ip;
   return (ia < ib) ? -1 : (ia > ib) ? 1 : 0;
}

static uint32_t rd_be32 ( const uint8_t* p )
{
   return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
        | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t rd_be64 ( const uint8_t* p )
{
   return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static bool is_hex_ch ( char c )
{
   return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static uint8_t hex_val ( char c )
{
   if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
   if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
   return (uint8_t)(c - 'A' + 10);
}

static bool parse_hex_u64 ( const char* s, uint32_t nchars, uint64_t* out )
{
   uint64_t v = 0;
   uint32_t i;
   for (i = 0; i < nchars; i++) {
      if (!is_hex_ch(s[i])) return false;
      v = (v << 4) | hex_val(s[i]);
   }
   *out = v;
   return true;
}

static bool trace_load_ipcs_dump ( Trace* t, const uint8_t* raw, size_t fsize,
                                   const char* path )
{
   DumpStrBuf sb = { NULL, 0, 0 };
   DumpMemBuf mb = { NULL, 0, 0 };
   size_t nrec = fsize / 4160, r;
   char title[256] = "IPCS TDUMP/SYSMDUMP";
   bool have_regs = false;
   uint64_t first_addr = 0;
   (void)path;

   for (r = 0; r < nrec; r++) {
      const uint8_t* rec = raw + r * 4160;
      char c0 = (char)rw_zos_e2a_tbl[rec[0]];
      char c1 = (char)rw_zos_e2a_tbl[rec[1]];
      if (r == 0 && ((c0 == 'H' && c1 == 'D') || (c0 == 'C' && c1 == 'V')
                     || (c0 == 'D' && c1 == 'R'))) {
         char tb[120];
         size_t ti = 0, j;
         for (j = 0; j < 100; j++) {
            char a = (char)rw_zos_e2a_tbl[rec[64 + j]];
            if (a >= 0x20 && a <= 0x7e) tb[ti++] = a;
            else if (ti > 0 && tb[ti - 1] != ' ') tb[ti++] = ' ';
         }
         while (ti > 0 && tb[ti - 1] == ' ') ti--;
         tb[ti] = '\0';
         if (ti >= 3) snprintf(title, sizeof(title), "IPCS dump: %s", tb);
      }
      if (c0 == 'R' && c1 == 'E') {
         uint32_t k;
         for (k = 0; k < 16; k++) t->hdr.stop_gpr[k] = rd_be64(rec + 64 + k * 8);
         t->hdr.stop_ia = rd_be64(rec + 64 + 128);
         t->hdr.fatalsig = rd_be32(rec + 64 + 136);
         have_regs = true;
         continue;
      }
      if ((c0 == 'S' && (c1 == ' ' || c1 == 'P')) || (c0 == 'D' && c1 == 'R')) {
         uint64_t u64_16 = rd_be64(rec + 16);
         uint64_t u64_8  = rd_be64(rec + 8);
         uint32_t u32_8  = rd_be32(rec + 8);
         uint64_t vaddr = 0;
         if (u64_16 >= 0x1000ULL && (u64_16 & 0xFFFULL) == 0) vaddr = u64_16;
         else if (u64_8 >= 0x1000ULL && (u64_8 & 0xFFFULL) == 0) vaddr = u64_8;
         else if (u32_8 >= 0x1000U && (u32_8 & 0xFFFU) == 0) vaddr = (uint64_t)u32_8;
         if (vaddr != 0) {
            if (!first_addr) first_addr = vaddr;
            dmb_put(&mb, vaddr, rec + 64, 4096);
         }
      }
   }
   if (mb.n == 0 && !have_regs) {
      free(sb.buf);
      free(mb.chunks);
      return false;
   }
   if (mb.n > 1) qsort(mb.chunks, mb.n, sizeof(RwFileMemChunk), cmp_mem_chunk);
   if (!t->hdr.stop_ia) t->hdr.stop_ia = first_addr;

   t->guest_be         = true;
   t->hdr.magic        = RW_FILE_MAGIC_0;
   t->hdr.version      = RW_FILE_VERSION;
   t->hdr.flags        = RW_HDR_FLAG_GUEST_BE | RW_HDR_FLAG_STATIC_DUMP
                       | (t->hdr.stop_gpr[4] ? 0U : RW_HDR_FLAG_MISSING_SP);
   t->hdr.stop_tid     = 1;
   t->hdr.cmd_str      = dsb_add(&sb, title);
   t->hdr.reason_str   = dsb_add(&sb, "IPCS 4160B static dump");
   t->hdr.g_exec_seq   = 1;
   t->hdr.n_exec       = 1;
   t->hdr.n_mem        = mb.n;
   t->hdr.strtab_bytes = sb.used;
   t->strtab           = sb.buf;
   t->mems             = mb.chunks;
   t->execs            = (RwFileExec*)calloc(1, sizeof(RwFileExec));
   t->execs[0].seq     = 1;
   t->execs[0].ip      = t->hdr.stop_ia;
   t->execs[0].sp      = t->hdr.stop_gpr[4];
   t->execs[0].lr      = t->hdr.stop_gpr[7];
   t->execs[0].tid     = 1;
   t->cur_view_exec    = 1;
   t->mem_store_seq    = 0;
   t->last_watch_sz    = 8;
   return true;
}

static bool trace_load_ceedump ( Trace* t, uint8_t* raw, size_t fsize, const char* path )
{
   DumpStrBuf sb = { NULL, 0, 0 };
   DumpMemBuf mb = { NULL, 0, 0 };
   RwFileSym* syms = NULL;
   uint32_t n_syms = 0, cap_syms = 0;
   uint64_t tb_ips[RW_MAX_FRAMES];
   uint32_t n_tb = 0;
   /* Real IBM LE CEE3DMP DSA traceback tables (Table 1 + Table 2) */
   char     dsa_fn[RW_MAX_FRAMES + 1][128];
   char     dsa_mod[RW_MAX_FRAMES + 1][64];
   uint64_t dsa_eoff[RW_MAX_FRAMES + 1];
   uint64_t dsa_sp[RW_MAX_FRAMES + 1];
   uint64_t dsa_eaddr[RW_MAX_FRAMES + 1];
   uint32_t dsa_stmt[RW_MAX_FRAMES + 1];
   uint32_t max_dsa = 0, pending_dsa = 0;
   int      tb_sec = 0; /* 1=DSA/Entry/Offset, 2=DSA/DSA Addr/E Addr */
   char     asid_info[160] = "";
   char enclave[256] = "";
   bool saw_cee = false, saw_gpr = false;
   size_t sample = fsize < 4096 ? fsize : 4096;
   size_t ebc_hits = 0, asc_hits = 0, i;
   char* text;
   char* p;

   memset(dsa_fn, 0, sizeof(dsa_fn));
   memset(dsa_mod, 0, sizeof(dsa_mod));
   memset(dsa_eoff, 0, sizeof(dsa_eoff));
   memset(dsa_sp, 0, sizeof(dsa_sp));
   memset(dsa_eaddr, 0, sizeof(dsa_eaddr));
   memset(dsa_stmt, 0, sizeof(dsa_stmt));

   for (i = 0; i < sample; i++) {
      uint8_t c = raw[i];
      if (c == 0x40 || c == 0x15 || (c >= 0xC1 && c <= 0xC9) || (c >= 0xD1 && c <= 0xD9)
          || (c >= 0xE2 && c <= 0xE9))
         ebc_hits++;
      if (c == 0x20 || c == '\n' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
         asc_hits++;
   }
   text = (char*)malloc(fsize + 2);
   if (!text) return false;
   if (ebc_hits > asc_hits) {
      for (i = 0; i < fsize; i++) {
         uint8_t c = raw[i];
         if (c == 0x15 || c == 0x25) text[i] = '\n';
         else if (c == 0x0d)         text[i] = '\r';
         else {
            unsigned char a = rw_zos_e2a_tbl[c];
            text[i] = a ? (char)a : ' ';
         }
      }
   } else {
      memcpy(text, raw, fsize);
   }
   text[fsize] = '\n';
   text[fsize + 1] = '\0';

   p = text;
   while (*p) {
      char* nl = strchr(p, '\n');
      char* lp;
      if (nl) *nl = '\0';
      if (strstr(p, "CEE3DMP") || strstr(p, "CEEDUMP") || strstr(p, "Condition Information"))
         saw_cee = true;
      if (!asid_info[0] && strstr(p, "ASID:") && strstr(p, "PID:")) {
         const char* s = p;
         size_t ai = 0;
         while (*s == ' ') s++;
         while (*s && *s != '\r' && ai + 1 < sizeof(asid_info)) {
            if (*s == ' ' && ai > 0 && asid_info[ai - 1] == ' ') { s++; continue; }
            asid_info[ai++] = *s++;
         }
         while (ai > 0 && asid_info[ai - 1] == ' ') ai--;
         asid_info[ai] = '\0';
      }
      if (!enclave[0]) {
         char* e = strstr(p, "Information for enclave ");
         if (e) {
            e += 24;
            while (*e == ' ') e++;
            snprintf(enclave, sizeof(enclave), "%s", e);
            {
               size_t el = strlen(enclave);
               while (el > 0 && (enclave[el - 1] == '\r' || enclave[el - 1] == ' '))
                  enclave[--el] = '\0';
            }
         }
      }
      if (!t->hdr.fatalsig) {
         if (strstr(p, "CEE3204S") || strstr(p, "S0C4"))      t->hdr.fatalsig = 11;
         else if (strstr(p, "CEE3201S") || strstr(p, "S0C1")) t->hdr.fatalsig = 4;
         else if (strstr(p, "CEE3207S") || strstr(p, "S0C7") || strstr(p, "S0C9")) t->hdr.fatalsig = 8;
         else if (strstr(p, "CEE3206S") || strstr(p, "S0C6")) t->hdr.fatalsig = 7;
         else if (strstr(p, "U4039"))                          t->hdr.fatalsig = 6;
      }
      {
         char* ia_s = strstr(p, "IA: 0x");
         if (!ia_s) ia_s = strstr(p, "IA=0x");
         if (ia_s) t->hdr.stop_ia = strtoull(ia_s + (ia_s[2] == ':' ? 6 : 5), NULL, 16);
      }

      /* Parse GPR0..GPR15 lines (both LE "GPR0.... HHHHHHHH_LLLLLLLL" and "GPR0=0x...") */
      lp = p;
      while ((lp = strstr(lp, "GPR")) != NULL) {
         char* q = lp + 3;
         if (*q >= '0' && *q <= '9') {
            uint32_t r = (uint32_t)(*q - '0');
            q++;
            if (*q >= '0' && *q <= '9') { r = r * 10 + (uint32_t)(*q - '0'); q++; }
            if (r < 16) {
               while (*q == '.' || *q == ' ' || *q == ':' || *q == '=') q++;
               if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
               {
                  uint64_t hi = 0, lo = 0;
                  if (parse_hex_u64(q, 8, &hi) && q[8] == '_' && parse_hex_u64(q + 9, 8, &lo)) {
                     t->hdr.stop_gpr[r] = (hi << 32) | lo;
                     saw_gpr = true;
                  } else if (parse_hex_u64(q, 16, &hi)) {
                     t->hdr.stop_gpr[r] = hi;
                     saw_gpr = true;
                  } else if (parse_hex_u64(q, 8, &hi)) {
                     t->hdr.stop_gpr[r] = hi;
                     saw_gpr = true;
                  }
               }
            }
         }
         lp += 3;
      }

      /* Real IBM LE CEE3DMP DSA traceback tables */
      lp = p;
      while (*lp == ' ' || *lp == '\t') lp++;
      if (strstr(lp, "DSA") && strstr(lp, "Entry") && strstr(lp, "Offset")) {
         tb_sec = 1;
         pending_dsa = 0;
      } else if (strstr(lp, "DSA") && strstr(lp, "DSA Addr") && strstr(lp, "Addr")) {
         tb_sec = 2;
         pending_dsa = 0;
      } else if (strstr(lp, "Fully Qualified Names") || strstr(lp, "Condition Information")
                 || strstr(lp, "GPREG STORAGE") || strstr(lp, "Saved Registers")) {
         tb_sec = 0;
         pending_dsa = 0;
      } else if (tb_sec == 1) {
         if (*lp == '\0' || *lp == '\r') {
            tb_sec = 0;
            pending_dsa = 0;
         } else if (lp[0] >= '1' && lp[0] <= '9') {
            char* q = lp;
            uint32_t dnum = (uint32_t)strtoul(q, &q, 10);
            if (dnum >= 1 && dnum <= RW_MAX_FRAMES && (*q == ' ' || *q == '\t')) {
               char* e0;
               size_t el = 0;
               while (*q == ' ' || *q == '\t') q++;
               e0 = q;
               while (*q && *q != ' ' && *q != '\t' && *q != '\r') { q++; el++; }
               if (el >= sizeof(dsa_fn[0])) el = sizeof(dsa_fn[0]) - 1;
               memcpy(dsa_fn[dnum], e0, el);
               dsa_fn[dnum][el] = '\0';
               if (dnum > max_dsa) max_dsa = dnum;
               while (*q == ' ' || *q == '\t') q++;
               if (*q == '+' && is_hex_ch(q[1])) {
                  dsa_eoff[dnum] = strtoull(q + 1, &q, 16);
                  while (*q == ' ' || *q == '\t') q++;
                  if (*q >= '0' && *q <= '9') {
                     char* sq = q;
                     uint32_t stn = (uint32_t)strtoul(sq, &sq, 10);
                     if (*sq == ' ' || *sq == '\t') {
                        dsa_stmt[dnum] = stn;
                        q = sq;
                        while (*q == ' ' || *q == '\t') q++;
                     }
                  }
                  {
                     size_t ml = 0;
                     while (*q && *q != ' ' && *q != '\t' && *q != '\r' && ml + 1 < sizeof(dsa_mod[0]))
                        dsa_mod[dnum][ml++] = *q++;
                     dsa_mod[dnum][ml] = '\0';
                  }
                  pending_dsa = 0;
               } else {
                  pending_dsa = dnum;
               }
            }
         } else if (pending_dsa >= 1 && pending_dsa <= RW_MAX_FRAMES && lp[0] == '+' && is_hex_ch(lp[1])) {
            char* q = lp + 1;
            dsa_eoff[pending_dsa] = strtoull(q, &q, 16);
            while (*q == ' ' || *q == '\t') q++;
            if (*q >= '0' && *q <= '9') {
               char* sq = q;
               uint32_t stn = (uint32_t)strtoul(sq, &sq, 10);
               if (*sq == ' ' || *sq == '\t') {
                  dsa_stmt[pending_dsa] = stn;
                  q = sq;
                  while (*q == ' ' || *q == '\t') q++;
               }
            }
            {
               size_t ml = 0;
               while (*q && *q != ' ' && *q != '\t' && *q != '\r' && ml + 1 < sizeof(dsa_mod[0]))
                  dsa_mod[pending_dsa][ml++] = *q++;
               dsa_mod[pending_dsa][ml] = '\0';
            }
            pending_dsa = 0;
         }
      } else if (tb_sec == 2) {
         if (*lp == '\0' || *lp == '\r') {
            tb_sec = 0;
         } else if (lp[0] >= '1' && lp[0] <= '9') {
            char* q = lp;
            uint32_t dnum = (uint32_t)strtoul(q, &q, 10);
            if (dnum >= 1 && dnum <= RW_MAX_FRAMES && (*q == ' ' || *q == '\t')) {
               uint64_t spv = 0, eav = 0;
               while (*q == ' ' || *q == '\t') q++;
               if (parse_hex_u64(q, 16, &spv)) {
                  q += 16;
                  while (*q == ' ' || *q == '\t') q++;
                  if (parse_hex_u64(q, 16, &eav)) {
                     dsa_sp[dnum]    = spv;
                     dsa_eaddr[dnum] = eav;
                     if (dnum > max_dsa) max_dsa = dnum;
                  }
               }
            }
         }
      }

      /* Parse traceback frames: "  #N  0x<ip>  <desc>" */
      if (lp[0] == '#' && lp[1] >= '0' && lp[1] <= '9') {
         char* q = lp + 1;
         while (*q >= '0' && *q <= '9') q++;
         while (*q == ' ' || *q == '\t') q++;
         if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
            char* endp = NULL;
            uint64_t ip = strtoull(q + 2, &endp, 16);
            if (ip && endp && endp > q + 2) {
               char fn[128] = "", file[128] = "";
               uint32_t ln = 0;
               while (*endp == ' ' || *endp == '\t') endp++;
               if (endp[0] == '0' && endp[1] == 'x') {
                  char* col = strstr(endp, ": ");
                  if (col) endp = col + 2;
               }
               {
                  char* par = strchr(endp, '(');
                  size_t fl = par ? (size_t)(par - endp) : strlen(endp);
                  while (fl > 0 && (endp[fl - 1] == ' ' || endp[fl - 1] == '\r')) fl--;
                  if (fl >= sizeof(fn)) fl = sizeof(fn) - 1;
                  memcpy(fn, endp, fl);
                  fn[fl] = '\0';
                  if (par) {
                     char* cl = strchr(par + 1, ')');
                     char* co = strrchr(par + 1, ':');
                     if (co && (!cl || co < cl) && co[1] >= '0' && co[1] <= '9') {
                        size_t pl = (size_t)(co - (par + 1));
                        if (pl >= sizeof(file)) pl = sizeof(file) - 1;
                        memcpy(file, par + 1, pl);
                        file[pl] = '\0';
                        ln = (uint32_t)strtoul(co + 1, NULL, 10);
                     }
                  }
               }
               if (n_tb < RW_MAX_FRAMES) tb_ips[n_tb++] = ip;
               if (!t->hdr.stop_ia) t->hdr.stop_ia = ip;
               if (n_syms == cap_syms) {
                  cap_syms = cap_syms ? cap_syms * 2 : 32;
                  syms = (RwFileSym*)realloc(syms, cap_syms * sizeof(RwFileSym));
               }
               memset(&syms[n_syms], 0, sizeof(RwFileSym));
               syms[n_syms].ip       = ip;
               syms[n_syms].fn_str   = dsb_add(&sb, fn);
               syms[n_syms].file_str = dsb_add(&sb, file);
               syms[n_syms].line     = ln;
               n_syms++;
            }
         }
      }

      /* Parse hex storage lines: optional "[+-]HHHH " prefix (real IBM CEEDUMP),
         followed by "<8..16 hex addr>  WWWWWWWW WWWWWWWW ..." */
      {
         char* sp = lp;
         if ((sp[0] == '+' || sp[0] == '-') && is_hex_ch(sp[1])) {
            char* oq = sp + 1;
            while (is_hex_ch(*oq)) oq++;
            if (*oq == ' ') {
               while (*oq == ' ') oq++;
               sp = oq;
            }
         }
         if (is_hex_ch(sp[0])) {
            uint32_t alen = 0;
            while (is_hex_ch(sp[alen]) && alen < 17) alen++;
            if (alen >= 8 && alen <= 16 && sp[alen] == ' ' && sp[alen + 1] == ' ') {
               uint64_t addr = 0;
               if (parse_hex_u64(sp, alen, &addr)) {
                  char* q = sp + alen;
                  uint8_t bytes[16];
                  uint32_t nb = 0, w;
                  for (w = 0; w < 4; w++) {
                     uint64_t word = 0;
                     while (*q == ' ') q++;
                     if (!parse_hex_u64(q, 8, &word) || (q[8] != ' ' && q[8] != '\0' && q[8] != '\r'))
                        break;
                     bytes[nb++] = (uint8_t)((word >> 24) & 0xFFU);
                     bytes[nb++] = (uint8_t)((word >> 16) & 0xFFU);
                     bytes[nb++] = (uint8_t)((word >> 8)  & 0xFFU);
                     bytes[nb++] = (uint8_t)(word & 0xFFU);
                     q += 8;
                  }
                  if (nb >= 4) dmb_put(&mb, addr, bytes, nb);
               }
            }
         }
      }

      if (!nl) break;
      p = nl + 1;
   }
   free(text);

   if (!saw_cee && !saw_gpr && mb.n == 0 && n_tb == 0 && max_dsa == 0) {
      free(sb.buf);
      free(mb.chunks);
      free(syms);
      fprintf(stderr, "valgrind-rewind: '%s' is not a .rw trace, LE CEEDUMP, or IPCS dump\n", path);
      fprintf(stderr, "  Hint: .rw traces are binary â if copied from z/OS, transfer with scp/sftp or FTP BINARY.\n");
      return false;
   }

   /* Convert real IBM LE DSA traceback tables into symbols + exec frames if no #N frames */
   uint64_t tb_sps[RW_MAX_FRAMES];
   memset(tb_sps, 0, sizeof(tb_sps));
   if (n_tb == 0 && max_dsa > 0) {
      uint32_t d;
      for (d = 1; d <= max_dsa && n_tb < RW_MAX_FRAMES; d++) {
         uint64_t ip = dsa_eaddr[d] ? (dsa_eaddr[d] + dsa_eoff[d]) : 0;
         if (!ip) continue;
         tb_ips[n_tb] = ip;
         tb_sps[n_tb] = dsa_sp[d];
         n_tb++;
         if (!t->hdr.stop_ia) t->hdr.stop_ia = ip;
         if (n_syms == cap_syms) {
            cap_syms = cap_syms ? cap_syms * 2 : 32;
            syms = (RwFileSym*)realloc(syms, cap_syms * sizeof(RwFileSym));
         }
         memset(&syms[n_syms], 0, sizeof(RwFileSym));
         syms[n_syms].ip      = ip;
         syms[n_syms].fn_str  = dsb_add(&sb, dsa_fn[d]);
         syms[n_syms].obj_str = dsb_add(&sb, dsa_mod[d]);
         syms[n_syms].line    = dsa_stmt[d];
         n_syms++;
      }
   }

   if (mb.n > 1) qsort(mb.chunks, mb.n, sizeof(RwFileMemChunk), cmp_mem_chunk);
   if (n_syms > 1) qsort(syms, n_syms, sizeof(RwFileSym), cmp_sym_ip);

   {
      char rbuf[224];
      if (asid_info[0]) snprintf(rbuf, sizeof(rbuf), "LE CEEDUMP (%s)", asid_info);
      else              snprintf(rbuf, sizeof(rbuf), "LE CEEDUMP static dump");
      t->guest_be         = true;
      t->hdr.magic        = RW_FILE_MAGIC_0;
      t->hdr.version      = RW_FILE_VERSION;
      t->hdr.flags        = RW_HDR_FLAG_GUEST_BE | RW_HDR_FLAG_STATIC_DUMP;
      t->hdr.stop_tid     = 1;
      t->hdr.cmd_str      = dsb_add(&sb, enclave[0] ? enclave : path);
      t->hdr.reason_str   = dsb_add(&sb, rbuf);
   }
   t->hdr.n_syms       = n_syms;
   t->hdr.n_mem        = mb.n;
   t->hdr.strtab_bytes = sb.used;
   t->strtab           = sb.buf;
   t->syms             = syms;
   t->mems             = mb.chunks;

   if (n_tb > 0) {
      uint32_t k;
      t->hdr.n_exec     = n_tb;
      t->hdr.g_exec_seq = n_tb;
      t->execs = (RwFileExec*)calloc(n_tb, sizeof(RwFileExec));
      for (k = 0; k < n_tb; k++) {
         uint32_t fi = n_tb - 1 - k;
         t->execs[k].seq = (uint64_t)(k + 1);
         t->execs[k].ip  = tb_ips[fi];
         t->execs[k].sp  = tb_sps[fi]; /* 0 if unobserved; never fabricate synthetic SP */
         if (tb_sps[fi] == 0) t->hdr.flags |= RW_HDR_FLAG_MISSING_SP;
         t->execs[k].lr  = (fi + 1 < n_tb) ? tb_ips[fi + 1] : t->hdr.stop_gpr[7];
         t->execs[k].tid = 1;
      }
   } else {
      t->hdr.n_exec     = 1;
      t->hdr.g_exec_seq = 1;
      t->execs = (RwFileExec*)calloc(1, sizeof(RwFileExec));
      t->execs[0].seq = 1;
      t->execs[0].ip  = t->hdr.stop_ia;
      t->execs[0].sp  = t->hdr.stop_gpr[4];
      if (t->hdr.stop_gpr[4] == 0) t->hdr.flags |= RW_HDR_FLAG_MISSING_SP;
      t->execs[0].lr  = t->hdr.stop_gpr[7];
      t->execs[0].tid = 1;
   }
   t->cur_view_exec = t->hdr.g_exec_seq;
   t->mem_store_seq = 0;
   t->last_watch_sz = 8;
   return true;
}

static bool trace_load_static_dump ( Trace* t, const char* path )
{
   FILE* f = fopen(path, "rb");
   long fsz;
   uint8_t* raw;
   bool ok;
   memset(t, 0, sizeof(*t));
   snprintf(t->loaded_path, sizeof(t->loaded_path), "%s", path);
   if (!f) {
      fprintf(stderr, "valgrind-rewind: cannot open '%s'\n", path);
      return false;
   }
   if (fseek(f, 0, SEEK_END) != 0 || (fsz = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0) {
      fprintf(stderr, "valgrind-rewind: '%s' is empty or unreadable\n", path);
      fclose(f);
      return false;
   }
   if ((size_t)fsz > (256UL << 20)) {
      fprintf(stderr, "valgrind-rewind: '%s' exceeds 256MB static dump limit\n", path);
      fclose(f);
      return false;
   }
   raw = (uint8_t*)malloc((size_t)fsz);
   if (!raw || !read_exact(f, raw, (size_t)fsz)) {
      free(raw);
      fclose(f);
      return false;
   }
   fclose(f);

   /* Check for IBM IPCS 4160-byte FBS TDUMP / SYSMDUMP */
   if ((size_t)fsz >= 4160 && ((size_t)fsz % 4160) == 0) {
      char c0 = (char)rw_zos_e2a_tbl[raw[0]];
      char c1 = (char)rw_zos_e2a_tbl[raw[1]];
      if ((c0 == 'D' && c1 == 'R') || (c0 == 'C' && c1 == 'V')
          || (c0 == 'S' && (c1 == ' ' || c1 == 'P'))
          || (c0 == 'A' && c1 == 'S') || (c0 == 'H' && c1 == 'D')
          || (c0 == 'R' && c1 == 'E')) {
         ok = trace_load_ipcs_dump(t, raw, (size_t)fsz, path);
         free(raw);
         if (ok) return true;
         trace_free(t);
         return false;
      }
   }

   ok = trace_load_ceedump(t, raw, (size_t)fsz, path);
   free(raw);
   return ok;
}

/*--------------------------------------------------------------------*/
/*--- Lookup helpers: symbols, exec/store, virtual memory rewind   ---*/
/*--------------------------------------------------------------------*/

static const RwFileSym* find_sym ( const Trace* t, uint64_t ip )
{
   uint32_t lo = 0, hi = t->hdr.n_syms;
   while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2;
      if (t->syms[mid].ip < ip) lo = mid + 1;
      else if (t->syms[mid].ip > ip) hi = mid;
      else return &t->syms[mid];
   }
   return NULL;
}

static const char* basename_of ( const char* p )
{
   const char* sl = strrchr(p, '/');
   return sl ? sl + 1 : p;
}

static void describe_ip ( const Trace* t, uint64_t ip, char* out, size_t cap )
{
   const RwFileSym* sym = find_sym(t, ip);
   const char* fn = (sym && sym->fn_str) ? tstr(t, sym->fn_str) : "???";
   if (sym && sym->file_str && sym->line > 0) {
      snprintf(out, cap, "0x%" PRIx64 ": %s (%s:%u)",
               ip, fn, basename_of(tstr(t, sym->file_str)), sym->line);
   } else if (sym && sym->obj_str) {
      snprintf(out, cap, "0x%" PRIx64 ": %s (in %s)",
               ip, fn, basename_of(tstr(t, sym->obj_str)));
   } else {
      snprintf(out, cap, "0x%" PRIx64 ": %s", ip, fn);
   }
}

static uint64_t min_exec_seq ( const Trace* t )
{
   return t->hdr.n_exec ? t->execs[0].seq : 1;
}

static uint64_t min_store_seq ( const Trace* t )
{
   return t->hdr.n_store ? (t->stores[0].store_seq - 1) : 0;
}

static const RwFileExec* get_exec ( const Trace* t, uint64_t seq )
{
   uint64_t base;
   if (!t->hdr.n_exec) return NULL;
   base = t->execs[0].seq;
   if (seq < base || seq >= base + t->hdr.n_exec) return NULL;
   return &t->execs[seq - base];
}

static const RwFileStore* get_store ( const Trace* t, uint64_t sseq )
{
   uint64_t base;
   if (!t->hdr.n_store) return NULL;
   base = t->stores[0].store_seq;
   if (sseq < base || sseq >= base + t->hdr.n_store) return NULL;
   return &t->stores[sseq - base];
}

static RwFileMemChunk* find_mem_chunk ( Trace* t, uint64_t base_addr )
{
   uint32_t lo = 0, hi = t->hdr.n_mem;
   while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2;
      if (t->mems[mid].base_addr < base_addr) lo = mid + 1;
      else if (t->mems[mid].base_addr > base_addr) hi = mid;
      else return &t->mems[mid];
   }
   return NULL;
}

static bool vmem_read_byte ( Trace* t, uint64_t addr, uint8_t* out )
{
   RwFileMemChunk* mc = find_mem_chunk(t, addr & RW_MEM_CHUNK_MASK);
   if (!mc) return false;
   *out = mc->data[addr & (RW_MEM_CHUNK_SZ - 1U)];
   return true;
}

static void vmem_write_byte ( Trace* t, uint64_t addr, uint8_t b )
{
   RwFileMemChunk* mc = find_mem_chunk(t, addr & RW_MEM_CHUNK_MASK);
   if (mc) mc->data[addr & (RW_MEM_CHUNK_SZ - 1U)] = b;
}

static bool vmem_read_val ( Trace* t, uint64_t addr, size_t sz, uint64_t* out )
{
   uint64_t v = 0;
   size_t i;
   if (sz != 1 && sz != 2 && sz != 4 && sz != 8) return false;
   for (i = 0; i < sz; i++) {
      uint8_t b = 0;
      if (!vmem_read_byte(t, addr + i, &b)) return false;
      if (t->guest_be) v = (v << 8) | (uint64_t)b;
      else             v |= ((uint64_t)b << (8 * i));
   }
   *out = v;
   return true;
}

static void vmem_write_val ( Trace* t, uint64_t addr, size_t sz, uint64_t v )
{
   size_t i;
   if (sz != 1 && sz != 2 && sz != 4 && sz != 8) return;
   for (i = 0; i < sz; i++) {
      uint8_t b = t->guest_be ? (uint8_t)((v >> (8 * (sz - 1 - i))) & 0xFFU)
                              : (uint8_t)((v >> (8 * i)) & 0xFFU);
      vmem_write_byte(t, addr + i, b);
   }
}

static void sync_memory_to ( Trace* t, uint64_t target )
{
   uint64_t floor_s = min_store_seq(t);
   if (target < floor_s) target = floor_s;
   if (target > t->hdr.g_store_seq) target = t->hdr.g_store_seq;
   while (t->mem_store_seq > target) {
      const RwFileStore* sr = get_store(t, t->mem_store_seq);
      if (sr) vmem_write_val(t, sr->addr, sr->sz, sr->old_val);
      t->mem_store_seq--;
   }
   while (t->mem_store_seq < target) {
      const RwFileStore* sr = get_store(t, t->mem_store_seq + 1);
      if (sr) vmem_write_val(t, sr->addr, sr->sz, sr->new_val);
      t->mem_store_seq++;
   }
}

static void goto_exec ( Trace* t, uint64_t seq )
{
   const RwFileExec* er;
   uint64_t lo = min_exec_seq(t);
   if (!t->hdr.n_exec) return;
   if (seq < lo) seq = lo;
   if (seq > t->hdr.g_exec_seq) seq = t->hdr.g_exec_seq;
   t->cur_view_exec   = seq;
   t->cur_frame       = 0;
   t->frames_exec_seq = 0;
   er = get_exec(t, seq);
   if (er) sync_memory_to(t, er->store_seq);
}

static uint32_t build_frames ( Trace* t )
{
   const RwFileExec* cur;
   uint64_t cur_sp, s, lo;
   uint32_t cur_tid, nf = 0;

   if (t->frames_exec_seq == t->cur_view_exec && t->n_frames > 0)
      return t->n_frames;

   t->n_frames = 0;
   t->frames_exec_seq = t->cur_view_exec;
   if (is_static_dump(t)) {
      uint32_t k;
      for (k = 0; k < t->hdr.n_exec && nf < RW_MAX_FRAMES; k++) {
         const RwFileExec* er = &t->execs[t->hdr.n_exec - 1 - k];
         t->frames[nf].exec_seq = er->seq;
         t->frames[nf].ip       = er->ip;
         t->frames[nf].sp       = er->sp;
         t->frames[nf].lr       = er->lr;
         t->frames[nf].tid      = er->tid;
         nf++;
      }
      t->n_frames = nf;
      return nf;
   }
   cur = get_exec(t, t->cur_view_exec);
   if (!cur) return 0;

   cur_sp  = cur->sp;
   cur_tid = cur->tid;
   s       = t->cur_view_exec;
   lo      = min_exec_seq(t);

   while (cur && nf < RW_MAX_FRAMES) {
      const RwFileSym* csym = find_sym(t, cur->ip);
      uint32_t cur_fn = csym ? csym->fn_str : 0;
      t->frames[nf].exec_seq = cur->seq;
      t->frames[nf].ip       = cur->ip;
      t->frames[nf].sp       = cur->sp;
      t->frames[nf].lr       = cur->lr;
      t->frames[nf].tid      = cur->tid;
      nf++;
      cur = NULL;
      while (s > lo) {
         const RwFileExec* prev;
         s--;
         prev = get_exec(t, s);
         if (prev && prev->tid == cur_tid && prev->sp > cur_sp) {
            /* Skip the callee's own prologue instruction(s) executed before
               its SP decrement so we land at the actual caller call site. */
            uint64_t caller_sp = prev->sp;
            const RwFileExec* caller = prev;
            if (cur_fn) {
               uint64_t k = s;
               while (k > lo) {
                  const RwFileSym* psym = find_sym(t, caller->ip);
                  if (!psym || psym->fn_str != cur_fn) break;
                  k--;
                  {
                     const RwFileExec* p2 = get_exec(t, k);
                     if (!p2 || p2->tid != cur_tid || p2->sp != caller_sp) break;
                     caller = p2;
                     s = k;
                  }
               }
               {
                  const RwFileSym* psym = find_sym(t, caller->ip);
                  if (psym && psym->fn_str == cur_fn) break;
               }
            }
            cur_sp = caller->sp;
            cur    = caller;
            break;
         }
      }
   }
   t->n_frames = nf;
   if (t->cur_frame >= nf) t->cur_frame = 0;
   return nf;
}

static const RwFrame* active_frame ( Trace* t )
{
   if (build_frames(t) == 0) return NULL;
   if (t->cur_frame >= t->n_frames) t->cur_frame = 0;
   return &t->frames[t->cur_frame];
}

/*--------------------------------------------------------------------*/
/*--- Source display (embedded blob first, local file fallback)    ---*/
/*--------------------------------------------------------------------*/

static void print_source_lines ( const Trace* t, uint64_t ip, uint32_t radius )
{
   const RwFileSym* sym = find_sym(t, ip);
   const char* buf = NULL;
   size_t len = 0, pos = 0;
   char* disk_buf = NULL;
   uint32_t i, cur_line = 1, lo_line, hi_line;

   if (!sym || !sym->file_str || sym->line == 0) return;
   for (i = 0; i < t->hdr.n_src; i++) {
      if (t->srcs[i].path_str == sym->file_str) {
         buf = t->srcs[i].data;
         len = t->srcs[i].len;
         break;
      }
   }
   if (!buf) {
      FILE* f = fopen(tstr(t, sym->file_str), "rb");
      if (!f) f = fopen(basename_of(tstr(t, sym->file_str)), "rb");
      if (!f) return;
      disk_buf = (char*)malloc(262144);
      if (!disk_buf) { fclose(f); return; }
      len = fread(disk_buf, 1, 262144, f);
      fclose(f);
      buf = disk_buf;
   }
   lo_line = (sym->line > radius) ? (sym->line - radius) : 1;
   hi_line = sym->line + radius;
   while (pos < len && cur_line <= hi_line) {
      size_t start = pos;
      while (pos < len && buf[pos] != '\n') pos++;
      if (cur_line >= lo_line && cur_line <= hi_line) {
         size_t ll = pos - start;
         if (ll > 0 && buf[start + ll - 1] == '\r') ll--;
         if (ll > 180) ll = 180;
         printf("  %s %4u | %.*s\n", (cur_line == sym->line) ? "=>" : "  ",
                cur_line, (int)ll, buf + start);
      }
      if (pos < len && buf[pos] == '\n') pos++;
      cur_line++;
   }
   free(disk_buf);
}

/*--------------------------------------------------------------------*/
/*--- Printing helpers                                             ---*/
/*--------------------------------------------------------------------*/

static void print_loc ( const Trace* t, const RwFileExec* er )
{
   char desc[256];
   describe_ip(t, er->ip, desc, sizeof(desc));
   printf("  [seq=%" PRIu64 " store=%" PRIu64 " T%u] %s\n",
          er->seq, er->store_seq, er->tid, desc);
}

static void print_store_rec ( const Trace* t, uint32_t idx, const RwFileStore* sr )
{
   char desc[256];
   describe_ip(t, sr->ip, desc, sizeof(desc));
   if (sr->flags & RW_STORE_SYSCALL) {
      printf("  #%u seq=%" PRIu64 " store=%" PRIu64 " [T%u syscall:%s] %uB @ 0x%" PRIx64 ": 0x%" PRIx64 " -> 0x%" PRIx64 "\n"
             "     at %s\n",
             idx, sr->exec_seq, sr->store_seq, sr->tid,
             sr->sys_name_str ? tstr(t, sr->sys_name_str) : "sys",
             (uint32_t)sr->sz, sr->addr, sr->old_val, sr->new_val, desc);
   } else {
      printf("  #%u seq=%" PRIu64 " store=%" PRIu64 " [T%u] %uB @ 0x%" PRIx64 ": 0x%" PRIx64 " -> 0x%" PRIx64 "\n"
             "     at %s\n",
             idx, sr->exec_seq, sr->store_seq, sr->tid,
             (uint32_t)sr->sz, sr->addr, sr->old_val, sr->new_val, desc);
   }
}

static bool ranges_overlap ( uint64_t a1, uint64_t n1, uint64_t a2, uint64_t n2 )
{
   return (a1 < a2 + n2) && (a2 < a1 + n1);
}

static const RwFileHeap* find_heap_rec ( const Trace* t, uint64_t a )
{
   int64_t i;
   if (!a) return NULL;
   for (i = (int64_t)t->hdr.n_heap - 1; i >= 0; i--) {
      const RwFileHeap* hr = &t->heaps[i];
      uint64_t span = hr->sz ? hr->sz : 1;
      if (a >= hr->ptr && a < hr->ptr + span) return hr;
   }
   return NULL;
}

static bool print_heap_info ( const Trace* t, uint64_t a, bool show_src )
{
   const RwFileHeap* hr = find_heap_rec(t, a);
   char d1[256], d2[256];
   if (!hr) return false;
   describe_ip(t, hr->alloc_ip, d1, sizeof(d1));
   printf("Heap block: 0x%" PRIx64 " (+%" PRIu64 "B inside %" PRIu64 "B block @ 0x%" PRIx64 ")\n",
          a, a - hr->ptr, hr->sz, hr->ptr);
   printf("  Allocated at seq=%" PRIu64 " [T%u]: %s\n", hr->alloc_seq, hr->alloc_tid, d1);
   if (show_src) print_source_lines(t, hr->alloc_ip, 0);
   if (hr->freed) {
      describe_ip(t, hr->free_ip, d2, sizeof(d2));
      printf("  FREED     at seq=%" PRIu64 " [T%u]: %s\n", hr->free_seq, hr->free_tid, d2);
      if (show_src) print_source_lines(t, hr->free_ip, 0);
   } else {
      printf("  Status: LIVE\n");
   }
   return true;
}

static const RwFileReg* find_reg_snap ( const Trace* t, uint64_t target_seq, uint32_t prefer_tid )
{
   int64_t i;
   const RwFileReg* fallback = NULL;
   for (i = (int64_t)t->hdr.n_reg - 1; i >= 0; i--) {
      const RwFileReg* rs = &t->regs[i];
      if (rs->exec_seq <= target_seq) {
         if (!prefer_tid || rs->tid == prefer_tid) return rs;
         if (!fallback) fallback = rs;
      }
   }
   return fallback;
}

static uint64_t get_active_gpr ( const Trace* t, uint32_t r )
{
   if (r >= 16) return 0;
   if (t->cur_view_exec < t->hdr.g_exec_seq) {
      const RwFileExec* er = get_exec(t, t->cur_view_exec);
      const RwFileReg* rs = find_reg_snap(t, t->cur_view_exec, er ? er->tid : 0);
      if (rs) return rs->gpr[r];
   }
   return t->hdr.stop_gpr[r];
}

static const RwFileType* get_type ( const Trace* t, uint32_t tidx )
{
   if (tidx == 0 || tidx > t->hdr.n_types || !t->types) return NULL;
   return &t->types[tidx - 1];
}

static uint64_t type_sz ( const Trace* t, uint32_t tidx )
{
   const RwFileType* td = get_type(t, tidx);
   return td ? (uint64_t)td->sz : 0;
}

static bool resolve_var_at ( const Trace* t, const char* name,
                             uint64_t ip, uint64_t sp,
                             uint64_t* addr_out, uint64_t* sz_out,
                             uint32_t* type_out, bool* is_local_out )
{
   uint32_t i;
   const RwFileVar* best_loc = NULL;
   uint64_t best_span = ~0ULL;

   if (!name || !name[0]) return false;

   /* Pass 1: frame-locals matching [ip_lo, ip_hi] (prefer narrowest scope) */
   if (ip) {
      for (i = 0; i < t->hdr.n_vars; i++) {
         const RwFileVar* v = &t->vars[i];
         if (!(v->flags & 1U)) continue;
         if (ip >= v->ip_lo && ip <= v->ip_hi && strcmp(tstr(t, v->name_str), name) == 0) {
            uint64_t span = v->ip_hi - v->ip_lo;
            if (!best_loc || span < best_span) {
               best_loc  = v;
               best_span = span;
            }
         }
      }
      if (best_loc) {
         if (addr_out)     *addr_out     = (uint64_t)((int64_t)sp + best_loc->sp_off);
         if (sz_out)       *sz_out       = best_loc->sz;
         if (type_out)     *type_out     = best_loc->type_idx;
         if (is_local_out) *is_local_out = true;
         return true;
      }
   }

   /* Pass 2: globals */
   for (i = 0; i < t->hdr.n_vars; i++) {
      const RwFileVar* v = &t->vars[i];
      if (v->flags & 1U) continue;
      if (strcmp(tstr(t, v->name_str), name) == 0) {
         if (addr_out)     *addr_out     = v->addr;
         if (sz_out)       *sz_out       = v->sz;
         if (type_out)     *type_out     = v->type_idx;
         if (is_local_out) *is_local_out = false;
         return true;
      }
   }
   return false;
}

static const RwFileVar* find_var ( const Trace* t, const char* name )
{
   const RwFileExec* er = get_exec(t, t->cur_view_exec);
   uint64_t ip = er ? er->ip : t->hdr.stop_ia;
   uint32_t i;
   const RwFileVar* gmatch = NULL;
   for (i = 0; i < t->hdr.n_vars; i++) {
      const RwFileVar* v = &t->vars[i];
      if (strcmp(tstr(t, v->name_str), name) == 0) {
         if (v->flags & 1U) {
            if (ip && ip >= v->ip_lo && ip <= v->ip_hi) return v;
         } else if (!gmatch) {
            gmatch = v;
         }
      }
   }
   return gmatch;
}

/*--------------------------------------------------------------------*/
/*--- Commands                                                     ---*/
/*--------------------------------------------------------------------*/

static void cmd_x ( Trace* t, uint64_t addr, uint64_t len )
{
   uint64_t off;
   uint8_t probe;
   if (len == 0) len = 16;
   if (len > 256) len = 256;
   if (!vmem_read_byte(t, addr, &probe)) {
      printf("  0x%" PRIx64 ": <not in trace memory snapshot>\n", addr);
      return;
   }
   for (off = 0; off < len; off += 16) {
      uint64_t n = (len - off < 16) ? (len - off) : 16, i;
      char hex[64], asc[20], ebc[20];
      size_t hp = 0;
      for (i = 0; i < n; i++) {
         uint8_t b = 0;
         static const char hx[] = "0123456789abcdef";
         (void)vmem_read_byte(t, addr + off + i, &b);
         hex[hp++] = hx[(b >> 4) & 0xF];
         hex[hp++] = hx[b & 0xF];
         if ((i & 3) == 3) hex[hp++] = ' ';
         asc[i] = (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
         ebc[i] = cp1047_to_ascii(b);
      }
      hex[hp] = '\0';
      asc[n]  = '\0';
      ebc[n]  = '\0';
      printf("  0x%012" PRIx64 ": %-36s A|%s| E|%s|\n", addr + off, hex, asc, ebc);
   }
}

static bool vmem_read_cstr_preview ( Trace* t, uint64_t a, char* out, size_t cap )
{
   size_t i = 0;
   uint8_t c = 0;
   if (!a || cap < 4 || !vmem_read_byte(t, a, &c)) return false;
   while (i + 1 < cap && vmem_read_byte(t, a + i, &c)) {
      if (c == 0) break;
      if (c < 0x20 || c > 0x7e) return false;
      out[i++] = (char)c;
   }
   out[i] = '\0';
   return i > 0;
}

static size_t fmt_typed_val ( Trace* t, char* buf, size_t cap,
                              uint64_t addr, uint64_t sz,
                              uint32_t tidx, uint32_t depth )
{
   const RwFileType* td = get_type(t, tidx);
   uint64_t v = 0;
   if (cap < 2) return 0;

   if (td && td->kind == RW_TY_STRUCT && td->n_fields > 0 && t->fields && depth < 2) {
      size_t pos = (size_t)snprintf(buf, cap, "{ ");
      uint32_t k, lim = td->n_fields < 10 ? td->n_fields : 10;
      for (k = 0; k < lim && pos + 8 < cap; k++) {
         if (td->first_field + k >= t->hdr.n_fields) break;
         {
            const RwFileField* fd = &t->fields[td->first_field + k];
            uint64_t fsz = type_sz(t, fd->type_idx);
            if (k > 0) pos += (size_t)snprintf(buf + pos, cap - pos, ", ");
            pos += (size_t)snprintf(buf + pos, cap - pos, "%s = ",
                                    fd->name_str ? tstr(t, fd->name_str) : "?");
            pos += fmt_typed_val(t, buf + pos, cap - pos,
                                 addr + fd->offset, fsz, fd->type_idx, depth + 1);
         }
      }
      if (td->n_fields > lim && pos + 6 < cap)
         pos += (size_t)snprintf(buf + pos, cap - pos, ", ...");
      if (pos + 3 < cap)
         pos += (size_t)snprintf(buf + pos, cap - pos, " }");
      return pos;
   }

   if (td && td->kind == RW_TY_ARRAY && td->elem_type) {
      const RwFileType* et = get_type(t, td->elem_type);
      uint64_t esz = et ? (uint64_t)et->sz : 1;
      if (esz == 1 && et && et->kind == RW_TY_BASE) {
         char preview[48];
         if (vmem_read_cstr_preview(t, addr, preview, sizeof(preview)))
            return (size_t)snprintf(buf, cap, "\"%s\"", preview);
      }
      if (esz > 0 && (esz == 1 || esz == 2 || esz == 4 || esz == 8) && depth < 2) {
         uint32_t cnt = (uint32_t)(sz / esz);
         uint32_t lim = cnt < 8 ? cnt : 8;
         size_t pos = (size_t)snprintf(buf, cap, "[");
         uint32_t k;
         for (k = 0; k < lim && pos + 8 < cap; k++) {
            if (k > 0) pos += (size_t)snprintf(buf + pos, cap - pos, ", ");
            pos += fmt_typed_val(t, buf + pos, cap - pos,
                                 addr + (uint64_t)k * esz, esz, td->elem_type, depth + 1);
         }
         if (cnt > lim && pos + 6 < cap)
            pos += (size_t)snprintf(buf + pos, cap - pos, ", ...");
         if (pos + 2 < cap)
            pos += (size_t)snprintf(buf + pos, cap - pos, "]");
         return pos;
      }
   }

   if (td && td->kind == RW_TY_PTR) {
      size_t psz = (sz == 4 || sz == 8) ? (size_t)sz : 8;
      if (!vmem_read_val(t, addr, psz, &v))
         return (size_t)snprintf(buf, cap, "<not snapshotted>");
      if (v == 0)
         return (size_t)snprintf(buf, cap, "0x0 (NULL)");
      {
         const RwFileType* et = get_type(t, td->elem_type);
         if (et && et->kind == RW_TY_BASE && et->sz == 1) {
            char preview[40];
            if (vmem_read_cstr_preview(t, v, preview, sizeof(preview)))
               return (size_t)snprintf(buf, cap, "0x%" PRIx64 " \"%s\"", v, preview);
         }
      }
      return (size_t)snprintf(buf, cap, "0x%" PRIx64, v);
   }

   if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
      if (!vmem_read_val(t, addr, (size_t)sz, &v))
         return (size_t)snprintf(buf, cap, "<not snapshotted>");
      if (td && td->kind == RW_TY_BASE && td->enc == 'U')
         return (size_t)snprintf(buf, cap, "0x%" PRIx64 " (%" PRIu64 ")", v, v);
      {
         int64_t sv = (sz == 1) ? (int64_t)(int8_t)v
                    : (sz == 2) ? (int64_t)(int16_t)v
                    : (sz == 4) ? (int64_t)(int32_t)v : (int64_t)v;
         return (size_t)snprintf(buf, cap, "0x%" PRIx64 " (%" PRId64 ")", v, sv);
      }
   }

   return (size_t)snprintf(buf, cap, "<%" PRIu64 "B @ 0x%" PRIx64 ">", sz, addr);
}

static void print_var_val_typed ( Trace* t, const char* nm, uint64_t addr,
                                  uint64_t sz, uint32_t tidx, bool is_local )
{
   const RwFileType* td = get_type(t, tidx);
   const char* sc = is_local ? "local" : "global";
   if (td && (td->kind == RW_TY_STRUCT || td->kind == RW_TY_ARRAY || td->kind == RW_TY_PTR)) {
      char vbuf[320];
      fmt_typed_val(t, vbuf, sizeof(vbuf), addr, sz, tidx, 0);
      printf("  %s (%s, %" PRIu64 "B @ 0x%" PRIx64 ") = %s\n", nm, sc, sz, addr, vbuf);
      return;
   }
   if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
      uint64_t val = 0;
      if (vmem_read_val(t, addr, (size_t)sz, &val)) {
         int64_t sv = (sz == 1) ? (int64_t)(int8_t)val
                    : (sz == 2) ? (int64_t)(int16_t)val
                    : (sz == 4) ? (int64_t)(int32_t)val : (int64_t)val;
         printf("  %s (%s, %" PRIu64 "B @ 0x%" PRIx64 ") = 0x%" PRIx64 " (%" PRId64 ")\n",
                nm, sc, sz, addr, val, sv);
      } else {
         printf("  %s (%s, %" PRIu64 "B @ 0x%" PRIx64 ") = <not snapshotted>\n",
                nm, sc, sz, addr);
      }
   } else {
      printf("  %s (%s, %" PRIu64 "B @ 0x%" PRIx64 "):\n", nm, sc, sz, addr);
      cmd_x(t, addr, sz > 64 ? 64 : sz);
   }
}

static void cmd_regs ( const Trace* t )
{
   const RwFileExec* er = get_exec(t, t->cur_view_exec);
   uint32_t i;
   if (er) {
      printf("Rewound position (seq=%" PRIu64 ", T%u): IA=0x%016" PRIx64 "  SP(r4)=0x%016" PRIx64 "  LR(r7)=0x%016" PRIx64 "\n",
             t->cur_view_exec, er->tid, er->ip, er->sp, er->lr);
   }
   if (t->cur_view_exec < t->hdr.g_exec_seq) {
      const RwFileReg* rs = find_reg_snap(t, t->cur_view_exec, er ? er->tid : 0);
      if (rs) {
         char desc[256];
         describe_ip(t, rs->ip, desc, sizeof(desc));
         printf("Historical GPR snapshot at function entry (seq=%" PRIu64 ", T%u, %s):\n",
                rs->exec_seq, rs->tid, desc);
         for (i = 0; i < 16; i += 2)
            printf("  r%-2u=0x%016" PRIx64 "  r%-2u=0x%016" PRIx64 "\n",
                   i, rs->gpr[i], i + 1, rs->gpr[i + 1]);
         return;
      }
   }
   printf("Stop-point GPR snapshot (T%u, IA=0x%016" PRIx64 "):\n",
          t->hdr.stop_tid, t->hdr.stop_ia);
   for (i = 0; i < 16; i += 2)
      printf("  r%-2u=0x%016" PRIx64 "  r%-2u=0x%016" PRIx64 "\n",
             i, t->hdr.stop_gpr[i], i + 1, t->hdr.stop_gpr[i + 1]);
}

/* Indexed O(hits) lookup of the latest store with store_seq <= from_seq
   overlapping [addr, addr+sz-1] (falling back to linear scan for multi-line
   ranges > 64B or when no index is built). */
const RwFileStore* rw_find_prev_write ( const Trace* t, uint64_t addr, uint64_t sz,
                                        uint64_t from_seq, bool has_cond,
                                        bool cond_eq, uint64_t cond_val )
{
   uint64_t lo = min_store_seq(t);
   if (!t->stores || t->hdr.n_store == 0 || sz == 0 || from_seq <= lo) return NULL;
   if (t->store_line_head && t->store_prev_line
       && (addr >> 6) == ((addr + sz - 1) >> 6)) {
      uint64_t line0 = addr >> 6;
      uint32_t i0 = t->store_line_head[rw_line_hash(line0)];
      uint32_t i1 = ((addr & 63ULL) < 8ULL && line0 > 0)
                    ? t->store_line_head[rw_line_hash(line0 - 1)]
                    : UINT32_MAX;
      while (i0 != UINT32_MAX || i1 != UINT32_MAX) {
         uint32_t cur;
         if (i1 == UINT32_MAX || (i0 != UINT32_MAX && i0 >= i1)) {
            cur = i0;
            i0 = t->store_prev_line[cur];
            if (i1 == cur) i1 = t->store_prev_line[i1];
         } else {
            cur = i1;
            i1 = t->store_prev_line[cur];
         }
         const RwFileStore* sr = &t->stores[cur];
         if (sr->store_seq > from_seq) continue;
         if (sr->store_seq <= lo) break;
         if (ranges_overlap(sr->addr, sr->sz, addr, sz)) {
            if (has_cond) {
               bool matched = cond_eq ? (sr->new_val == cond_val)
                                      : (sr->new_val != cond_val);
               if (!matched) continue;
            }
            return sr;
         }
      }
      return NULL;
   }
   for (uint64_t s = from_seq; s > lo; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         if (has_cond) {
            bool matched = cond_eq ? (sr->new_val == cond_val)
                                   : (sr->new_val != cond_val);
            if (!matched) continue;
         }
         return sr;
      }
   }
   return NULL;
}

static void cmd_who ( const Trace* t, uint64_t addr, uint64_t sz, uint32_t limit )
{
   uint64_t lo = min_store_seq(t), cursor = t->hdr.g_store_seq;
   uint32_t found = 0;
   (void)print_heap_info(t, addr, false);
   printf("Reverse write history for 0x%" PRIx64 "..0x%" PRIx64 " (%" PRIu64 "B):\n",
          addr, addr + sz - 1, sz);
   while (cursor > lo && found < limit) {
      const RwFileStore* sr = rw_find_prev_write(t, addr, sz, cursor, false, false, 0);
      if (!sr) break;
      found++;
      print_store_rec(t, found, sr);
      cursor = sr->store_seq - 1;
   }
   if (found == 0)
      printf("  (no recorded writes in %" PRIu64 " stores)\n", t->hdr.g_store_seq - lo);
}

static void cmd_rwatch_cond ( Trace* t, uint64_t addr, uint64_t sz,
                              bool has_cond, bool cond_eq, uint64_t cond_val )
{
   const RwFileStore* sr;
   t->last_watch_a  = addr;
   t->last_watch_sz = sz;
   sr = rw_find_prev_write(t, addr, sz, t->mem_store_seq, has_cond, cond_eq, cond_val);
   if (sr) {
      sync_memory_to(t, sr->store_seq - 1);
      if (sr->exec_seq >= min_exec_seq(t) && sr->exec_seq <= t->hdr.g_exec_seq) {
         t->cur_view_exec = sr->exec_seq;
      } else {
         t->cur_view_exec = min_exec_seq(t);
         printf("  [Note: exec #%" PRIu64 " wrapped (earliest retained exec=#%" PRIu64 "); "
                "memory rolled back to store #%" PRIu64 ", IP/stack shown is from store record]\n",
                sr->exec_seq, min_exec_seq(t), sr->store_seq - 1);
      }
      t->cur_frame = 0;
      t->frames_exec_seq = 0;
      printf("Reverse watchpoint hit (rewound to BEFORE store #%" PRIu64 "):\n", sr->store_seq);
      print_store_rec(t, 1, sr);
      print_source_lines(t, sr->ip, 0);
      return;
   }
   printf("No earlier matching write to 0x%" PRIx64 " (%" PRIu64 "B) in undo log.\n", addr, sz);
   if (t->hdr.g_store_seq == 0)
      printf("  Note: static dump loaded â time-travel history is unavailable (use regs/bt/x/pdec/dsa/caa/ipcs).\n");
   else if (min_store_seq(t) > 1)
      printf("  Note: store ring wrapped â earliest retained store is #%" PRIu64 " "
             "(record with --fast=yes, --store-log=, or --spill-dir=<dir>).\n",
             min_store_seq(t));
}

static void cmd_fwatch_cond ( Trace* t, uint64_t addr, uint64_t sz,
                              bool has_cond, bool cond_eq, uint64_t cond_val )
{
   uint64_t s;
   t->last_watch_a  = addr;
   t->last_watch_sz = sz;
   for (s = t->mem_store_seq + 1; s <= t->hdr.g_store_seq; s++) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         if (has_cond) {
            bool matched = cond_eq ? (sr->new_val == cond_val)
                                   : (sr->new_val != cond_val);
            if (!matched) continue;
         }
         sync_memory_to(t, sr->store_seq);
         if (sr->exec_seq >= min_exec_seq(t) && sr->exec_seq <= t->hdr.g_exec_seq)
            t->cur_view_exec = sr->exec_seq;
         t->cur_frame = 0;
         t->frames_exec_seq = 0;
         printf("Forward watchpoint hit (replayed through store #%" PRIu64 "):\n", sr->store_seq);
         print_store_rec(t, 1, sr);
         print_source_lines(t, sr->ip, 0);
         return;
      }
   }
   printf("No later matching write to 0x%" PRIx64 " (%" PRIu64 "B) in undo log.\n", addr, sz);
}

static void cmd_find ( Trace* t, uint64_t needle )
{
   uint64_t s, lo = min_store_seq(t);
   for (s = t->mem_store_seq; s > lo; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && sr->new_val == needle) {
         t->last_watch_a  = sr->addr;
         t->last_watch_sz = sr->sz;
         sync_memory_to(t, sr->store_seq - 1);
         if (sr->exec_seq >= min_exec_seq(t) && sr->exec_seq <= t->hdr.g_exec_seq)
            t->cur_view_exec = sr->exec_seq;
         printf("Found write of 0x%" PRIx64 " (rewound to BEFORE store #%" PRIu64 "):\n",
                needle, sr->store_seq);
         print_store_rec(t, 1, sr);
         print_source_lines(t, sr->ip, 0);
         return;
      }
   }
   printf("No earlier store writing 0x%" PRIx64 " in undo log.\n", needle);
}

static bool is_stack_addr ( const Trace* t, uint64_t addr )
{
   uint32_t i;
   for (i = 0; i < t->hdr.n_exec; i += (t->hdr.n_exec > 256 ? t->hdr.n_exec / 256 : 1)) {
      uint64_t sp = t->execs[i].sp;
      if (sp && addr >= (sp > 65536 ? sp - 65536 : 0) && addr <= sp + 65536)
         return true;
   }
   return false;
}

static void blame_value ( Trace* t, uint64_t target, uint64_t start_sseq )
{
   uint64_t lo = min_store_seq(t), s;
   const RwFileStore* nonstack_hit = NULL;
   const RwFileStore* any_hit = NULL;
   const RwFileStore* hit = NULL;
   uint32_t hop = 0;
   for (s = start_sseq; s > lo; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && (sr->new_val == target
                 || (sr->sz == 4 && (uint32_t)sr->new_val == (uint32_t)target && (target >> 32) == 0))) {
         if (!any_hit) any_hit = sr;
         if (!is_stack_addr(t, sr->addr)) { nonstack_hit = sr; break; }
      }
   }
   hit = nonstack_hit ? nonstack_hit : any_hit;
   if (!hit && start_sseq < t->hdr.g_store_seq) {
      for (s = t->hdr.g_store_seq; s > start_sseq; s--) {
         const RwFileStore* sr = get_store(t, s);
         if (sr && (sr->new_val == target
                    || (sr->sz == 4 && (uint32_t)sr->new_val == (uint32_t)target && (target >> 32) == 0))) {
            if (!any_hit) any_hit = sr;
            if (!is_stack_addr(t, sr->addr)) { nonstack_hit = sr; break; }
         }
      }
      hit = nonstack_hit ? nonstack_hit : any_hit;
      if (hit)
         printf("  (not written before store_seq=%" PRIu64 "; found later in trace)\n", start_sseq);
   }
   if (!hit) {
      printf("  (no recorded store wrote 0x%" PRIx64 ")\n", target);
      return;
   }
   t->last_watch_a  = hit->addr;
   t->last_watch_sz = hit->sz;
   (void)print_heap_info(t, hit->addr, false);
   printf("  [hop 1] Last write of 0x%" PRIx64 ":\n", target);
   print_store_rec(t, 1, hit);
   print_source_lines(t, hit->ip, 1);
   hop = 1;
   for (s = hit->store_seq - 1; s > lo && hop < 5; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && ranges_overlap(sr->addr, sr->sz, hit->addr, hit->sz)) {
         hop++;
         printf("  [hop %u] prior write to 0x%" PRIx64 ":\n", hop, sr->addr);
         print_store_rec(t, hop, sr);
         print_source_lines(t, sr->ip, 0);
      }
   }
}

static void cmd_blame ( Trace* t, uint64_t target )
{
   uint64_t lo = min_store_seq(t), s;
   uint8_t probe;
   if (target >= 0x1000ULL && vmem_read_byte(t, target, &probe)) {
      uint64_t cur_v = 0;
      uint32_t hop = 0;
      printf("Blame trace for address 0x%" PRIx64 " (at mem_store=%" PRIu64 "):\n",
             target, t->mem_store_seq);
      (void)print_heap_info(t, target, true);
      if (vmem_read_val(t, target, 8, &cur_v))
         printf("  Current 8B value at 0x%" PRIx64 ": 0x%" PRIx64 "\n", target, cur_v);
      for (s = t->mem_store_seq; s > lo && hop < 5; s--) {
         const RwFileStore* sr = get_store(t, s);
         if (sr && ranges_overlap(sr->addr, sr->sz, target, 8)) {
            hop++;
            printf("  [hop %u] write to 0x%" PRIx64 ":\n", hop, sr->addr);
            print_store_rec(t, hop, sr);
            print_source_lines(t, sr->ip, 0);
         }
      }
      if (hop == 0) {
         printf("  (no recorded writes to 0x%" PRIx64 "; checking stores that wrote it as value)\n", target);
         blame_value(t, target, t->mem_store_seq);
      }
      return;
   }
   printf("Blame trace for value 0x%" PRIx64 " (at mem_store=%" PRIu64 "):\n",
          target, t->mem_store_seq);
   blame_value(t, target, t->mem_store_seq);
}

static bool auto_blame_s0c7_op ( Trace* t, const char* mnem, const char* which,
                                 uint64_t addr, uint32_t len )
{
   uint8_t raw[16];
   char hex[64], pbuf[48];
   uint32_t i, hp = 0, bad_off = 0;
   char bad_kind = 'D';
   uint64_t lo = min_store_seq(t), s;
   const RwFileStore* bad_hit = NULL;
   const RwFileStore* any_hit = NULL;
   if (!addr || len == 0 || len > 16) return false;
   for (i = 0; i < len; i++) {
      if (!vmem_read_byte(t, addr + i, &raw[i])) return false;
   }
   if (rw_zos_decode_pdec(raw, len, pbuf, sizeof(pbuf), &bad_off, &bad_kind))
      return false;
   for (i = 0; i < len && hp + 4 < sizeof(hex); i++)
      hp += (uint32_t)snprintf(hex + hp, sizeof(hex) - hp, "%s%02x",
                               i ? " " : "", (unsigned)raw[i]);
   printf("Auto-S0C7: faulting decimal insn %s (%s @ 0x%" PRIx64 ", %uB) [%s] -> "
          "INVALID COMP-3 at +%u (bad %s nibble 0x%02x -> S0C7 Data Exception!)\n",
          mnem, which, addr, len, hex, bad_off,
          bad_kind == 'S' ? "sign" : "digit", (unsigned)raw[bad_off]);
   for (s = t->hdr.g_store_seq; s > lo; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (!sr) continue;
      if (ranges_overlap(sr->addr, sr->sz, addr + bad_off, 1)) {
         bad_hit = sr;
         break;
      }
      if (!any_hit && ranges_overlap(sr->addr, sr->sz, addr, len))
         any_hit = sr;
   }
   if (bad_hit || any_hit) {
      const RwFileStore* hit = bad_hit ? bad_hit : any_hit;
      printf("  Corrupting write to %s (+%u @ 0x%" PRIx64 "):\n",
             which, bad_off, addr + bad_off);
      print_store_rec(t, 1, hit);
      print_source_lines(t, hit->ip, 1);
   }
   return true;
}

static void auto_blame ( Trace* t )
{
   uint64_t seen[16];
   uint32_t n_seen = 0, pass, r, blamed = 0;
   uint64_t lo = min_store_seq(t);

   /* S0C7 Data Exception auto-blame on SIGFPE (signal 8) */
   if (t->hdr.fatalsig == 8 && t->hdr.stop_ia >= 0x1000ULL) {
      uint64_t cands[3] = { t->hdr.stop_ia, t->hdr.stop_ia - 6, t->hdr.stop_ia - 4 };
      uint32_t ci;
      bool hit = false;
      int  a31 = (t->hdr.stop_ia < 0x80000000ULL && (t->hdr.stop_gpr[14] & 0x80000000ULL)) ? 1 : 0;
      unsigned long long gprs[16];
      for (r = 0; r < 16; r++) gprs[r] = (unsigned long long)t->hdr.stop_gpr[r];
      for (ci = 0; ci < 3; ci++) {
         uint8_t insn[6];
         uint32_t ilen = 0;
         RwZosDecInsn di;
         for (r = 0; r < 6; r++) {
            if (!vmem_read_byte(t, cands[ci] + r, &insn[r])) break;
            ilen++;
         }
         if (ilen >= 4 && rw_zos_decode_ss_decimal(insn, ilen, gprs, a31, &di)) {
            if (di.op2_is_pdec && auto_blame_s0c7_op(t, di.mnem, "op2", (uint64_t)di.op2_addr, di.op2_len))
               hit = true;
            if (di.op1_is_pdec && auto_blame_s0c7_op(t, di.mnem, "op1", (uint64_t)di.op1_addr, di.op1_len))
               hit = true;
            break;
         }
      }
      if (hit) return;
   }

   for (pass = 0; pass < 2 && blamed < 3; pass++) {
      for (r = 0; r < 16 && blamed < 3; r++) {
         uint64_t v = t->hdr.stop_gpr[r];
         uint32_t j;
         bool dup = false;
         uint8_t probe;
         if (v < 0x1000ULL || v == 0xa5a5a5a5a5a5a5a5ULL) continue;
         if ((int64_t)v < 0 && (int64_t)v > -4096) continue;
         for (j = 0; j < n_seen; j++)
            if (seen[j] == v) { dup = true; break; }
         if (dup) continue;

         if (pass == 0) {
            const RwFileStore* hit = NULL;
            uint64_t s;
            if (vmem_read_byte(t, v, &probe)) continue;
            seen[n_seen++] = v;
            for (s = t->hdr.g_store_seq; s > lo; s--) {
               const RwFileStore* sr = get_store(t, s);
               if (sr && (sr->new_val == v
                          || (sr->sz == 4 && (uint32_t)sr->new_val == (uint32_t)v && (v >> 32) == 0))) {
                  hit = sr;
                  break;
               }
            }
            if (hit) {
               blamed++;
               printf("Auto-blame: register r%u holds bad address 0x%" PRIx64 "\n", r, v);
               (void)print_heap_info(t, hit->addr, false);
               print_store_rec(t, 1, hit);
               print_source_lines(t, hit->ip, 1);
            }
         } else {
            const RwFileHeap* hr = find_heap_rec(t, v);
            if (hr && hr->freed) {
               seen[n_seen++] = v;
               blamed++;
               printf("Auto-blame (Use-After-Free): register r%u holds freed heap ptr 0x%" PRIx64 "\n", r, v);
               (void)print_heap_info(t, v, true);
            }
         }
      }
   }
}

static void cmd_calls ( const Trace* t, uint64_t count )
{
   uint32_t max_c = (count == 0) ? 16 : (count > 64 ? 64 : (uint32_t)count);
   const RwFileReg* shown[64];
   uint32_t n = 0;
   int64_t i;
   if (!t->hdr.n_reg) { printf("No function call snapshots recorded.\n"); return; }
   for (i = (int64_t)t->hdr.n_reg - 1; i >= 0 && n < max_c; i--) {
      if (t->regs[i].exec_seq <= t->cur_view_exec)
         shown[n++] = &t->regs[i];
   }
   printf("Recent function calls (up to seq=%" PRIu64 ", %" PRIu64 " total):\n",
          t->cur_view_exec, t->hdr.g_reg_seq);
   for (i = (int64_t)n - 1; i >= 0; i--) {
      char desc[256];
      describe_ip(t, shown[i]->ip, desc, sizeof(desc));
      printf("  [seq=%" PRIu64 " T%u] %s\n     args: r1=0x%" PRIx64 " r2=0x%" PRIx64 " r3=0x%" PRIx64 "\n",
             shown[i]->exec_seq, shown[i]->tid, desc,
             shown[i]->gpr[1], shown[i]->gpr[2], shown[i]->gpr[3]);
   }
}

static void cmd_goto_fn ( Trace* t, const char* pat )
{
   int64_t i;
   if (!pat || !*pat) { printf("Usage: gf <func-substring>\n"); return; }
   for (i = (int64_t)t->hdr.n_reg - 1; i >= 0; i--) {
      const RwFileReg* rs = &t->regs[i];
      const RwFileSym* sym;
      const char* fn;
      if (rs->exec_seq > t->cur_view_exec) continue;
      sym = find_sym(t, rs->ip);
      if (!sym || !sym->fn_str) continue;
      fn = tstr(t, sym->fn_str);
      if (strstr(fn, pat)) {
         char desc[256];
         if (rs->exec_seq == t->cur_view_exec) continue;
         goto_exec(t, rs->exec_seq);
         describe_ip(t, rs->ip, desc, sizeof(desc));
         printf("Jumped to call '%s' (seq=%" PRIu64 ", T%u):\n  %s\n"
                "  args: r1=0x%" PRIx64 " r2=0x%" PRIx64 " r3=0x%" PRIx64 "\n",
                fn, rs->exec_seq, rs->tid, desc,
                rs->gpr[1], rs->gpr[2], rs->gpr[3]);
         print_source_lines(t, rs->ip, 1);
         return;
      }
   }
   printf("No earlier call matching '%s'.\n", pat);
}

static void print_sys_rec ( const Trace* t, const RwFileSys* sy )
{
   const char* tag = (sy->kind == RW_EV_LOCK)   ? "LCK"
                   : (sy->kind == RW_EV_SIGNAL) ? "SIG"
                   : (sy->kind == RW_EV_ZOS)    ? "ZOS" : "SYS";
   const char* nm  = sy->name_str ? tstr(t, sy->name_str) : "sys";
   const char* det = sy->detail_str ? tstr(t, sy->detail_str) : "";
   char extra[256];
   size_t pos = 0;
   extra[0] = '\0';

   if (sy->kind == RW_EV_SIGNAL) {
      printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s(sig=%" PRIu64 ")%s%s\n",
             sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
             nm, sy->arg0, det[0] ? " " : "", det);
      return;
   }
   if (sy->kind == RW_EV_ZOS) {
      if (strcmp(nm, "DYNALLOC") == 0) {
         if (sy->ret_val != 0 || sy->err_rsn != 0) {
            const char* s99s = rw_zos_s99err_name(sy->err_rsn);
            printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] DYNALLOC %s rc=%" PRId64 " s99err=0x%04x%s%s%s\n",
                   sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                   det, sy->ret_val, sy->err_rsn & 0xFFFFU,
                   s99s ? "(" : "", s99s ? s99s : "", s99s ? ")" : "");
         } else {
            printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] DYNALLOC %s rc=0\n",
                   sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag, det);
         }
         return;
      }
      printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s%s%s (arg0=0x%" PRIx64 " arg1=0x%" PRIx64 ")\n",
             sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
             nm, det[0] ? " " : "", det, sy->arg0, sy->arg1);
      return;
   }
   if (sy->kind == RW_EV_LOCK) {
      if (sy->err_no) {
         const char* en = rw_zos_errno_name((int)sy->err_no);
         printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s(0x%" PRIx64 ") ret=%" PRId64 " errno=%d%s%s%s\n",
                sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                nm, sy->arg0, sy->ret_val, (int)sy->err_no,
                en ? "(" : "", en ? en : "", en ? ")" : "");
      } else {
         printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s(0x%" PRIx64 ") ret=%" PRId64 "\n",
                sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                nm, sy->arg0, sy->ret_val);
      }
      return;
   }

   if (det[0])
      pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos, " \"%s\"", det);
   if (sy->arg1 > 0)
      pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos,
                              " arg0=%" PRIu64 " len=%" PRIu64, sy->arg0, sy->arg1);
   else if (sy->arg0 != 0 || !det[0])
      pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos, " arg0=%" PRIu64, sy->arg0);

   pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos, " ret=%" PRId64, sy->ret_val);
   if (sy->err_no != 0) {
      const char* en = rw_zos_errno_name((int)sy->err_no);
      if (en)
         pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos,
                                 " errno=%d(%s)", (int)sy->err_no, en);
      else
         pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos,
                                 " errno=%d", (int)sy->err_no);
   }
   if (sy->err_rsn != 0) {
      const char* jrn = rw_zos_jr_name(sy->err_rsn);
      if (jrn)
         pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos,
                                 " errno2=0x%08x(%s)", sy->err_rsn, jrn);
      else
         pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos,
                                 " errno2=0x%08x", sy->err_rsn);
   }

   if (sy->first8 != 0) {
      uint8_t raw[8];
      char asc[9], ebc[9];
      uint32_t j, m = (sy->arg1 > 0 && sy->arg1 < 8) ? (uint32_t)sy->arg1 : 8;
      for (j = 0; j < 8; j++)
         raw[j] = t->guest_be ? (uint8_t)((sy->first8 >> (8 * (7 - j))) & 0xFFU)
                              : (uint8_t)((sy->first8 >> (8 * j)) & 0xFFU);
      for (j = 0; j < m; j++) {
         asc[j] = (raw[j] >= 0x20 && raw[j] <= 0x7e) ? (char)raw[j] : '.';
         ebc[j] = cp1047_to_ascii(raw[j]);
      }
      asc[m] = '\0';
      ebc[m] = '\0';
      pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos, " A|%s| E|%s|", asc, ebc);
   }
   printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s%s\n",
          sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag, nm, extra);
}

static bool is_dsn_event ( const Trace* t, const RwFileSys* sy )
{
   const char* nm;
   if (sy->kind != RW_EV_ZOS || !sy->name_str) return false;
   nm = tstr(t, sy->name_str);
   if (strcmp(nm, "DYNALLOC") == 0) return true;
   if (strcmp(nm, "SVC") == 0) {
      switch ((uint32_t)sy->arg0) {
         case 18: case 19: case 20: case 21: case 22: case 23:
         case 24: case 26: case 27: case 29: case 30: case 55: case 64:
            return true;
         default: break;
      }
   }
   return false;
}

static void cmd_dsn ( const Trace* t, uint64_t count )
{
   uint32_t max_c = (count == 0) ? 24 : (count > 64 ? 64 : (uint32_t)count);
   const RwFileSys* shown[64];
   uint32_t n = 0;
   int64_t i;
   if (!t->hdr.n_sys) { printf("No MVS dataset events recorded.\n"); return; }
   for (i = (int64_t)t->hdr.n_sys - 1; i >= 0 && n < max_c; i--) {
      if (t->syss[i].exec_seq > t->cur_view_exec) continue;
      if (!is_dsn_event(t, &t->syss[i])) continue;
      shown[n++] = &t->syss[i];
   }
   printf("Recent MVS dataset events (up to seq=%" PRIu64 ", %u shown):\n", t->cur_view_exec, n);
   for (i = (int64_t)n - 1; i >= 0; i--) print_sys_rec(t, shown[i]);
}

static void cmd_rdsn ( Trace* t, const char* pat )
{
   int64_t i;
   bool want_err = (pat && (strcmp(pat, "err") == 0 || strcmp(pat, "error") == 0));
   if (!t->hdr.n_sys) { printf("No MVS dataset events recorded.\n"); return; }
   for (i = (int64_t)t->hdr.n_sys - 1; i >= 0; i--) {
      const RwFileSys* sy = &t->syss[i];
      const char* nm = sy->name_str ? tstr(t, sy->name_str) : "";
      const char* dt = sy->detail_str ? tstr(t, sy->detail_str) : "";
      if (sy->exec_seq >= t->cur_view_exec) continue;
      if (!is_dsn_event(t, sy)) continue;
      if (want_err) {
         if (sy->ret_val == 0 && sy->err_rsn == 0) continue;
      } else if (pat && pat[0]) {
         const char* hp = pat;
         char err_hex[16], hp_lo[16];
         size_t k;
         if (hp[0] == '0' && (hp[1] == 'x' || hp[1] == 'X')) hp += 2;
         for (k = 0; k + 1 < sizeof(hp_lo) && hp[k]; k++)
            hp_lo[k] = (hp[k] >= 'A' && hp[k] <= 'F') ? (char)(hp[k] - 'A' + 'a') : hp[k];
         hp_lo[k] = '\0';
         snprintf(err_hex, sizeof(err_hex), "%04x", (unsigned)(sy->err_rsn & 0xFFFFU));
         if (!strstr(nm, pat) && !strstr(dt, pat)
             && !(sy->err_rsn && strcmp(err_hex, hp_lo) == 0))
            continue;
      }
      goto_exec(t, sy->exec_seq);
      printf("Rewound to MVS dataset event:\n");
      print_sys_rec(t, sy);
      {
         const RwFileExec* er = get_exec(t, t->cur_view_exec);
         if (er) { print_loc(t, er); print_source_lines(t, er->ip, 1); }
      }
      return;
   }
   printf("No earlier matching MVS dataset event before seq=%" PRIu64 ".\n", t->cur_view_exec);
}

static void cmd_pdec ( Trace* t, uint64_t addr, uint64_t len )
{
   uint8_t raw[16];
   char hex[64], pbuf[48], zbuf[48];
   uint32_t i, hp = 0, bad_off = 0;
   char bad_kind = 'D';
   if (len == 0) len = 8;
   if (len > 16) len = 16;
   for (i = 0; i < (uint32_t)len; i++) {
      if (!vmem_read_byte(t, addr + i, &raw[i])) {
         printf("pdec: address 0x%" PRIx64 " (+%u) not in trace memory snapshot\n", addr, i);
         return;
      }
      hp += (uint32_t)snprintf(hex + hp, sizeof(hex) - hp, "%s%02x", i ? " " : "", raw[i]);
   }
   if (rw_zos_decode_pdec(raw, (unsigned int)len, pbuf, sizeof(pbuf), &bad_off, &bad_kind)) {
      printf("  0x%" PRIx64 " (%uB) [%s] -> COMP-3 Packed Decimal: %s (valid)\n",
             addr, (uint32_t)len, hex, pbuf);
   } else {
      printf("  0x%" PRIx64 " (%uB) [%s] -> INVALID COMP-3 at +%u (%s nibble 0x%02x -> S0C7 Data Exception!)\n",
             addr, (uint32_t)len, hex, bad_off,
             bad_kind == 'S' ? "bad sign" : "bad digit", (uint32_t)raw[bad_off]);
   }
   if (rw_zos_decode_zoned(raw, (unsigned int)len, zbuf, sizeof(zbuf))) {
      printf("  0x%" PRIx64 " (%uB) -> EBCDIC Zoned Decimal (DISPLAY): %s\n",
             addr, (uint32_t)len, zbuf);
   }
}

static void cmd_events ( const Trace* t, uint64_t count, uint32_t filter_kind )
{
   uint32_t max_c = (count == 0) ? 24 : (count > 64 ? 64 : (uint32_t)count);
   const RwFileSys* shown[64];
   uint32_t n = 0;
   int64_t i;
   const char* label = (filter_kind == RW_EV_SYSCALL) ? "syscalls"
                     : (filter_kind == RW_EV_LOCK)    ? "lock events"
                     : (filter_kind == RW_EV_SIGNAL)  ? "signals"
                     : (filter_kind == RW_EV_ZOS)     ? "z/OS events"
                     : "events (syscalls/locks/signals/zos)";

   if (!t->hdr.n_sys) { printf("No %s recorded.\n", label); return; }
   for (i = (int64_t)t->hdr.n_sys - 1; i >= 0 && n < max_c; i--) {
      if (t->syss[i].exec_seq > t->cur_view_exec) continue;
      if (filter_kind && t->syss[i].kind != filter_kind) continue;
      shown[n++] = &t->syss[i];
   }
   printf("Recent %s (up to seq=%" PRIu64 ", %u shown, %" PRIu64 " total events):\n",
          label, t->cur_view_exec, n, t->hdr.g_sys_seq);
   for (i = (int64_t)n - 1; i >= 0; i--)
      print_sys_rec(t, shown[i]);
}

static void cmd_rev_event ( Trace* t, uint32_t filter_kind, const char* pat )
{
   int64_t i;
   bool want_err = (pat && (strcmp(pat, "err") == 0 || strcmp(pat, "error") == 0));
   uint64_t want_addr = 0;
   bool has_addr = false;

   if (!t->hdr.n_sys) { printf("No timeline events recorded.\n"); return; }
   if (filter_kind == RW_EV_LOCK && pat && pat[0] == '0' && (pat[1] == 'x' || pat[1] == 'X')) {
      want_addr = strtoull(pat, NULL, 16);
      has_addr = true;
   }
   for (i = (int64_t)t->hdr.n_sys - 1; i >= 0; i--) {
      const RwFileSys* sy = &t->syss[i];
      const char* nm = sy->name_str ? tstr(t, sy->name_str) : "";
      const char* dt = sy->detail_str ? tstr(t, sy->detail_str) : "";
      if (sy->exec_seq >= t->cur_view_exec) continue;
      if (filter_kind && sy->kind != filter_kind) continue;
      if (want_err) {
         if (sy->err_no == 0 && sy->ret_val >= 0) continue;
      } else if (has_addr) {
         if (sy->arg0 != want_addr) continue;
      } else if (pat && pat[0]) {
         if (!strstr(nm, pat) && !strstr(dt, pat)) continue;
      }
      goto_exec(t, sy->exec_seq);
      printf("Rewound to event:\n");
      print_sys_rec(t, sy);
      {
         const RwFileExec* er = get_exec(t, t->cur_view_exec);
         if (er) { print_loc(t, er); print_source_lines(t, er->ip, 1); }
      }
      return;
   }
   printf("No earlier matching event before seq=%" PRIu64 ".\n", t->cur_view_exec);
}

static void cmd_rheap ( Trace* t, uint64_t a, bool want_free )
{
   const RwFileHeap* hr = find_heap_rec(t, a);
   if (!hr && a) {
      uint64_t pv = 0;
      if (vmem_read_val(t, a, 8, &pv) && pv >= 0x1000ULL)
         hr = find_heap_rec(t, pv);
   }
   if (!hr) {
      printf("%s: address 0x%" PRIx64 " is not inside (nor pointing to) any recorded heap block.\n",
             want_free ? "rfree" : "ralloc", a);
      return;
   }
   if (want_free && !hr->freed) {
      printf("rfree: heap block 0x%" PRIx64 " (%" PRIu64 "B) was never freed (still LIVE).\n",
             hr->ptr, hr->sz);
      return;
   }
   {
      uint64_t target = want_free ? hr->free_seq : hr->alloc_seq;
      const RwFileExec* er;
      goto_exec(t, target);
      printf("Jumped to heap %s (seq=%" PRIu64 "):\n",
             want_free ? "FREE" : "ALLOC", t->cur_view_exec);
      (void)print_heap_info(t, hr->ptr, true);
      er = get_exec(t, t->cur_view_exec);
      if (er) print_loc(t, er);
   }
}

static void cmd_abend ( Trace* t )
{
   const char* ab = NULL;
   const char* ce = NULL;
   const char* ds = NULL;
   const RwFileExec* er = get_exec(t, t->cur_view_exec);
   uint64_t ia = er ? er->ip : t->hdr.stop_ia;
   uint64_t sp = er ? er->sp : t->hdr.stop_gpr[4];
   uint64_t lr = er ? er->lr : t->hdr.stop_gpr[7];
   char desc[256];
   uint32_t i;

   rw_zos_abend_info(t->hdr.fatalsig, &ab, &ce, &ds);
   printf("z/OS Abend / LE Condition Analysis:\n");
   printf("  System Abend : %s   LE Condition: %s\n", ab, ce);
   printf("  Description  : %s\n", ds);
   printf("  Signal/Exit  : sig=%u  exit_rc=%" PRId64 "  tid=T%u  seq=%" PRIu64 "/%" PRIu64 "\n",
          t->hdr.fatalsig, t->hdr.exit_rc,
          er ? er->tid : t->hdr.stop_tid, t->cur_view_exec, t->hdr.g_exec_seq);
   printf("  Location     : IA=0x%016" PRIx64 "  SP(r4)=0x%016" PRIx64 "  LR(r7)=0x%016" PRIx64 "\n",
          ia, sp, lr);
   if (ia) {
      describe_ip(t, ia, desc, sizeof(desc));
      printf("  Instruction  : %s\n", desc);
   }
   for (i = 0; i < 16; i++) {
      uint64_t rv = get_active_gpr(t, i);
      uint8_t b = 0;
      if (rv >= 0x1000ULL && (rv & 0xFFFFFFFF00000000ULL) == 0 && !vmem_read_byte(t, rv, &b)) {
         printf("  Suspect GPR  : r%u=0x%016" PRIx64 " (non-addressable / low-32 or poisoned)\n",
                i, rv);
      }
   }
   if (t->hdr.fatalsig > 0 && t->hdr.n_store > 0)
      auto_blame(t);
}

static void cmd_ceedump ( Trace* t, const char* path )
{
   FILE* saved_out = rw_out;
   FILE* f = NULL;
   const char* ab = NULL;
   const char* ce = NULL;
   const char* ds = NULL;
   const RwFileExec* er = get_exec(t, t->cur_view_exec);
   uint64_t ia = er ? er->ip : t->hdr.stop_ia;
   uint64_t sp = er ? er->sp : t->hdr.stop_gpr[4];
   const RwFileSym* sym = find_sym(t, ia);
   const char* fn  = (sym && sym->fn_str)   ? tstr(t, sym->fn_str)   : "<unknown>";
   const char* sfn = (sym && sym->file_str) ? tstr(t, sym->file_str) : "<unknown>";
   uint32_t sln = sym ? sym->line : 0;
   uint32_t nf, i;

   if (path && path[0]) {
      f = fopen(path, "w");
      if (!f) {
         printf("ceedump: failed to open '%s' for writing.\n", path);
         return;
      }
      rw_out = f;
   }

   rw_zos_abend_info(t->hdr.fatalsig, &ab, &ce, &ds);
   printf("CEE3DMP V2 R5.0: Rewind Time-Travel CEEDUMP (seq=%" PRIu64 "/%" PRIu64 ", store=%" PRIu64 "/%" PRIu64 ")\n"
          "Information for enclave %s\n\n"
          "Condition Information for Active Routines\n"
          "  Condition Information for %s (DSA address 0x%016" PRIx64 ")\n"
          "    Current Condition:\n"
          "      %s %s (System Abend %s, signal=%u, exit_rc=%" PRId64 ")\n"
          "    Location:\n"
          "      Program Unit: %s  Entry: %s  Statement: %u  IA: 0x%016" PRIx64 "\n\n",
          t->cur_view_exec, t->hdr.g_exec_seq, t->mem_store_seq, t->hdr.g_store_seq,
          t->hdr.cmd_str ? tstr(t, t->hdr.cmd_str) : "<unknown>",
          fn, sp, ce, ds, ab, t->hdr.fatalsig, t->hdr.exit_rc,
          sfn, fn, sln, ia);

   printf("Traceback:\n");
   nf = build_frames(t);
   for (i = 0; i < nf; i++) {
      char desc[256];
      describe_ip(t, t->frames[i].ip, desc, sizeof(desc));
      printf("  #%u  0x%016" PRIx64 "  %s\n", i, t->frames[i].ip, desc);
   }

   printf("\nMachine State:\n  Saved Registers:\n");
   for (i = 0; i < 16; i += 2) {
      uint64_t v0 = get_active_gpr(t, i);
      uint64_t v1 = get_active_gpr(t, i + 1);
      printf("    GPR%-2u.... %08x_%08x   GPR%-2u.... %08x_%08x\n",
             i, (uint32_t)(v0 >> 32), (uint32_t)v0,
             i + 1, (uint32_t)(v1 >> 32), (uint32_t)v1);
   }

   printf("\nStorage around active registers (rewound memory state):\n");
   {
      uint64_t dumped[16];
      uint32_t nd = 0, oi;
      const uint32_t order[6] = { 4, 1, 2, 3, 7, 15 };
      for (oi = 0; oi < 6; oi++) {
         uint32_t r = order[oi];
         uint64_t base = get_active_gpr(t, r) & ~(uint64_t)0xFULL;
         bool dup = false;
         uint8_t b0 = 0;
         uint32_t d, row;
         if (base < 0x1000ULL || !vmem_read_byte(t, base, &b0)) continue;
         for (d = 0; d < nd; d++) if (dumped[d] == base) { dup = true; break; }
         if (dup) continue;
         dumped[nd++] = base;
         printf("  Storage around GPR%u (0x%016" PRIx64 "):\n", r, base);
         for (row = 0; row < 4; row++) {
            uint64_t ra = base + row * 16;
            uint8_t bp[16];
            char asc[17], ebc[17];
            uint32_t j, w[4];
            bool any = false;
            for (j = 0; j < 16; j++) {
               if (vmem_read_byte(t, ra + j, &bp[j])) any = true;
               else bp[j] = 0;
               asc[j] = (bp[j] >= 0x20 && bp[j] <= 0x7e) ? (char)bp[j] : '.';
               ebc[j] = cp1047_to_ascii(bp[j]);
            }
            if (!any) break;
            asc[16] = '\0';
            ebc[16] = '\0';
            for (j = 0; j < 4; j++)
               w[j] = ((uint32_t)bp[j*4]<<24)|((uint32_t)bp[j*4+1]<<16)
                    | ((uint32_t)bp[j*4+2]<<8)|bp[j*4+3];
            printf("    %016" PRIx64 "  %08x %08x %08x %08x  *%s*  E*%s*\n",
                   ra, w[0], w[1], w[2], w[3], asc, ebc);
         }
      }
   }

   if (t->hdr.n_sys > 0) {
      const RwFileSys* rec[16];
      uint32_t n = 0;
      int64_t k;
      for (k = (int64_t)t->hdr.n_sys - 1; k >= 0 && n < 16; k--) {
         if (t->syss[k].exec_seq <= t->cur_view_exec) rec[n++] = &t->syss[k];
      }
      if (n > 0) {
         printf("\nRecent z/OS & Syscall Timeline:\n");
         for (k = (int64_t)n - 1; k >= 0; k--) print_sys_rec(t, rec[k]);
      }
   }

   printf("\nEnd of Rewind CEEDUMP.\n");
   if (f) {
      fclose(f);
      rw_out = saved_out;
      printf("valgrind-rewind: wrote LE CEEDUMP to '%s' (at seq=%" PRIu64 ", %s / %s)\n",
             path, t->cur_view_exec, ab, ce);
   }
}

static void cmd_dsa ( Trace* t )
{
   uint32_t nf = build_frames(t), i;
   if (nf == 0) { printf("DSA Chain: (no frames)\n"); return; }
   printf("XPLINK-64 DSA Chain (seq=%" PRIu64 ", %u frames):\n", t->cur_view_exec, nf);
   printf("  %-4s %-18s %-10s %-18s %s\n", "DSA#", "DSA Addr (r4)", "FrameSz", "IP", "Entry / Module");
   for (i = 0; i < nf; i++) {
      char desc[256], fsz[24] = "-", spbuf[24];
      describe_ip(t, t->frames[i].ip, desc, sizeof(desc));
      if (t->frames[i].sp != 0 && i + 1 < nf && t->frames[i + 1].sp > t->frames[i].sp) {
         uint64_t d = t->frames[i + 1].sp - t->frames[i].sp;
         snprintf(fsz, sizeof(fsz), "%" PRIu64 "B", d);
      }
      if (t->frames[i].sp != 0)
         snprintf(spbuf, sizeof(spbuf), "0x%016" PRIx64, t->frames[i].sp);
      else
         snprintf(spbuf, sizeof(spbuf), "(unknown)");
      printf("  %-4u %-18s %-10s 0x%016" PRIx64 " %s\n",
             i + 1, spbuf, fsz, t->frames[i].ip, desc);
   }
}

static void cmd_ipcs ( Trace* t )
{
   const char* ab = NULL;
   const char* ce = NULL;
   const char* ds = NULL;
   uint32_t i, below_bar = 0, above_bar = 0, n_reg = 0;
   rw_zos_abend_info(t->hdr.fatalsig, &ab, &ce, &ds);
   printf("IPCS / z/OS Dump Summary:\n");
   printf("  File         : %s\n", t->loaded_path[0] ? t->loaded_path : "<unknown>");
   printf("  Enclave/Cmd  : %s\n", t->hdr.cmd_str ? tstr(t, t->hdr.cmd_str) : "<unknown>");
   if (t->hdr.reason_str)
      printf("  Context      : %s\n", tstr(t, t->hdr.reason_str));
   printf("  Abend / Cond : %s / %s (%s)\n", ab, ce, ds);
   {
      uint64_t caa = get_active_gpr(t, 12);
      uint64_t dsa = get_active_gpr(t, 4);
      printf("  LE Control   : CAA(r12)=0x%016" PRIx64 "  DSA(r4)=0x%016" PRIx64 "\n", caa, dsa);
   }
   printf("  Storage      : %u chunks (%" PRIu64 " bytes mapped)\n",
          t->hdr.n_mem, (uint64_t)t->hdr.n_mem * RW_MEM_CHUNK_SZ);
   for (i = 0; i < t->hdr.n_mem; i++) {
      if (t->mems[i].base_addr < 0x80000000ULL) below_bar++;
      else above_bar++;
   }
   printf("  Bar Split    : %u below 2GB bar (<31-bit), %u above 2GB bar (64-bit)\n",
          below_bar, above_bar);
   if (t->hdr.n_mem > 0) {
      uint64_t rstart = t->mems[0].base_addr;
      uint64_t rend   = rstart + RW_MEM_CHUNK_SZ;
      printf("  Mapped Virtual Storage Regions (first 24):\n");
      for (i = 1; i <= t->hdr.n_mem; i++) {
         uint64_t ba = (i < t->hdr.n_mem) ? t->mems[i].base_addr : 0;
         if (i < t->hdr.n_mem && ba == rend) {
            rend += RW_MEM_CHUNK_SZ;
         } else {
            if (n_reg < 24) {
               printf("    #%-2u 0x%016" PRIx64 " - 0x%016" PRIx64 " (%8" PRIu64 "B) [%s]\n",
                      n_reg + 1, rstart, rend, rend - rstart,
                      rstart < 0x80000000ULL ? "31-bit/below-bar" : "64-bit/above-bar");
            }
            n_reg++;
            if (i < t->hdr.n_mem) { rstart = ba; rend = ba + RW_MEM_CHUNK_SZ; }
         }
      }
      if (n_reg > 24) printf("    (... %u total contiguous regions)\n", n_reg);
   }
}

static void cmd_caa ( Trace* t )
{
   uint64_t caa = get_active_gpr(t, 12);
   uint64_t dsa = get_active_gpr(t, 4);
   uint64_t lr  = get_active_gpr(t, 7);
   uint8_t b = 0;
   printf("z/OS Language Environment Control Blocks (XPLINK-64):\n");
   printf("  CAA (GPR12)  : 0x%016" PRIx64 " [%s]\n",
          caa, caa >= 0x80000000ULL ? "64-bit/above-bar" : (caa ? "31-bit/below-bar" : "NULL"));
   printf("  DSA (GPR4)   : 0x%016" PRIx64 "\n", dsa);
   printf("  LR  (GPR7)   : 0x%016" PRIx64 "\n", lr);
   if (t->hdr.reason_str)
      printf("  Context      : %s\n", tstr(t, t->hdr.reason_str));
   if (caa >= 0x1000ULL && vmem_read_byte(t, caa, &b)) {
      uint32_t row;
      printf("  CAA Storage (first 128B @ 0x%016" PRIx64 "):\n", caa);
      for (row = 0; row < 8; row++) {
         uint64_t ra = caa + row * 16;
         uint8_t bp[16];
         char asc[17], ebc[17];
         uint32_t j, w[4];
         bool any = false;
         for (j = 0; j < 16; j++) {
            if (vmem_read_byte(t, ra + j, &bp[j])) any = true;
            else bp[j] = 0;
            asc[j] = (bp[j] >= 0x20 && bp[j] <= 0x7e) ? (char)bp[j] : '.';
            ebc[j] = cp1047_to_ascii(bp[j]);
         }
         if (!any) break;
         asc[16] = '\0'; ebc[16] = '\0';
         for (j = 0; j < 4; j++)
            w[j] = ((uint32_t)bp[j*4]<<24)|((uint32_t)bp[j*4+1]<<16)
                 | ((uint32_t)bp[j*4+2]<<8)|bp[j*4+3];
         printf("    +0x%02x  0x%016" PRIx64 ": %08x %08x %08x %08x  A|%s| E|%s|\n",
                row * 16, ra, w[0], w[1], w[2], w[3], asc, ebc);
      }
   } else {
      printf("  (CAA storage @ 0x%016" PRIx64 " not captured in trace/dump snapshot)\n", caa);
   }
}

static bool find_child_trace_path ( const Trace* t, uint64_t child_pid, char* out, size_t cap )
{
   const char* lp = t->loaded_path;
   const char* dot_rw;
   const char* prev_dot;
   FILE* f;
   if (!lp[0]) return false;
   dot_rw = strstr(lp, ".rw");
   if (dot_rw && dot_rw[3] == '\0') {
      /* Replace .<digits>.rw -> .<child_pid>.rw or .<child_pid>.preexec.rw */
      prev_dot = dot_rw - 1;
      while (prev_dot > lp && *prev_dot >= '0' && *prev_dot <= '9') prev_dot--;
      if (prev_dot > lp && *prev_dot == '.' && prev_dot + 1 < dot_rw) {
         size_t plen = (size_t)(prev_dot - lp);
         snprintf(out, cap, "%.*s.%" PRIu64 ".rw", (int)plen, lp, child_pid);
         f = fopen(out, "rb");
         if (f) { fclose(f); return true; }
         snprintf(out, cap, "%.*s.%" PRIu64 ".preexec.rw", (int)plen, lp, child_pid);
         f = fopen(out, "rb");
         if (f) { fclose(f); return true; }
      }
      {
         size_t slen = (size_t)(dot_rw - lp);
         snprintf(out, cap, "%.*s.%" PRIu64 ".rw", (int)slen, lp, child_pid);
         f = fopen(out, "rb");
         if (f) { fclose(f); return true; }
         snprintf(out, cap, "%.*s.%" PRIu64 ".preexec.rw", (int)slen, lp, child_pid);
         f = fopen(out, "rb");
         if (f) { fclose(f); return true; }
      }
   }
   return false;
}

static void cmd_procs ( const Trace* t )
{
   uint64_t my_pid = 0, my_ppid = 0;
   uint32_t i, n_kids = 0, n_exec = 0;
   for (i = 0; i < t->hdr.n_sys; i++) {
      const RwFileSys* sy = &t->syss[i];
      if (sy->kind == RW_EV_ZOS && sy->name_str && strcmp(tstr(t, sy->name_str), "PROC") == 0) {
         my_pid  = sy->arg0;
         my_ppid = sy->arg1;
      }
   }
   printf("Process Tree (trace: %s):\n", t->loaded_path[0] ? t->loaded_path : "<unknown>");
   if (my_pid)
      printf("  Current Process : PID=%" PRIu64 "  PPID=%" PRIu64 "\n", my_pid, my_ppid);
   for (i = 0; i < t->hdr.n_sys; i++) {
      const RwFileSys* sy = &t->syss[i];
      const char* nm = sy->name_str ? tstr(t, sy->name_str) : "";
      const char* dt = sy->detail_str ? tstr(t, sy->detail_str) : "";
      if (sy->kind == RW_EV_SYSCALL && (strcmp(nm, "fork") == 0 || strcmp(nm, "spawn") == 0)
          && sy->ret_val > 0) {
         char cpath[512];
         bool found = find_child_trace_path(t, (uint64_t)sy->ret_val, cpath, sizeof(cpath));
         n_kids++;
         printf("  Child #%-2u       : PID=%" PRId64 " (%s%s%s at seq=%" PRIu64 " T%u)%s%s\n",
                n_kids, sy->ret_val, nm, dt[0] ? " " : "", dt, sy->exec_seq, sy->tid,
                found ? "  trace=" : "  (no sibling .rw found)",
                found ? cpath : "");
      } else if ((sy->kind == RW_EV_ZOS && strcmp(nm, "PRE_EXEC") == 0)
                 || (sy->kind == RW_EV_SYSCALL && strcmp(nm, "exec") == 0)) {
         n_exec++;
         printf("  Exec  #%-2u       : %s \"%s\" (seq=%" PRIu64 " T%u%s)\n",
                n_exec, nm, dt, sy->exec_seq, sy->tid,
                (sy->kind == RW_EV_SYSCALL && sy->err_no) ? ", failed" : "");
      }
   }
   if (n_kids == 0 && n_exec == 0)
      printf("  (no fork/spawn/exec child processes recorded in this trace)\n");
   else if (n_kids > 0)
      printf("  Tip: run 'child <pid>' to switch directly into a child trace.\n");
}

static void cmd_child ( Trace* t, uint64_t child_pid )
{
   char cpath[512];
   Trace next_t;
   if (!find_child_trace_path(t, child_pid, cpath, sizeof(cpath))) {
      printf("child: no sibling .rw trace found for PID %" PRIu64 " next to '%s'\n",
             child_pid, t->loaded_path);
      return;
   }
   if (!trace_load(&next_t, cpath)) {
      printf("child: failed loading '%s'\n", cpath);
      return;
   }
   trace_free(t);
   *t = next_t;
   printf("Switched to child trace '%s' (%" PRIu64 " insns, %" PRIu64 " stores)\n",
          cpath, t->hdr.g_exec_seq, t->hdr.g_store_seq);
   {
      const RwFileExec* er = get_exec(t, t->cur_view_exec);
      if (er) print_loc(t, er);
   }
}

static void cmd_bt ( Trace* t )
{
   uint32_t nf = build_frames(t), i;
   if (nf == 0) { printf("Backtrace: (no execution frames)\n"); return; }
   printf("Backtrace at seq=%" PRIu64 " (mem_store=%" PRIu64 ", active frame #%u):\n",
          t->cur_view_exec, t->mem_store_seq, t->cur_frame);
   for (i = 0; i < nf; i++) {
      char desc[256], spbuf[24];
      describe_ip(t, t->frames[i].ip, desc, sizeof(desc));
      if (t->frames[i].sp != 0)
         snprintf(spbuf, sizeof(spbuf), "0x%" PRIx64, t->frames[i].sp);
      else
         snprintf(spbuf, sizeof(spbuf), "(unknown)");
      printf("  %s #%u [seq=%" PRIu64 " sp=%s] %s\n",
             (i == t->cur_frame) ? "=>" : "  ",
             i, t->frames[i].exec_seq, spbuf, desc);
   }
}

static void cmd_select_frame ( Trace* t, uint32_t idx )
{
   uint32_t nf = build_frames(t);
   char desc[256];
   if (nf == 0) { printf("No frames available.\n"); return; }
   if (idx >= nf) {
      printf("Frame #%u out of range (0..%u).\n", idx, nf - 1);
      return;
   }
   t->cur_frame = idx;
   describe_ip(t, t->frames[idx].ip, desc, sizeof(desc));
   printf("Selected frame #%u [seq=%" PRIu64 " sp=0x%" PRIx64 "]: %s\n",
          idx, t->frames[idx].exec_seq, t->frames[idx].sp, desc);
   print_source_lines(t, t->frames[idx].ip, 1);
}

static void cmd_threads ( const Trace* t )
{
   struct { uint32_t tid; uint64_t insns, stores, fseq, lseq, lip; } st[32];
   uint32_t nt = 0, i, k;
   for (i = 0; i < t->hdr.n_exec; i++) {
      const RwFileExec* er = &t->execs[i];
      for (k = 0; k < nt; k++) if (st[k].tid == er->tid) break;
      if (k == nt) {
         if (nt >= 32) continue;
         st[nt].tid = er->tid; st[nt].insns = 0; st[nt].stores = 0;
         st[nt].fseq = er->seq; st[nt].lseq = er->seq; st[nt].lip = er->ip;
         nt++;
      }
      st[k].insns++; st[k].lseq = er->seq; st[k].lip = er->ip;
   }
   for (i = 0; i < t->hdr.n_store; i++) {
      const RwFileStore* sr = &t->stores[i];
      for (k = 0; k < nt; k++) if (st[k].tid == sr->tid) { st[k].stores++; break; }
      if (k == nt && nt < 32) {
         st[nt].tid = sr->tid; st[nt].insns = 0; st[nt].stores = 1;
         st[nt].fseq = sr->exec_seq; st[nt].lseq = sr->exec_seq; st[nt].lip = sr->ip;
         nt++;
      }
   }
   printf("Recorded threads (%u):\n", nt);
   for (k = 0; k < nt; k++) {
      char desc[256];
      describe_ip(t, st[k].lip, desc, sizeof(desc));
      printf("  T%-2u insns=%-8" PRIu64 " stores=%-8" PRIu64 " seq=%" PRIu64 "..%" PRIu64 " last=%s\n",
             st[k].tid, st[k].insns, st[k].stores, st[k].fseq, st[k].lseq, desc);
   }
}

static void cmd_step_lines ( Trace* t, int64_t delta, bool skip_callees )
{
   uint64_t lo = min_exec_seq(t), seq = t->cur_view_exec;
   const RwFileExec* start_er = get_exec(t, seq);
   const RwFileSym* ssym;
   uint32_t sfile = 0, sln = 0;
   uint64_t start_sp = 0;
   uint32_t start_tid = 0;
   int64_t rem = (delta < 0) ? -delta : delta;
   int step = (delta < 0) ? -1 : 1;

   if (!start_er) return;
   start_sp  = start_er->sp;
   start_tid = start_er->tid;
   ssym = find_sym(t, start_er->ip);
   if (ssym) { sfile = ssym->file_str; sln = ssym->line; }

   while (rem > 0) {
      const RwFileExec* er;
      const RwFileSym* sym;
      if (step < 0 && seq <= lo) break;
      if (step > 0 && seq >= t->hdr.g_exec_seq) break;
      seq = (step < 0) ? (seq - 1) : (seq + 1);
      er = get_exec(t, seq);
      if (!er) break;
      if (skip_callees && (er->tid != start_tid || er->sp < start_sp)) continue;
      sym = find_sym(t, er->ip);
      if (sym && sym->line > 0 && (sym->file_str != sfile || sym->line != sln)) {
         sfile = sym->file_str;
         sln   = sym->line;
         if (skip_callees && er->sp > start_sp) start_sp = er->sp;
         rem--;
      }
   }
   goto_exec(t, seq);
   start_er = get_exec(t, t->cur_view_exec);
   if (start_er) {
      print_loc(t, start_er);
      print_source_lines(t, start_er->ip, 0);
   }
}

static void cmd_rfinish ( Trace* t )
{
   uint64_t lo = min_exec_seq(t), seq = t->cur_view_exec;
   const RwFileExec* start_er = get_exec(t, seq);
   bool found = false;
   if (!start_er) return;
   while (seq > lo) {
      const RwFileExec* er;
      seq--;
      er = get_exec(t, seq);
      if (!er) break;
      if (er->tid == start_er->tid && er->sp > start_er->sp) { found = true; break; }
   }
   if (!found) { printf("rfin: caller frame not in recorded window.\n"); return; }
   goto_exec(t, seq);
   start_er = get_exec(t, t->cur_view_exec);
   if (start_er) {
      printf("Reverse-finished to caller:\n");
      print_loc(t, start_er);
      print_source_lines(t, start_er->ip, 1);
   }
}

static void cmd_hist ( const Trace* t, uint64_t count )
{
   uint64_t lo = min_exec_seq(t), seq = t->cur_view_exec, shown[64];
   uint32_t n = 0, max_c = (count > 64) ? 64 : (uint32_t)count;
   uint32_t prev_f = 0, prev_l = 0;
   int k;
   while (seq >= lo && n < max_c) {
      const RwFileExec* er = get_exec(t, seq);
      if (er) {
         const RwFileSym* sym = find_sym(t, er->ip);
         if (sym && sym->line > 0) {
            if (sym->file_str != prev_f || sym->line != prev_l) {
               shown[n++] = seq;
               prev_f = sym->file_str;
               prev_l = sym->line;
            }
         } else if (n == 0 || seq == t->cur_view_exec) {
            shown[n++] = seq;
            prev_f = prev_l = 0;
         }
      }
      if (seq == lo) break;
      seq--;
   }
   printf("Recent source execution history (up to seq=%" PRIu64 "):\n", t->cur_view_exec);
   for (k = (int)n - 1; k >= 0; k--) {
      const RwFileExec* er = get_exec(t, shown[k]);
      if (er) print_loc(t, er);
   }
}

static void cmd_diff ( const Trace* t, uint64_t seq1, uint64_t seq2 )
{
   typedef struct { uint64_t addr, fo, ln, lip; uint16_t sz; uint32_t writes, tid; uint8_t flags; } DE;
   const RwFileExec *e1, *e2;
   uint64_t lo_e = min_exec_seq(t), lo_s = min_store_seq(t), s1, s2, s;
   DE* ents;
   uint32_t ne = 0, ov = 0, i, shown = 0;
   if (seq1 < lo_e) seq1 = lo_e;
   if (seq2 > t->hdr.g_exec_seq) seq2 = t->hdr.g_exec_seq;
   if (seq1 > seq2) { uint64_t tmp = seq1; seq1 = seq2; seq2 = tmp; }
   e1 = get_exec(t, seq1); e2 = get_exec(t, seq2);
   if (!e1 || !e2) { printf("diff: seq out of range.\n"); return; }
   s1 = e1->store_seq < lo_s ? lo_s : e1->store_seq;
   s2 = e2->store_seq > t->hdr.g_store_seq ? t->hdr.g_store_seq : e2->store_seq;
   ents = (DE*)malloc(RW_DIFF_MAX * sizeof(DE));
   if (!ents) return;
   for (s = s1 + 1; s <= s2; s++) {
      const RwFileStore* sr = get_store(t, s);
      if (!sr) continue;
      for (i = 0; i < ne; i++) {
         if (ents[i].addr == sr->addr && ents[i].sz == sr->sz) {
            ents[i].ln = sr->new_val; ents[i].writes++; ents[i].lip = sr->ip;
            ents[i].tid = sr->tid; ents[i].flags |= sr->flags; break;
         }
      }
      if (i == ne) {
         if (ne < RW_DIFF_MAX) {
            ents[ne].addr = sr->addr; ents[ne].sz = sr->sz; ents[ne].tid = sr->tid;
            ents[ne].fo = sr->old_val; ents[ne].ln = sr->new_val;
            ents[ne].writes = 1; ents[ne].lip = sr->ip; ents[ne].flags = sr->flags;
            ne++;
         } else ov++;
      }
   }
   printf("Memory diff seq=%" PRIu64 "..%" PRIu64 " (stores %" PRIu64 "..%" PRIu64 "):\n",
          seq1, seq2, s1, s2);
   for (i = 0; i < ne; i++) {
      char desc[256];
      if (ents[i].fo == ents[i].ln) continue;
      describe_ip(t, ents[i].lip, desc, sizeof(desc));
      shown++;
      printf("  #%u [T%u%s] %uB @ 0x%" PRIx64 ": 0x%" PRIx64 " -> 0x%" PRIx64 " (%u write%s)\n"
             "     last at %s\n",
             shown, ents[i].tid, (ents[i].flags & RW_STORE_SYSCALL) ? " syscall" : "",
             (uint32_t)ents[i].sz, ents[i].addr, ents[i].fo, ents[i].ln,
             ents[i].writes, ents[i].writes == 1 ? "" : "s", desc);
   }
   if (shown == 0) printf("  (no net memory changes)\n");
   if (ov > 0) printf("  (... %u additional distinct addresses omitted)\n", ov);
   free(ents);
}

/*--------------------------------------------------------------------*/
/*--- Expression parser & command dispatcher                       ---*/
/*--------------------------------------------------------------------*/

static const char* skip_ws ( const char* s )
{
   while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
   return s;
}

static bool is_id_start ( char c )
{
   return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_id_char ( char c )
{
   return is_id_start(c) || (c >= '0' && c <= '9');
}

static uint64_t parse_val ( const Trace* t, const char* s, const char** endp, bool* ok )
{
   uint64_t v = 0;
   bool valid = false;
   s = skip_ws(s);
   if (*s == '$') {
      s++;
      if ((s[0] == 'r' || s[0] == 'R') && s[1] >= '0' && s[1] <= '9') {
         uint32_t r = (uint32_t)(s[1] - '0');
         s += 2;
         if (*s >= '0' && *s <= '9') { r = r * 10 + (uint32_t)(*s - '0'); s++; }
         if (r < 16) { v = get_active_gpr(t, r); valid = true; }
      } else if (strncmp(s, "sp", 2) == 0) {
         const RwFileExec* er = get_exec(t, t->cur_view_exec);
         v = er ? er->sp : t->hdr.stop_gpr[4];
         s += 2; valid = true;
      } else if (strncmp(s, "lr", 2) == 0) {
         const RwFileExec* er = get_exec(t, t->cur_view_exec);
         v = er ? er->lr : t->hdr.stop_gpr[7];
         s += 2; valid = true;
      } else if (strncmp(s, "ia", 2) == 0 || strncmp(s, "pc", 2) == 0) {
         const RwFileExec* er = get_exec(t, t->cur_view_exec);
         v = er ? er->ip : t->hdr.stop_ia;
         s += 2; valid = true;
      }
      if (endp) *endp = s;
      if (ok) *ok = valid;
      return v;
   }
   if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
      s += 2;
      while (true) {
         if (*s >= '0' && *s <= '9')      { v = (v << 4) | (uint64_t)(*s - '0'); valid = true; }
         else if (*s >= 'a' && *s <= 'f') { v = (v << 4) | (uint64_t)(*s - 'a' + 10); valid = true; }
         else if (*s >= 'A' && *s <= 'F') { v = (v << 4) | (uint64_t)(*s - 'A' + 10); valid = true; }
         else break;
         s++;
      }
   } else {
      while (*s >= '0' && *s <= '9') {
         v = v * 10 + (uint64_t)(*s - '0');
         valid = true;
         s++;
      }
   }
   if (endp) *endp = s;
   if (ok) *ok = valid;
   return v;
}

static bool eval_cexpr_at_rec ( Trace* t, const char* s, const char** endp,
                                uint64_t cur_ip, uint64_t cur_sp,
                                RwEvalRes* out, char* err, size_t err_cap,
                                uint32_t depth )
{
   char ops[8];
   uint32_t n_ops = 0;

   if (depth > 8) {
      if (err && err_cap) snprintf(err, err_cap, "expression too deeply nested");
      return false;
   }
   memset(out, 0, sizeof(*out));
   s = skip_ws(s);
   while ((*s == '*' || *s == '&') && n_ops < 8) {
      ops[n_ops++] = *s++;
      s = skip_ws(s);
   }

   if (*s == '(') {
      const char* q = NULL;
      if (!eval_cexpr_at_rec(t, s + 1, &q, cur_ip, cur_sp, out, err, err_cap, depth + 1))
         return false;
      s = skip_ws(q);
      if (*s != ')') {
         if (err && err_cap) snprintf(err, err_cap, "missing ')'");
         return false;
      }
      s++;
   } else if (is_id_start(*s)) {
      char nm[128];
      size_t ni = 0;
      while (is_id_char(*s) && ni < sizeof(nm) - 1) nm[ni++] = *s++;
      nm[ni] = '\0';
      if (!resolve_var_at(t, nm, cur_ip, cur_sp, &out->addr, &out->sz,
                          &out->type_idx, &out->is_local)) {
         if (err && err_cap) snprintf(err, err_cap, "variable '%s' not found in trace", nm);
         return false;
      }
   } else {
      return false;
   }

   while (true) {
      if (*s == '.' || (s[0] == '-' && s[1] == '>')) {
         bool is_arrow = (s[0] == '-');
         char fname[128];
         size_t fi = 0;
         uint32_t k;
         const RwFileType* td;
         const RwFileField* found_f = NULL;

         s += is_arrow ? 2 : 1;
         s = skip_ws(s);
         while (is_id_char(*s) && fi < sizeof(fname) - 1) fname[fi++] = *s++;
         fname[fi] = '\0';
         if (fi == 0) {
            if (err && err_cap)
               snprintf(err, err_cap, "expected field name after '%s'", is_arrow ? "->" : ".");
            return false;
         }
         if (is_arrow) {
            uint64_t pv = 0;
            size_t psz = (out->sz == 4 || out->sz == 8) ? (size_t)out->sz : 8;
            if (!vmem_read_val(t, out->addr, psz, &pv) || pv == 0) {
               if (err && err_cap)
                  snprintf(err, err_cap, "cannot dereference %s pointer for '->%s'",
                           pv == 0 ? "NULL" : "unsnapshotted", fname);
               return false;
            }
            out->addr = pv;
            td = get_type(t, out->type_idx);
            if (td && td->kind == RW_TY_PTR)
               out->type_idx = td->elem_type;
         }
         td = get_type(t, out->type_idx);
         if (!td || td->kind != RW_TY_STRUCT || !t->fields) {
            if (err && err_cap)
               snprintf(err, err_cap, "cannot access field '%s' on non-struct type", fname);
            return false;
         }
         for (k = 0; k < td->n_fields && (td->first_field + k) < t->hdr.n_fields; k++) {
            const RwFileField* fd = &t->fields[td->first_field + k];
            if (fd->name_str && strcmp(tstr(t, fd->name_str), fname) == 0) {
               found_f = fd;
               break;
            }
         }
         if (!found_f) {
            if (err && err_cap) snprintf(err, err_cap, "struct has no field '%s'", fname);
            return false;
         }
         out->addr    += found_f->offset;
         out->type_idx = found_f->type_idx;
         out->sz       = type_sz(t, found_f->type_idx);
         if (out->sz == 0) out->sz = 8;
      } else if (*s == '[') {
         bool neg = false, iok = false;
         const char* q = NULL;
         uint64_t uval;
         int64_t idx;
         const RwFileType* td;
         uint32_t et = 0;
         uint64_t esz = 0;

         s = skip_ws(s + 1);
         if (*s == '-') { neg = true; s++; }
         uval = parse_val(t, s, &q, &iok);
         if (!iok) {
            if (err && err_cap) snprintf(err, err_cap, "invalid array index");
            return false;
         }
         s = skip_ws(q);
         if (*s != ']') {
            if (err && err_cap) snprintf(err, err_cap, "missing ']'");
            return false;
         }
         s++;
         idx = neg ? -(int64_t)uval : (int64_t)uval;
         td = get_type(t, out->type_idx);
         if (td && td->kind == RW_TY_ARRAY) {
            et  = td->elem_type;
            esz = type_sz(t, et);
            if (esz == 0) esz = 1;
            out->addr     = (uint64_t)((int64_t)out->addr + idx * (int64_t)esz);
            out->type_idx = et;
            out->sz       = esz;
         } else if (td && td->kind == RW_TY_PTR) {
            uint64_t pv = 0;
            size_t psz = (out->sz == 4 || out->sz == 8) ? (size_t)out->sz : 8;
            if (!vmem_read_val(t, out->addr, psz, &pv) || pv == 0) {
               if (err && err_cap) snprintf(err, err_cap, "cannot index NULL/unsnapshotted pointer");
               return false;
            }
            et  = td->elem_type;
            esz = type_sz(t, et);
            if (esz == 0) esz = 1;
            out->addr     = (uint64_t)((int64_t)pv + idx * (int64_t)esz);
            out->type_idx = et;
            out->sz       = esz;
         } else {
            if (err && err_cap) snprintf(err, err_cap, "cannot subscript non-array/pointer");
            return false;
         }
      } else {
         break;
      }
   }

   while (n_ops > 0) {
      char op = ops[--n_ops];
      if (op == '*') {
         if (out->is_addr_of) {
            out->is_addr_of = false;
         } else {
            uint64_t pv = 0;
            size_t psz = (out->sz == 4 || out->sz == 8) ? (size_t)out->sz : 8;
            const RwFileType* td = get_type(t, out->type_idx);
            if (!vmem_read_val(t, out->addr, psz, &pv) || pv == 0) {
               if (err && err_cap)
                  snprintf(err, err_cap, "cannot dereference %s pointer",
                           pv == 0 ? "NULL" : "unsnapshotted");
               return false;
            }
            out->addr = pv;
            if (td && (td->kind == RW_TY_PTR || td->kind == RW_TY_ARRAY)) {
               out->type_idx = td->elem_type;
               out->sz       = type_sz(t, out->type_idx);
            } else {
               out->type_idx = 0;
               out->sz       = 8;
            }
            if (out->sz == 0) out->sz = 8;
         }
      } else if (op == '&') {
         out->is_addr_of = true;
      }
   }

   if (depth == 0 && *s == '+') {
      bool o_ok = false;
      const char* q = NULL;
      uint64_t off = parse_val(t, s + 1, &q, &o_ok);
      if (o_ok) { out->addr += off; s = q; }
   }

   if (endp) *endp = s;
   return true;
}

static bool eval_cexpr_rec ( Trace* t, const char* s, const char** endp,
                             RwEvalRes* out, char* err, size_t err_cap,
                             uint32_t depth )
{
   const RwFrame* fr = active_frame(t);
   uint64_t cur_ip = fr ? fr->ip : t->hdr.stop_ia;
   uint64_t cur_sp = fr ? fr->sp : t->hdr.stop_gpr[4];
   return eval_cexpr_at_rec(t, s, endp, cur_ip, cur_sp, out, err, err_cap, depth);
}

static uint64_t parse_expr ( Trace* t, const char* s, const char** endp,
                             bool* ok, uint64_t* sym_sz )
{
   if (sym_sz) *sym_sz = 0;
   s = skip_ws(s);
   if (*s == '&' || *s == '*' || *s == '(' || is_id_start(*s)) {
      RwEvalRes res;
      char err[128] = "";
      if (eval_cexpr_rec(t, s, endp, &res, err, sizeof(err), 0)) {
         if (sym_sz) *sym_sz = res.sz;
         if (ok) *ok = true;
         return res.addr;
      }
      if (ok) *ok = false;
      return 0;
   }
   return parse_val(t, s, endp, ok);
}

static void cmd_vsam ( Trace* t, const char* arg )
{
   const char* p = skip_ws(arg ? arg : "");
   uint32_t funcd = 0, rc = 0, fdbk = 0, word = 0, comp = 0;
   const char* rcn;
   const char* fbn;
   if (!*p) {
      printf("Usage: vsam <0xRPLFDBWD | 8hex | rc fdbk | acb <code> | @addr | &var>\n");
      return;
   }
   if ((p[0] == 'a' || p[0] == 'A') && (p[1] == 'c' || p[1] == 'C')
       && (p[2] == 'b' || p[2] == 'B') && (p[3] == ' ' || p[3] == '\t')) {
      bool ok = false;
      const char* ap = skip_ws(p + 3);
      uint32_t err = (uint32_t)parse_val(t, ap, NULL, &ok) & 0xFFU;
      const char* an;
      if (!ok) {
         printf("vsam: invalid ACBERFLG value '%s'\n", ap);
         return;
      }
      an = rw_zos_vsam_acberflg_name(err);
      printf("  VSAM ACBERFLG 0x%02x (%u): %s\n",
             err, err, an ? an : "unknown OPEN/CLOSE ACB error code");
      return;
   }
   if (*p == '@') {
      bool ok = false;
      uint64_t a = parse_val(t, skip_ws(p + 1), NULL, &ok);
      uint8_t raw[4];
      int i;
      if (!ok || !a) {
         printf("vsam: invalid RPLFDBWD address '%s'\n", p);
         return;
      }
      for (i = 0; i < 4; i++) {
         if (!vmem_read_byte(t, a + (uint64_t)i, &raw[i])) {
            printf("vsam: address 0x%" PRIx64 " (+%d) not in trace memory snapshot\n", a, i);
            return;
         }
      }
      word = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16)
           | ((uint32_t)raw[2] << 8)  | (uint32_t)raw[3];
      printf("  RPLFDBWD @ 0x%" PRIx64 " = 0x%08x\n", a, word);
   } else if (*p == '&' || (is_id_start(*p) && !rw_zos_parse_hex8(p, NULL))) {
      bool ok = true;
      uint64_t ssz = 0;
      uint64_t a = parse_expr(t, p, NULL, &ok, &ssz);
      uint8_t raw[4];
      int i;
      if (!ok || !a) {
         printf("vsam: invalid RPLFDBWD expression '%s'\n", p);
         return;
      }
      for (i = 0; i < 4; i++) {
         if (!vmem_read_byte(t, a + (uint64_t)i, &raw[i])) {
            printf("vsam: address 0x%" PRIx64 " (+%d) not in trace memory snapshot\n", a, i);
            return;
         }
      }
      word = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16)
           | ((uint32_t)raw[2] << 8)  | (uint32_t)raw[3];
      printf("  RPLFDBWD @ 0x%" PRIx64 " = 0x%08x\n", a, word);
   } else {
      unsigned int h8 = 0;
      if (rw_zos_parse_hex8(p, &h8)) {
         word = (uint32_t)h8;
      } else {
         bool ok1 = false;
         const char* q = NULL;
         uint64_t v1 = parse_val(t, p, &q, &ok1);
         const char* r = q ? skip_ws(q) : "";
         if (!ok1) {
            printf("vsam: invalid RPLFDBWD value '%s'\n", p);
            return;
         }
         if (*r) {
            bool ok2 = false;
            uint64_t v2 = parse_val(t, r, NULL, &ok2);
            if (!ok2) {
               printf("vsam: invalid RPLERRCD value '%s'\n", r);
               return;
            }
            rc   = (uint32_t)(v1 & 0xFFU);
            fdbk = (uint32_t)(v2 & 0xFFU);
            word = (rc << 16) | fdbk;
         } else if (v1 > 0xFFFFFFFFULL) {
            uint8_t raw[4];
            int i;
            for (i = 0; i < 4; i++) {
               if (!vmem_read_byte(t, v1 + (uint64_t)i, &raw[i])) {
                  printf("vsam: address 0x%" PRIx64 " (+%d) not in trace memory snapshot\n", v1, i);
                  return;
               }
            }
            word = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16)
                 | ((uint32_t)raw[2] << 8)  | (uint32_t)raw[3];
            printf("  RPLFDBWD @ 0x%" PRIx64 " = 0x%08x\n", v1, word);
         } else {
            word = (uint32_t)v1;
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
   printf("  VSAM RPLFDBWD 0x%08x: func=0x%02x, RPLRTNCD=0x%02x (%u: %s), comp=0x%02x, RPLERRCD=0x%02x (%u: %s)\n",
          word, funcd, rc, rc, rcn ? rcn : "unknown", comp,
          fdbk, fdbk, fbn ? fbn : "unknown reason code");
}

static bool exec_cmd ( Trace* t, const char* line )
{
   char cmd[32];
   size_t ci = 0;
   const char* p = skip_ws(line);
   if (!*p || *p == '#') return true;
   while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && ci < sizeof(cmd) - 1)
      cmd[ci++] = *p++;
   cmd[ci] = '\0';
   p = skip_ws(p);

   if (is_static_dump(t) &&
       (strcmp(cmd, "b") == 0 || strcmp(cmd, "back") == 0 ||
        strcmp(cmd, "f") == 0 || strcmp(cmd, "forward") == 0 ||
        strcmp(cmd, "bl") == 0 || strcmp(cmd, "fl") == 0 ||
        strcmp(cmd, "rn") == 0 || strcmp(cmd, "rfin") == 0 ||
        strcmp(cmd, "rw") == 0 || strcmp(cmd, "rwatch") == 0 ||
        strcmp(cmd, "fw") == 0 || strcmp(cmd, "fwatch") == 0 ||
        strcmp(cmd, "goto") == 0 || strcmp(cmd, "gf") == 0 ||
        strcmp(cmd, "rsys") == 0 || strcmp(cmd, "rlock") == 0 ||
        strcmp(cmd, "rsig") == 0 || strcmp(cmd, "rzos") == 0 ||
        strcmp(cmd, "rdsn") == 0 || strcmp(cmd, "rdynalloc") == 0 ||
        strcmp(cmd, "ralloc") == 0 || strcmp(cmd, "rfree") == 0 ||
        strcmp(cmd, "diff") == 0)) {
      printf("%s: unavailable on static CEEDUMP/IPCS dumps (no execution/store history; "
             "use bt, regs, x, pdec, dsa, caa, ipcs, abend).\n", cmd);
      return true;
   }

   if (strcmp(cmd, "q") == 0 || strcmp(cmd, "quit") == 0) {
      return false;
   } else if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
      printf("valgrind-rewind offline commands (accepts var names, $r0..$r15/$sp/$lr/$ia, or 0xADDR):\n"
             "  status              show trace position, counts, and current location\n"
             "  regs                show IA/SP/LR and GPRs (historical when rewound)\n"
             "  list [N]            show +/-N lines of embedded/local source [3]\n"
             "  p|print <expr>      print DWARF var/*ptr/ptr->f/s.f/arr[i]/$reg\n"
             "  locals / vars [pat] list in-scope locals (at selected frame) or globals\n"
             "  bt / frame|up|down  show call stack / switch active caller frame\n"
             "  b|f [N]             rewind / advance N instructions [1]\n"
             "  bl|fl [N]           rewind / advance N source lines [1]\n"
             "  rn [N] / rfin       reverse-next over calls / reverse-finish to caller\n"
             "  rw|fw [e [==|!= V]] reverse / forward watchpoint (optional condition)\n"
             "  who [expr]          all recorded writes to expr or address\n"
             "  find <val>          find & rewind before store that wrote <val>\n"
             "  blame <expr|val>    multi-hop data-flow & heap blame chain\n"
             "  heap [addr]         heap block alloc/free history\n"
             "  ralloc|rfree <expr> jump directly to heap block's malloc() or free()\n"
             "  calls [N] / gf <p>  function calls / jump to earlier call matching <p>\n"
             "  events [N]          unified syscall, lock, and signal timeline\n"
             "  syscalls [N]        native syscalls (args, ret, errno, path)\n"
             "  locks [N] / signals pthread sync events / delivered & fatal signals\n"
             "  rsys|rlock|rsig [p] rewind to prev syscall (or 'err') / lock / signal\n"
             "  events/syscalls/locks/signals/zos [N]  unified & filtered event timeline\n"
             "  rsys/rlock/rsig/rzos [pat|err]         reverse to prev matching event\n"
             "  dsn [N] / rdsn [pat|err]               MVS dataset DYNALLOC/OPEN/CLOSE timeline\n"
             "  pdec <expr> [len]                      IBM COMP-3 packed & EBCDIC zoned decimal\n"
             "  vsam <fdbwd|rc err|acb code|&var>      IBM VSAM RPLFDBWD / ACBERFLG decoder\n"
             "  abend                                  z/OS S0Cx/CEE32xx analysis & blame\n"
             "  ceedump [file]                         export LE CEEDUMP at rewound state\n"
             "  dsa / ipcs / caa                       DSA chain / IPCS map / LE CAA ($r12)\n"
             "  procs / child <pid>                    fork/spawn/exec tree / switch child\n"
             "  threads / thread T  thread summary / jump to thread T\n"
             "  mark|jump <name>    save / jump to bookmark (marks lists all)\n"
             "  diff [s1] [s2]      net memory changes between seq s1 and s2\n"
             "  goto <seq>          jump to instruction sequence number\n"
             "  x [var|addr [len]]  hex + ASCII + EBCDIC dump at rewound memory state\n"
             "  hist [N] / stores   source history / recent stores\n"
             "  q|quit              exit\n");
   } else if (strcmp(cmd, "status") == 0 || strcmp(cmd, "info") == 0) {
      const RwFileExec* er = get_exec(t, t->cur_view_exec);
      printf("Position: seq=%" PRIu64 "/%" PRIu64 " (min=%" PRIu64 "), mem_store=%" PRIu64 "/%" PRIu64 " (min=%" PRIu64 "), "
             "reg_snaps=%" PRIu64 ", heap=%" PRIu64 ", syscalls=%" PRIu64 ", noop_elided=%" PRIu64 "\n",
             t->cur_view_exec, t->hdr.g_exec_seq, min_exec_seq(t),
             t->mem_store_seq, t->hdr.g_store_seq, min_store_seq(t),
             t->hdr.g_reg_seq, t->hdr.g_heap_seq, t->hdr.g_sys_seq, t->hdr.g_noop_elided);
      if (er) print_loc(t, er);
   } else if (strcmp(cmd, "regs") == 0) {
      cmd_regs(t);
   } else if (strcmp(cmd, "list") == 0 || strcmp(cmd, "src") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 3;
      const RwFrame* fr = active_frame(t);
      if (fr) {
         char desc[256];
         describe_ip(t, fr->ip, desc, sizeof(desc));
         printf("  [frame #%u seq=%" PRIu64 " T%u] %s\n", t->cur_frame, fr->exec_seq, fr->tid, desc);
         print_source_lines(t, fr->ip, (uint32_t)(n > 20 ? 20 : n));
      }
   } else if (strcmp(cmd, "bt") == 0) {
      cmd_bt(t);
   } else if (strcmp(cmd, "frame") == 0 || strcmp(cmd, "fr") == 0) {
      if (!*p) cmd_select_frame(t, t->cur_frame);
      else     cmd_select_frame(t, (uint32_t)parse_val(t, p, NULL, NULL));
   } else if (strcmp(cmd, "up") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      uint32_t nf = build_frames(t);
      uint32_t tgt = t->cur_frame + (uint32_t)(n ? n : 1);
      if (nf > 0 && tgt >= nf) tgt = nf - 1;
      cmd_select_frame(t, tgt);
   } else if (strcmp(cmd, "down") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      uint32_t d = (uint32_t)(n ? n : 1);
      cmd_select_frame(t, (t->cur_frame > d) ? (t->cur_frame - d) : 0);
   } else if (strcmp(cmd, "p") == 0 || strcmp(cmd, "print") == 0) {
      if (!*p) { printf("Usage: p <var|&var|*ptr|ptr->f|s.f|arr[i]|$reg|0xADDR>\n"); return true; }
      if (*p == '&' || *p == '*' || *p == '(' || is_id_start(*p)) {
         RwEvalRes res;
         char err[128] = "";
         char label[128];
         const char* q = NULL;
         size_t llen;
         if (!eval_cexpr_rec(t, p, &q, &res, err, sizeof(err), 0)) {
            printf("p: %s\n", err[0] ? err : "invalid expression");
            return true;
         }
         llen = (q && q > p) ? (size_t)(q - p) : strlen(p);
         if (llen >= sizeof(label)) llen = sizeof(label) - 1;
         memcpy(label, p, llen);
         label[llen] = '\0';
         if (res.is_addr_of)
            printf("  %s (%s, %" PRIu64 "B) = 0x%" PRIx64 "\n",
                   label, res.is_local ? "local" : "global", res.sz, res.addr);
         else
            print_var_val_typed(t, label, res.addr, res.sz, res.type_idx, res.is_local);
      } else {
         bool ok = false;
         uint64_t v = parse_val(t, p, NULL, &ok);
         if (!ok) printf("p: invalid expression '%s'\n", p);
         else printf("  %s = 0x%" PRIx64 " (%" PRId64 ")\n", p, v, (int64_t)v);
      }
   } else if (strcmp(cmd, "locals") == 0) {
      const RwFrame* fr = active_frame(t);
      uint64_t cur_ip = fr ? fr->ip : t->hdr.stop_ia;
      uint64_t cur_sp = fr ? fr->sp : t->hdr.stop_gpr[4];
      const char* seen[64];
      uint32_t n_seen = 0, i, j, shown = 0;
      printf("Local variables at seq=%" PRIu64 " (frame #%u, ip=0x%" PRIx64 ", sp=0x%" PRIx64 "):\n",
             t->cur_view_exec, t->cur_frame, cur_ip, cur_sp);
      for (i = 0; i < t->hdr.n_vars && n_seen < 64; i++) {
         const RwFileVar* v = &t->vars[i];
         const char* nm = tstr(t, v->name_str);
         bool dup = false;
         if (!(v->flags & 1U) || !nm[0]) continue;
         if (cur_ip < v->ip_lo || cur_ip > v->ip_hi) continue;
         for (j = 0; j < n_seen; j++)
            if (strcmp(seen[j], nm) == 0) { dup = true; break; }
         if (dup) continue;
         seen[n_seen++] = nm;
         {
            const RwFileVar* best = v;
            uint64_t bspan = v->ip_hi - v->ip_lo;
            for (j = i + 1; j < t->hdr.n_vars; j++) {
               const RwFileVar* w = &t->vars[j];
               if ((w->flags & 1U) && cur_ip >= w->ip_lo && cur_ip <= w->ip_hi
                   && strcmp(tstr(t, w->name_str), nm) == 0) {
                  uint64_t wsp = w->ip_hi - w->ip_lo;
                  if (wsp < bspan) { best = w; bspan = wsp; }
               }
            }
            print_var_val_typed(t, nm, (uint64_t)((int64_t)cur_sp + best->sp_off),
                                best->sz, best->type_idx, true);
            shown++;
         }
      }
      if (!shown) printf("  (no DWARF local variables in scope)\n");
   } else if (strcmp(cmd, "vars") == 0) {
      uint32_t i, shown = 0;
      char pat[128] = "";
      if (*p) {
         size_t pi = 0;
         while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && pi < sizeof(pat) - 1)
            pat[pi++] = *p++;
         pat[pi] = '\0';
      }
      printf("Global variables%s%s:\n", pat[0] ? " matching " : "", pat);
      for (i = 0; i < t->hdr.n_vars; i++) {
         const RwFileVar* v = &t->vars[i];
         const char* nm = tstr(t, v->name_str);
         if (v->flags & 1U) continue;
         if (pat[0] && !strstr(nm, pat)) continue;
         print_var_val_typed(t, nm, v->addr, v->sz, v->type_idx, false);
         shown++;
      }
      if (!shown) printf("  (none)\n");
   } else if (strcmp(cmd, "b") == 0 || strcmp(cmd, "back") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      if (!n) n = 1;
      goto_exec(t, t->cur_view_exec > n ? t->cur_view_exec - n : min_exec_seq(t));
      const RwFileExec* er = get_exec(t, t->cur_view_exec);
      if (er) print_loc(t, er);
   } else if (strcmp(cmd, "f") == 0 || strcmp(cmd, "fwd") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      if (!n) n = 1;
      goto_exec(t, t->cur_view_exec + n);
      const RwFileExec* er = get_exec(t, t->cur_view_exec);
      if (er) print_loc(t, er);
   } else if (strcmp(cmd, "bl") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      cmd_step_lines(t, -(int64_t)(n ? n : 1), false);
   } else if (strcmp(cmd, "fl") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      cmd_step_lines(t, (int64_t)(n ? n : 1), false);
   } else if (strcmp(cmd, "rn") == 0 || strcmp(cmd, "rnext") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 1;
      cmd_step_lines(t, -(int64_t)(n ? n : 1), true);
   } else if (strcmp(cmd, "rfin") == 0 || strcmp(cmd, "rfinish") == 0) {
      cmd_rfinish(t);
   } else if (strcmp(cmd, "goto") == 0) {
      bool ok = false;
      uint64_t seq = parse_val(t, p, NULL, &ok);
      if (!ok) printf("goto: invalid sequence number '%s'\n", p);
      else {
         goto_exec(t, seq);
         const RwFileExec* er = get_exec(t, t->cur_view_exec);
         if (er) print_loc(t, er);
      }
   } else if (strcmp(cmd, "x") == 0) {
      const char* q = NULL;
      bool ok = true;
      uint64_t ssz = 0;
      uint64_t a = *p ? parse_expr(t, p, &q, &ok, &ssz) : t->last_watch_a;
      if (!ok) printf("x: invalid variable/address '%s'\n", p);
      else {
         uint64_t n = (q && *skip_ws(q)) ? parse_val(t, q, NULL, NULL)
                    : (ssz ? ssz : (*p ? 16 : t->last_watch_sz));
         cmd_x(t, a, n);
      }
   } else if (strcmp(cmd, "rw") == 0 || strcmp(cmd, "fw") == 0
              || strcmp(cmd, "rwatch") == 0 || strcmp(cmd, "fwatch") == 0) {
      bool is_fwd = (strcmp(cmd, "fw") == 0 || strcmp(cmd, "fwatch") == 0);
      const char* q = NULL;
      bool ok = true, has_cond = false, cond_eq = true;
      uint64_t cond_val = 0, ssz = 0, sz;
      uint64_t a = *p ? parse_expr(t, p, &q, &ok, &ssz) : t->last_watch_a;
      if (!ok) printf("%s: invalid variable/address '%s'\n", cmd, p);
      else {
         const char* r = q ? skip_ws(q) : "";
         sz = ssz ? ssz : t->last_watch_sz;
         if (*r && !(r[0] == '=' && r[1] == '=') && !(r[0] == '!' && r[1] == '=')) {
            bool sz_ok = false;
            const char* r2 = NULL;
            uint64_t psz = parse_val(t, r, &r2, &sz_ok);
            if (sz_ok && psz > 0) { sz = psz; r = r2 ? skip_ws(r2) : ""; }
         }
         if ((r[0] == '=' && r[1] == '=') || (r[0] == '!' && r[1] == '=')) {
            bool cok = false;
            cond_eq  = (r[0] == '=');
            cond_val = parse_val(t, r + 2, NULL, &cok);
            if (!cok) { printf("%s: invalid condition '%s'\n", cmd, r); return true; }
            has_cond = true;
         }
         if (is_fwd) cmd_fwatch_cond(t, a, sz ? sz : 8, has_cond, cond_eq, cond_val);
         else        cmd_rwatch_cond(t, a, sz ? sz : 8, has_cond, cond_eq, cond_val);
      }
   } else if (strcmp(cmd, "who") == 0 || strcmp(cmd, "writes") == 0) {
      const char* q = NULL;
      bool ok = true;
      uint64_t ssz = 0;
      uint64_t a = *p ? parse_expr(t, p, &q, &ok, &ssz) : t->last_watch_a;
      if (!ok) printf("who: invalid variable/address '%s'\n", p);
      else {
         uint64_t sz = (q && *skip_ws(q)) ? parse_val(t, q, NULL, NULL)
                     : (ssz ? ssz : t->last_watch_sz);
         t->last_watch_a = a; t->last_watch_sz = sz ? sz : 8;
         cmd_who(t, a, t->last_watch_sz, 20);
      }
   } else if (strcmp(cmd, "find") == 0) {
      bool ok = false;
      uint64_t v = parse_val(t, p, NULL, &ok);
      if (!ok) printf("find: invalid value '%s'\n", p);
      else cmd_find(t, v);
   } else if (strcmp(cmd, "blame") == 0 || strcmp(cmd, "origin") == 0) {
      bool ok = true;
      uint64_t ssz = 0;
      uint64_t v = *p ? parse_expr(t, p, NULL, &ok, &ssz) : t->last_watch_a;
      if (!ok) printf("blame: invalid variable/address/value '%s'\n", p);
      else cmd_blame(t, v);
   } else if (strcmp(cmd, "heap") == 0) {
      if (*p) {
         bool ok = false;
         uint64_t a = parse_expr(t, p, NULL, &ok, NULL);
         if (!ok) printf("heap: invalid address '%s'\n", p);
         else if (!print_heap_info(t, a, true))
            printf("Address 0x%" PRIx64 " not in any recorded heap block.\n", a);
      } else {
         int64_t i; uint32_t n = 0;
         printf("Recent heap blocks (%" PRIu64 " total tracked):\n", t->hdr.g_heap_seq);
         for (i = (int64_t)t->hdr.n_heap - 1; i >= 0 && n < 12; i--) {
            const RwFileHeap* hr = &t->heaps[i];
            char d1[256], d2[256];
            describe_ip(t, hr->alloc_ip, d1, sizeof(d1));
            n++;
            printf("  #%u 0x%" PRIx64 " (%" PRIu64 "B) [%s] alloc@seq=%" PRIu64 " %s\n",
                   n, hr->ptr, hr->sz, hr->freed ? "FREED" : "LIVE", hr->alloc_seq, d1);
            if (hr->freed) {
               describe_ip(t, hr->free_ip, d2, sizeof(d2));
               printf("      freed@seq=%" PRIu64 " %s\n", hr->free_seq, d2);
            }
         }
      }
   } else if (strcmp(cmd, "calls") == 0) {
      cmd_calls(t, *p ? parse_val(t, p, NULL, NULL) : 16);
   } else if (strcmp(cmd, "gf") == 0 || strcmp(cmd, "goto-fn") == 0) {
      char pat[128]; size_t pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      cmd_goto_fn(t, pat);
   } else if (strcmp(cmd, "events") == 0) {
      cmd_events(t, *p ? parse_val(t, p, NULL, NULL) : 24, 0);
   } else if (strcmp(cmd, "syscalls") == 0) {
      cmd_events(t, *p ? parse_val(t, p, NULL, NULL) : 24, RW_EV_SYSCALL);
   } else if (strcmp(cmd, "locks") == 0) {
      cmd_events(t, *p ? parse_val(t, p, NULL, NULL) : 24, RW_EV_LOCK);
   } else if (strcmp(cmd, "signals") == 0) {
      cmd_events(t, *p ? parse_val(t, p, NULL, NULL) : 24, RW_EV_SIGNAL);
   } else if (strcmp(cmd, "zos") == 0) {
      cmd_events(t, *p ? parse_val(t, p, NULL, NULL) : 24, RW_EV_ZOS);
   } else if (strcmp(cmd, "dsn") == 0 || strcmp(cmd, "dynalloc") == 0) {
      cmd_dsn(t, *p ? parse_val(t, p, NULL, NULL) : 24);
   } else if (strcmp(cmd, "rdsn") == 0 || strcmp(cmd, "rdynalloc") == 0) {
      char pat[128]; size_t pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      cmd_rdsn(t, pat);
   } else if (strcmp(cmd, "pdec") == 0) {
      const char* q = NULL;
      bool ok = true;
      uint64_t ssz = 0;
      uint64_t a = *p ? parse_expr(t, p, &q, &ok, &ssz) : t->last_watch_a;
      if (!ok || !a) printf("pdec: invalid variable/address '%s'\n", p);
      else {
         uint64_t len = (q && *skip_ws(q)) ? parse_val(t, q, NULL, NULL) : (ssz ? ssz : 8);
         cmd_pdec(t, a, len);
      }
   } else if (strcmp(cmd, "vsam") == 0) {
      cmd_vsam(t, p);
   } else if (strcmp(cmd, "rsys") == 0 || strcmp(cmd, "rlock") == 0
              || strcmp(cmd, "rsig") == 0 || strcmp(cmd, "rzos") == 0) {
      uint32_t fk = (strcmp(cmd, "rsys") == 0) ? RW_EV_SYSCALL
                  : (strcmp(cmd, "rlock") == 0) ? RW_EV_LOCK
                  : (strcmp(cmd, "rzos") == 0)  ? RW_EV_ZOS : RW_EV_SIGNAL;
      char pat[128]; size_t pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      cmd_rev_event(t, fk, pat);
   } else if (strcmp(cmd, "abend") == 0) {
      cmd_abend(t);
   } else if (strcmp(cmd, "ceedump") == 0) {
      char fpath[256]; size_t fi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && fi < sizeof(fpath) - 1)
         fpath[fi++] = *p++;
      fpath[fi] = '\0';
      cmd_ceedump(t, fpath);
   } else if (strcmp(cmd, "dsa") == 0) {
      cmd_dsa(t);
   } else if (strcmp(cmd, "ipcs") == 0) {
      cmd_ipcs(t);
   } else if (strcmp(cmd, "caa") == 0) {
      cmd_caa(t);
   } else if (strcmp(cmd, "procs") == 0) {
      cmd_procs(t);
   } else if (strcmp(cmd, "child") == 0) {
      bool ok = false;
      uint64_t cpid = parse_val(t, p, NULL, &ok);
      if (!ok || !cpid) printf("child: invalid pid '%s'\n", p);
      else              cmd_child(t, cpid);
   } else if (strcmp(cmd, "ralloc") == 0 || strcmp(cmd, "rfree") == 0) {
      bool want_free = (strcmp(cmd, "rfree") == 0);
      bool ok = true;
      uint64_t ssz = 0;
      uint64_t a = *p ? parse_expr(t, p, NULL, &ok, &ssz) : t->last_watch_a;
      if (!ok || !a) printf("%s: invalid variable/address '%s'\n", cmd, p);
      else           cmd_rheap(t, a, want_free);
   } else if (strcmp(cmd, "threads") == 0) {
      cmd_threads(t);
   } else if (strcmp(cmd, "thread") == 0) {
      bool ok = false;
      uint64_t tid = parse_val(t, p, NULL, &ok);
      uint64_t lo = min_exec_seq(t), s;
      if (!ok || !tid) { printf("thread: invalid tid '%s'\n", p); return true; }
      for (s = t->cur_view_exec; s >= lo && t->hdr.n_exec; s--) {
         const RwFileExec* er = get_exec(t, s);
         if (er && er->tid == (uint32_t)tid) { goto_exec(t, s); print_loc(t, er); return true; }
         if (s == lo) break;
      }
      for (s = t->hdr.g_exec_seq; s > t->cur_view_exec; s--) {
         const RwFileExec* er = get_exec(t, s);
         if (er && er->tid == (uint32_t)tid) { goto_exec(t, s); print_loc(t, er); return true; }
      }
      printf("No recorded events for T%" PRIu64 ".\n", tid);
   } else if (strcmp(cmd, "mark") == 0) {
      char nm[32]; size_t ni = 0; uint32_t i;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && ni < sizeof(nm) - 1)
         nm[ni++] = *p++;
      nm[ni] = '\0';
      if (!nm[0]) { printf("Usage: mark <name>\n"); return true; }
      for (i = 0; i < t->n_marks; i++) {
         if (strcmp(t->marks[i].name, nm) == 0) {
            t->marks[i].exec_seq = t->cur_view_exec; t->marks[i].store_seq = t->mem_store_seq;
            printf("Updated bookmark '%s' -> seq=%" PRIu64 " store=%" PRIu64 "\n", nm, t->cur_view_exec, t->mem_store_seq);
            return true;
         }
      }
      if (t->n_marks < RW_MAX_MARKS) {
         snprintf(t->marks[t->n_marks].name, sizeof(t->marks[0].name), "%s", nm);
         t->marks[t->n_marks].exec_seq = t->cur_view_exec;
         t->marks[t->n_marks].store_seq = t->mem_store_seq;
         t->n_marks++;
         printf("Saved bookmark '%s' -> seq=%" PRIu64 " store=%" PRIu64 "\n", nm, t->cur_view_exec, t->mem_store_seq);
      }
   } else if (strcmp(cmd, "jump") == 0) {
      char nm[32]; size_t ni = 0; uint32_t i;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && ni < sizeof(nm) - 1)
         nm[ni++] = *p++;
      nm[ni] = '\0';
      for (i = 0; i < t->n_marks; i++) {
         if (strcmp(t->marks[i].name, nm) == 0) {
            goto_exec(t, t->marks[i].exec_seq);
            sync_memory_to(t, t->marks[i].store_seq);
            printf("Jumped to bookmark '%s' (seq=%" PRIu64 ", store=%" PRIu64 ")\n",
                   nm, t->cur_view_exec, t->mem_store_seq);
            return true;
         }
      }
      printf("No bookmark named '%s'.\n", nm);
   } else if (strcmp(cmd, "marks") == 0) {
      uint32_t i;
      if (!t->n_marks) printf("No bookmarks saved.\n");
      for (i = 0; i < t->n_marks; i++)
         printf("  %-16s seq=%" PRIu64 " store=%" PRIu64 "\n",
                t->marks[i].name, t->marks[i].exec_seq, t->marks[i].store_seq);
   } else if (strcmp(cmd, "diff") == 0) {
      const char* q = p, *r = NULL;
      uint64_t s1 = min_exec_seq(t), s2 = t->cur_view_exec;
      if (*q && ((*q >= '0' && *q <= '9') || *q == '$')) { s1 = parse_val(t, q, &r, NULL); q = r ? skip_ws(r) : ""; }
      if (*q && ((*q >= '0' && *q <= '9') || *q == '$')) { s2 = parse_val(t, q, &r, NULL); }
      cmd_diff(t, s1, s2);
   } else if (strcmp(cmd, "hist") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 16;
      cmd_hist(t, n ? n : 16);
   } else if (strcmp(cmd, "stores") == 0) {
      uint64_t n = *p ? parse_val(t, p, NULL, NULL) : 10, lo = min_store_seq(t), s = t->mem_store_seq;
      uint32_t c = 0;
      if (n > 64) n = 64;
      printf("Last %" PRIu64 " stores up to store_seq=%" PRIu64 ":\n", n, t->mem_store_seq);
      while (s > lo && c < n) {
         const RwFileStore* sr = get_store(t, s);
         if (sr) { c++; print_store_rec(t, c, sr); }
         s--;
      }
   } else {
      printf("Unknown command '%s' (type 'help').\n", cmd);
   }
   return true;
}

static bool exec_cmd ( Trace* t, const char* line );

/* Exported rw_* wrappers for DAP & GDB servers */
bool              rw_trace_load     ( Trace* t, const char* path ) { return trace_load(t, path); }
void              rw_trace_free     ( Trace* t ) { trace_free(t); }
const char*       rw_tstr           ( const Trace* t, uint32_t off ) { return tstr(t, off); }
const char*       rw_basename       ( const char* p ) { return basename_of(p); }
const RwFileSym*  rw_find_sym       ( const Trace* t, uint64_t ip ) { return find_sym(t, ip); }
void              rw_describe_ip    ( const Trace* t, uint64_t ip, char* out, size_t cap ) { describe_ip(t, ip, out, cap); }
uint64_t          rw_min_exec_seq   ( const Trace* t ) { return min_exec_seq(t); }
uint64_t          rw_min_store_seq  ( const Trace* t ) { return min_store_seq(t); }
const RwFileExec* rw_get_exec       ( const Trace* t, uint64_t seq ) { return get_exec(t, seq); }
const RwFileStore* rw_get_store     ( const Trace* t, uint64_t sseq ) { return get_store(t, sseq); }
bool              rw_vmem_read_byte ( Trace* t, uint64_t addr, uint8_t* out ) { return vmem_read_byte(t, addr, out); }
bool              rw_vmem_read_val  ( Trace* t, uint64_t addr, size_t sz, uint64_t* out ) { return vmem_read_val(t, addr, sz, out); }
void              rw_sync_memory_to ( Trace* t, uint64_t target ) { sync_memory_to(t, target); }
void              rw_goto_exec      ( Trace* t, uint64_t seq ) { goto_exec(t, seq); }
bool              rw_ranges_overlap ( uint64_t a1, uint64_t n1, uint64_t a2, uint64_t n2 ) { return ranges_overlap(a1, n1, a2, n2); }
uint64_t          rw_get_active_gpr ( const Trace* t, uint32_t r ) { return get_active_gpr(t, r); }
const RwFileVar*  rw_find_var       ( const Trace* t, const char* name ) { return find_var(t, name); }
const RwFileType* rw_get_type       ( const Trace* t, uint32_t tidx ) { return get_type(t, tidx); }
uint32_t          rw_build_frames   ( Trace* t ) { return build_frames(t); }
const RwFrame*    rw_active_frame   ( Trace* t ) { return active_frame(t); }
bool              rw_resolve_var_at ( const Trace* t, const char* name,
                                      uint64_t ip, uint64_t sp,
                                      uint64_t* addr_out, uint64_t* sz_out,
                                      uint32_t* type_out, bool* is_local_out ) {
   return resolve_var_at(t, name, ip, sp, addr_out, sz_out, type_out, is_local_out);
}
bool              rw_eval_cexpr     ( Trace* t, const char* expr, const char** endp,
                                      RwEvalRes* out, char* err, size_t err_cap ) {
   return eval_cexpr_rec(t, expr, endp, out, err, err_cap, 0);
}
bool              rw_eval_cexpr_at  ( Trace* t, const char* expr, const char** endp,
                                      uint64_t ip, uint64_t sp,
                                      RwEvalRes* out, char* err, size_t err_cap ) {
   return eval_cexpr_at_rec(t, expr, endp, ip, sp, out, err, err_cap, 0);
}
void              rw_fmt_typed_val  ( Trace* t, char* buf, size_t cap,
                                      uint64_t addr, uint64_t sz,
                                      uint32_t type_idx, uint32_t depth ) {
   (void)fmt_typed_val(t, buf, cap, addr, sz, type_idx, depth);
}
void              rw_step_lines     ( Trace* t, int64_t delta, bool skip_callees ) { cmd_step_lines(t, delta, skip_callees); }

bool rw_step_out_fwd ( Trace* t )
{
   uint64_t seq = t->cur_view_exec;
   const RwFileExec* start_er = get_exec(t, seq);
   if (!start_er) return false;
   while (seq < t->hdr.g_exec_seq) {
      const RwFileExec* er;
      seq++;
      er = get_exec(t, seq);
      if (er && er->tid == start_er->tid && er->sp > start_er->sp) {
         goto_exec(t, seq);
         return true;
      }
   }
   return false;
}

bool rw_step_out_rev ( Trace* t )
{
   uint64_t lo = min_exec_seq(t), seq = t->cur_view_exec;
   const RwFileExec* start_er = get_exec(t, seq);
   if (!start_er) return false;
   while (seq > lo) {
      const RwFileExec* er;
      seq--;
      er = get_exec(t, seq);
      if (er && er->tid == start_er->tid && er->sp > start_er->sp) {
         goto_exec(t, seq);
         return true;
      }
   }
   return false;
}

uint32_t rw_list_tids ( const Trace* t, uint32_t* out, uint32_t max_t )
{
   uint32_t nt = 0, i, k;
   for (i = 0; i < t->hdr.n_exec; i++) {
      uint32_t tid = t->execs[i].tid;
      for (k = 0; k < nt; k++) if (out[k] == tid) break;
      if (k == nt && nt < max_t) out[nt++] = tid;
   }
   for (i = 0; i < t->hdr.n_store; i++) {
      uint32_t tid = t->stores[i].tid;
      for (k = 0; k < nt; k++) if (out[k] == tid) break;
      if (k == nt && nt < max_t) out[nt++] = tid;
   }
   if (nt == 0 && max_t > 0) out[nt++] = t->hdr.stop_tid ? t->hdr.stop_tid : 1;
   return nt;
}

char* rw_exec_cmd_capture ( Trace* t, const char* cmdline )
{
   FILE* prev = rw_out;
   FILE* tf = tmpfile();
   long sz;
   char* buf;
   if (!tf) return strdup("(error: tmpfile failed)\n");
   rw_out = tf;
   (void)exec_cmd(t, cmdline);
   fflush(tf);
   rw_out = prev;
   fseek(tf, 0, SEEK_END);
   sz = ftell(tf);
   if (sz < 0) sz = 0;
   fseek(tf, 0, SEEK_SET);
   buf = (char*)malloc((size_t)sz + 1);
   if (buf) {
      size_t got = (sz > 0) ? fread(buf, 1, (size_t)sz, tf) : 0;
      buf[got] = '\0';
   }
   fclose(tf);
   return buf ? buf : strdup("");
}

static void run_scripted ( Trace* t, const char* script )
{
   char buf[256];
   const char* p = script;
   while (*p) {
      size_t n = 0;
      while (*p && *p != ';' && *p != '\n' && n < sizeof(buf) - 1) buf[n++] = *p++;
      buf[n] = '\0';
      if (*p == ';' || *p == '\n') p++;
      if (!exec_cmd(t, buf)) break;
   }
}

int main ( int argc, char** argv )
{
   const char* trace_path = NULL;
   const char* cmds = NULL;
   bool quiet = false;
   bool dap_mode = false;
   bool gdb_mode = false;
   bool doctor_mode = false;
   int  gdb_port = 1234;
   Trace t;
   int i;

   for (i = 1; i < argc; i++) {
      if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--commands") == 0) && i + 1 < argc) {
         cmds = argv[++i];
      } else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) {
         quiet = true;
      } else if (strcmp(argv[i], "--doctor") == 0) {
         doctor_mode = true;
      } else if (strcmp(argv[i], "--dap") == 0) {
         dap_mode = true;
      } else if (strcmp(argv[i], "--gdb") == 0) {
         gdb_mode = true;
      } else if (strncmp(argv[i], "--gdb=", 6) == 0) {
         gdb_mode = true;
         gdb_port = atoi(argv[i] + 6);
      } else if (strcmp(argv[i], "--dump") == 0 && i + 1 < argc) {
         trace_path = argv[++i];
      } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
         printf("Usage: valgrind-rewind [OPTIONS] <trace.rw | CEEDUMP | IPCS.dump>\n\n"
                "Modes & Options:\n"
                "  --doctor                 verify trace/dump integrity, counts, wrap status & DWARF\n"
                "  --dump <file>            open a static z/OS CEEDUMP or IPCS 4160B dump\n"
                "  -c, --commands <c1; c2>  run scripted rewind commands (e.g. \"abend; bt; q\")\n"
                "  -q, --quiet              suppress initial crash/exit summary\n"
                "  --dap                    run VS Code Debug Adapter Protocol over stdio\n"
                "  --gdb[=PORT]             run GDB RSP reverse-debugging server [1234]\n\n"
                "Key REPL Commands (aliases in parens):\n"
                "  Navigation:  b/back [N], f/forward [N], bl/fl, rn, rfin, goto <seq>, gf <fn>, bt, up, down\n"
                "  Watchpoints: rw/rwatch <expr>, fw/fwatch <expr>, who/writes <expr>, blame/origin <expr>\n"
                "  Data/Mem:    p <expr>, x <addr> [len], pdec <addr|var> [len], locals, vars, regs, diff\n"
                "  z/OS & MVS:  abend, dynalloc/dsn [N], rdynalloc/rdsn [pat], vsam <0xRPLFDBWD|acb N>,\n"
                "               zos [N], caa, dsa, ipcs, ceedump [file], procs, child <pid>\n\n"
                "Examples:\n"
                "  valgrind-rewind --doctor crash.rw\n"
                "  valgrind-rewind -q crash.rw -c \"abend; bt; dynalloc 20; pdec g_comp3; q\"\n"
                "  valgrind-rewind --dump CEEDUMP\n");
         return 0;
      } else if (!trace_path) {
         trace_path = argv[i];
      }
   }
   if (dap_mode)
      return rw_run_dap(trace_path);
   if (gdb_mode) {
      if (!trace_path) {
         fprintf(stderr, "valgrind-rewind --gdb requires a <trace.rw> path.\n");
         return 2;
      }
      return rw_run_gdb(trace_path, gdb_port);
   }
   if (!trace_path) {
      fprintf(stderr, "Usage: valgrind-rewind [--doctor] [-q] [-c \"cmd1; cmd2\"] [--dump <file>] [--dap] [--gdb[=PORT]] <trace.rw>\n"
                      "Run 'valgrind-rewind --help' for full command list and examples.\n");
      return 2;
   }
   if (!trace_load(&t, trace_path)) return 1;

   if (doctor_mode) {
      uint64_t lo_s = min_store_seq(&t), lo_e = min_exec_seq(&t);
      bool static_dump = is_static_dump(&t);
      uint32_t eff_flags = t.hdr.flags;
      char cbuf[256];
      if (!static_dump && lo_e > 1) eff_flags |= RW_HDR_FLAG_EXEC_WRAPPED;
      if (!static_dump && lo_s > 1) eff_flags |= RW_HDR_FLAG_STORE_WRAPPED;
      printf("valgrind-rewind --doctor: %s\n", trace_path);
      printf("  Type:      %s (format v%u, %s)\n",
             static_dump ? "Static CEEDUMP/IPCS dump" : "Rewind .rw trace",
             t.hdr.version, t.guest_be ? "big-endian s390x" : "little-endian");
      printf("  Command:   %s\n", t.hdr.cmd_str ? tstr(&t, t.hdr.cmd_str) : "(none)");
      if (!static_dump) {
         printf("  Execs:     %" PRIu64 " total, %u retained%s\n",
                t.hdr.g_exec_seq, t.hdr.n_exec,
                (eff_flags & RW_HDR_FLAG_EXEC_WRAPPED) ? " [WRAPPED]" : "");
         printf("  Stores:    %" PRIu64 " total, %u retained%s\n",
                t.hdr.g_store_seq, t.hdr.n_store,
                (eff_flags & RW_HDR_FLAG_STORE_WRAPPED) ? " [WRAPPED â use --fast=yes or --spill-dir]" : "");
      } else {
         printf("  Frames:    %u static traceback frames%s\n",
                t.hdr.n_exec,
                (eff_flags & RW_HDR_FLAG_MISSING_SP) ? " [SP unknown for >=1 frame]" : "");
      }
      printf("  Metadata:  %u syms, %u DWARF vars, %u types, %u mem64 chunks (%u KiB), %u src files, %u events\n",
             t.hdr.n_syms, t.hdr.n_vars, t.hdr.n_types,
             t.hdr.n_mem, (t.hdr.n_mem * 64U) / 1024U, t.hdr.n_src, t.hdr.n_sys);
      if (t.hdr.n_vars == 0)
         printf("  DWARF:     no DWARF variables (compile C/C++ with -g; for COBOL use pdec <addr> <len>)\n");
      if (static_dump) {
         printf("  Status:    STATIC_DUMP%s\n",
                (eff_flags & RW_HDR_FLAG_MISSING_SP) ? " (MISSING_SP)" : "");
         printf("  Replay:    static dump (regs/bt/x/pdec/dsa/caa/ipcs available; b/f/rw disabled)\n");
      } else {
         if (format_completeness_flags(eff_flags & RW_HDR_INCOMPLETE_MASK, cbuf, sizeof(cbuf)) > 0)
            printf("  Status:    INCOMPLETE [%s]\n", cbuf);
         else
            printf("  Status:    COMPLETE (no ring wrap, memory cap, or spill truncation)\n");
         printf("  Replay:    OK (time-travel window: exec #%" PRIu64 "..#%" PRIu64 ", store #%" PRIu64 "..#%" PRIu64 ")\n",
                lo_e, t.hdr.g_exec_seq, lo_s, t.hdr.g_store_seq);
      }
      trace_free(&t);
      return 0;
   }

   if (!quiet) {
      const RwFileExec* er = get_exec(&t, t.cur_view_exec);
      bool static_dump = is_static_dump(&t);
      printf("valgrind-rewind: loaded '%s' (%s)\n",
             trace_path, t.hdr.cmd_str ? tstr(&t, t.hdr.cmd_str) : "");
      if (static_dump) {
         printf("Static dump loaded (regs/bt/x/pdec/dsa/caa/ipcs available; time-travel b/f/rw disabled).\n");
      } else {
         uint32_t inc = t.hdr.flags & RW_HDR_INCOMPLETE_MASK;
         if (min_exec_seq(&t) > 1)  inc |= RW_HDR_FLAG_EXEC_WRAPPED;
         if (min_store_seq(&t) > 1) inc |= RW_HDR_FLAG_STORE_WRAPPED;
         if (inc) {
            char cbuf[256];
            format_completeness_flags(inc, cbuf, sizeof(cbuf));
            printf("Note: trace capture is INCOMPLETE [%s] (run --doctor for details).\n", cbuf);
         }
      }
      if (t.hdr.fatalsig)
         printf("Stopped on fatal signal %u (T%u) after %" PRIu64 " insns, %" PRIu64 " stores\n",
                t.hdr.fatalsig, t.hdr.stop_tid, t.hdr.g_exec_seq, t.hdr.g_store_seq);
      else if (t.hdr.reason_str)
         printf("Stopped at '%s' (T%u) after %" PRIu64 " insns, %" PRIu64 " stores\n",
                tstr(&t, t.hdr.reason_str), t.hdr.stop_tid, t.hdr.g_exec_seq, t.hdr.g_store_seq);
      else
         printf("Exit rc=%" PRId64 ": %" PRIu64 " insns, %" PRIu64 " stores, %u syms, %u vars, %u mem64, %u src\n",
                t.hdr.exit_rc, t.hdr.g_exec_seq, t.hdr.g_store_seq,
                t.hdr.n_syms, t.hdr.n_vars, t.hdr.n_mem, t.hdr.n_src);
      if (er) {
         print_loc(&t, er);
         print_source_lines(&t, er->ip, 2);
      }
      if (t.hdr.fatalsig == 11 || t.hdr.fatalsig == 7 || t.hdr.fatalsig == 8)
         auto_blame(&t);
   }

   if (cmds) {
      run_scripted(&t, cmds);
   } else {
      char line[256];
      printf("Offline rewind shell (type 'help' for commands).\n");
      while (true) {
         printf("rewind> ");
         fflush(stdout);
         if (!fgets(line, sizeof(line), stdin)) break;
         if (!exec_cmd(&t, line)) break;
      }
   }

   trace_free(&t);
   return 0;
}
