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

/*--------------------------------------------------------------------*/
/*--- Trace loader                                                 ---*/
/*--------------------------------------------------------------------*/

static void trace_free ( Trace* t )
{
   uint32_t i;
   if (t->srcs) {
      for (i = 0; i < t->hdr.n_src; i++) free(t->srcs[i].data);
      free(t->srcs);
   }
   free(t->mems);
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

static bool trace_load ( Trace* t, const char* path )
{
   FILE* f = fopen(path, "rb");
   uint32_t i, j;
   memset(t, 0, sizeof(*t));
   if (!f) {
      fprintf(stderr, "valgrind-rewind: cannot open '%s'\n", path);
      return false;
   }
   if (!read_exact(f, &t->hdr, sizeof(t->hdr))) {
      fprintf(stderr, "valgrind-rewind: '%s' is truncated\n", path);
      fclose(f);
      return false;
   }
   if (t->hdr.endian_magic == RW_ENDIAN_MAGIC) {
      t->swap_endian = false;
   } else if (bswap32(t->hdr.endian_magic) == RW_ENDIAN_MAGIC) {
      t->swap_endian = true;
   } else {
      fprintf(stderr, "valgrind-rewind: '%s' is not a valid .rw trace (bad endian magic 0x%x)\n",
              path, t->hdr.endian_magic);
      fclose(f);
      return false;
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
      fclose(f);
      return false;
   }
   t->guest_be = (t->hdr.flags & 1U) != 0;

   if (t->hdr.strtab_bytes) {
      t->strtab = (char*)malloc(t->hdr.strtab_bytes + 1);
      if (!t->strtab || !read_exact(f, t->strtab, t->hdr.strtab_bytes)) goto fail;
      t->strtab[t->hdr.strtab_bytes] = '\0';
   }
   if (t->hdr.n_syms) {
      t->syms = (RwFileSym*)malloc(t->hdr.n_syms * sizeof(RwFileSym));
      if (!t->syms || !read_exact(f, t->syms, t->hdr.n_syms * sizeof(RwFileSym))) goto fail;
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
      if (!t->vars || !read_exact(f, t->vars, t->hdr.n_vars * sizeof(RwFileVar))) goto fail;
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
      if (!t->types || !read_exact(f, t->types, t->hdr.n_types * sizeof(RwFileType))) goto fail;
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
      if (!t->fields || !read_exact(f, t->fields, t->hdr.n_fields * sizeof(RwFileField))) goto fail;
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
      if (!t->execs || !read_exact(f, t->execs, t->hdr.n_exec * sizeof(RwFileExec))) goto fail;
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
      if (!t->stores || !read_exact(f, t->stores, t->hdr.n_store * sizeof(RwFileStore))) goto fail;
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
      if (!t->regs || !read_exact(f, t->regs, t->hdr.n_reg * sizeof(RwFileReg))) goto fail;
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
      if (!t->heaps || !read_exact(f, t->heaps, t->hdr.n_heap * sizeof(RwFileHeap))) goto fail;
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
      if (!t->syss || !read_exact(f, t->syss, t->hdr.n_sys * sizeof(RwFileSys))) goto fail;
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
         }
      }
   }
   if (t->hdr.n_mem) {
      t->mems = (RwFileMemChunk*)malloc(t->hdr.n_mem * sizeof(RwFileMemChunk));
      if (!t->mems || !read_exact(f, t->mems, t->hdr.n_mem * sizeof(RwFileMemChunk))) goto fail;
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
         if (!read_exact(f, &sh, sizeof(sh))) goto fail;
         if (t->swap_endian) {
            sh.path_str = bswap32(sh.path_str);
            sh.len      = bswap32(sh.len);
         }
         t->srcs[i].path_str = sh.path_str;
         t->srcs[i].len      = sh.len;
         t->srcs[i].data     = (char*)malloc(sh.len + 1);
         if (!t->srcs[i].data || !read_exact(f, t->srcs[i].data, sh.len)) goto fail;
         t->srcs[i].data[sh.len] = '\0';
      }
   }
   fclose(f);
   t->cur_view_exec = t->hdr.g_exec_seq;
   t->mem_store_seq = t->hdr.g_store_seq;
   t->last_watch_sz = 8;
   return true;

fail:
   fprintf(stderr, "valgrind-rewind: failed reading '%s'\n", path);
   fclose(f);
   trace_free(t);
   return false;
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

static void cmd_who ( const Trace* t, uint64_t addr, uint64_t sz, uint32_t limit )
{
   uint64_t s, lo = min_store_seq(t);
   uint32_t found = 0;
   (void)print_heap_info(t, addr, false);
   printf("Reverse write history for 0x%" PRIx64 "..0x%" PRIx64 " (%" PRIu64 "B):\n",
          addr, addr + sz - 1, sz);
   for (s = t->hdr.g_store_seq; s > lo && found < limit; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         found++;
         print_store_rec(t, found, sr);
      }
   }
   if (found == 0)
      printf("  (no recorded writes in %" PRIu64 " stores)\n", t->hdr.g_store_seq - lo);
}

static void cmd_rwatch_cond ( Trace* t, uint64_t addr, uint64_t sz,
                              bool has_cond, bool cond_eq, uint64_t cond_val )
{
   uint64_t s, lo = min_store_seq(t);
   t->last_watch_a  = addr;
   t->last_watch_sz = sz;
   for (s = t->mem_store_seq; s > lo; s--) {
      const RwFileStore* sr = get_store(t, s);
      if (sr && ranges_overlap(sr->addr, sr->sz, addr, sz)) {
         if (has_cond) {
            bool matched = cond_eq ? (sr->new_val == cond_val)
                                   : (sr->new_val != cond_val);
            if (!matched) continue;
         }
         sync_memory_to(t, sr->store_seq - 1);
         if (sr->exec_seq >= min_exec_seq(t) && sr->exec_seq <= t->hdr.g_exec_seq)
            t->cur_view_exec = sr->exec_seq;
         t->cur_frame = 0;
         t->frames_exec_seq = 0;
         printf("Reverse watchpoint hit (rewound to BEFORE store #%" PRIu64 "):\n", sr->store_seq);
         print_store_rec(t, 1, sr);
         print_source_lines(t, sr->ip, 0);
         return;
      }
   }
   printf("No earlier matching write to 0x%" PRIx64 " (%" PRIu64 "B) in undo log.\n", addr, sz);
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

static void auto_blame ( Trace* t )
{
   uint64_t seen[16];
   uint32_t n_seen = 0, pass, r, blamed = 0;
   uint64_t lo = min_store_seq(t);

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
                   : (sy->kind == RW_EV_SIGNAL) ? "SIG" : "SYS";
   const char* nm  = sy->name_str ? tstr(t, sy->name_str) : "sys";
   const char* det = sy->detail_str ? tstr(t, sy->detail_str) : "";
   char extra[160];
   size_t pos = 0;
   extra[0] = '\0';

   if (sy->kind == RW_EV_SIGNAL) {
      printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s(sig=%" PRIu64 ")%s%s\n",
             sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
             nm, sy->arg0, det[0] ? " " : "", det);
      return;
   }
   if (sy->kind == RW_EV_LOCK) {
      if (sy->err_no)
         printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s(0x%" PRIx64 ") ret=%" PRId64 " errno=%d\n",
                sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                nm, sy->arg0, sy->ret_val, (int)sy->err_no);
      else
         printf("  #%" PRIu64 " [seq=%" PRIu64 " store=%" PRIu64 " T%u %s] %s(0x%" PRIx64 ") ret=%" PRId64 "\n",
                sy->sys_seq, sy->exec_seq, sy->store_seq, sy->tid, tag,
                nm, sy->arg0, sy->ret_val);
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
   if (sy->err_no != 0)
      pos += (size_t)snprintf(extra + pos, sizeof(extra) - pos, " errno=%d", (int)sy->err_no);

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

static void cmd_events ( const Trace* t, uint64_t count, uint32_t filter_kind )
{
   uint32_t max_c = (count == 0) ? 24 : (count > 64 ? 64 : (uint32_t)count);
   const RwFileSys* shown[64];
   uint32_t n = 0;
   int64_t i;
   const char* label = (filter_kind == RW_EV_SYSCALL) ? "syscalls"
                     : (filter_kind == RW_EV_LOCK)    ? "lock events"
                     : (filter_kind == RW_EV_SIGNAL)  ? "signals"
                     : "events (syscalls/locks/signals)";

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

static void cmd_bt ( Trace* t )
{
   uint32_t nf = build_frames(t), i;
   if (nf == 0) { printf("Backtrace: (no execution frames)\n"); return; }
   printf("Backtrace at seq=%" PRIu64 " (mem_store=%" PRIu64 ", active frame #%u):\n",
          t->cur_view_exec, t->mem_store_seq, t->cur_frame);
   for (i = 0; i < nf; i++) {
      char desc[256];
      describe_ip(t, t->frames[i].ip, desc, sizeof(desc));
      printf("  %s #%u [seq=%" PRIu64 " sp=0x%" PRIx64 "] %s\n",
             (i == t->cur_frame) ? "=>" : "  ",
             i, t->frames[i].exec_seq, t->frames[i].sp, desc);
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
   } else if (strcmp(cmd, "rw") == 0 || strcmp(cmd, "fw") == 0) {
      bool is_fwd = (strcmp(cmd, "fw") == 0);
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
   } else if (strcmp(cmd, "who") == 0) {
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
   } else if (strcmp(cmd, "blame") == 0) {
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
   } else if (strcmp(cmd, "rsys") == 0 || strcmp(cmd, "rlock") == 0 || strcmp(cmd, "rsig") == 0) {
      uint32_t fk = (strcmp(cmd, "rsys") == 0) ? RW_EV_SYSCALL
                  : (strcmp(cmd, "rlock") == 0) ? RW_EV_LOCK : RW_EV_SIGNAL;
      char pat[128]; size_t pi = 0;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && pi < sizeof(pat) - 1)
         pat[pi++] = *p++;
      pat[pi] = '\0';
      cmd_rev_event(t, fk, pat);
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
   int  gdb_port = 1234;
   Trace t;
   int i;

   for (i = 1; i < argc; i++) {
      if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--commands") == 0) && i + 1 < argc) {
         cmds = argv[++i];
      } else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) {
         quiet = true;
      } else if (strcmp(argv[i], "--dap") == 0) {
         dap_mode = true;
      } else if (strcmp(argv[i], "--gdb") == 0) {
         gdb_mode = true;
      } else if (strncmp(argv[i], "--gdb=", 6) == 0) {
         gdb_mode = true;
         gdb_port = atoi(argv[i] + 6);
      } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
         printf("Usage: valgrind-rewind [OPTIONS] <trace.rw>\n"
                "  -c, --commands <c1; c2>  run scripted rewind commands\n"
                "  -q, --quiet              suppress initial crash/exit summary\n"
                "  --dap                    run VS Code Debug Adapter Protocol over stdio\n"
                "  --gdb[=PORT]             run GDB RSP reverse-debugging server [1234]\n");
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
      fprintf(stderr, "Usage: valgrind-rewind [-q] [-c \"cmd1; c2; ...\"] [--dap] [--gdb[=PORT]] <trace.rw>\n");
      return 2;
   }
   if (!trace_load(&t, trace_path)) return 1;

   if (!quiet) {
      const RwFileExec* er = get_exec(&t, t.cur_view_exec);
      printf("valgrind-rewind: loaded '%s' (%s)\n",
             trace_path, t.hdr.cmd_str ? tstr(&t, t.hdr.cmd_str) : "");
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
      if (t.hdr.fatalsig == 11 || t.hdr.fatalsig == 7)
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
