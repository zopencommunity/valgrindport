/*--------------------------------------------------------------------*/
/*--- VS Code Debug Adapter Protocol (DAP) server for .rw traces   ---*/
/*--- `valgrind-rewind --dap [trace.rw]`                rw_dap.c   ---*/
/*--------------------------------------------------------------------*/

/*
   This file is part of zopencommunity/valgrindport (Valgrind on z/OS).
   Licensed under the GNU General Public License v3 or later.
*/

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rw_viewer.h"

/*--------------------------------------------------------------------*/
/*--- Growable JSON builder                                        ---*/
/*--------------------------------------------------------------------*/

typedef struct {
   char*  buf;
   size_t len;
   size_t cap;
} JBuf;

static void jb_init ( JBuf* j )
{
   j->cap = 1024;
   j->len = 0;
   j->buf = (char*)malloc(j->cap);
   if (j->buf) j->buf[0] = '\0';
}

static void jb_free ( JBuf* j )
{
   free(j->buf);
   j->buf = NULL;
   j->len = j->cap = 0;
}

static void jb_reserve ( JBuf* j, size_t extra )
{
   if (j->len + extra + 1 <= j->cap) return;
   while (j->len + extra + 1 > j->cap) j->cap *= 2;
   j->buf = (char*)realloc(j->buf, j->cap);
}

static void jb_raw ( JBuf* j, const char* s )
{
   size_t n = strlen(s);
   jb_reserve(j, n);
   memcpy(j->buf + j->len, s, n + 1);
   j->len += n;
}

static void jb_printf ( JBuf* j, const char* fmt, ... )
{
   va_list ap, ap2;
   int need;
   va_start(ap, fmt);
   va_copy(ap2, ap);
   need = vsnprintf(NULL, 0, fmt, ap);
   va_end(ap);
   if (need > 0) {
      jb_reserve(j, (size_t)need);
      vsnprintf(j->buf + j->len, (size_t)need + 1, fmt, ap2);
      j->len += (size_t)need;
   }
   va_end(ap2);
}

static void jb_str ( JBuf* j, const char* s )
{
   const unsigned char* p = (const unsigned char*)(s ? s : "");
   jb_raw(j, "\"");
   while (*p) {
      unsigned char c = *p++;
      switch (c) {
         case '"':  jb_raw(j, "\\\""); break;
         case '\\': jb_raw(j, "\\\\"); break;
         case '\b': jb_raw(j, "\\b");  break;
         case '\f': jb_raw(j, "\\f");  break;
         case '\n': jb_raw(j, "\\n");  break;
         case '\r': jb_raw(j, "\\r");  break;
         case '\t': jb_raw(j, "\\t");  break;
         default:
            if (c < 0x20 || c >= 0x7f)
               jb_printf(j, "\\u%04x", (unsigned)c);
            else {
               char ch[2] = { (char)c, '\0' };
               jb_raw(j, ch);
            }
      }
   }
   jb_raw(j, "\"");
}

/*--------------------------------------------------------------------*/
/*--- Minimal JSON field parser for incoming DAP requests          ---*/
/*--------------------------------------------------------------------*/

static const char* json_skip_ws ( const char* p )
{
   while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
   return p;
}

static const char* json_skip_value ( const char* p )
{
   p = json_skip_ws(p);
   if (*p == '"') {
      p++;
      while (*p && *p != '"') {
         if (*p == '\\' && p[1]) p += 2;
         else p++;
      }
      if (*p == '"') p++;
      return p;
   }
   if (*p == '{' || *p == '[') {
      char open = *p++, close = (open == '{') ? '}' : ']';
      int depth = 1;
      while (*p && depth > 0) {
         if (*p == '"') p = json_skip_value(p);
         else {
            if (*p == open) depth++;
            else if (*p == close) depth--;
            p++;
         }
      }
      return p;
   }
   while (*p && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) p++;
   return p;
}

/* Find value pointer for key inside a JSON object starting at obj ('{'). */
static const char* json_find_key ( const char* obj, const char* key )
{
   const char* p = json_skip_ws(obj);
   size_t klen = strlen(key);
   if (*p != '{') return NULL;
   p++;
   while (*p) {
      const char* ks;
      size_t n;
      p = json_skip_ws(p);
      if (*p == '}' || !*p) return NULL;
      if (*p == ',') { p++; continue; }
      if (*p != '"') return NULL;
      ks = ++p;
      while (*p && *p != '"') {
         if (*p == '\\' && p[1]) p += 2;
         else p++;
      }
      n = (size_t)(p - ks);
      if (*p == '"') p++;
      p = json_skip_ws(p);
      if (*p != ':') return NULL;
      p = json_skip_ws(p + 1);
      if (n == klen && strncmp(ks, key, klen) == 0)
         return p;
      p = json_skip_value(p);
   }
   return NULL;
}

static bool json_get_str ( const char* obj, const char* key, char* out, size_t cap )
{
   const char* v = json_find_key(obj, key);
   size_t i = 0;
   if (!v || *v != '"') return false;
   v++;
   while (*v && *v != '"' && i + 1 < cap) {
      if (*v == '\\' && v[1]) {
         v++;
         switch (*v) {
            case 'n': out[i++] = '\n'; break;
            case 'r': out[i++] = '\r'; break;
            case 't': out[i++] = '\t'; break;
            case '"': out[i++] = '"';  break;
            case '\\': out[i++] = '\\'; break;
            default: out[i++] = *v; break;
         }
         v++;
      } else {
         out[i++] = *v++;
      }
   }
   out[i] = '\0';
   return true;
}

static bool json_get_int ( const char* obj, const char* key, int64_t* out )
{
   const char* v = json_find_key(obj, key);
   char* end = NULL;
   if (!v || (*v != '-' && !isdigit((unsigned char)*v))) return false;
   *out = strtoll(v, &end, 10);
   return end != v;
}

/*--------------------------------------------------------------------*/
/*--- DAP transport (Content-Length framed JSON over stdio)        ---*/
/*--------------------------------------------------------------------*/

static int dap_seq = 1;

static void dap_send_raw ( const char* json )
{
   size_t n = strlen(json);
   fprintf(stdout, "Content-Length: %zu\r\n\r\n", n);
   fwrite(json, 1, n, stdout);
   fflush(stdout);
}

static void dap_send_response ( int req_seq, const char* cmd, bool ok,
                                const char* body_json, const char* err_msg )
{
   JBuf j;
   jb_init(&j);
   jb_printf(&j, "{\"seq\":%d,\"type\":\"response\",\"request_seq\":%d,\"success\":%s,\"command\":",
             dap_seq++, req_seq, ok ? "true" : "false");
   jb_str(&j, cmd);
   if (!ok && err_msg) {
      jb_raw(&j, ",\"message\":");
      jb_str(&j, err_msg);
   }
   if (body_json) {
      jb_raw(&j, ",\"body\":");
      jb_raw(&j, body_json);
   }
   jb_raw(&j, "}");
   dap_send_raw(j.buf);
   jb_free(&j);
}

static void dap_send_event ( const char* ev, const char* body_json )
{
   JBuf j;
   jb_init(&j);
   jb_printf(&j, "{\"seq\":%d,\"type\":\"event\",\"event\":", dap_seq++);
   jb_str(&j, ev);
   if (body_json) {
      jb_raw(&j, ",\"body\":");
      jb_raw(&j, body_json);
   }
   jb_raw(&j, "}");
   dap_send_raw(j.buf);
   jb_free(&j);
}

static bool ci_starts_with ( const char* s, const char* pfx )
{
   while (*pfx) {
      if (tolower((unsigned char)*s) != tolower((unsigned char)*pfx))
         return false;
      s++;
      pfx++;
   }
   return true;
}

static char* dap_read_msg ( void )
{
   char hdr[256];
   long clen = -1;
   char* body;
   while (fgets(hdr, sizeof(hdr), stdin)) {
      if (hdr[0] == '\r' || hdr[0] == '\n') break;
      if (ci_starts_with(hdr, "Content-Length:"))
         clen = strtol(hdr + 15, NULL, 10);
   }
   if (clen <= 0 || clen > (16L << 20)) return NULL;
   body = (char*)malloc((size_t)clen + 1);
   if (!body) return NULL;
   if (fread(body, 1, (size_t)clen, stdin) != (size_t)clen) {
      free(body);
      return NULL;
   }
   body[clen] = '\0';
   return body;
}

/*--------------------------------------------------------------------*/
/*--- Breakpoints, watchpoints, and DAP session state              ---*/
/*--------------------------------------------------------------------*/

#define DAP_MAX_BPS     128
#define DAP_MAX_FBPS    32
#define DAP_MAX_WBPS    32
#define DAP_MAX_VNODES  512
#define DAP_SCOPE_BASE  1000
#define DAP_VREF_BASE   10000

typedef struct {
   uint64_t addr;
   uint64_t sz;
   uint32_t type_idx;
} DapVarNode;

typedef struct {
   char     file_base[128];
   uint32_t line;
} LineBP;

typedef struct {
   char fn[128];
} FuncBP;

typedef struct {
   uint64_t addr;
   uint64_t sz;
} WatchBP;

typedef struct {
   Trace      t;
   bool       loaded;
   bool       stopped_sent;
   LineBP     lbps[DAP_MAX_BPS];
   uint32_t   n_lbps;
   FuncBP     fbps[DAP_MAX_FBPS];
   uint32_t   n_fbps;
   WatchBP    wbps[DAP_MAX_WBPS];
   uint32_t   n_wbps;
   DapVarNode vnodes[DAP_MAX_VNODES];
   uint32_t   n_vnodes;
} DapState;

static uint32_t dap_alloc_vref ( DapState* ds, uint64_t addr, uint64_t sz, uint32_t type_idx )
{
   const RwFileType* td = rw_get_type(&ds->t, type_idx);
   uint64_t node_addr = addr, node_sz = sz;
   uint32_t node_ty = type_idx;
   uint32_t i;
   if (!td || !addr) return 0;

   if (td->kind == RW_TY_STRUCT) {
      if (td->n_fields == 0) return 0;
   } else if (td->kind == RW_TY_ARRAY) {
      const RwFileType* et = rw_get_type(&ds->t, td->elem_type);
      uint64_t esz = et ? (uint64_t)et->sz : 1;
      if (esz == 0 || sz < esz) return 0;
      if (esz == 1 && et && et->kind == RW_TY_BASE) return 0; /* char[] already shown as string */
   } else if (td->kind == RW_TY_PTR) {
      uint64_t pv = 0;
      size_t psz = (sz == 4 || sz == 8) ? (size_t)sz : 8;
      const RwFileType* et = rw_get_type(&ds->t, td->elem_type);
      uint8_t probe = 0;
      if (!et || !rw_vmem_read_val(&ds->t, addr, psz, &pv) || pv < 0x1000ULL) return 0;
      if (!rw_vmem_read_byte(&ds->t, pv, &probe)) return 0;
      if (et->kind == RW_TY_BASE && et->sz == 1) return 0; /* char* already shown as string */
      node_addr = pv;
      node_sz   = et->sz ? (uint64_t)et->sz : 8;
      node_ty   = td->elem_type;
   } else {
      return 0;
   }

   for (i = 0; i < ds->n_vnodes; i++) {
      if (ds->vnodes[i].addr == node_addr && ds->vnodes[i].type_idx == node_ty)
         return DAP_VREF_BASE + i;
   }
   if (ds->n_vnodes >= DAP_MAX_VNODES) return 0;
   i = ds->n_vnodes++;
   ds->vnodes[i].addr     = node_addr;
   ds->vnodes[i].sz       = node_sz;
   ds->vnodes[i].type_idx = node_ty;
   return DAP_VREF_BASE + i;
}

static void dap_emit_var_entry ( DapState* ds, JBuf* body, uint32_t* emitted,
                                 const char* nm, uint64_t addr, uint64_t sz,
                                 uint32_t type_idx )
{
   char vbuf[256];
   uint32_t child_ref = dap_alloc_vref(ds, addr, sz, type_idx);
   rw_fmt_typed_val(&ds->t, vbuf, sizeof(vbuf), addr, sz, type_idx, 0);
   if ((*emitted)++) jb_raw(body, ",");
   jb_raw(body, "{\"name\":");
   jb_str(body, nm);
   jb_raw(body, ",\"value\":");
   jb_str(body, vbuf);
   jb_printf(body, ",\"memoryReference\":\"0x%" PRIx64 "\",\"variablesReference\":%u}",
             addr, child_ref);
}

static uint32_t find_src_ref ( const Trace* t, uint32_t path_str )
{
   uint32_t i;
   if (!path_str) return 0;
   for (i = 0; i < t->hdr.n_src; i++)
      if (t->srcs[i].path_str == path_str) return i + 1;
   return 0;
}

static bool matches_line_or_fn_bp ( const DapState* ds, uint64_t ip )
{
   const RwFileSym* sym = rw_find_sym(&ds->t, ip);
   uint32_t i;
   if (!sym) return false;
   if (sym->file_str && sym->line > 0) {
      const char* fb = rw_basename(rw_tstr(&ds->t, sym->file_str));
      for (i = 0; i < ds->n_lbps; i++)
         if (ds->lbps[i].line == sym->line && strcmp(ds->lbps[i].file_base, fb) == 0)
            return true;
   }
   if (sym->fn_str) {
      const char* fn = rw_tstr(&ds->t, sym->fn_str);
      for (i = 0; i < ds->n_fbps; i++)
         if (strcmp(ds->fbps[i].fn, fn) == 0)
            return true;
   }
   return false;
}

static void dap_emit_stopped ( DapState* ds, const char* reason )
{
   const RwFileExec* er = rw_get_exec(&ds->t, ds->t.cur_view_exec);
   uint32_t tid = er ? er->tid : (ds->t.hdr.stop_tid ? ds->t.hdr.stop_tid : 1);
   JBuf b;
   ds->n_vnodes = 0;
   ds->t.cur_frame = 0;
   ds->t.frames_exec_seq = 0;
   jb_init(&b);
   jb_raw(&b, "{\"reason\":");
   jb_str(&b, reason);
   jb_printf(&b, ",\"threadId\":%u,\"allThreadsStopped\":true}", tid);
   dap_send_event("stopped", b.buf);
   jb_free(&b);
   ds->stopped_sent = true;
}

/* Reverse-continue: stop at nearest earlier watchpoint or line/fn breakpoint */
static const char* dap_reverse_continue ( DapState* ds )
{
   Trace* t = &ds->t;
   uint64_t lo_e = rw_min_exec_seq(t), lo_s = rw_min_store_seq(t);
   uint64_t best_w_exec = 0, best_w_store = 0;
   uint64_t best_b_exec = 0;
   uint64_t s;
   uint32_t i;

   if (ds->n_wbps > 0 && t->mem_store_seq > lo_s) {
      uint64_t best_hit_seq = 0;
      for (i = 0; i < ds->n_wbps; i++) {
         const RwFileStore* sr = rw_find_prev_write(
            t, ds->wbps[i].addr, ds->wbps[i].sz, t->mem_store_seq,
            false, false, 0);
         if (sr && sr->store_seq > best_hit_seq) {
            best_hit_seq = sr->store_seq;
            best_w_store = sr->store_seq - 1;
            best_w_exec  = (sr->exec_seq >= lo_e && sr->exec_seq <= t->hdr.g_exec_seq)
                           ? sr->exec_seq : lo_e;
         }
      }
   }

   if (ds->n_lbps > 0 || ds->n_fbps > 0) {
      for (s = (t->cur_view_exec > lo_e) ? (t->cur_view_exec - 1) : lo_e;
           s >= lo_e && t->cur_view_exec > lo_e; s--) {
         const RwFileExec* er = rw_get_exec(t, s);
         if (best_w_exec && s < best_w_exec) break;
         if (er && matches_line_or_fn_bp(ds, er->ip)) {
            best_b_exec = s;
            break;
         }
         if (s == lo_e) break;
      }
   }

   if (best_b_exec && best_b_exec >= best_w_exec) {
      rw_goto_exec(t, best_b_exec);
      return "breakpoint";
   }
   if (best_w_exec) {
      rw_sync_memory_to(t, best_w_store);
      t->cur_view_exec = best_w_exec;
      return "data breakpoint";
   }
   rw_goto_exec(t, lo_e);
   return "entry";
}

/* Forward-continue: stop at nearest later watchpoint or line/fn breakpoint */
static const char* dap_forward_continue ( DapState* ds )
{
   Trace* t = &ds->t;
   uint64_t best_w_exec = 0, best_w_store = 0;
   uint64_t best_b_exec = 0;
   uint64_t s;
   uint32_t i;

   if (ds->n_wbps > 0) {
      for (s = t->mem_store_seq + 1; s <= t->hdr.g_store_seq; s++) {
         const RwFileStore* sr = rw_get_store(t, s);
         if (!sr) continue;
         for (i = 0; i < ds->n_wbps; i++) {
            if (rw_ranges_overlap(sr->addr, sr->sz, ds->wbps[i].addr, ds->wbps[i].sz)) {
               best_w_store = sr->store_seq;
               best_w_exec  = (sr->exec_seq >= rw_min_exec_seq(t) && sr->exec_seq <= t->hdr.g_exec_seq)
                              ? sr->exec_seq : t->cur_view_exec;
               break;
            }
         }
         if (best_w_exec) break;
      }
   }

   if (ds->n_lbps > 0 || ds->n_fbps > 0) {
      for (s = t->cur_view_exec + 1; s <= t->hdr.g_exec_seq; s++) {
         const RwFileExec* er = rw_get_exec(t, s);
         if (best_w_exec && s > best_w_exec) break;
         if (er && matches_line_or_fn_bp(ds, er->ip)) {
            best_b_exec = s;
            break;
         }
      }
   }

   if (best_b_exec && (!best_w_exec || best_b_exec <= best_w_exec)) {
      rw_goto_exec(t, best_b_exec);
      return "breakpoint";
   }
   if (best_w_exec) {
      rw_sync_memory_to(t, best_w_store);
      t->cur_view_exec = best_w_exec;
      return "data breakpoint";
   }
   rw_goto_exec(t, t->hdr.g_exec_seq);
   return "step";
}

static void b64_encode ( const uint8_t* in, size_t n, JBuf* out )
{
   static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   size_t i;
   for (i = 0; i < n; i += 3) {
      uint32_t v = ((uint32_t)in[i]) << 16;
      char c[5];
      if (i + 1 < n) v |= ((uint32_t)in[i + 1]) << 8;
      if (i + 2 < n) v |= (uint32_t)in[i + 2];
      c[0] = tbl[(v >> 18) & 63];
      c[1] = tbl[(v >> 12) & 63];
      c[2] = (i + 1 < n) ? tbl[(v >> 6) & 63] : '=';
      c[3] = (i + 2 < n) ? tbl[v & 63] : '=';
      c[4] = '\0';
      jb_raw(out, c);
   }
}

/*--------------------------------------------------------------------*/
/*--- DAP main loop                                                ---*/
/*--------------------------------------------------------------------*/

int rw_run_dap ( const char* initial_trace_path )
{
   DapState ds;
   bool running = true;
   memset(&ds, 0, sizeof(ds));

   if (initial_trace_path && initial_trace_path[0]) {
      if (rw_trace_load(&ds.t, initial_trace_path))
         ds.loaded = true;
   }

   while (running) {
      char* msg = dap_read_msg();
      char cmd[64] = "";
      int64_t rseq = 0;
      const char* args;
      if (!msg) break;
      (void)json_get_int(msg, "seq", &rseq);
      (void)json_get_str(msg, "command", cmd, sizeof(cmd));
      args = json_find_key(msg, "arguments");

      if (strcmp(cmd, "initialize") == 0) {
         dap_send_response((int)rseq, cmd, true,
            "{\"supportsConfigurationDoneRequest\":true,"
            "\"supportsStepBack\":true,"
            "\"supportsFunctionBreakpoints\":true,"
            "\"supportsDataBreakpoints\":true,"
            "\"supportsEvaluateForHovers\":true,"
            "\"supportsReadMemoryRequest\":true,"
            "\"supportsLoadedSourcesRequest\":true}", NULL);
         dap_send_event("initialized", NULL);
      } else if (strcmp(cmd, "launch") == 0 || strcmp(cmd, "attach") == 0) {
         char path[512] = "";
         if (args) {
            if (!json_get_str(args, "trace", path, sizeof(path)))
               if (!json_get_str(args, "dump", path, sizeof(path)))
                  (void)json_get_str(args, "program", path, sizeof(path));
         }
         if (path[0]) {
            if (ds.loaded) rw_trace_free(&ds.t);
            ds.loaded = rw_trace_load(&ds.t, path);
         }
         if (!ds.loaded) {
            dap_send_response((int)rseq, cmd, false, NULL,
               "Failed to load .rw trace or CEEDUMP/IPCS dump (set 'trace' or 'dump' in launch.json)");
         } else {
            dap_send_response((int)rseq, cmd, true, NULL, NULL);
         }
      } else if (strcmp(cmd, "configurationDone") == 0) {
         dap_send_response((int)rseq, cmd, true, NULL, NULL);
         if (ds.loaded && !ds.stopped_sent)
            dap_emit_stopped(&ds, ds.t.hdr.fatalsig ? "exception" : "entry");
      } else if (strcmp(cmd, "setBreakpoints") == 0) {
         char spath[512] = "", sname[128] = "";
         const char* src = args ? json_find_key(args, "source") : NULL;
         const char* bps = args ? json_find_key(args, "breakpoints") : NULL;
         const char* fb;
         uint32_t i, keep = 0;
         JBuf body;
         if (src) {
            (void)json_get_str(src, "path", spath, sizeof(spath));
            (void)json_get_str(src, "name", sname, sizeof(sname));
         }
         fb = spath[0] ? rw_basename(spath) : sname;
         /* Remove previous BPs for this file */
         for (i = 0; i < ds.n_lbps; i++) {
            if (strcmp(ds.lbps[i].file_base, fb) != 0)
               ds.lbps[keep++] = ds.lbps[i];
         }
         ds.n_lbps = keep;
         jb_init(&body);
         jb_raw(&body, "{\"breakpoints\":[");
         if (bps && *bps == '[') {
            const char* p = bps + 1;
            bool first = true;
            while (*p) {
               p = json_skip_ws(p);
               if (*p == ']' || !*p) break;
               if (*p == ',') { p++; continue; }
               if (*p == '{') {
                  int64_t ln = 0;
                  if (json_get_int(p, "line", &ln) && ln > 0 && ds.n_lbps < DAP_MAX_BPS) {
                     snprintf(ds.lbps[ds.n_lbps].file_base, sizeof(ds.lbps[0].file_base), "%s", fb);
                     ds.lbps[ds.n_lbps].line = (uint32_t)ln;
                     ds.n_lbps++;
                     if (!first) jb_raw(&body, ",");
                     first = false;
                     jb_printf(&body, "{\"verified\":true,\"line\":%" PRId64 "}", ln);
                  }
               }
               p = json_skip_value(p);
            }
         }
         jb_raw(&body, "]}");
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "setFunctionBreakpoints") == 0) {
         const char* bps = args ? json_find_key(args, "breakpoints") : NULL;
         JBuf body;
         ds.n_fbps = 0;
         jb_init(&body);
         jb_raw(&body, "{\"breakpoints\":[");
         if (bps && *bps == '[') {
            const char* p = bps + 1;
            bool first = true;
            while (*p) {
               p = json_skip_ws(p);
               if (*p == ']' || !*p) break;
               if (*p == ',') { p++; continue; }
               if (*p == '{') {
                  char fn[128] = "";
                  if (json_get_str(p, "name", fn, sizeof(fn)) && fn[0] && ds.n_fbps < DAP_MAX_FBPS) {
                     snprintf(ds.fbps[ds.n_fbps].fn, sizeof(ds.fbps[0].fn), "%s", fn);
                     ds.n_fbps++;
                     if (!first) jb_raw(&body, ",");
                     first = false;
                     jb_raw(&body, "{\"verified\":true}");
                  }
               }
               p = json_skip_value(p);
            }
         }
         jb_raw(&body, "]}");
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "dataBreakpointInfo") == 0) {
         char nm[128] = "";
         RwEvalRes res;
         bool ok = false;
         JBuf body;
         if (args) (void)json_get_str(args, "name", nm, sizeof(nm));
         if (ds.loaded && nm[0])
            ok = rw_eval_cexpr(&ds.t, nm, NULL, &res, NULL, 0);
         jb_init(&body);
         if (ok && res.addr) {
            jb_printf(&body, "{\"dataId\":\"0x%" PRIx64 ":%" PRIu64 "\",\"description\":",
                      res.addr, res.sz ? res.sz : 8);
            jb_str(&body, nm);
            jb_raw(&body, ",\"accessTypes\":[\"write\"]}");
         } else {
            jb_raw(&body, "{\"dataId\":null,\"description\":\"not watchable\"}");
         }
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "setDataBreakpoints") == 0) {
         const char* bps = args ? json_find_key(args, "breakpoints") : NULL;
         JBuf body;
         ds.n_wbps = 0;
         jb_init(&body);
         jb_raw(&body, "{\"breakpoints\":[");
         if (bps && *bps == '[') {
            const char* p = bps + 1;
            bool first = true;
            while (*p) {
               p = json_skip_ws(p);
               if (*p == ']' || !*p) break;
               if (*p == ',') { p++; continue; }
               if (*p == '{') {
                  char did[64] = "";
                  if (json_get_str(p, "dataId", did, sizeof(did)) && ds.n_wbps < DAP_MAX_WBPS) {
                     char* col = strchr(did, ':');
                     uint64_t a = strtoull(did, NULL, 0);
                     uint64_t sz = col ? strtoull(col + 1, NULL, 0) : 8;
                     if (a) {
                        ds.wbps[ds.n_wbps].addr = a;
                        ds.wbps[ds.n_wbps].sz   = sz ? sz : 8;
                        ds.n_wbps++;
                        if (!first) jb_raw(&body, ",");
                        first = false;
                        jb_raw(&body, "{\"verified\":true}");
                     }
                  }
               }
               p = json_skip_value(p);
            }
         }
         jb_raw(&body, "]}");
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "threads") == 0) {
         uint32_t tids[32], nt = ds.loaded ? rw_list_tids(&ds.t, tids, 32) : 0, i;
         JBuf body;
         jb_init(&body);
         jb_raw(&body, "{\"threads\":[");
         for (i = 0; i < nt; i++) {
            if (i) jb_raw(&body, ",");
            jb_printf(&body, "{\"id\":%u,\"name\":\"Thread %u\"}", tids[i], tids[i]);
         }
         jb_raw(&body, "]}");
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "stackTrace") == 0) {
         JBuf body;
         uint32_t nf = 0, fi;
         jb_init(&body);
         jb_raw(&body, "{\"stackFrames\":[");
         if (ds.loaded) {
            nf = rw_build_frames(&ds.t);
            for (fi = 0; fi < nf; fi++) {
               const RwFrame* fr = &ds.t.frames[fi];
               const RwFileSym* sym = rw_find_sym(&ds.t, fr->ip);
               const char* fn = (sym && sym->fn_str) ? rw_tstr(&ds.t, sym->fn_str) : "???";
               uint32_t sref = sym ? find_src_ref(&ds.t, sym->file_str) : 0;
               if (fi) jb_raw(&body, ",");
               jb_printf(&body, "{\"id\":%u,\"name\":", fi + 1);
               jb_str(&body, fn);
               jb_printf(&body, ",\"line\":%u,\"column\":1,\"instructionPointerReference\":\"0x%" PRIx64 "\"",
                         sym ? sym->line : 0, fr->ip);
               if (sym && sym->file_str) {
                  const char* fp = rw_tstr(&ds.t, sym->file_str);
                  jb_raw(&body, ",\"source\":{\"name\":");
                  jb_str(&body, rw_basename(fp));
                  jb_raw(&body, ",\"path\":");
                  jb_str(&body, fp);
                  if (sref) jb_printf(&body, ",\"sourceReference\":%u", sref);
                  jb_raw(&body, "}");
               }
               jb_raw(&body, "}");
            }
         }
         jb_printf(&body, "],\"totalFrames\":%u}", nf);
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "source") == 0) {
         int64_t sref = 0;
         if (args) (void)json_get_int(args, "sourceReference", &sref);
         if (ds.loaded && sref >= 1 && (uint32_t)sref <= ds.t.hdr.n_src) {
            JBuf body;
            jb_init(&body);
            jb_raw(&body, "{\"content\":");
            jb_str(&body, ds.t.srcs[sref - 1].data);
            jb_raw(&body, "}");
            dap_send_response((int)rseq, cmd, true, body.buf, NULL);
            jb_free(&body);
         } else {
            dap_send_response((int)rseq, cmd, false, NULL, "source not embedded");
         }
      } else if (strcmp(cmd, "loadedSources") == 0) {
         JBuf body;
         uint32_t i;
         jb_init(&body);
         jb_raw(&body, "{\"sources\":[");
         if (ds.loaded) {
            for (i = 0; i < ds.t.hdr.n_src; i++) {
               const char* fp = rw_tstr(&ds.t, ds.t.srcs[i].path_str);
               if (i) jb_raw(&body, ",");
               jb_raw(&body, "{\"name\":");
               jb_str(&body, rw_basename(fp));
               jb_raw(&body, ",\"path\":");
               jb_str(&body, fp);
               jb_printf(&body, ",\"sourceReference\":%u}", i + 1);
            }
         }
         jb_raw(&body, "]}");
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "scopes") == 0) {
         int64_t fid = 1;
         uint32_t fidx = 0, base;
         JBuf body;
         if (args) (void)json_get_int(args, "frameId", &fid);
         if (ds.loaded) {
            uint32_t nf = rw_build_frames(&ds.t);
            if (fid >= 1 && (uint32_t)fid <= nf) fidx = (uint32_t)(fid - 1);
         }
         base = DAP_SCOPE_BASE + fidx * 4;
         jb_init(&body);
         jb_printf(&body,
            "{\"scopes\":["
            "{\"name\":\"Variables (DWARF)\",\"variablesReference\":%u,\"expensive\":false},"
            "{\"name\":\"Registers (s390x)\",\"variablesReference\":%u,\"expensive\":false},"
            "{\"name\":\"Trace State\",\"variablesReference\":%u,\"expensive\":false}]}",
            base + 0, base + 1, base + 2);
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "variables") == 0) {
         int64_t vref = 0;
         JBuf body;
         jb_init(&body);
         jb_raw(&body, "{\"variables\":[");
         if (args) (void)json_get_int(args, "variablesReference", &vref);
         if (ds.loaded && vref >= DAP_VREF_BASE) {
            uint32_t idx = (uint32_t)(vref - DAP_VREF_BASE);
            if (idx < ds.n_vnodes) {
               const DapVarNode vn = ds.vnodes[idx];
               const RwFileType* td = rw_get_type(&ds.t, vn.type_idx);
               uint32_t emitted = 0, k;
               if (td && td->kind == RW_TY_STRUCT && ds.t.fields) {
                  uint32_t lim = td->n_fields < 64 ? td->n_fields : 64;
                  for (k = 0; k < lim && (td->first_field + k) < ds.t.hdr.n_fields; k++) {
                     const RwFileField* fd = &ds.t.fields[td->first_field + k];
                     const RwFileType* ft = rw_get_type(&ds.t, fd->type_idx);
                     uint64_t fsz = ft ? (uint64_t)ft->sz : 8;
                     dap_emit_var_entry(&ds, &body, &emitted,
                                        fd->name_str ? rw_tstr(&ds.t, fd->name_str) : "?",
                                        vn.addr + fd->offset, fsz, fd->type_idx);
                  }
               } else if (td && td->kind == RW_TY_ARRAY && td->elem_type) {
                  const RwFileType* et = rw_get_type(&ds.t, td->elem_type);
                  uint64_t esz = et ? (uint64_t)et->sz : 1;
                  uint32_t cnt = (esz > 0) ? (uint32_t)(vn.sz / esz) : 0;
                  uint32_t lim = cnt < 32 ? cnt : 32;
                  for (k = 0; k < lim; k++) {
                     char idxnm[24];
                     snprintf(idxnm, sizeof(idxnm), "[%u]", k);
                     dap_emit_var_entry(&ds, &body, &emitted, idxnm,
                                        vn.addr + (uint64_t)k * esz, esz, td->elem_type);
                  }
               } else if (td) {
                  dap_emit_var_entry(&ds, &body, &emitted, "*", vn.addr, vn.sz, vn.type_idx);
               }
            }
         } else if (ds.loaded && (vref == 1 || (vref >= DAP_SCOPE_BASE && ((vref - DAP_SCOPE_BASE) % 4) == 0))) {
            uint32_t fidx = (vref >= DAP_SCOPE_BASE) ? (uint32_t)((vref - DAP_SCOPE_BASE) / 4) : 0;
            uint32_t nf = rw_build_frames(&ds.t);
            const RwFrame* fr = (nf > 0 && fidx < nf) ? &ds.t.frames[fidx] : NULL;
            uint64_t cur_ip = fr ? fr->ip : ds.t.hdr.stop_ia;
            uint64_t cur_sp = fr ? fr->sp : ds.t.hdr.stop_gpr[4];
            const char* seen[128];
            uint32_t n_seen = 0, i, j, emitted = 0;

            /* Pass 1: in-scope locals for selected frame (ip, sp) */
            for (i = 0; i < ds.t.hdr.n_vars && n_seen < 64; i++) {
               const RwFileVar* v = &ds.t.vars[i];
               const char* nm = rw_tstr(&ds.t, v->name_str);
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
                  uint64_t va;
                  for (j = i + 1; j < ds.t.hdr.n_vars; j++) {
                     const RwFileVar* w = &ds.t.vars[j];
                     if ((w->flags & 1U) && cur_ip >= w->ip_lo && cur_ip <= w->ip_hi
                         && strcmp(rw_tstr(&ds.t, w->name_str), nm) == 0) {
                        uint64_t wsp = w->ip_hi - w->ip_lo;
                        if (wsp < bspan) { best = w; bspan = wsp; }
                     }
                  }
                  va = (uint64_t)((int64_t)cur_sp + best->sp_off);
                  dap_emit_var_entry(&ds, &body, &emitted, nm, va, best->sz, best->type_idx);
               }
            }
            /* Pass 2: globals */
            for (i = 0; i < ds.t.hdr.n_vars && emitted < 128; i++) {
               const RwFileVar* v = &ds.t.vars[i];
               const char* nm = rw_tstr(&ds.t, v->name_str);
               if ((v->flags & 1U) || !nm[0]) continue;
               dap_emit_var_entry(&ds, &body, &emitted, nm, v->addr, v->sz, v->type_idx);
            }
         } else if (ds.loaded && (vref == 2 || (vref >= DAP_SCOPE_BASE && ((vref - DAP_SCOPE_BASE) % 4) == 1))) {
            uint32_t fidx = (vref >= DAP_SCOPE_BASE) ? (uint32_t)((vref - DAP_SCOPE_BASE) / 4) : 0;
            uint32_t nf = rw_build_frames(&ds.t);
            const RwFrame* fr = (nf > 0 && fidx < nf) ? &ds.t.frames[fidx] : NULL;
            uint32_t r;
            jb_printf(&body, "{\"name\":\"IA\",\"value\":\"0x%016" PRIx64 "\",\"variablesReference\":0}",
                      fr ? fr->ip : ds.t.hdr.stop_ia);
            for (r = 0; r < 16; r++) {
               uint64_t rv = (r == 4 && fr) ? fr->sp
                           : (r == 7 && fr) ? fr->lr
                           : rw_get_active_gpr(&ds.t, r);
               jb_printf(&body, ",{\"name\":\"r%u\",\"value\":\"0x%016" PRIx64 "\",\"variablesReference\":0}",
                         r, rv);
            }
         } else if (ds.loaded && (vref == 3 || (vref >= DAP_SCOPE_BASE && ((vref - DAP_SCOPE_BASE) % 4) == 2))) {
            jb_printf(&body,
               "{\"name\":\"exec_seq\",\"value\":\"%" PRIu64 " / %" PRIu64 "\",\"variablesReference\":0},"
               "{\"name\":\"mem_store_seq\",\"value\":\"%" PRIu64 " / %" PRIu64 "\",\"variablesReference\":0},"
               "{\"name\":\"fatalsig\",\"value\":\"%u\",\"variablesReference\":0},"
               "{\"name\":\"heap_allocs\",\"value\":\"%" PRIu64 "\",\"variablesReference\":0},"
               "{\"name\":\"events\",\"value\":\"%" PRIu64 "\",\"variablesReference\":0}",
               ds.t.cur_view_exec, ds.t.hdr.g_exec_seq,
               ds.t.mem_store_seq, ds.t.hdr.g_store_seq,
               ds.t.hdr.fatalsig, ds.t.hdr.g_heap_seq, ds.t.hdr.g_sys_seq);
         }
         jb_raw(&body, "]}");
         dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         jb_free(&body);
      } else if (strcmp(cmd, "stepBack") == 0) {
         dap_send_response((int)rseq, cmd, true, NULL, NULL);
         if (ds.loaded) {
            char gran[32] = "";
            if (args) (void)json_get_str(args, "granularity", gran, sizeof(gran));
            if (strcmp(gran, "instruction") == 0)
               rw_goto_exec(&ds.t, ds.t.cur_view_exec > 1 ? ds.t.cur_view_exec - 1 : 1);
            else {
               FILE* prev = rw_out;
               FILE* tf = tmpfile();
               if (tf) rw_out = tf;
               rw_step_lines(&ds.t, -1, true);
               rw_out = prev;
               if (tf) fclose(tf);
            }
            dap_emit_stopped(&ds, "step");
         }
      } else if (strcmp(cmd, "reverseContinue") == 0) {
         dap_send_response((int)rseq, cmd, true, NULL, NULL);
         if (ds.loaded) {
            const char* why = dap_reverse_continue(&ds);
            dap_emit_stopped(&ds, why);
         }
      } else if (strcmp(cmd, "continue") == 0) {
         dap_send_response((int)rseq, cmd, true, "{\"allThreadsContinued\":true}", NULL);
         if (ds.loaded) {
            const char* why = dap_forward_continue(&ds);
            dap_emit_stopped(&ds, why);
         }
      } else if (strcmp(cmd, "next") == 0 || strcmp(cmd, "stepIn") == 0) {
         bool skip_c = (strcmp(cmd, "next") == 0);
         dap_send_response((int)rseq, cmd, true, NULL, NULL);
         if (ds.loaded) {
            FILE* prev = rw_out;
            FILE* tf = tmpfile();
            if (tf) rw_out = tf;
            rw_step_lines(&ds.t, 1, skip_c);
            rw_out = prev;
            if (tf) fclose(tf);
            dap_emit_stopped(&ds, "step");
         }
      } else if (strcmp(cmd, "stepOut") == 0) {
         dap_send_response((int)rseq, cmd, true, NULL, NULL);
         if (ds.loaded) {
            (void)rw_step_out_fwd(&ds.t);
            dap_emit_stopped(&ds, "step");
         }
      } else if (strcmp(cmd, "evaluate") == 0) {
         char expr[256] = "", ctx[32] = "";
         int64_t fid = 1;
         JBuf body;
         if (args) {
            (void)json_get_str(args, "expression", expr, sizeof(expr));
            (void)json_get_str(args, "context", ctx, sizeof(ctx));
            (void)json_get_int(args, "frameId", &fid);
         }
         jb_init(&body);
         if (ds.loaded && expr[0]) {
            uint32_t nf = rw_build_frames(&ds.t);
            uint32_t fidx = (fid >= 1 && (uint32_t)fid <= nf) ? (uint32_t)(fid - 1) : 0;
            const RwFrame* fr = (nf > 0 && fidx < nf) ? &ds.t.frames[fidx] : NULL;
            uint64_t cur_ip = fr ? fr->ip : ds.t.hdr.stop_ia;
            uint64_t cur_sp = fr ? fr->sp : ds.t.hdr.stop_gpr[4];
            RwEvalRes res;
            const char* endp = NULL;
            bool is_cexpr = rw_eval_cexpr_at(&ds.t, expr, &endp, cur_ip, cur_sp, &res, NULL, 0);
            if (is_cexpr && endp) {
               while (*endp == ' ' || *endp == '\t') endp++;
               if (*endp != '\0') is_cexpr = false;
            }
            if (is_cexpr && strcmp(ctx, "repl") != 0) {
               char vbuf[320];
               uint32_t child_ref = 0;
               if (res.is_addr_of)
                  snprintf(vbuf, sizeof(vbuf), "0x%" PRIx64, res.addr);
               else {
                  rw_fmt_typed_val(&ds.t, vbuf, sizeof(vbuf), res.addr, res.sz, res.type_idx, 0);
                  child_ref = dap_alloc_vref(&ds, res.addr, res.sz, res.type_idx);
               }
               jb_raw(&body, "{\"result\":");
               jb_str(&body, vbuf);
               jb_printf(&body, ",\"memoryReference\":\"0x%" PRIx64 "\",\"variablesReference\":%u}",
                         res.addr, child_ref);
            } else {
               char* out;
               char cmdbuf[300];
               uint64_t prev_seq = ds.t.cur_view_exec;
               uint64_t prev_store = ds.t.mem_store_seq;
               uint32_t prev_frame = ds.t.cur_frame;
               uint64_t prev_stop_ia = ds.t.hdr.stop_ia;
               uint32_t prev_n_exec = ds.t.hdr.n_exec;
               if (is_cexpr || expr[0] == '$' || expr[0] == '&' || expr[0] == '*')
                  snprintf(cmdbuf, sizeof(cmdbuf), "p %s", expr);
               else
                  snprintf(cmdbuf, sizeof(cmdbuf), "%s", expr);
               out = rw_exec_cmd_capture(&ds.t, cmdbuf);
               jb_raw(&body, "{\"result\":");
               jb_str(&body, out ? out : "");
               jb_raw(&body, ",\"variablesReference\":0}");
               free(out);
               dap_send_response((int)rseq, cmd, true, body.buf, NULL);
               if (ds.t.cur_view_exec != prev_seq || ds.t.mem_store_seq != prev_store
                   || ds.t.cur_frame != prev_frame || ds.t.hdr.stop_ia != prev_stop_ia
                   || ds.t.hdr.n_exec != prev_n_exec)
                  dap_emit_stopped(&ds, "step");
               jb_free(&body);
               continue;
            }
            dap_send_response((int)rseq, cmd, true, body.buf, NULL);
         } else {
            dap_send_response((int)rseq, cmd, false, NULL, "no trace loaded");
         }
         jb_free(&body);
      } else if (strcmp(cmd, "readMemory") == 0) {
         char mref[64] = "";
         int64_t off = 0, cnt = 64;
         if (args) {
            (void)json_get_str(args, "memoryReference", mref, sizeof(mref));
            (void)json_get_int(args, "offset", &off);
            (void)json_get_int(args, "count", &cnt);
         }
         if (ds.loaded && mref[0] && cnt > 0) {
            uint64_t a = strtoull(mref, NULL, 0) + (uint64_t)off;
            size_t n = (cnt > 4096) ? 4096 : (size_t)cnt, i, readable = 0;
            uint8_t* raw = (uint8_t*)calloc(1, n);
            JBuf body;
            for (i = 0; i < n; i++) {
               if (!rw_vmem_read_byte(&ds.t, a + i, &raw[i])) break;
               readable++;
            }
            if (readable == 0) {
               dap_send_response((int)rseq, cmd, false, NULL,
                                 "address not captured in trace memory snapshot");
            } else {
               jb_init(&body);
               jb_printf(&body, "{\"address\":\"0x%" PRIx64 "\",\"data\":\"", a);
               b64_encode(raw, readable, &body);
               if (readable < n)
                  jb_printf(&body, "\",\"unreadableBytes\":%zu}", n - readable);
               else
                  jb_raw(&body, "\"}");
               dap_send_response((int)rseq, cmd, true, body.buf, NULL);
               jb_free(&body);
            }
            free(raw);
         } else {
            dap_send_response((int)rseq, cmd, false, NULL, "invalid readMemory");
         }
      } else if (strcmp(cmd, "disconnect") == 0 || strcmp(cmd, "terminate") == 0) {
         dap_send_response((int)rseq, cmd, true, NULL, NULL);
         running = false;
      } else {
         dap_send_response((int)rseq, cmd, true, "{}", NULL);
      }
      free(msg);
   }

   if (ds.loaded) rw_trace_free(&ds.t);
   return 0;
}
