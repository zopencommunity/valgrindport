/*--------------------------------------------------------------------*/
/*--- GDB Remote Serial Protocol (RSP) reverse-debugging server    ---*/
/*--- `valgrind-rewind --gdb[=PORT] <trace.rw>`         rw_gdb.c   ---*/
/*--------------------------------------------------------------------*/

/*
   This file is part of zopencommunity/valgrindport (Valgrind on z/OS).
   Licensed under the GNU General Public License v3 or later.
*/

#define _XOPEN_SOURCE 600
#include <arpa/inet.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rw_viewer.h"

#define GDB_MAX_BPS  64
#define GDB_MAX_WPS  32

typedef struct {
   uint64_t addr;
} GdbBP;

typedef struct {
   uint64_t addr;
   uint64_t len;
} GdbWP;

typedef struct {
   Trace    t;
   bool     no_ack;
   GdbBP    bps[GDB_MAX_BPS];
   uint32_t n_bps;
   GdbWP    wps[GDB_MAX_WPS];
   uint32_t n_wps;
   uint32_t thr_iter;
   uint32_t tids[32];
   uint32_t n_tids;
} GdbState;

static int hex_val ( char c )
{
   if (c >= '0' && c <= '9') return c - '0';
   if (c >= 'a' && c <= 'f') return c - 'a' + 10;
   if (c >= 'A' && c <= 'F') return c - 'A' + 10;
   return -1;
}

static bool write_all_fd ( int fd, const void* buf, size_t n )
{
   const uint8_t* p = (const uint8_t*)buf;
   while (n > 0) {
      ssize_t w = write(fd, p, n);
      if (w <= 0) return false;
      p += (size_t)w;
      n -= (size_t)w;
   }
   return true;
}

static bool gdb_send_pkt ( int fd, const char* payload )
{
   static const char hx[] = "0123456789abcdef";
   size_t len = strlen(payload), i;
   uint8_t csum = 0;
   char* frame = (char*)malloc(len + 5);
   bool ok;
   if (!frame) return false;
   frame[0] = '$';
   for (i = 0; i < len; i++) {
      csum = (uint8_t)(csum + (uint8_t)payload[i]);
      frame[1 + i] = payload[i];
   }
   frame[1 + len] = '#';
   frame[2 + len] = hx[(csum >> 4) & 0xF];
   frame[3 + len] = hx[csum & 0xF];
   ok = write_all_fd(fd, frame, len + 4);
   free(frame);
   return ok;
}

static int gdb_read_pkt ( int fd, char* out, size_t cap, bool no_ack )
{
   char c;
   size_t n = 0;
   /* Wait for '$' or Ctrl-C (0x03) */
   while (true) {
      ssize_t r = read(fd, &c, 1);
      if (r <= 0) return -1;
      if (c == '$') break;
      if (c == 0x03) {
         out[0] = 0x03;
         out[1] = '\0';
         return 1;
      }
   }
   while (true) {
      ssize_t r = read(fd, &c, 1);
      if (r <= 0) return -1;
      if (c == '#') break;
      if (n + 1 < cap) out[n++] = c;
   }
   out[n] = '\0';
   /* Consume 2-byte checksum */
   {
      char cs[2];
      if (read(fd, &cs[0], 1) <= 0 || read(fd, &cs[1], 1) <= 0) return -1;
   }
   if (!no_ack) (void)write_all_fd(fd, "+", 1);
   return (int)n;
}

static void fmt_be64 ( char* dst, uint64_t v )
{
   snprintf(dst, 17, "%016" PRIx64, v);
}

static void gdb_build_regs ( const GdbState* gs, char* out )
{
   const RwFileExec* er = rw_get_exec(&gs->t, gs->t.cur_view_exec);
   uint64_t ia = er ? er->ip : gs->t.hdr.stop_ia;
   uint32_t r;
   char* p = out;
   /* s390x-core64: pswm(8), pswa(8), r0..r15(16*8), a0..a15(16*4), fpc(4), f0..f15(16*8) */
   fmt_be64(p, 0x0705000180000000ULL); p += 16; /* pswm */
   fmt_be64(p, ia);                    p += 16; /* pswa */
   for (r = 0; r < 16; r++) {
      uint64_t rv = (r == 4 && er) ? er->sp
                  : (r == 7 && er) ? er->lr
                  : rw_get_active_gpr(&gs->t, r);
      fmt_be64(p, rv);
      p += 16;
   }
   memset(p, '0', 16 * 8 + 8 + 16 * 16);
   p[16 * 8 + 8 + 16 * 16] = '\0';
}

static bool has_bp ( const GdbState* gs, uint64_t addr )
{
   uint32_t i;
   for (i = 0; i < gs->n_bps; i++)
      if (gs->bps[i].addr == addr) return true;
   return false;
}

static void gdb_stop_reply ( const GdbState* gs, const char* extra, char* out, size_t cap )
{
   const RwFileExec* er = rw_get_exec(&gs->t, gs->t.cur_view_exec);
   uint32_t tid = er ? er->tid : (gs->t.hdr.stop_tid ? gs->t.hdr.stop_tid : 1);
   uint32_t sig = (gs->t.cur_view_exec == gs->t.hdr.g_exec_seq && gs->t.hdr.fatalsig)
                  ? gs->t.hdr.fatalsig : 5U;
   if (extra && extra[0])
      snprintf(out, cap, "T%02xthread:%x;%s", sig & 0xFFU, tid, extra);
   else
      snprintf(out, cap, "T%02xthread:%x;", sig & 0xFFU, tid);
}

static void gdb_reverse_continue ( GdbState* gs, char* reply, size_t cap )
{
   Trace* t = &gs->t;
   uint64_t lo_e = rw_min_exec_seq(t), lo_s = rw_min_store_seq(t);
   uint64_t best_w_exec = 0, best_w_store = 0, best_w_addr = 0;
   uint64_t best_b_exec = 0;
   uint64_t s;
   uint32_t i;

   if (t->cur_view_exec <= lo_e && t->mem_store_seq <= lo_s) {
      gdb_stop_reply(gs, "replaylog:begin;", reply, cap);
      return;
   }
   if (gs->n_wps > 0 && t->mem_store_seq > lo_s) {
      uint64_t best_hit_seq = 0;
      for (i = 0; i < gs->n_wps; i++) {
         const RwFileStore* sr = rw_find_prev_write(
            t, gs->wps[i].addr, gs->wps[i].len, t->mem_store_seq,
            false, false, 0);
         if (sr && sr->store_seq > best_hit_seq) {
            best_hit_seq = sr->store_seq;
            best_w_store = sr->store_seq - 1;
            best_w_addr  = gs->wps[i].addr;
            best_w_exec  = (sr->exec_seq >= lo_e && sr->exec_seq <= t->hdr.g_exec_seq)
                           ? sr->exec_seq : lo_e;
         }
      }
   }
   if (gs->n_bps > 0 && t->cur_view_exec > lo_e) {
      for (s = t->cur_view_exec - 1; s >= lo_e; s--) {
         const RwFileExec* er = rw_get_exec(t, s);
         if (best_w_exec && s < best_w_exec) break;
         if (er && has_bp(gs, er->ip)) { best_b_exec = s; break; }
         if (s == lo_e) break;
      }
   }
   if (best_b_exec && best_b_exec >= best_w_exec) {
      rw_goto_exec(t, best_b_exec);
      gdb_stop_reply(gs, NULL, reply, cap);
      return;
   }
   if (best_w_exec) {
      char ex[64];
      rw_sync_memory_to(t, best_w_store);
      t->cur_view_exec = best_w_exec;
      snprintf(ex, sizeof(ex), "watch:%" PRIx64 ";", best_w_addr);
      gdb_stop_reply(gs, ex, reply, cap);
      return;
   }
   rw_goto_exec(t, lo_e);
   gdb_stop_reply(gs, "replaylog:begin;", reply, cap);
}

static void gdb_forward_continue ( GdbState* gs, char* reply, size_t cap )
{
   Trace* t = &gs->t;
   uint64_t best_w_exec = 0, best_w_store = 0, best_w_addr = 0;
   uint64_t best_b_exec = 0;
   uint64_t s;
   uint32_t i;

   if (t->cur_view_exec >= t->hdr.g_exec_seq && t->mem_store_seq >= t->hdr.g_store_seq) {
      gdb_stop_reply(gs, "replaylog:end;", reply, cap);
      return;
   }
   if (gs->n_wps > 0) {
      for (s = t->mem_store_seq + 1; s <= t->hdr.g_store_seq; s++) {
         const RwFileStore* sr = rw_get_store(t, s);
         if (!sr) continue;
         for (i = 0; i < gs->n_wps; i++) {
            if (rw_ranges_overlap(sr->addr, sr->sz, gs->wps[i].addr, gs->wps[i].len)) {
               best_w_store = sr->store_seq;
               best_w_addr  = gs->wps[i].addr;
               best_w_exec  = (sr->exec_seq >= rw_min_exec_seq(t) && sr->exec_seq <= t->hdr.g_exec_seq)
                              ? sr->exec_seq : t->cur_view_exec;
               break;
            }
         }
         if (best_w_exec) break;
      }
   }
   if (gs->n_bps > 0) {
      for (s = t->cur_view_exec + 1; s <= t->hdr.g_exec_seq; s++) {
         const RwFileExec* er = rw_get_exec(t, s);
         if (best_w_exec && s > best_w_exec) break;
         if (er && has_bp(gs, er->ip)) { best_b_exec = s; break; }
      }
   }
   if (best_b_exec && (!best_w_exec || best_b_exec <= best_w_exec)) {
      rw_goto_exec(t, best_b_exec);
      gdb_stop_reply(gs, NULL, reply, cap);
      return;
   }
   if (best_w_exec) {
      char ex[64];
      rw_sync_memory_to(t, best_w_store);
      t->cur_view_exec = best_w_exec;
      snprintf(ex, sizeof(ex), "watch:%" PRIx64 ";", best_w_addr);
      gdb_stop_reply(gs, ex, reply, cap);
      return;
   }
   rw_goto_exec(t, t->hdr.g_exec_seq);
   gdb_stop_reply(gs, "replaylog:end;", reply, cap);
}

static void gdb_handle_rcmd ( GdbState* gs, int cfd, const char* hex_cmd )
{
   static const char hx[] = "0123456789abcdef";
   char cmd[256];
   size_t ci = 0, i = 0;
   char* out;
   while (hex_cmd[i] && hex_cmd[i + 1] && ci + 1 < sizeof(cmd)) {
      int hi = hex_val(hex_cmd[i]), lo = hex_val(hex_cmd[i + 1]);
      if (hi < 0 || lo < 0) break;
      cmd[ci++] = (char)((hi << 4) | lo);
      i += 2;
   }
   cmd[ci] = '\0';
   out = rw_exec_cmd_capture(&gs->t, cmd);
   if (out) {
      size_t len = strlen(out), off = 0;
      while (off < len) {
         size_t chunk = (len - off > 512) ? 512 : (len - off), k;
         char pkt[1030];
         pkt[0] = 'O';
         for (k = 0; k < chunk; k++) {
            uint8_t b = (uint8_t)out[off + k];
            pkt[1 + k * 2]     = hx[(b >> 4) & 0xF];
            pkt[1 + k * 2 + 1] = hx[b & 0xF];
         }
         pkt[1 + chunk * 2] = '\0';
         gdb_send_pkt(cfd, pkt);
         off += chunk;
      }
      free(out);
   }
   gdb_send_pkt(cfd, "OK");
}

int rw_run_gdb ( const char* trace_path, int port )
{
   GdbState gs;
   int sfd, cfd, one = 1;
   struct sockaddr_in addr;
   socklen_t alen = sizeof(addr);
   char pkt[4096];

   memset(&gs, 0, sizeof(gs));
   if (!rw_trace_load(&gs.t, trace_path)) return 1;
   gs.n_tids = rw_list_tids(&gs.t, gs.tids, 32);

   sfd = socket(AF_INET, SOCK_STREAM, 0);
   if (sfd < 0) {
      perror("valgrind-rewind --gdb: socket");
      rw_trace_free(&gs.t);
      return 1;
   }
   (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
   memset(&addr, 0, sizeof(addr));
   addr.sin_family      = AF_INET;
   addr.sin_addr.s_addr = htonl(0x7F000001U); /* 127.0.0.1 */
   addr.sin_port        = htons((uint16_t)port);
   if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(sfd, 1) < 0) {
      perror("valgrind-rewind --gdb: bind/listen");
      close(sfd);
      rw_trace_free(&gs.t);
      return 1;
   }
   if (getsockname(sfd, (struct sockaddr*)&addr, &alen) == 0)
      port = (int)ntohs(addr.sin_port);

   printf("valgrind-rewind GDB RSP reverse server listening on 127.0.0.1:%d\n"
          "Connect with: gdb -ex \"target remote 127.0.0.1:%d\" (supports rc, rs, rsi, watch, monitor)\n",
          port, port);
   fflush(stdout);

   cfd = accept(sfd, NULL, NULL);
   close(sfd);
   if (cfd < 0) {
      rw_trace_free(&gs.t);
      return 1;
   }

   while (true) {
      int n = gdb_read_pkt(cfd, pkt, sizeof(pkt), gs.no_ack);
      if (n < 0) break;
      if (n == 1 && pkt[0] == 0x03) {
         char rep[128];
         gdb_stop_reply(&gs, NULL, rep, sizeof(rep));
         gdb_send_pkt(cfd, rep);
         continue;
      }

      if (strcmp(pkt, "?") == 0) {
         char rep[128];
         gdb_stop_reply(&gs, NULL, rep, sizeof(rep));
         gdb_send_pkt(cfd, rep);
      } else if (strncmp(pkt, "qSupported", 10) == 0) {
         gdb_send_pkt(cfd, "PacketSize=4096;QStartNoAckMode+;ReverseContinue+;ReverseStep+;hwbreak+;swbreak+");
      } else if (strcmp(pkt, "QStartNoAckMode") == 0) {
         gs.no_ack = true;
         gdb_send_pkt(cfd, "OK");
      } else if (strcmp(pkt, "qAttached") == 0) {
         gdb_send_pkt(cfd, "1");
      } else if (strcmp(pkt, "qC") == 0) {
         const RwFileExec* er = rw_get_exec(&gs.t, gs.t.cur_view_exec);
         char rep[32];
         snprintf(rep, sizeof(rep), "QC%x", er ? er->tid : 1U);
         gdb_send_pkt(cfd, rep);
      } else if (strcmp(pkt, "qfThreadInfo") == 0) {
         char rep[256] = "m";
         uint32_t i;
         for (i = 0; i < gs.n_tids; i++) {
            char tb[16];
            snprintf(tb, sizeof(tb), "%s%x", i ? "," : "", gs.tids[i]);
            strncat(rep, tb, sizeof(rep) - strlen(rep) - 1);
         }
         gs.thr_iter = gs.n_tids;
         gdb_send_pkt(cfd, rep);
      } else if (strcmp(pkt, "qsThreadInfo") == 0) {
         gdb_send_pkt(cfd, "l");
      } else if (pkt[0] == 'H') {
         gdb_send_pkt(cfd, "OK");
      } else if (strcmp(pkt, "g") == 0) {
         char regs[800];
         gdb_build_regs(&gs, regs);
         gdb_send_pkt(cfd, regs);
      } else if (pkt[0] == 'p') {
         uint32_t rn = (uint32_t)strtoul(pkt + 1, NULL, 16);
         const RwFileExec* er = rw_get_exec(&gs.t, gs.t.cur_view_exec);
         char rep[24];
         if (rn == 0) fmt_be64(rep, 0x0705000180000000ULL);
         else if (rn == 1) fmt_be64(rep, er ? er->ip : gs.t.hdr.stop_ia);
         else if (rn >= 2 && rn < 18) {
            uint32_t r = rn - 2;
            uint64_t rv = (r == 4 && er) ? er->sp
                        : (r == 7 && er) ? er->lr
                        : rw_get_active_gpr(&gs.t, r);
            fmt_be64(rep, rv);
         } else {
            strcpy(rep, "0000000000000000");
         }
         gdb_send_pkt(cfd, rep);
      } else if (pkt[0] == 'm') {
         static const char hx[] = "0123456789abcdef";
         char* comma = strchr(pkt + 1, ',');
         uint64_t a = strtoull(pkt + 1, NULL, 16);
         uint64_t len = comma ? strtoull(comma + 1, NULL, 16) : 0;
         if (len > 1024) len = 1024;
         if (len == 0) {
            gdb_send_pkt(cfd, "");
         } else {
            uint8_t probe;
            if (!rw_vmem_read_byte(&gs.t, a, &probe)) {
               gdb_send_pkt(cfd, "E14");
            } else {
               char hex[2050];
               uint64_t i, got = 0;
               for (i = 0; i < len; i++) {
                  uint8_t b = 0;
                  if (!rw_vmem_read_byte(&gs.t, a + i, &b)) break;
                  hex[got * 2]     = hx[(b >> 4) & 0xF];
                  hex[got * 2 + 1] = hx[b & 0xF];
                  got++;
               }
               hex[got * 2] = '\0';
               gdb_send_pkt(cfd, hex);
            }
         }
      } else if (pkt[0] == 'Z' || pkt[0] == 'z') {
         bool add = (pkt[0] == 'Z');
         int kind = pkt[1] - '0';
         char* c1 = strchr(pkt + 2, ',');
         char* c2 = c1 ? strchr(c1 + 1, ',') : NULL;
         uint64_t a = c1 ? strtoull(c1 + 1, NULL, 16) : 0;
         uint64_t len = c2 ? strtoull(c2 + 1, NULL, 16) : 8;
         if (kind == 0 || kind == 1) {
            uint32_t i;
            if (add) {
               if (!has_bp(&gs, a) && gs.n_bps < GDB_MAX_BPS)
                  gs.bps[gs.n_bps++].addr = a;
            } else {
               for (i = 0; i < gs.n_bps; i++) {
                  if (gs.bps[i].addr == a) { gs.bps[i] = gs.bps[--gs.n_bps]; break; }
               }
            }
            gdb_send_pkt(cfd, "OK");
         } else if (kind == 2 || kind == 4) {
            uint32_t i;
            if (add) {
               if (gs.n_wps < GDB_MAX_WPS) {
                  gs.wps[gs.n_wps].addr = a;
                  gs.wps[gs.n_wps].len  = len ? len : 8;
                  gs.n_wps++;
               }
            } else {
               for (i = 0; i < gs.n_wps; i++) {
                  if (gs.wps[i].addr == a) { gs.wps[i] = gs.wps[--gs.n_wps]; break; }
               }
            }
            gdb_send_pkt(cfd, "OK");
         } else {
            gdb_send_pkt(cfd, "");
         }
      } else if (strcmp(pkt, "bs") == 0) {
         char rep[128];
         uint64_t lo = rw_min_exec_seq(&gs.t);
         if (gs.t.cur_view_exec <= lo) {
            gdb_stop_reply(&gs, "replaylog:begin;", rep, sizeof(rep));
         } else {
            rw_goto_exec(&gs.t, gs.t.cur_view_exec - 1);
            gdb_stop_reply(&gs, NULL, rep, sizeof(rep));
         }
         gdb_send_pkt(cfd, rep);
      } else if (strcmp(pkt, "bc") == 0) {
         char rep[128];
         gdb_reverse_continue(&gs, rep, sizeof(rep));
         gdb_send_pkt(cfd, rep);
      } else if (pkt[0] == 's') {
         char rep[128];
         if (gs.t.cur_view_exec >= gs.t.hdr.g_exec_seq) {
            gdb_stop_reply(&gs, "replaylog:end;", rep, sizeof(rep));
         } else {
            rw_goto_exec(&gs.t, gs.t.cur_view_exec + 1);
            gdb_stop_reply(&gs, NULL, rep, sizeof(rep));
         }
         gdb_send_pkt(cfd, rep);
      } else if (pkt[0] == 'c') {
         char rep[128];
         gdb_forward_continue(&gs, rep, sizeof(rep));
         gdb_send_pkt(cfd, rep);
      } else if (strncmp(pkt, "qRcmd,", 6) == 0) {
         gdb_handle_rcmd(&gs, cfd, pkt + 6);
      } else if (pkt[0] == 'k' || pkt[0] == 'D') {
         gdb_send_pkt(cfd, "OK");
         break;
      } else {
         gdb_send_pkt(cfd, "");
      }
   }

   close(cfd);
   rw_trace_free(&gs.t);
   return 0;
}
