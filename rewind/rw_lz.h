/* SPDX-License-Identifier: GPL-2.0-or-later */
/*--------------------------------------------------------------------*/
/*--- Zero-dependency freestanding LZ block codec       rw_lz.h    ---*/
/*--- Shared by rewind/rw_main.c and standalone valgrind-rewind.   ---*/
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*--------------------------------------------------------------------*/

#ifndef RW_LZ_H
#define RW_LZ_H

/* Compressed .rw container magic ("ZRWZ", 4 raw bytes, endian-independent).
   Layout:
     [4B magic "ZRWZ"]
     [8B big-endian uncompressed total byte length]
     repeated blocks until total uncompressed bytes emitted:
       [4B big-endian orig_block_len]
       [4B big-endian comp_block_len]  (== orig_block_len if stored raw)
       [comp_block_len bytes]
*/
#define RW_LZ_MAGIC_0  'Z'
#define RW_LZ_MAGIC_1  'R'
#define RW_LZ_MAGIC_2  'W'
#define RW_LZ_MAGIC_3  'Z'
#define RW_LZ_BLOCK_SZ 262144U
#define RW_LZ_HT_BITS  12U
#define RW_LZ_HT_SIZE  (1U << RW_LZ_HT_BITS)

static inline unsigned int rw_lz_hash3 ( const unsigned char* p )
{
   unsigned int v = ((unsigned int)p[0] << 16)
                  | ((unsigned int)p[1] << 8)
                  |  (unsigned int)p[2];
   return ((v * 2654435761U) >> (32U - RW_LZ_HT_BITS)) & (RW_LZ_HT_SIZE - 1U);
}

/* Compress src[0..src_len-1] into dst[0..dst_cap-1].
   ht must point to RW_LZ_HT_SIZE unsigned ints (caller-allocated).
   Returns compressed byte length, or 0 if output would exceed dst_cap. */
static inline unsigned int rw_lz_compress_block (
   const unsigned char* src, unsigned int src_len,
   unsigned char* dst, unsigned int dst_cap,
   unsigned int* ht )
{
   unsigned int i = 0, out = 0, lit_start = 0, k;
   for (k = 0; k < RW_LZ_HT_SIZE; k++) ht[k] = 0xFFFFFFFFU;

   while (i < src_len) {
      unsigned int best_len = 0, best_dist = 0;
      if (i + 3 <= src_len) {
         unsigned int h = rw_lz_hash3(src + i);
         unsigned int ref = ht[h];
         ht[h] = i;
         if (ref != 0xFFFFFFFFU && i > ref && (i - ref) <= 4096U) {
            unsigned int dist = i - ref;
            unsigned int maxl = src_len - i;
            unsigned int l = 0;
            if (maxl > 264U) maxl = 264U;
            while (l < maxl && src[ref + l] == src[i + l]) l++;
            if (l >= 3U) {
               best_len = l;
               best_dist = dist;
            }
         }
      }

      if (best_len >= 3U) {
         /* Flush pending literals */
         while (lit_start < i) {
            unsigned int chunk = i - lit_start;
            if (chunk > 128U) chunk = 128U;
            if (out + 1U + chunk > dst_cap) return 0;
            dst[out++] = (unsigned char)(chunk - 1U);
            for (k = 0; k < chunk; k++) dst[out++] = src[lit_start + k];
            lit_start += chunk;
         }
         /* Emit match token: 1 LLL DDDD, DDDDDDDD [, extra_len] */
         {
            unsigned int d = best_dist - 1U;
            unsigned int code_len = (best_len >= 10U) ? 7U : (best_len - 3U);
            unsigned int need = (best_len >= 10U) ? 3U : 2U;
            if (out + need > dst_cap) return 0;
            dst[out++] = (unsigned char)(0x80U | (code_len << 4) | ((d >> 8) & 0x0FU));
            dst[out++] = (unsigned char)(d & 0xFFU);
            if (best_len >= 10U)
               dst[out++] = (unsigned char)(best_len - 10U);
         }
         /* Advance & index skipped positions slightly for better ratio */
         if (i + 1U + 3U <= src_len)
            ht[rw_lz_hash3(src + i + 1U)] = i + 1U;
         i += best_len;
         lit_start = i;
      } else {
         i++;
         if (i - lit_start == 128U) {
            if (out + 1U + 128U > dst_cap) return 0;
            dst[out++] = 127U;
            for (k = 0; k < 128U; k++) dst[out++] = src[lit_start + k];
            lit_start = i;
         }
      }
   }

   /* Flush trailing literals */
   while (lit_start < src_len) {
      unsigned int chunk = src_len - lit_start;
      if (chunk > 128U) chunk = 128U;
      if (out + 1U + chunk > dst_cap) return 0;
      dst[out++] = (unsigned char)(chunk - 1U);
      for (k = 0; k < chunk; k++) dst[out++] = src[lit_start + k];
      lit_start += chunk;
   }
   return out;
}

/* Decompress src[0..src_len-1] into dst[0..expected_len-1].
   Returns 1 on exact success, 0 on corrupt/truncated input. */
static inline int rw_lz_decompress_block (
   const unsigned char* src, unsigned int src_len,
   unsigned char* dst, unsigned int expected_len )
{
   unsigned int si = 0, di = 0, k;
   while (si < src_len) {
      unsigned char tok = src[si++];
      if ((tok & 0x80U) == 0U) {
         unsigned int n = (unsigned int)tok + 1U;
         if (si + n > src_len || di + n > expected_len) return 0;
         for (k = 0; k < n; k++) dst[di++] = src[si++];
      } else {
         unsigned int code_len = (tok >> 4) & 7U;
         unsigned int dist, mlen;
         if (si >= src_len) return 0;
         dist = (((unsigned int)(tok & 0x0FU) << 8) | (unsigned int)src[si++]) + 1U;
         if (code_len == 7U) {
            if (si >= src_len) return 0;
            mlen = 10U + (unsigned int)src[si++];
         } else {
            mlen = 3U + code_len;
         }
         if (dist > di || di + mlen > expected_len) return 0;
         for (k = 0; k < mlen; k++) {
            dst[di] = dst[di - dist];
            di++;
         }
      }
   }
   return (di == expected_len) ? 1 : 0;
}

#endif /* RW_LZ_H */
