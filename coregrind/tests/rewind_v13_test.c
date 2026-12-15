/* Test program for Rewind v0.13:
   - MVS Dataset I/O via SVC 99 (DYNALLOC) / SVC 19 (OPEN) / SVC 20 (CLOSE):
     * failing open of nonexistent dataset (S99ERROR=0x1708 Dataset not found)
     * create, write 80B FB record, read back, and delete a real MVS dataset
   - IBM Packed Decimal (COMP-3) + S0C7 corruption rewind + EBCDIC Zoned Decimal
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 4-byte COMP-3 balance (initially +123456 = 0x01 0x23 0x45 0x6C) */
unsigned char g_comp3[4] = { 0x01, 0x23, 0x45, 0x6C };
/* 4-byte EBCDIC Zoned Decimal (PIC S9(4) = -1234 = 0xF1 0xF2 0xF3 0xD4) */
unsigned char g_zoned[4] = { 0xF1, 0xF2, 0xF3, 0xD4 };

static __attribute__((noinline)) void corrupt_comp3_with_spaces ( void )
{
   /* Classic COBOL S0C7 bug: overwrite COMP-3 field with EBCDIC spaces (0x40) */
   g_comp3[0] = 0x40;
   g_comp3[1] = 0x40;
   g_comp3[2] = 0x40;
   g_comp3[3] = 0x40;
}

int main ( void )
{
   const char* user = getenv("USER");
   char bad_dsn[80], tmp_dsn[80];
   FILE* f;
   char rec[80], in[80];
   size_t w = 0, r = 0;
   int rm = -1;

   if (!user || !user[0]) user = "ITODORO";
   snprintf(bad_dsn, sizeof(bad_dsn), "//'%s.RWV13.NO.SUCH.DSN'", user);
   snprintf(tmp_dsn, sizeof(tmp_dsn), "//'%s.RWV13.TMP'", user);

   /* 1. Trigger failing DYNALLOC (S99ERROR=0x1708 Dataset not found) */
   f = fopen(bad_dsn, "rb");
   if (f) fclose(f);

   /* 2. Allocate, write, read, and delete a real sequential MVS dataset */
   f = fopen(tmp_dsn, "wb,type=record,recfm=fb,lrecl=80,space=(trk,(1,1))");
   if (f) {
      memset(rec, 0x40, sizeof(rec));
      memcpy(rec, "HELLO_MVS_DATASET", 17);
      w = fwrite(rec, 1, sizeof(rec), f);
      fclose(f);
      f = fopen(tmp_dsn, "rb,type=record");
      memset(in, 0, sizeof(in));
      if (f) {
         r = fread(in, 1, sizeof(in), f);
         fclose(f);
      }
      rm = remove(tmp_dsn);
   }

   /* 3. Corrupt valid COMP-3 (+123456) with EBCDIC spaces (would cause S0C7) */
   corrupt_comp3_with_spaces();

   printf("v13 OK: w=%zu r=%zu rm=%d\n", w, r, rm);
   return 0;
}
