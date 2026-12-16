/* SPDX-License-Identifier: GPL-2.0-or-later */
/*--------------------------------------------------------------------*/
/*--- z/OS mainframe diagnostic helpers                 rw_zos.h   ---*/
/*--- Shared by rewind/rw_main.c (freestanding) and                ---*/
/*--- standalone rewind/valgrind_rewind.c.                         ---*/
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*--------------------------------------------------------------------*/

#ifndef RW_ZOS_H
#define RW_ZOS_H

/* IBM-1047 EBCDIC -> ASCII conversion table (printable ASCII + whitespace,
   other control/unmapped bytes mapped to 0). */
static const unsigned char rw_zos_e2a_tbl[256] = {
   /* 00 */ 0x00,0x00,0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0d,0x00,0x00,
   /* 10 */ 0x00,0x00,0x00,0x00,0x00,0x0a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
   /* 20 */ 0x00,0x00,0x00,0x00,0x00,0x0a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
   /* 30 */ 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
   /* 40 */ ' ', 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,'.', '<', '(', '+', '|',
   /* 50 */ '&', 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,'!', '$', '*', ')', ';', '^',
   /* 60 */ '-', '/', 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,'|', ',', '%', '_', '>', '?',
   /* 70 */ 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,'`', ':', '#', '@', '\'','=', '"',
   /* 80 */ 0x00,'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 0x00,0x00,0x00,0x00,0x00,0x00,
   /* 90 */ 0x00,'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 0x00,0x00,0x00,0x00,0x00,0x00,
   /* A0 */ 0x00,'~', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 0x00,0x00,0x00,'[', 0x00,0x00,
   /* B0 */ 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,']', 0x00,0x00,
   /* C0 */ '{', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 0x00,0x00,0x00,0x00,0x00,0x00,
   /* D0 */ '}', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 0x00,0x00,0x00,0x00,0x00,0x00,
   /* E0 */ '\\',0x00,'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 0x00,0x00,0x00,0x00,0x00,0x00,
   /* F0 */ '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 0x00,0x00,0x00,0x00,0x00,0x00
};

static inline char rw_zos_ebcdic_char(unsigned char b)
{
   unsigned char a = rw_zos_e2a_tbl[b];
   return (a >= 0x20 && a <= 0x7e) ? (char)a : '.';
}

/* z/OS USS <errno.h> symbolic names (verified on z/OS). */
static inline const char* rw_zos_errno_name(int err)
{
   switch (err) {
      case 111:  return "EACCES";
      case 112:  return "EAGAIN";
      case 113:  return "EBADF";
      case 114:  return "EBUSY";
      case 115:  return "ECHILD";
      case 116:  return "EDEADLK";
      case 117:  return "EEXIST";
      case 118:  return "EFAULT";
      case 119:  return "EFBIG";
      case 120:  return "EINTR";
      case 121:  return "EINVAL";
      case 122:  return "EIO";
      case 123:  return "EISDIR";
      case 124:  return "EMFILE";
      case 125:  return "EMLINK";
      case 126:  return "ENAMETOOLONG";
      case 127:  return "ENFILE";
      case 128:  return "ENODEV";
      case 129:  return "ENOENT";
      case 130:  return "ENOEXEC";
      case 131:  return "ENOLCK";
      case 132:  return "ENOMEM";
      case 133:  return "ENOSPC";
      case 134:  return "ENOSYS";
      case 135:  return "ENOTDIR";
      case 136:  return "ENOTEMPTY";
      case 137:  return "ENOTTY";
      case 138:  return "ENXIO";
      case 139:  return "EPERM";
      case 140:  return "EPIPE";
      case 142:  return "ERANGE";
      case 143:  return "EROFS";
      case 144:  return "ESPIPE";
      case 145:  return "ESRCH";
      case 146:  return "EXDEV";
      case 1102: return "EWOULDBLOCK";
      case 1115: return "EADDRINUSE";
      case 1121: return "ECONNRESET";
      case 1127: return "ETIMEDOUT";
      case 1128: return "ECONNREFUSED";
      default:   return (const char*)0;
   }
}

/* z/OS BPX4 errno2 (reason code) low-16-bit JR names (verified via bpxmtext). */
static inline const char* rw_zos_jr_name(unsigned int errno2)
{
   unsigned int jr = errno2 & 0xFFFFU;
   switch (jr) {
      case 0x0001: return "JRBadEntryCode";
      case 0x0002: return "JRBadUserID";
      case 0x003D: return "JRDirNotFound";
      case 0x0056: return "JRLnkDir";
      case 0x0057: return "JRLskOnPipe";
      case 0x0058: return "JRLskOffsetIsInvalid";
      case 0x0060: return "JRReadOnlyFileSetWriteReq";
      case 0x0061: return "JRReadOnlyFileSetCreatReq";
      case 0x0062: return "JRNoFileNoCreatFlag";
      case 0x0064: return "JRDirWriteRequest";
      case 0x0067: return "JRParmTooLong";
      case 0x006C: return "JRFileNotThere";
      case 0x0071: return "JRInvalidParms";
      case 0x008A: return "JRAccessDenied";
      case 0x00B4: return "JRMaxOpenFiles";
      case 0x00C2: return "JRSigInvalid";
      case 0x011C: return "JRFileNotOpen";
      case 0x011E: return "JRFileNotRegular";
      case 0x0121: return "JRPipeBroken";
      default:     return (const char*)0;
   }
}

/* Map POSIX fatal signal to z/OS System Abend (S0Cx) and LE Condition (CEE32xx). */
static inline void rw_zos_abend_info(unsigned int fatalsig,
                                     const char** abend_out,
                                     const char** cee_out,
                                     const char** desc_out)
{
   const char* ab = "U4038";
   const char* ce = "CEE3250C";
   const char* ds = "Unhandled Signal / Program Exception";
   switch (fatalsig) {
      case 0:
         ab = "NONE";
         ce = "CEE0000I";
         ds = "No abend (interactive stop / snapshot)";
         break;
      case 4:  /* SIGILL */
         ab = "S0C1";
         ce = "CEE3201S";
         ds = "Operation Exception (illegal instruction or wild branch)";
         break;
      case 5:  /* SIGTRAP */
         ab = "S0C1/TRAP";
         ce = "CEE3201S";
         ds = "Breakpoint / Program Interrupt Trap";
         break;
      case 6:  /* SIGABRT */
         ab = "U4039";
         ce = "CEE3250C";
         ds = "LE User Abend / abort()";
         break;
      case 7:  /* SIGBUS */
         ab = "S0C6";
         ce = "CEE3206S";
         ds = "Specification Exception (alignment / invalid operand)";
         break;
      case 8:  /* SIGFPE */
         ab = "S0C7/S0C9";
         ce = "CEE3207S";
         ds = "Data / Fixed-Point Divide Exception";
         break;
      case 11: /* SIGSEGV */
         ab = "S0C4";
         ce = "CEE3204S";
         ds = "Protection / Addressing Exception (invalid memory access)";
         break;
      case 15: /* SIGTERM */
         ab = "S222";
         ce = "CEE3250C";
         ds = "Operator / Signal Termination";
         break;
      default:
         break;
   }
   if (abend_out) *abend_out = ab;
   if (cee_out)   *cee_out   = ce;
   if (desc_out)  *desc_out  = ds;
}

/* IBM z/OS MVS SVC number -> service name. */
static inline const char* rw_zos_svc_name(unsigned int svc)
{
   switch (svc) {
      case 1:   return "WAIT";
      case 2:   return "POST";
      case 3:   return "EXIT";
      case 4:   return "GETMAIN";
      case 5:   return "FREEMAIN";
      case 6:   return "LINK";
      case 7:   return "XCTL";
      case 8:   return "LOAD";
      case 9:   return "DELETE";
      case 10:  return "REGMAIN";
      case 11:  return "TIME";
      case 13:  return "ABEND";
      case 18:  return "BLDL/FIND";
      case 19:  return "OPEN";
      case 20:  return "CLOSE";
      case 21:  return "STOW";
      case 22:  return "OPENJ";
      case 23:  return "TCLOSE";
      case 24:  return "DEVTYPE";
      case 26:  return "CATALOG/LOCATE";
      case 27:  return "OBTAIN";
      case 29:  return "SCRATCH";
      case 30:  return "RENAME";
      case 32:  return "ALLOC";
      case 35:  return "WTO/WTOR";
      case 42:  return "ATTACH";
      case 47:  return "STIMER";
      case 48:  return "DEQ";
      case 51:  return "SNAP/SDUMP";
      case 55:  return "EOV";
      case 56:  return "ENQ";
      case 60:  return "ESTAE";
      case 62:  return "DETACH";
      case 64:  return "RDJFCB";
      case 99:  return "DYNALLOC";
      case 109: return "ESR";
      case 114: return "EXCPVR";
      case 120: return "GETMAIN/FREEMAIN";
      case 131: return "RACROUTE";
      default:  return (const char*)0;
   }
}

/* IBM z/OS SVC 99 (DYNALLOC) S99ERROR code -> description. */
static inline const char* rw_zos_s99err_name(unsigned int s99err)
{
   switch (s99err & 0xFFFFU) {
      case 0x020C: return "Dataset in use (exclusive)";
      case 0x0210: return "Dataset unavailable (held by another job)";
      case 0x0214: return "Unit not available";
      case 0x0218: return "Volume not mounted";
      case 0x021C: return "Incorrect unit name";
      case 0x0220: return "Volume not available";
      case 0x035C: return "Invalid DYNALLOC text unit parameter";
      case 0x0410: return "DDNAME unavailable";
      case 0x0420: return "DDNAME associated with open dataset";
      case 0x0438: return "DDNAME not found";
      case 0x0440: return "Dataset not currently allocated (INFO)";
      case 0x1708: return "Dataset not found (LOCATE error)";
      case 0x170C: return "Catalog/index error";
      case 0x1710: return "Dataset not cataloged";
      case 0x4704: return "Duplicate dataset name on volume (DISP=NEW)";
      case 0x4714: return "No space available on volume (DADSM)";
      case 0x9700: return "SMS severe error";
      case 0x9704: return "SMS system error";
      case 0x970C: return "SMS/RACF authorization or storage class error";
      default:     return (const char*)0;
   }
}

/* Decode IBM Packed Decimal (COMP-3 / BCD) bytes[0..len-1] (1..16 bytes).
   Writes formatted value (e.g. "+123456" or "-995") into out[0..cap-1].
   Returns 1 if valid COMP-3, or 0 if invalid (would cause S0C7 Data Exception),
   setting *bad_off to the offending byte offset and *bad_kind to 'D' (digit)
   or 'S' (sign). */
static inline int rw_zos_decode_pdec(const unsigned char* bytes, unsigned int len,
                                     char* out, unsigned int cap,
                                     unsigned int* bad_off, char* bad_kind)
{
   unsigned int i, oi = 0;
   unsigned char last, sign;
   int neg = 0, started = 0;
   if (!bytes || len == 0 || len > 16 || cap < 4) {
      if (bad_off)  *bad_off  = 0;
      if (bad_kind) *bad_kind = 'L';
      return 0;
   }
   for (i = 0; i < len - 1; i++) {
      unsigned char hi = (bytes[i] >> 4) & 0x0FU;
      unsigned char lo = bytes[i] & 0x0FU;
      if (hi > 9 || lo > 9) {
         if (bad_off)  *bad_off  = i;
         if (bad_kind) *bad_kind = 'D';
         return 0;
      }
   }
   last = bytes[len - 1];
   if (((last >> 4) & 0x0FU) > 9) {
      if (bad_off)  *bad_off  = len - 1;
      if (bad_kind) *bad_kind = 'D';
      return 0;
   }
   sign = last & 0x0FU;
   if (sign == 0x0DU || sign == 0x0BU) {
      neg = 1;
   } else if (sign == 0x0CU || sign == 0x0AU || sign == 0x0EU || sign == 0x0FU) {
      neg = 0;
   } else {
      if (bad_off)  *bad_off  = len - 1;
      if (bad_kind) *bad_kind = 'S';
      return 0;
   }
   out[oi++] = neg ? '-' : '+';
   for (i = 0; i < len; i++) {
      unsigned char hi = (bytes[i] >> 4) & 0x0FU;
      unsigned char lo = bytes[i] & 0x0FU;
      if (hi != 0 || started) {
         if (oi + 1 < cap) out[oi++] = (char)('0' + hi);
         started = 1;
      }
      if (i + 1 < len) {
         if (lo != 0 || started) {
            if (oi + 1 < cap) out[oi++] = (char)('0' + lo);
            started = 1;
         }
      }
   }
   if (!started && oi + 1 < cap) out[oi++] = '0';
   out[oi] = '\0';
   return 1;
}

/* Decode IBM EBCDIC Zoned Decimal (COBOL DISPLAY PIC S9(n)) bytes[0..len-1].
   Returns 1 if valid zoned decimal, 0 otherwise. */
static inline int rw_zos_decode_zoned(const unsigned char* bytes, unsigned int len,
                                      char* out, unsigned int cap)
{
   unsigned int i, oi = 0;
   unsigned char lz, ld;
   int neg = 0, started = 0;
   if (!bytes || len == 0 || len > 31 || cap < 4) return 0;
   for (i = 0; i < len - 1; i++) {
      if (((bytes[i] >> 4) & 0x0FU) != 0x0FU || (bytes[i] & 0x0FU) > 9)
         return 0;
   }
   lz = (bytes[len - 1] >> 4) & 0x0FU;
   ld = bytes[len - 1] & 0x0FU;
   if (ld > 9) return 0;
   if (lz == 0x0DU || lz == 0x0BU) neg = 1;
   else if (lz == 0x0CU || lz == 0x0FU || lz == 0x0AU || lz == 0x0EU) neg = 0;
   else return 0;
   out[oi++] = neg ? '-' : '+';
   for (i = 0; i < len; i++) {
      unsigned char d = bytes[i] & 0x0FU;
      if (d != 0 || started) {
         if (oi + 1 < cap) out[oi++] = (char)('0' + d);
         started = 1;
      }
   }
   if (!started && oi + 1 < cap) out[oi++] = '0';
   out[oi] = '\0';
   return 1;
}

/* Decoded s390x packed-decimal instruction (for S0C7 Data Exception auto-blame). */
typedef struct {
   const char* mnem;
   unsigned long long op1_addr;
   unsigned int op1_len;
   int op1_is_pdec;   /* 1 if op1 is read as COMP-3 */
   unsigned long long op2_addr;
   unsigned int op2_len;
   int op2_is_pdec;   /* 1 if op2 is read as COMP-3 */
} RwZosDecInsn;

/* Helper: apply s390x AMODE-31 masking when amode31 != 0. */
static inline unsigned long long rw_zos_amode_addr(unsigned long long a, int amode31)
{
   return amode31 ? (a & 0x7FFFFFFFULL) : a;
}

/* Decode an s390x decimal instruction (AP/SP/MP/DP/CP/ZAP/SRP/ED/EDMK/PACK/UNPK/MVO/CVB/CVBY/CVBG).
   'insn_len' is the number of readable bytes at 'insn' (4 or 6).
   Returns 1 if recognized, 0 otherwise. */
static inline int rw_zos_decode_ss_decimal(const unsigned char* insn,
                                           unsigned int insn_len,
                                           const unsigned long long* gpr,
                                           int amode31,
                                           RwZosDecInsn* out)
{
   unsigned char op;
   if (!insn || insn_len < 4 || !gpr || !out) return 0;
   op = insn[0];
   out->mnem = (const char*)0;
   out->op1_addr = 0; out->op1_len = 0; out->op1_is_pdec = 0;
   out->op2_addr = 0; out->op2_len = 0; out->op2_is_pdec = 0;
   if (op == 0x4F) { /* CVB R1,D2(X2,B2) (4 bytes, 8B COMP-3 source) */
      unsigned int x2 = insn[1] & 0x0FU;
      unsigned int b2 = (insn[2] >> 4) & 0x0FU;
      unsigned int d2 = ((unsigned int)(insn[2] & 0x0FU) << 8) | (unsigned int)insn[3];
      unsigned long long base = b2 ? rw_zos_amode_addr(gpr[b2], amode31) : 0ULL;
      unsigned long long idx  = x2 ? rw_zos_amode_addr(gpr[x2], amode31) : 0ULL;
      out->mnem = "CVB";
      out->op2_addr = rw_zos_amode_addr(base + idx + (unsigned long long)d2, amode31);
      out->op2_len  = 8;
      out->op2_is_pdec = 1;
      return 1;
   }
   if (insn_len < 6) return 0;
   if (op == 0xE3 && (insn[5] == 0x06 || insn[5] == 0x0E)) {
      /* CVBY (0xE3..06, 8B) / CVBG (0xE3..0E, 16B) RXY-a: 20-bit signed disp */
      unsigned int x2  = insn[1] & 0x0FU;
      unsigned int b2  = (insn[2] >> 4) & 0x0FU;
      unsigned int dl2 = ((unsigned int)(insn[2] & 0x0FU) << 8) | (unsigned int)insn[3];
      int          dh2 = (int)(signed char)insn[4];
      long long    d2  = ((long long)dh2 << 12) | (long long)dl2;
      unsigned long long base = b2 ? rw_zos_amode_addr(gpr[b2], amode31) : 0ULL;
      unsigned long long idx  = x2 ? rw_zos_amode_addr(gpr[x2], amode31) : 0ULL;
      out->mnem = (insn[5] == 0x0E) ? "CVBG" : "CVBY";
      out->op2_addr = rw_zos_amode_addr((unsigned long long)((long long)(base + idx) + d2), amode31);
      out->op2_len  = (insn[5] == 0x0E) ? 16 : 8;
      out->op2_is_pdec = 1;
      return 1;
   }
   if (op == 0xFA || op == 0xFB || op == 0xFC || op == 0xFD
       || op == 0xF9 || op == 0xF8 || op == 0xF0 || op == 0xDE || op == 0xDF
       || op == 0xF1 || op == 0xF2 || op == 0xF3) {
      unsigned int l  = (unsigned int)insn[1];
      unsigned int b1 = (insn[2] >> 4) & 0x0FU;
      unsigned int d1 = ((unsigned int)(insn[2] & 0x0FU) << 8) | (unsigned int)insn[3];
      unsigned int b2 = (insn[4] >> 4) & 0x0FU;
      unsigned int d2 = ((unsigned int)(insn[4] & 0x0FU) << 8) | (unsigned int)insn[5];
      unsigned long long base1 = b1 ? rw_zos_amode_addr(gpr[b1], amode31) : 0ULL;
      unsigned long long base2 = b2 ? rw_zos_amode_addr(gpr[b2], amode31) : 0ULL;
      out->op1_addr = rw_zos_amode_addr(base1 + (unsigned long long)d1, amode31);
      out->op2_addr = rw_zos_amode_addr(base2 + (unsigned long long)d2, amode31);
      if (op == 0xDE || op == 0xDF) {
         out->mnem = (op == 0xDF) ? "EDMK" : "ED";
         out->op1_len = l + 1;
         out->op1_is_pdec = 0;
         out->op2_len = 8; /* source length depends on pattern; inspect up to 8B */
         out->op2_is_pdec = 1;
         return 1;
      }
      out->op1_len = ((l >> 4) & 0x0FU) + 1;
      out->op2_len = (l & 0x0FU) + 1;
      switch (op) {
         case 0xFA: out->mnem = "AP";   out->op1_is_pdec = 1; out->op2_is_pdec = 1; break;
         case 0xFB: out->mnem = "SP";   out->op1_is_pdec = 1; out->op2_is_pdec = 1; break;
         case 0xFC: out->mnem = "MP";   out->op1_is_pdec = 1; out->op2_is_pdec = 1; break;
         case 0xFD: out->mnem = "DP";   out->op1_is_pdec = 1; out->op2_is_pdec = 1; break;
         case 0xF9: out->mnem = "CP";   out->op1_is_pdec = 1; out->op2_is_pdec = 1; break;
         case 0xF8: out->mnem = "ZAP";  out->op1_is_pdec = 0; out->op2_is_pdec = 1; break;
         case 0xF0: out->mnem = "SRP";  out->op1_is_pdec = 1; out->op2_is_pdec = 0; break;
         case 0xF1: out->mnem = "MVO";  out->op1_is_pdec = 0; out->op2_is_pdec = 0; break;
         case 0xF2: out->mnem = "PACK"; out->op1_is_pdec = 0; out->op2_is_pdec = 0; break;
         case 0xF3: out->mnem = "UNPK"; out->op1_is_pdec = 0; out->op2_is_pdec = 1; break;
         default:   return 0;
      }
      return 1;
   }
   return 0;
}

/* Parse an unprefixed 8-hex-digit IBM RPLFDBWD (e.g. "00080010").
   Returns 1 if exact 8 hex digits followed by end/whitespace, 0 otherwise. */
static inline int rw_zos_parse_hex8(const char* s, unsigned int* out)
{
   unsigned int v = 0, i;
   if (!s) return 0;
   for (i = 0; i < 8; i++) {
      unsigned char c = (unsigned char)s[i];
      unsigned int d;
      if (c >= '0' && c <= '9') d = (unsigned int)(c - '0');
      else if (c >= 'a' && c <= 'f') d = (unsigned int)(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') d = (unsigned int)(c - 'A' + 10);
      else return 0;
      v = (v << 4) | d;
   }
   if (s[8] != '\0' && s[8] != ' ' && s[8] != '\t' && s[8] != '\n' && s[8] != '\r')
      return 0;
   if (out) *out = v;
   return 1;
}

/* IBM z/OS VSAM RPL Return Code (RPLRTNCD = byte 1 of RPLFDBWD, IFGRPL+0x0D) -> name. */
static inline const char* rw_zos_vsam_rc_name(unsigned int rc)
{
   switch (rc & 0xFFU) {
      case 0x00: return "OK (request completed normally)";
      case 0x04: return "ACTIVE (RPL already active for another request)";
      case 0x08: return "LOGICAL ERROR (check RPLERRCD reason code)";
      case 0x0C: return "PHYSICAL I/O ERROR (check RPLERRCD reason code)";
      default:   return (const char*)0;
   }
}

/* IBM z/OS VSAM RPL Reason/Feedback Code (RPLERRCD / low byte of RPLFDBWD)
   for logical (rc=0x08) and physical (rc=0x0C) errors. */
static inline const char* rw_zos_vsam_fdbk_name(unsigned int rc, unsigned int fdbk)
{
   rc   &= 0xFFU;
   fdbk &= 0xFFU;
   if (rc == 0x00) {
      if (fdbk == 0x00) return "No error";
      if (fdbk == 0x08) return "Non-unique alternate index key (more records with same AIX key)";
      return (const char*)0;
   }
   if (rc == 0x08) {
      switch (fdbk) {
         case 0x04: return "End of data set (EOD) reached";
         case 0x08: return "Duplicate key (key already exists in KSDS / unique AIX)";
         case 0x0C: return "Record out of sequence (sequential/skip-sequential PUT)";
         case 0x10: return "No record found (key / RBA / RRN not found)";
         case 0x14: return "Control interval held in exclusive control by another request";
         case 0x18: return "Record resides on a volume that cannot be mounted";
         case 0x1C: return "Data set cannot be extended (out of space / max extents)";
         case 0x20: return "Invalid RBA (does not address a valid data record)";
         case 0x24: return "Key not in any defined key range";
         case 0x28: return "Insufficient virtual storage to complete request";
         case 0x2C: return "Work area too small for record";
         case 0x40: return "All available placeholders (STRNO) in use";
         case 0x44: return "Request type not permitted by ACB MACRF options";
         case 0x48: return "Keyed request on ESDS or invalid OPTCD for cluster type";
         case 0x4C: return "Addressed/CI insertion attempted on KSDS";
         case 0x50: return "ERASE attempted on ESDS (not permitted)";
         case 0x54: return "LOCATE mode specified for PUT or ERASE";
         case 0x58: return "Positioning not established prior to sequential request";
         case 0x5C: return "PUT update or ERASE without prior GET for update (UPD)";
         case 0x60: return "Attempt to change prime key during PUT update";
         case 0x64: return "Attempt to change record length on ESDS or RRDS";
         case 0x68: return "Invalid or conflicting OPTCD options in RPL";
         case 0x6C: return "RECLEN invalid (0, > MAXLRECL, or fixed-length mismatch)";
         case 0x70: return "KEYLEN invalid (0 or > defined key length)";
         case 0x74: return "Request other than sequential PUT during initial load";
         case 0x90: return "Invalid AIX pointer (no matching base cluster record)";
         case 0x94: return "Maximum number of alternate index pointers exceeded";
         case 0x98: return "Insufficient buffers in LSR/GSR buffer pool";
         case 0x9C: return "Invalid addressed request during CI/CA split or empty CI";
         case 0xC0: return "Invalid relative record number (RRN) for RRDS";
         case 0xC4: return "Addressed request on RRDS (not permitted)";
         case 0xE8: return "RLS lock contention / deadlock or lock timeout";
         case 0xEC: return "RLS Coupling Facility cache/lock structure failure";
         case 0xFC: return "Record mode processing not permitted on Linear Data Set (LDS)";
         default:   return (const char*)0;
      }
   }
   if (rc == 0x0C) {
      switch (fdbk) {
         case 0x04: return "Read I/O error on data component";
         case 0x08: return "Read I/O error on index component";
         case 0x0C: return "Read I/O error on sequence set";
         case 0x10: return "Write I/O error on data component";
         case 0x14: return "Write I/O error on index component";
         case 0x18: return "Write I/O error on sequence set";
         default:   return (const char*)0;
      }
   }
   return (const char*)0;
}

/* IBM z/OS VSAM OPEN/CLOSE ACBERFLG error code -> description. */
static inline const char* rw_zos_vsam_acberflg_name(unsigned int err)
{
   switch (err & 0xFFU) {
      case 0x00: return "OPEN/CLOSE succeeded";
      case 0x60: return "Unusable data set (failed previous load/verify)";
      case 0x68: return "Timestamp mismatch between data and index components";
      case 0x74: return "Data set was not properly closed (implicit VERIFY ran)";
      case 0x80: return "DD statement missing or invalid DDNAME";
      case 0x88: return "Insufficient virtual storage for ACB work areas/buffers";
      case 0x94: return "Catalog I/O or entry not found error";
      case 0x98: return "Security / RACF authorization verification failed";
      case 0xA0: return "Empty VSAM cluster opened for input only (or invalid MACRF)";
      case 0xA8: return "Data set unavailable (already open for output / SHAREOPTIONS conflict)";
      case 0xB0: return "Time-stamp / catalog verification error";
      case 0xDC: return "VSAM RLS open failed (SMSVSAM / CF issue)";
      default:   return (const char*)0;
   }
}

#endif /* RW_ZOS_H */
