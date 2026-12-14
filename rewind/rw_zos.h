/*--------------------------------------------------------------------*/
/*--- z/OS mainframe diagnostic helpers                 rw_zos.h   ---*/
/*--- Shared by rewind/rw_main.c (freestanding) and                ---*/
/*--- standalone rewind/valgrind_rewind.c.                         ---*/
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

#endif /* RW_ZOS_H */
