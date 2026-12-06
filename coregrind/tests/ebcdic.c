/* EBCDIC-mode 64-bit XPLINK client: argv, getenv, malloc/free, stdout */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
  char *p = malloc(16);
  strcpy(p, "hi");
  printf("ebcdic: argc=%d arg1=%s env=%s p=%s\n", argc,
         argc > 1 ? argv[1] : "none",
         getenv("VG_EBC_TEST") ? getenv("VG_EBC_TEST") : "none", p);
  free(p);
  return (argc > 1 && strcmp(argv[1], "hello") == 0) ? 0 : 1;
}
