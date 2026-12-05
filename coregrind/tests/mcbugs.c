#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int leaf(int *p, int i) { return p[i]; }
int main(void) {
  int *a = malloc(10 * sizeof(int));
  for (int i = 0; i < 10; i++) a[i] = i;
  int x = leaf(a, 10);                 /* read past the end */
  char *s = malloc(8);
  free(s);
  x += s[0] == 'q';                    /* use after free (a read) */
  int *u = malloc(sizeof(int));
  if (*u == 42) puts("uninit 42");     /* uninitialised condition */
  char *d = strdup("LE's own block");  /* freed by free() below */
  free(d);
  void *leak = malloc(100);            /* leaked */
  leak = 0;
  free(a);
  free(u);
  printf("done %d\n", x != 12345);
  return 0;
}
