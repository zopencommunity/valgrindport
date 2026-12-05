/* What native services write is defined: no errors expected */
#define _XOPEN_SOURCE_EXTENDED 1
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/time.h>
int main(int argc, char **argv) {
  int fd = open(argv[0], O_RDONLY);
  char *heap = malloc(64);
  char stack[64];
  struct timeval tv;
  int n1 = (int)read(fd, heap, 64);
  int n2 = (int)read(fd, stack, 64);
  gettimeofday(&tv, NULL);
  int sum = 0;
  for (int i = 0; i < n1; i++) if (heap[i] == 'A') sum++;
  for (int i = 0; i < n2; i++) if (stack[i] == 'A') sum++;
  if (tv.tv_sec > 1000) sum++;
  close(fd);
  free(heap);
  printf("read %d %d sum>0 %d\n", n1, n2, sum > 0);
  return 0;
}
