/* Writing uninitialised bytes via write() (BPX4WRT): 1 error expected */
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
  int fd = open("/dev/null", O_WRONLY);
  char *u = malloc(16);
  (void)write(fd, u, 16);   /* uninitialised bytes */
  free(u);
  close(fd);
  return 0;
}
