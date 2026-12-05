/*
 * ztest.c - zlib (zopen's libz.a) as a zvex client: deflate a megabyte
 * of generated text, inflate it, compare, and checksum. Ends with
 * exit(), as programs do. Built with -Dmain=zvex_main.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zlib.h"

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const uLong n = 1 << 20;
    unsigned char *in = malloc(n), *back = malloc(n);
    static const char *const words[] = { "valgrind ", "memcheck ", "z/OS ", "VEX ", "XPLINK ", "LE ", "\n" };
    unsigned x = 1;
    for (uLong i = 0; i < n;) {
        x = x * 1103515245 + 12345;
        const char *w = words[(x >> 16) % 7];
        for (; *w && i < n; w++) in[i++] = (unsigned char)*w;
    }
    uLong zn = compressBound(n);
    unsigned char *z = malloc(zn);
    if (compress2(z, &zn, in, n, 6) != Z_OK) exit(2);
    uLong bn = n;
    if (uncompress(back, &bn, z, zn) != Z_OK) exit(3);
    int same = bn == n && !memcmp(in, back, n);
    printf("ztest: zlib %s: %lu bytes to %lu, back %s, crc32 %08lx, adler32 %08lx\n", zlibVersion(), n, zn,
           same ? "the same" : "DIFFERENT", crc32(0, in, n), adler32(1, in, n));
    free(in);
    free(back);
    free(z);
    exit(same ? 0 : 1);
}
