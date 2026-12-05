/*
 * deep.c - recursion past the guest's stack, for zvex: it should say
 * "Stack overflow" and where, not write below the stack.
 */
#include <stdio.h>
#include <string.h>

static __attribute__((noinline)) long down(long n) {
    char frame[4096];
    memset(frame, (int)n, sizeof(frame));
    return n ? down(n - 1) + frame[n % 4096] : 0;
}

int main(int argc, char **argv) {
    (void)argv;
    printf("deep: %ld\n", down(argc * 100000L));   /* 400 MB of frames */
    return 0;
}
