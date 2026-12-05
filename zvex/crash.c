/*
 * crash.c - a program that faults: a store into protected storage (the
 * PSA, at address 16), after a use of uninitialised heap memory. Under
 * zvex -m: memcheck's error, then "Process terminating with default
 * action of signal 11", the stack, and the summaries.
 */
#include <stdio.h>
#include <stdlib.h>

static __attribute__((noinline)) void poke(volatile int *p, int v) { *p = v; }
int *volatile keep;   /* (so the compiler keeps the block and the read) */

int main(int argc, char **argv) {
    (void)argv;
    int *a = malloc(4 * sizeof(int));
    keep = a;
    if (keep[argc] > 3) printf("big\n");   /* uninitialised */
    poke((volatile int *)16, argc);     /* protection exception */
    free(a);
    return 0;
}
