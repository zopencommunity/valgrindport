/*
 * sig.c - signals and atexit, for zvex PROGRAM: a SIGUSR1 handler run
 * by raise(), a SIGALRM that ends a busy loop, and an atexit handler.
 * The handlers allocate, so memcheck sees them run (translated); the
 * atexit handler leaks one block on purpose.
 */
#define _ALL_SOURCE 1   /* (siginfo_t, SA_SIGINFO) */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t got_usr1, got_alrm;

static void on_usr1(int sig) {
    char *p = malloc(32);
    strcpy(p, "usr1");
    got_usr1 = sig + (int)strlen(p);
    free(p);
}

static void on_alrm(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    got_alrm = sig + (si ? 1000 : 0);
}

void *volatile sink;   /* (so the compiler keeps the malloc) */

static void bye(void) {
    char *p = malloc(10);   /* not freed: memcheck should say so */
    p[0] = 0;
    sink = p;
    sink = NULL;
    fprintf(stderr, "sig: atexit handler ran\n");
}

int main(void) {
    atexit(bye);
    signal(SIGUSR1, on_usr1);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_alrm;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGALRM, &sa, NULL);
    raise(SIGUSR1);
    alarm(1);
    unsigned long spins = 0;
    while (!got_alrm) spins++;   /* the signal ends it */
    printf("sig: usr1 %d, alrm %d, spun %s\n", (int)got_usr1, (int)got_alrm, spins ? "yes" : "no");
    return got_usr1 == SIGUSR1 + 4 && got_alrm == SIGALRM + 1000 ? 0 : 1;
}
