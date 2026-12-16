/* Rewind v0.15 test:
   1. Daemon standby flight-recorder mode (--record-on-signal=USR1):
      - Starts paused: idle_phase() writes g_idle=111 (must NOT be in undo log)
      - SIGUSR1 arms recording: active_phase() writes g_active=222 -> 333
      - Second SIGUSR1 pauses recording & writes standby-pause snapshot
      - post_phase() writes g_post=444 (after pause)
   2. VSAM RPLFDBWD (IBM IFGRPL+0x0C: byte0=RPLFUNCD, byte1=RPLRTNCD,
      byte2=RPLCMPON, byte3=RPLERRCD; e.g. 0x00080010 = Record not found,
      0x00080008 = Duplicate key, 0x000C0004 = Read I/O error on data component)
      + ACBERFLG (0xA8) decoding both from literal hex and from live/rewound memory. */
#define _XOPEN_SOURCE 600
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

volatile uint64_t g_idle     = 0;
volatile uint64_t g_active   = 0;
volatile uint64_t g_post     = 0;
volatile uint32_t g_rplfdbwd = 0x00080010U; /* RPLFUNCD=0x00, RPLRTNCD=0x08, RPLCMPON=0x00, RPLERRCD=0x10 (No record found) */
static volatile sig_atomic_t g_usr1_cnt = 0;

static void on_usr1(int sig)
{
   (void)sig;
   g_usr1_cnt++;
}

__attribute__((noinline))
static void idle_phase(void)
{
   g_idle = 111;
}

__attribute__((noinline))
static void active_phase(void)
{
   g_active = 222;
   g_rplfdbwd = 0x00080008U; /* Duplicate key */
   g_active = 333;
}

__attribute__((noinline))
static void post_phase(void)
{
   g_post = 444;
}

int main(int argc, char** argv)
{
   int no_handler = (argc > 1 && strcmp(argv[1], "--no-handler") == 0);
   if (!no_handler) {
      struct sigaction sa;
      memset(&sa, 0, sizeof(sa));
      sa.sa_handler = on_usr1;
      sigemptyset(&sa.sa_mask);
      sigaction(SIGUSR1, &sa, NULL);
   }

   /* Phase 1: standby (recording paused) */
   idle_phase();

   /* Arm recording via SIGUSR1 */
   raise(SIGUSR1);

   /* Phase 2: actively recorded window */
   active_phase();

   /* Pause recording via second SIGUSR1 (triggers standby-pause snapshot) */
   raise(SIGUSR1);

   /* Phase 3: paused again */
   post_phase();

   printf("v15 OK: idle=%llu active=%llu post=%llu usr1=%d rpl=0x%08x\n",
          (unsigned long long)g_idle, (unsigned long long)g_active,
          (unsigned long long)g_post, (int)g_usr1_cnt, (unsigned)g_rplfdbwd);
   return 0;
}
