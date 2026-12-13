/* Helgrind verification on z/OS:
   - clean     : mutex, condvar handoff, rwlock, and pthread_join -> 0 errors
   - race      : unsynchronized writes to global (WSA) and heap -> Possible data race
   - lockorder : A->B then B->A lock acquisition order -> lock order violated
   - holdexit  : child thread exits while holding a mutex -> still holds 1 lock
*/
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- clean mode ---- */
static pthread_mutex_t c_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  c_cnd = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t c_rw;
static int c_ready = 0;
static int c_handoff = 0;
static int c_counter = 0;
static int c_rw_val = 0;

static void* clean_worker(void* arg)
{
   int* heap_sum = (int*)arg;
   int i;
   for (i = 0; i < 100; i++) {
      pthread_mutex_lock(&c_mtx);
      c_counter++;
      (*heap_sum)++;
      pthread_mutex_unlock(&c_mtx);
   }
   /* Condvar handoff: write before signal, main reads after wait */
   pthread_mutex_lock(&c_mtx);
   c_handoff = 777;
   c_ready = 1;
   pthread_cond_signal(&c_cnd);
   pthread_mutex_unlock(&c_mtx);

   /* Rwlock write then main reads */
   pthread_rwlock_wrlock(&c_rw);
   c_rw_val = 42;
   pthread_rwlock_unlock(&c_rw);
   return (void*)(long)123;
}

static int run_clean(void)
{
   pthread_t th;
   void* ret = NULL;
   int* heap_sum = (int*)calloc(1, sizeof(int));
   int i, got_handoff, got_rw;

   pthread_rwlock_init(&c_rw, NULL);
   pthread_create(&th, NULL, clean_worker, heap_sum);

   for (i = 0; i < 100; i++) {
      pthread_mutex_lock(&c_mtx);
      c_counter++;
      (*heap_sum)++;
      pthread_mutex_unlock(&c_mtx);
   }

   pthread_mutex_lock(&c_mtx);
   while (!c_ready)
      pthread_cond_wait(&c_cnd, &c_mtx);
   got_handoff = c_handoff;
   pthread_mutex_unlock(&c_mtx);

   pthread_join(th, &ret);

   pthread_rwlock_rdlock(&c_rw);
   got_rw = c_rw_val;
   pthread_rwlock_unlock(&c_rw);
   pthread_rwlock_destroy(&c_rw);

   printf("helgrind clean: cnt=%d heap=%d handoff=%d rw=%d ret=%ld\n",
          c_counter, *heap_sum, got_handoff, got_rw, (long)ret);
   free(heap_sum);
   return (c_counter == 200 && got_handoff == 777 && got_rw == 42 && (long)ret == 123) ? 0 : 1;
}

/* ---- race mode ---- */
static volatile int g_racy = 0;

static void* race_worker(void* arg)
{
   volatile int* h_racy = (volatile int*)arg;
   g_racy++;
   (*h_racy)++;
   return NULL;
}

static int run_race(void)
{
   pthread_t t1, t2;
   volatile int* h_racy = (volatile int*)calloc(1, sizeof(int));
   pthread_create(&t1, NULL, race_worker, (void*)h_racy);
   pthread_create(&t2, NULL, race_worker, (void*)h_racy);
   pthread_join(t1, NULL);
   pthread_join(t2, NULL);
   printf("helgrind race: g=%d h=%d\n", g_racy, *h_racy);
   free((void*)h_racy);
   return 0;
}

/* ---- lockorder mode ---- */
static pthread_mutex_t lo_a = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t lo_b = PTHREAD_MUTEX_INITIALIZER;

static void* lo_t1(void* arg)
{
   (void)arg;
   pthread_mutex_lock(&lo_a);
   pthread_mutex_lock(&lo_b);
   pthread_mutex_unlock(&lo_b);
   pthread_mutex_unlock(&lo_a);
   return NULL;
}

static void* lo_t2(void* arg)
{
   (void)arg;
   pthread_mutex_lock(&lo_b);
   pthread_mutex_lock(&lo_a);
   pthread_mutex_unlock(&lo_a);
   pthread_mutex_unlock(&lo_b);
   return NULL;
}

static int run_lockorder(void)
{
   pthread_t t1, t2;
   pthread_create(&t1, NULL, lo_t1, NULL);
   pthread_join(t1, NULL);
   pthread_create(&t2, NULL, lo_t2, NULL);
   pthread_join(t2, NULL);
   printf("helgrind lockorder: done\n");
   return 0;
}

/* ---- holdexit mode ---- */
static pthread_mutex_t he_mtx = PTHREAD_MUTEX_INITIALIZER;

static void* he_worker(void* arg)
{
   (void)arg;
   pthread_mutex_lock(&he_mtx);
   /* intentionally exit without unlocking */
   return NULL;
}

static int run_holdexit(void)
{
   pthread_t th;
   pthread_create(&th, NULL, he_worker, NULL);
   pthread_join(th, NULL);
   printf("helgrind holdexit: done\n");
   return 0;
}

int main(int argc, char** argv)
{
   if (argc > 1 && strcmp(argv[1], "race") == 0)      return run_race();
   if (argc > 1 && strcmp(argv[1], "lockorder") == 0) return run_lockorder();
   if (argc > 1 && strcmp(argv[1], "holdexit") == 0)  return run_holdexit();
   return run_clean();
}
