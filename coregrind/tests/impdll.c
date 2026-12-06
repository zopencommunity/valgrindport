/* Driver for implicit DLL tests:
   - default: direct side-deck link (libimpdll1.x -> libimpdll2.x)
   - -DLAZY_MODE: RTLD_LAZY dlopen triggering runtime implicit load of libimpdll2.so
   - -DRELOAD_MODE: dlopen -> dlclose -> dlopen another DLL to verify live DLCB objnames */
#define _XOPEN_SOURCE 600
#include <stdio.h>
#include <string.h>
#if defined(LAZY_MODE) || defined(RELOAD_MODE)
#include <dlfcn.h>
#else
extern int dll1_work(int call_dll2, int do_overflow);
#endif

static void __attribute__((noinline)) scrub_stack(void)
{
   volatile char buf[4096];
   memset((void *)buf, 0, sizeof(buf));
}

int main(int argc, char **argv)
{
   int r = 0;
#if defined(RELOAD_MODE)
   void *h1, *h2;
   int (*f1)(int, int);
   int (*f2)(int);
   (void)argc; (void)argv;
   h1 = dlopen("libimpdll1.so", RTLD_LAZY);
   if (!h1) { fprintf(stderr, "dlopen1 failed: %s\n", dlerror()); return 1; }
   f1 = (int (*)(int, int))dlsym(h1, "dll1_work");
   if (!f1) { fprintf(stderr, "dlsym1 failed: %s\n", dlerror()); return 1; }
   r = f1(0, 0);
   dlclose(h1);
   h2 = dlopen("libimpdll2.so", RTLD_NOW);
   if (!h2) { fprintf(stderr, "dlopen2 failed: %s\n", dlerror()); return 1; }
   f2 = (int (*)(int))dlsym(h2, "dll2_work");
   if (!f2) { fprintf(stderr, "dlsym2 failed: %s\n", dlerror()); return 1; }
   r += f2(1);
#elif defined(LAZY_MODE)
   void *h = dlopen("libimpdll1.so", RTLD_LAZY);
   int (*fn)(int, int);
   if (!h) { fprintf(stderr, "dlopen failed: %s\n", dlerror()); return 1; }
   fn = (int (*)(int, int))dlsym(h, "dll1_work");
   if (!fn) { fprintf(stderr, "dlsym failed: %s\n", dlerror()); return 1; }
   r = fn(argc > 1, argc > 1);
#else
   (void)argc; (void)argv;
   r = dll1_work(1, 0);
#endif
   scrub_stack();
   printf("impdll: r=0x%x\n", r);
   return 0;
}
