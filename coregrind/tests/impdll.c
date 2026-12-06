/* Driver for implicit DLL tests (direct side-deck link, or -DLAZY_MODE
   for RTLD_LAZY dlopen triggering runtime implicit load of libimpdll2.so). */
#define _XOPEN_SOURCE 600
#include <stdio.h>
#include <string.h>
#ifdef LAZY_MODE
#include <dlfcn.h>
#else
extern void *dll1_global_ptr;
extern int dll1_work(int call_dll2, int do_overflow);
#endif

static void __attribute__((noinline)) scrub_stack(void)
{
   volatile char buf[4096];
   memset((void *)buf, 0, sizeof(buf));
}

int main(int argc, char **argv)
{
   int r;
#ifdef LAZY_MODE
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
