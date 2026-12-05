/*
 * client.c - a whole program for zvex --dll: zvex_main(argc, argv) (z/OS does
 * not export a DLL's main), built as a DLL. Heap, stdio, a file, the environment, qsort
 * calling back into this code, and an exit status.
 */
#define _XOPEN_SOURCE 600
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int by_len(const void *a, const void *b) {
    return (int)strlen(*(char *const *)a) - (int)strlen(*(char *const *)b);
}

__attribute__((visibility("default"))) int zvex_main(int argc, char **argv) {
    printf("client: %d arguments:", argc - 1);
    for (int i = 1; i < argc; i++) printf(" %s", argv[i]);
    printf("\n");

    char **copy = malloc((size_t)argc * sizeof(char *));
    for (int i = 0; i < argc; i++) copy[i] = strdup(argv[i]);
    qsort(copy + 1, (size_t)(argc - 1), sizeof(char *), by_len);
    printf("client: shortest first:");
    for (int i = 1; i < argc; i++) printf(" %s", copy[i]);
    printf("\n");

    const char *path = "/tmp/zvex-client.txt";
    FILE *f = fopen(path, "w");
    if (!f) { perror("client: fopen"); return 1; }
    for (int i = 0; i < 100; i++) fprintf(f, "line %d\n", i);
    fclose(f);
    f = fopen(path, "r");
    char line[64];
    int n = 0, last = -1;
    while (fgets(line, sizeof(line), f)) { n++; sscanf(line, "line %d", &last); }
    fclose(f);
    remove(path);
    printf("client: wrote and read back %d lines (last %d)\n", n, last);

    const char *home = getenv("HOME");
    printf("client: HOME is %s\n", home ? home : "(unset)");
    for (int i = 0; i < argc; i++) free(copy[i]);
    free(copy);
    return 42;
}
