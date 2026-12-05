/*
 * sqltest.c - SQLite (zopen's libsqlite3.a) as a zvex client: an
 * in-memory database, a table filled through a prepared statement, and
 * queries with sorting and aggregates. Built with -Dmain=zvex_main.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

static int rows;

static int show(void *u, int n, char **v, char **c) {
    (void)u;
    for (int i = 0; i < n; i++) printf("%s%s=%s", i ? " " : "  ", c[i], v[i] ? v[i] : "NULL");
    printf("\n");
    rows++;
    return 0;
}

static int run(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, show, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "sqltest: %s: %s\n", sql, err);
        sqlite3_free(err);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    sqlite3 *db;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 2;
    if (run(db, "create table t(id integer primary key, name text, score real)")) return 3;
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "insert into t(name, score) values(?, ?)", -1, &st, NULL);
    run(db, "begin");
    for (int i = 0; i < 500; i++) {
        char name[32];
        snprintf(name, sizeof(name), "row-%03d", (i * 37) % 500);
        sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(st, 2, (double)((i * 7919) % 1000) / 10.0);
        if (sqlite3_step(st) != SQLITE_DONE) return 4;
        sqlite3_reset(st);
    }
    run(db, "commit");
    sqlite3_finalize(st);
    run(db, "create index ts on t(score)");
    run(db, "select name, score from t where id % 100 = 0 order by score desc");
    run(db, "select count(*) as n, printf('%.2f', avg(score)) as avg, max(name) as last from t");
    run(db, "select substr(name, 1, 4) as k, count(*) as n from t group by k");
    sqlite3_close(db);
    printf("sqltest: %s, %d rows\n", sqlite3_libversion(), rows);
    return rows == 7 ? 0 : 1;
}
