/* LD_PRELOAD shim: a slow, busy disk. Every fsync/fdatasync sleeps SLOWFSYNC_MS
 * (default 40) milliseconds, and the calls are counted (SLOWFSYNC_LOG=<file>
 * gets one "fsyncs=N pid=P" line when the process exits). Test support for
 * tests/store_contention.rs; never linked into the product. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static unsigned long calls;

static void nap(void) {
    const char *v = getenv("SLOWFSYNC_MS");
    long ms = v ? atol(v) : 40;
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    calls++;
    if (ms > 0) nanosleep(&ts, NULL);
}

int fsync(int fd) {
    static int (*real)(int);
    if (!real) real = dlsym(RTLD_NEXT, "fsync");
    nap();
    return real(fd);
}

int fdatasync(int fd) {
    static int (*real)(int);
    if (!real) real = dlsym(RTLD_NEXT, "fdatasync");
    nap();
    return real(fd);
}

__attribute__((destructor)) static void report(void) {
    const char *p = getenv("SLOWFSYNC_LOG");
    if (!p) return;
    FILE *f = fopen(p, "a");
    if (!f) return;
    fprintf(f, "fsyncs=%lu pid=%d\n", calls, (int)getpid());
    fclose(f);
}
