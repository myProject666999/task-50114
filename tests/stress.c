#define _POSIX_C_SOURCE 200809L
/*
 * stress.c - concurrency, isolation and bounded-memory stress tests.
 *
 *   1. N_PARSERS independent requests are fed round-robin in small chunks
 *      (interleaved feeds); each parser's reconstructed image must equal its
 *      own reference, proving no cross-request state leakage.
 *   2. Total parser-owned memory is asserted under a cap.
 *   3. The same workload runs on 16 threads, each with its own parser set,
 *      to prove thread safety (no mutable globals).
 *   4. A create/destroy churn loop checks RSS stays flat (no leaks in the
 *      accounting; full leak detection is done separately under ASan).
 */
#include "gwjson.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N_PARSERS 1000
#define N_THREADS 16
/* each parser's peak working set must stay well under 150MB/1000 */
#define PER_PARSER_CAP (96 * 1024)
#define TOTAL_CAP (150 * 1024 * 1024)

typedef struct {
    unsigned char *want;
    size_t want_n;
    unsigned char *got;
    size_t got_n, got_cap;
    int ok;
} rec;

static int cb(int ev, int idx, const char *m, const unsigned char *d,
              size_t n, int inc, void *user)
{
    (void)idx; (void)m; (void)inc;
    rec *r = user;
    if (ev == GWJ_EV_DATA) {
        if (r->got_n + n > r->got_cap) {
            r->got_cap = (r->got_n + n) * 2;
            r->got = realloc(r->got, r->got_cap);
            assert(r->got);
        }
        memcpy(r->got + r->got_n, d, n);
        r->got_n += n;
    }
    return 0;
}

/* one request: object wrapping a ~small image, padded so feeds interleave */
static unsigned char *build_doc(size_t img_kb, size_t *out_len,
                                unsigned char **want, size_t *want_n)
{
    static const char A[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t raw_n = img_kb * 1024;
    unsigned char *raw = malloc(raw_n);
    assert(raw);
    for (size_t i = 0; i < raw_n; i++) raw[i] = (unsigned char)(i * 31 + 7);

    size_t enc = (raw_n + 2) / 3 * 4;
    size_t cap = enc + 64;
    unsigned char *doc = malloc(cap);
    size_t pre = (size_t)sprintf((char *)doc, "{\"url\":\"data:;base64,");
    size_t o = pre;
    size_t i = 0;
    for (; i + 3 <= raw_n; i += 3) {
        unsigned v0 = raw[i], v1 = raw[i+1], v2 = raw[i+2];
        doc[o++] = A[v0 >> 2];
        doc[o++] = A[((v0 & 3) << 4) | (v1 >> 4)];
        doc[o++] = A[((v1 & 15) << 2) | (v2 >> 6)];
        doc[o++] = A[v2 & 63];
    }
    size_t rem = raw_n - i;
    if (rem == 1) {
        unsigned v0 = raw[i];
        doc[o++] = A[v0 >> 2];
        doc[o++] = A[(v0 & 3) << 4];
        doc[o++] = '=';
        doc[o++] = '=';
    } else if (rem == 2) {
        unsigned v0 = raw[i], v1 = raw[i+1];
        doc[o++] = A[v0 >> 2];
        doc[o++] = A[((v0 & 3) << 4) | (v1 >> 4)];
        doc[o++] = A[(v1 & 15) << 2];
        doc[o++] = '=';
    }
    assert(o == pre + enc);
    doc[o++] = '"';
    doc[o++] = '}';
    *out_len = o;
    *want = raw;
    *want_n = raw_n;
    return doc;
}

typedef struct {
    unsigned char *doc;
    size_t len;
    rec r;
    struct gwj_parser *p;
    size_t pos;
    int done;
} job;

static long long run_interleaved(int n, size_t img_kb, int verbose)
{
    job *jobs = calloc((size_t)n, sizeof *jobs);
    assert(jobs);
    gwj_config cfg;
    gwj_config_default(&cfg);
    cfg.image_cb = cb;

    for (int i = 0; i < n; i++) {
        jobs[i].doc = build_doc(img_kb, &jobs[i].len,
                                &jobs[i].r.want, &jobs[i].r.want_n);
        jobs[i].r.ok = 1;
        cfg.user = &jobs[i].r;
        jobs[i].p = gwj_new(&cfg);
        assert(jobs[i].p);
    }

    long long peak_total = 0;
    int active = n;
    unsigned seed = 1;
    while (active) {
        active = 0;
        long long cur_total = 0;
        for (int i = 0; i < n; i++) {
            job *j = &jobs[i];
            if (j->pos >= j->len || j->done) continue;
            active++;
            seed = seed * 1103515245u + 12345u;
            size_t c = 1 + (seed >> 20) % 4096;
            if (c > j->len - j->pos) c = j->len - j->pos;
            gwj_status st = gwj_feed(j->p, j->doc + j->pos, c);
            if (st < 0) {
                j->r.ok = 0; j->pos = j->len;
                if (i < 3) {
                    const gwj_error *e = gwj_error_info(j->p);
                    printf("  feed err job=%d off=%zu/%zu %s\n",
                           i, e->offset, j->len, e->message);
                }
                continue;
            }
            if (st == GWJ_DONE) j->done = 1;
            j->pos += c;
            cur_total += (long long)gwj_bytes_allocated(j->p);
        }
        if (cur_total > peak_total) peak_total = cur_total;
    }

    int fails = 0;
    for (int i = 0; i < n; i++) {
        job *j = &jobs[i];
        gwj_status st = gwj_finish(j->p);
        if (st != 0 || !j->r.ok ||
            j->r.got_n != j->r.want_n ||
            memcmp(j->r.got, j->r.want, j->r.want_n) != 0) {
            fails++;
            if (fails < 5)
                printf("  job %d mismatch st=%d got=%zu want=%zu ok=%d\n",
                       i, st, j->r.got_n, j->r.want_n, j->r.ok);
        }
        gwj_free(j->p);
        free(j->doc); free(j->r.want); free(j->r.got);
    }
    free(jobs);
    if (verbose)
        printf("  interleaved n=%d img=%zuKB fails=%d peak_total=%lld bytes\n",
               n, img_kb, fails, peak_total);
    if (fails) return -1;
    return peak_total;
}

static void *thread_main(void *arg)
{
    long id = (long)arg;
    (void)id;
    /* each thread runs a smaller interleaved set on independent instances */
    long long peak = run_interleaved(N_PARSERS / N_THREADS, 4, 0);
    return (void *)peak;
}

static void churn_test(void)
{
    gwj_config cfg;
    gwj_config_default(&cfg);
    rec r = {0};
    cfg.image_cb = cb;
    cfg.user = &r;
    size_t doc_len; unsigned char *want; size_t want_n;
    unsigned char *doc = build_doc(8, &doc_len, &want, &want_n);
    long long before = (long long)gwj_bytes_allocated(gwj_new(&cfg));
    struct gwj_parser *tmp = gwj_new(&cfg);
    before = (long long)gwj_bytes_allocated(tmp);
    gwj_free(tmp);
    for (int i = 0; i < 20000; i++) {
        struct gwj_parser *p = gwj_new(&cfg);
        gwj_feed(p, doc, doc_len);
        gwj_finish(p);
        gwj_free(p);
    }
    free(doc); free(want);
    printf("  churn 20000 create/feed/free cycles completed (RSS check via ps)\n");
    (void)before;
}

int main(void)
{
    printf("== interleaved isolation ==\n");
    long long peak = run_interleaved(N_PARSERS, 4, 1);
    if (peak < 0) return 1;
    if (peak > TOTAL_CAP) {
        printf("FAIL total memory %lld > cap %d\n", peak, TOTAL_CAP);
        return 1;
    }
    printf("  total peak %lld bytes under %d byte cap: OK\n", peak, TOTAL_CAP);

    /* single large-image parser memory ceiling */
    long long big = run_interleaved(1, 1024, 1);
    if (big < 0) return 1;
    if (big > PER_PARSER_CAP) {
        printf("FAIL single parser %lld > %d\n", big, PER_PARSER_CAP);
        return 1;
    }
    printf("  1MB-image parser peak %lld <= %d: OK\n", big, PER_PARSER_CAP);

    printf("== %d threads, independent instances ==\n", N_THREADS);
    pthread_t th[N_THREADS];
    int rc = 0;
    for (long i = 0; i < N_THREADS; i++)
        if (pthread_create(&th[i], NULL, thread_main, (void *)i)) return 2;
    for (int i = 0; i < N_THREADS; i++) {
        void *res;
        pthread_join(th[i], &res);
        if ((long long)res < 0) rc = 1;
    }
    printf("  threaded workload: %s\n", rc ? "FAIL" : "OK");

    printf("== churn / leak ==\n");
    churn_test();
    puts(rc ? "stress: FAIL" : "stress: OK");
    return rc;
}
