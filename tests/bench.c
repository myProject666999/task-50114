#define _POSIX_C_SOURCE 199309L
/*
 * bench.c - throughput and per-feed latency measurements.
 *
 *  - builds a request whose embedded image is approximately target_mb;
 *  - feeds it in fixed 4 KiB chunks and times each gwj_feed call to derive
 *    p50/p99/p99.9 latency;
 *  - reports single-core throughput in MB/s of request body.
 */
#include "gwjson.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static long long bytes_out;
static int cb(int ev, int idx, const char *m, const unsigned char *d,
              size_t n, int inc, void *u)
{
    (void)ev; (void)idx; (void)m; (void)d; (void)inc; (void)u;
    bytes_out += (long long)n;
    return 0;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv)
{
    size_t target_mb = argc > 1 ? (size_t)strtoul(argv[1], NULL, 10) : 40;
    /* round raw size to a multiple of 3 so the base64 needs no padding */
    size_t raw_bytes = target_mb * 1024 * 1024;
    raw_bytes -= raw_bytes % 3;

    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t enc_len = raw_bytes / 3 * 4;
    size_t doc_cap = enc_len + 128;
    char *doc = malloc(doc_cap);
    if (!doc) return 2;
    size_t pre = (size_t)sprintf(doc, "{\"url\":\"data:image/png;base64,");
    unsigned state = 0x12345678u;
    for (size_t i = 0; i < enc_len; i++) {
        state ^= state << 13; state ^= state >> 17; state ^= state << 5;
        doc[pre + i] = alphabet[(state >> 11) & 63];
    }
    size_t total = pre + enc_len;
    doc[total++] = '"';
    doc[total++] = '}';

    gwj_config cfg;
    gwj_config_default(&cfg);
    cfg.image_cb = cb;

    /* fixed 4 KiB feeds as specified by the gateway SLA */
    size_t chunk = 4096;
    size_t nfeed = (total + chunk - 1) / chunk;

    /* Pass A: pure throughput, no per-call clock overhead. */
    double best_elapsed = 1e300;
    for (int pass = 0; pass < 5; pass++) {
        bytes_out = 0;
        struct gwj_parser *p = gwj_new(&cfg);
        double t0 = now_ns();
        size_t pos = 0;
        int done = 0;
        while (pos < total && !done) {
            size_t c = total - pos < chunk ? total - pos : chunk;
            gwj_status st = gwj_feed(p, (unsigned char *)doc + pos, c);
            if (st < 0) {
                const gwj_error *e = gwj_error_info(p);
                printf("parse error %d off=%zu %s\n", st, e->offset,
                       e->message);
                return 1;
            }
            if (st == GWJ_DONE) done = 1;
            pos += c;
        }
        gwj_status st = gwj_finish(p);
        double t1 = now_ns();
        if (st != 0) {
            const gwj_error *e = gwj_error_info(p);
            printf("finish error %d off=%zu %s\n", st, e->offset, e->message);
            return 1;
        }
        gwj_free(p);
        double el = (t1 - t0) / 1e9;
        if (el < best_elapsed) best_elapsed = el;
    }

    /* Pass B: per-feed latency on a representative window (clock overhead is
       present here but bounded; flush-driven tails are real). */
    long long decoded_bytes = bytes_out;   /* captured from the last Pass A */
    size_t wfeed = nfeed < 4096 ? nfeed : 4096;
    double *lat = malloc(sizeof(double) * wfeed);
    if (!lat) return 2;
    {
        struct gwj_parser *p = gwj_new(&cfg);
        size_t pos = 0, k = 0;
        int done = 0;
        while (pos < total && !done && k < wfeed) {
            size_t c = total - pos < chunk ? total - pos : chunk;
            double a = now_ns();
            gwj_status st = gwj_feed(p, (unsigned char *)doc + pos, c);
            double b = now_ns();
            if (st < 0) { printf("parse error in latency pass\n"); return 1; }
            if (st == GWJ_DONE) done = 1;
            lat[k++] = b - a;
            pos += c;
        }
        qsort(lat, k, sizeof(double), cmp_double);
        double mbps = (double)total / (1024.0 * 1024.0) / best_elapsed;
        printf("body=%zu MB (%.2f MiB), image bytes out=%lld\n",
               target_mb, (double)total / (1024.0 * 1024.0), decoded_bytes);
        printf("throughput=%.0f MB/s   (%.2f GiB/s)  [best of 5, 4KiB feeds]\n",
               mbps, mbps / 1024.0);
        printf("4KiB feed latency  p50=%.2fus p99=%.2fus p99.9=%.2fus max=%.2fus\n",
               lat[k / 2] / 1000.0,
               lat[(size_t)(k * 0.99)] / 1000.0,
               lat[(size_t)(k * 0.999)] / 1000.0,
               lat[k - 1] / 1000.0);
        printf("peak parser allocation not measured here (see stress)\n");
        gwj_free(p);
    }
    free(lat);
    free(doc);
    return 0;
}
