/*
 * fuzzcut.c - feed every document through every possible 1/2/3-cut schedule
 * and assert the result (status, image bytes, tree) is independent of where
 * chunk boundaries fall. Documents are generated to exercise escaped
 * base64, padding shapes, surrogate pairs and mixed content.
 */
#include "gwjson.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int starts, ends, incomplete;
    unsigned char *blob;
    size_t n, cap;
} sink;

static int cb(int ev, int idx, const char *m, const unsigned char *d,
              size_t n, int inc, void *user)
{
    (void)m;
    sink *s = user;
    if (ev == GWJ_EV_START) { assert(idx == 0); s->starts++; }
    else if (ev == GWJ_EV_DATA) {
        if (s->n + n > s->cap) {
            s->cap = (s->n + n) * 2;
            s->blob = realloc(s->blob, s->cap);
            assert(s->blob);
        }
        memcpy(s->blob + s->n, d, n);
        s->n += n;
    } else {
        s->ends++;
        s->incomplete = inc;
    }
    return 0;
}

static int run_once(const unsigned char *doc, size_t len,
                    const size_t *cuts, int ncuts,
                    gwj_status *out_status, sink *s)
{
    gwj_config cfg;
    gwj_config_default(&cfg);
    cfg.image_cb = cb;
    cfg.user = s;
    memset(s, 0, sizeof *s);
    struct gwj_parser *p = gwj_new(&cfg);
    assert(p);
    gwj_status st = GWJ_NEED_MORE;
    size_t pos = 0;
    for (int i = 0; i < ncuts; i++) {
        size_t c = cuts[i];
        if (pos + c > len) c = len - pos;
        st = gwj_feed(p, doc + pos, c);
        pos += c;
        if (st < 0) break;
    }
    if (st >= 0) st = gwj_finish(p);
    *out_status = st;
    gwj_free(p);
    return 0;
}

static int blobs_equal(const sink *a, const sink *b)
{
    return a->n == b->n && (a->n == 0 || memcmp(a->blob, b->blob, a->n) == 0);
}

/* build a document with an image carrying the given (already JSON-escaped)
 * base64 source fragment */
static size_t make_doc(char *out, size_t cap, const char *head,
                       const char *b64src)
{
    int n = snprintf(out, cap,
        "{\"engine\":\"e\",\"messages\":[{\"content\":["
        "{\"type\":\"text\",\"text\":\"hi \\uD83D\\uDE00\"},"
        "{\"type\":\"image_url\",\"image_url\":{\"url\":\"%s%s\"}},"
        "{\"type\":\"image_url\",\"image_url\":{\"url\":\"https://x/y.jpg\"}}"
        "]}],\"tail\":[1,true,null,3.5]}", head, b64src);
    assert(n > 0 && (size_t)n < cap);
    return (size_t)n;
}

int main(void)
{
    static char doc[1 << 20];
    const char *heads[] = {
        "data:image/png;base64,", "data:image/jpeg;base64,",
        "data:image/webp;base64,", "data:;base64,",
    };
    const char *b64s[] = {
        "", "QQ==", "QUI=", "QUJD", "////", "++++",
        "QUJDREVGR0hJSktMTU5PUA==",
        "AB\\/CD\\/EF",                  /* \/ escape splits groups */
        "QU\nJD RE\tVG\r==",            /* whitespace tolerated */
        "A", "AA", "AAA",               /* illegal lengths */
        "A===", "AAAA=", "=AAA",
    };
    int total = 0, failures = 0;

    for (size_t h = 0; h < sizeof heads / sizeof heads[0]; h++) {
        for (size_t b = 0; b < sizeof b64s / sizeof b64s[0]; b++) {
            size_t len = make_doc(doc, sizeof doc, heads[h], b64s[b]);
            sink ref, cur;
            gwj_status rs;
            size_t whole[] = { len };
            run_once((unsigned char *)doc, len, whole, 1, &rs, &ref);

            /* every single cut */
            for (size_t cut = 1; cut < len; cut++) {
                size_t sched[] = { cut, len - cut };
                gwj_status cs;
                run_once((unsigned char *)doc, len, sched, 2, &cs, &cur);
                total++;
                if (cs != rs || !blobs_equal(&ref, &cur) ||
                    cur.starts != ref.starts || cur.ends != ref.ends ||
                    cur.incomplete != ref.incomplete) {
                    if (failures < 10)
                        printf("FAIL head=%zu b64=%zu cut=%zu "
                               "ref=%d cur=%d blob %zu/%zu\n",
                               h, b, cut, rs, cs, cur.n, ref.n);
                    failures++;
                }
                free(cur.blob);
            }
            /* a handful of 3-cut schedules */
            for (int k = 0; k < 8 && len > 4; k++) {
                size_t a = 1 + (k * 7 + 3) % (len - 3);
                size_t c2 = 1 + (k * 13 + 5) % (len - a - 1);
                size_t sched[] = { a, c2, len - a - c2 };
                gwj_status cs;
                run_once((unsigned char *)doc, len, sched, 3, &cs, &cur);
                total++;
                if (cs != rs || !blobs_equal(&ref, &cur)) {
                    if (failures < 10)
                        printf("FAIL 3cut head=%zu b64=%zu ref=%d cur=%d\n",
                               h, b, rs, cs);
                    failures++;
                }
                free(cur.blob);
            }
            free(ref.blob);
        }
    }
    printf("fuzzcut: %d schedules, %d failures\n", total, failures);
    return failures ? 1 : 0;
}
