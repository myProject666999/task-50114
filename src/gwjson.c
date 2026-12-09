/*
 * gwjson.c - incremental streaming parser implementation.
 *
 * Three cooperating machines, all resumable across arbitrary byte cuts:
 *   1. JSON lexical/grammar state machine (values, containers, stack).
 *   2. String sub-machine: JSON unescape, then per-mode dispatch
 *      (text accumulation / "data:" URL probe / base64 streaming).
 *   3. Strict incremental base64 decoder with a fixed-size output buffer.
 *
 * All state lives in struct gwj_parser; there are no mutable globals.
 */
#include "gwjson.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ------------------------------------------------------------------ */
/* constants                                                           */
/* ------------------------------------------------------------------ */

#define GWJ_HARD_DEPTH 128
#define GWJ_DEFAULT_EMIT (32u * 1024u)
#define GWJ_DEFAULT_MAX_IMG 16
#define GWJ_DEFAULT_MAX_IMG_BYTES (64ull * 1024ull * 1024ull)
#define GWJ_DEFAULT_MAX_STR (64ull * 1024ull * 1024ull)
#define GWJ_DEFAULT_DEPTH 64
#define GWJ_NUM_CAP 64

enum {
    S_VALUE = 1,
    S_OBJ_OPEN,        /* after '{' : expect key or '}' */
    S_OBJ_COLON,       /* after key  : expect ':'       */
    S_OBJ_AFTER,       /* after member: ',' or '}'      */
    S_ARR_OPEN,        /* after '[' : value or ']'      */
    S_ARR_AFTER,       /* after elem: ',' or ']'        */
    S_DONE,
    S_SCAN_NUM,        /* gathering number characters   */
    S_SCAN_LIT         /* gathering true/false/null     */
};

enum { M_KEY = 1, M_TEXT, M_URL };

enum {
    U_PROBE = 1, /* matching "data:"              */
    U_MIME,      /* collecting media type          */
    U_PARAM,     /* collecting ;parameter          */
    U_B64,       /* streaming base64 payload       */
    U_PASS       /* ordinary string passthrough    */
};

#define PAD (-1)

/* ------------------------------------------------------------------ */
/* internal types                                                      */
/* ------------------------------------------------------------------ */

typedef struct { char *p; size_t n, cap; } gbuf;

struct gwj_value {
    gwj_type type;
    int id;
    gwj_value *parent, *next, *first, *last;
    int count;
    char *key; size_t klen;
    int boolean;
    char *str; size_t slen;          /* GWJ_STR / GWJ_NUM */
    int img_index;
    char *media;
    size_t img_nbytes;
    int img_incomplete;
};

typedef struct {
    gwj_value *container;
    int is_obj;
} gwj_frame;

struct gwj_parser {
    gwj_config cfg;
    gwj_error err;
    int failed;

    int state;
    gwj_frame frames[GWJ_HARD_DEPTH];
    int depth;

    gbuf sbuf;   /* current string / key / pass URL scratch */
    gbuf nbuf;   /* number token */
    gbuf mbuf;   /* media type */
    gbuf pbuf;   /* url parameter */
    gbuf keybuf; /* last object key */
    int have_key;

    unsigned char *ebuf;
    size_t ebuf_n;

    /* string sub-machine */
    int sm_active, sm_mode, sm_esc;
    int sm_u_n, sm_u_hex[4], sm_pending;
    int sm_utf_n; unsigned char sm_utf[4];
    int sm_url_phase, sm_probe_k;

    /* base64 machine */
    int b_gn, b_g[4], b_ever_pad;

    /* literal machine */
    int lit_index;
    char lit_word[8];
    int lit_len;

    /* tree */
    gwj_value *root;
    int next_id;
    int n_images;
    gwj_value *cur_image;

    size_t alloc_bytes;
    size_t offset;
};

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static void seterr(struct gwj_parser *p, int code, size_t off, int img,
                   const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));

static void *m_alloc(struct gwj_parser *p, size_t n)
{
    void *q = malloc(n);
    if (q) p->alloc_bytes += n;
    return q;
}

static void *m_realloc(struct gwj_parser *p, void *old, size_t oldn, size_t n)
{
    void *q = realloc(old, n);
    if (!q) return NULL;
    p->alloc_bytes += n - oldn;
    return q;
}

static void m_free(struct gwj_parser *p, void *q, size_t n)
{
    if (!q) return;
    free(q);
    p->alloc_bytes -= n;
}

static int gbuf_reserve(struct gwj_parser *p, gbuf *b, size_t extra,
                        size_t hard_cap)
{
    if (b->n + extra > hard_cap) return -1;
    size_t need = b->n + extra + 1;
    if (need <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 32;
    while (cap < need) {
        if (cap > (size_t)1 << 30) { cap = need; break; }
        cap <<= 1;
    }
    if (cap > hard_cap + 1) cap = hard_cap + 1;
    char *q = m_realloc(p, b->p, b->cap, cap);
    if (!q) return -1;
    b->p = q; b->cap = cap;
    return 0;
}

static int gbuf_put(struct gwj_parser *p, gbuf *b, char c, size_t hard)
{
    if (gbuf_reserve(p, b, 1, hard)) return -1;
    b->p[b->n++] = c;
    return 0;
}

static void gbuf_reset(gbuf *b) { b->n = 0; }

/* detach buffer contents as a NUL-terminated allocation */
static char *gbuf_take(struct gwj_parser *p, gbuf *b, size_t *len)
{
    char *q;
    if (gbuf_reserve(p, b, 0, b->cap ? b->cap - 1 : 31) && b->n == b->cap) {
        if (gbuf_reserve(p, b, 1, b->cap + 1) < 0) return NULL;
    }
    b->p[b->n] = 0;
    q = b->p;
    if (len) *len = b->n;
    b->p = NULL; b->n = b->cap = 0;
    return q;
}

static int is_ws(unsigned c) { return c==' '||c=='\t'||c=='\n'||c=='\r'; }

static int is_hex(unsigned c)
{
    return (c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F');
}
static int hex_val(unsigned c)
{
    if (c>='0'&&c<='9') return c-'0';
    if (c>='a'&&c<='f') return c-'a'+10;
    return c-'A'+10;
}
/* 256-entry base64 alphabet table: -1 illegal, 0..63 the sextet value.
   Built once; gives branch-free O(1) decode on the hot path. */
static signed char b64_table[256];
static unsigned char b64_skip[256];
static unsigned char b64_class[256];
enum { BC_OTHER = 0, BC_SEXTET = 1, BC_SKIP = 2 };
static int b64_table_ready;

static void b64_table_init(void)
{
    if (b64_table_ready) return;
    memset(b64_table, -1, sizeof b64_table);
    for (int c = 'A'; c <= 'Z'; c++) b64_table[c] = (signed char)(c - 'A');
    for (int c = 'a'; c <= 'z'; c++) b64_table[c] = (signed char)(c - 'a' + 26);
    for (int c = '0'; c <= '9'; c++) b64_table[c] = (signed char)(c - '0' + 52);
    b64_table['+'] = 62;
    b64_table['/'] = 63;
    /* Bytes tolerated inside a base64 payload. The slow path (b64_byte) only
       sees bytes that already passed the JSON string machine, so a raw
       control byte has been rejected there and these values arrive via JSON
       escapes (\t \n \r \b \f) — or, for space, an escaped form. The fast
       path below is stricter: it skips only 0x08/0x0C and hands every other
       non-sextet (including any raw control byte) back to the string machine
       so the JSON-level error is raised identically for all chunkings. */
    b64_skip[' '] = b64_skip['\t'] = b64_skip['\n'] =
    b64_skip['\r'] = b64_skip[0x08] = b64_skip[0x0C] = 1;
    for (int c = 0; c < 256; c++) {
        if (b64_table[c] >= 0) b64_class[c] = BC_SEXTET;
        else if (b64_skip[c]) b64_class[c] = BC_SKIP;
    }
    b64_table_ready = 1;
}

static inline int b64_val(unsigned c)
{
    return c < 256 ? b64_table[c] : -1;
}

static void seterr(struct gwj_parser *p, int code, size_t off, int img,
                   const char *fmt, ...)
{
    if (p->failed) return;
    p->failed = 1;
    p->err.code = code;
    p->err.offset = off;
    p->err.image_index = img;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p->err.message, sizeof p->err.message, fmt, ap);
    va_end(ap);
}

/* ------------------------------------------------------------------ */
/* value tree                                                          */
/* ------------------------------------------------------------------ */

static gwj_value *val_new(struct gwj_parser *p, gwj_type t)
{
    gwj_value *v = m_alloc(p, sizeof *v);
    if (!v) { seterr(p, GWJ_ERR_MEM, p->offset, -1, "out of memory"); return NULL; }
    memset(v, 0, sizeof *v);
    v->type = t;
    v->id = p->next_id++;
    v->img_index = -1;
    return v;
}

static void val_attach(struct gwj_parser *p, gwj_value *v)
{
    if (p->depth == 0) { p->root = v; return; }
    gwj_frame *f = &p->frames[p->depth - 1];
    gwj_value *par = f->container;
    v->parent = par;
    if (par->last) par->last->next = v; else par->first = v;
    par->last = v;
    par->count++;
    if (f->is_obj && p->have_key) {
        v->key = p->keybuf.p; v->klen = p->keybuf.n;
        p->keybuf.p = NULL; p->keybuf.n = p->keybuf.cap = 0;
        p->have_key = 0;
    }
}

static void post_value(struct gwj_parser *p)
{
    if (p->depth == 0) { p->state = S_DONE; return; }
    gwj_frame *f = &p->frames[p->depth - 1];
    p->state = f->is_obj ? S_OBJ_AFTER : S_ARR_AFTER;
}

static void free_value(struct gwj_parser *p, gwj_value *v)
{
    gwj_value *c = v->first;
    while (c) { gwj_value *nx = c->next; free_value(p, c); c = nx; }
    m_free(p, v->key, v->klen + 1);
    m_free(p, v->str, v->slen + 1);
    m_free(p, v->media, v->media ? strlen(v->media) + 1 : 0);
    m_free(p, v, sizeof *v);
}

/* ------------------------------------------------------------------ */
/* image callback / base64                                             */
/* ------------------------------------------------------------------ */

static int emit_cb(struct gwj_parser *p, int ev, const unsigned char *d,
                   size_t n, int incomplete)
{
    if (!p->cfg.image_cb) return 0;
    int rc = p->cfg.image_cb(ev, p->cur_image->img_index,
                             p->cur_image->media ? p->cur_image->media : "",
                             d, n, incomplete, p->cfg.user);
    if (rc) {
        seterr(p, GWJ_ERR_CALLBACK, p->offset, p->cur_image->img_index,
               "image callback aborted request");
        return -1;
    }
    return 0;
}

static int emit_flush(struct gwj_parser *p)
{
    if (p->ebuf_n == 0) return 0;
    if (emit_cb(p, GWJ_EV_DATA, p->ebuf, p->ebuf_n, 0)) return -1;
    p->cur_image->img_nbytes += p->ebuf_n;
    p->ebuf_n = 0;
    return 0;
}

static int emit_bytes(struct gwj_parser *p, const unsigned char *d, size_t n)
{
    size_t max = p->cfg.max_image_bytes;
    if (p->cur_image->img_nbytes + p->ebuf_n + n > max) {
        seterr(p, GWJ_ERR_LIMIT, p->offset, p->cur_image->img_index,
               "image %d exceeds %zu byte limit",
               p->cur_image->img_index, max);
        return -1;
    }
    while (n) {
        size_t room = p->cfg.emit_buffer - p->ebuf_n;
        size_t k = n < room ? n : room;
        memcpy(p->ebuf + p->ebuf_n, d, k);
        p->ebuf_n += k; d += k; n -= k;
        if (p->ebuf_n == p->cfg.emit_buffer)
            if (emit_flush(p)) return -1;
    }
    return 0;
}

static inline int b64_close_group(struct gwj_parser *p)
{
    /* Slot conventions on entry (full 4-slot group, PAD == -1):
       no pad : [d0 d1 d2 d3]                  -> 3 bytes
       1 pad  : [d0 d1 d2 PAD]                 -> 2 bytes
       2 pads : [d0 d1 PAD PAD]                -> 1 byte
       Any other PAD placement is rejected. */
    int g2pad = (p->b_g[2] == PAD);
    int g3pad = (p->b_g[3] == PAD);
    unsigned char out[3];
    int n;
    if (!g3pad) {
        if (g2pad) goto bad;            /* PAD in slot 2 but real slot 3 */
        out[0] = (unsigned char)((p->b_g[0] << 2) | (p->b_g[1] >> 4));
        out[1] = (unsigned char)(((p->b_g[1] & 15) << 4) | (p->b_g[2] >> 2));
        out[2] = (unsigned char)(((p->b_g[2] & 3) << 6) | p->b_g[3]);
        n = 3;
    } else if (!g2pad) {
        out[0] = (unsigned char)((p->b_g[0] << 2) | (p->b_g[1] >> 4));
        out[1] = (unsigned char)(((p->b_g[1] & 15) << 4) | (p->b_g[2] >> 2));
        n = 2;
    } else {
        out[0] = (unsigned char)((p->b_g[0] << 2) | (p->b_g[1] >> 4));
        n = 1;
    }
    p->b_gn = 0;
    if (g2pad || g3pad) p->b_ever_pad = 1;
    int rc = emit_bytes(p, out, (size_t)n);
    return rc;
bad:
    seterr(p, GWJ_ERR_BASE64, p->offset - 1, p->cur_image->img_index,
           "illegal base64 padding in image %d", p->cur_image->img_index);
    return -1;
}

/* feed one already-JSON-unescaped byte to the base64 machine.
   Hot path (ordinary data sextet) is first and branch-light. */
static inline int b64_byte(struct gwj_parser *p, unsigned c)
{
    if (c < 256 && b64_skip[c]) return 0;
    int v = c < 256 ? b64_table[c] : -1;

    if (v >= 0) {
        if (p->b_ever_pad ||
            (p->b_gn == 3 && p->b_g[2] == PAD)) {
            seterr(p, GWJ_ERR_BASE64, p->offset - 1,
                   p->cur_image->img_index,
                   "data after padding in image %d",
                   p->cur_image->img_index);
            return -1;
        }
        if (p->b_gn == 3) {
            p->b_g[3] = v;
            return b64_close_group(p);
        }
        p->b_g[p->b_gn++] = v;
        return 0;
    }

    if (c == '=') {
        if (p->b_ever_pad) {
            seterr(p, GWJ_ERR_BASE64, p->offset - 1,
                   p->cur_image->img_index,
                   "data after padding in image %d",
                   p->cur_image->img_index);
            return -1;
        }
        if (p->b_gn < 2) {
            seterr(p, GWJ_ERR_BASE64, p->offset - 1,
                   p->cur_image->img_index,
                   "padding at invalid position in image %d",
                   p->cur_image->img_index);
            return -1;
        }
        if (p->b_gn == 2) {
            /* first '=' at slot 2; expect one more '=' at slot 3 */
            p->b_g[2] = PAD; p->b_gn = 3; return 0;
        }
        /* b_gn == 3: either second '=' of xx== or single '=' of xxx= */
        p->b_g[3] = PAD;
        return b64_close_group(p);
    }

    seterr(p, GWJ_ERR_BASE64, p->offset - 1, p->cur_image->img_index,
           "illegal base64 character 0x%02x in image %d", c,
           p->cur_image->img_index);
    return -1;
}

/* ------------------------------------------------------------------ */
/* URL probe / image start                                             */
/* ------------------------------------------------------------------ */

static int url_start_image(struct gwj_parser *p)
{
    if (p->n_images >= p->cfg.max_images) {
        seterr(p, GWJ_ERR_LIMIT, p->offset, p->n_images,
               "image count exceeds limit of %d", p->cfg.max_images);
        return -1;
    }
    gwj_value *v = val_new(p, GWJ_IMAGE);
    if (!v) return -1;
    v->img_index = p->n_images++;
    v->media = m_alloc(p, p->mbuf.n + 1);
    if (!v->media) { seterr(p, GWJ_ERR_MEM, p->offset, -1, "oom"); return -1; }
    if (p->mbuf.n) memcpy(v->media, p->mbuf.p, p->mbuf.n);
    v->media[p->mbuf.n] = 0;
    val_attach(p, v);
    p->cur_image = v;
    p->b_gn = 0; p->b_ever_pad = 0;
    p->ebuf_n = 0;
    return emit_cb(p, GWJ_EV_START, NULL, 0, 0);
}

static int url_deliver(struct gwj_parser *p, unsigned c)
{
    size_t hard = p->cfg.max_string_bytes;
    switch (p->sm_url_phase) {
    case U_PROBE: {
        static const char scheme[] = "data:";
        if (gbuf_put(p, &p->sbuf, (char)c, hard)) goto cap;
        if ((unsigned char)scheme[p->sm_probe_k] != c) {
            p->sm_url_phase = U_PASS;
            return 0;
        }
        p->sm_probe_k++;
        if (p->sm_probe_k == (int)sizeof scheme - 1) {
            p->sm_url_phase = U_MIME;
            gbuf_reset(&p->mbuf);
        }
        return 0;
    }
    case U_MIME:
        if (gbuf_put(p, &p->sbuf, (char)c, hard)) goto cap;
        if (c == ';') {
            p->sm_url_phase = U_PARAM;
            gbuf_reset(&p->pbuf);
        } else if (c == ',') {
            p->sm_url_phase = U_PASS; /* data URL without ;base64 */
        } else {
            if (gbuf_put(p, &p->mbuf, (char)c, hard)) goto cap;
        }
        return 0;
    case U_PARAM:
        if (gbuf_put(p, &p->sbuf, (char)c, hard)) goto cap;
        if (c == ';') {
            gbuf_reset(&p->pbuf);
        } else if (c == ',') {
            if (p->pbuf.n == 6 && memcmp(p->pbuf.p, "base64", 6) == 0) {
                p->sm_url_phase = U_B64;
                return url_start_image(p);
            }
            gbuf_reset(&p->pbuf);
            p->sm_url_phase = U_MIME; /* further ;params possible */
            gbuf_reset(&p->mbuf);
        } else {
            if (gbuf_put(p, &p->pbuf, (char)c, 256)) goto cap;
        }
        return 0;
    case U_B64:
        return b64_byte(p, c);
    default: /* U_PASS */
        if (gbuf_put(p, &p->sbuf, (char)c, hard)) goto cap;
        return 0;
    }
cap:
    seterr(p, GWJ_ERR_LIMIT, p->offset,
           p->cur_image ? p->cur_image->img_index : -1,
           "string exceeds %zu byte limit", hard);
    return -1;
}

/* ------------------------------------------------------------------ */
/* string sub-machine                                                  */
/* ------------------------------------------------------------------ */

static inline int str_deliver_byte(struct gwj_parser *p, unsigned c)
{
    /* Fast path: once a data URL has reached its base64 payload, the per-byte
       work is just alphabet decode + group assembly — skip the URL probe
       switch and any buffer bookkeeping. This is the hottest loop in the
       parser (one call per payload byte), so keep it branch-light. */
    if (p->sm_mode == M_URL) {
        if (p->sm_url_phase == U_B64) return b64_byte(p, c);
        return url_deliver(p, c);
    }
    if (gbuf_put(p, &p->sbuf, (char)c, p->cfg.max_string_bytes)) {
        seterr(p, GWJ_ERR_LIMIT, p->offset, -1,
               "string exceeds %zu byte limit", p->cfg.max_string_bytes);
        return -1;
    }
    return 0;
}

static int emit_codepoint(struct gwj_parser *p, unsigned cp)
{
    unsigned char u[4]; int n;
    if (cp < 0x80) { u[0] = cp; n = 1; }
    else if (cp < 0x800) {
        u[0] = 0xC0 | (cp >> 6); u[1] = 0x80 | (cp & 63); n = 2;
    } else if (cp < 0x10000) {
        u[0] = 0xE0 | (cp >> 12);
        u[1] = 0x80 | ((cp >> 6) & 63);
        u[2] = 0x80 | (cp & 63); n = 3;
    } else {
        u[0] = 0xF0 | (cp >> 18);
        u[1] = 0x80 | ((cp >> 12) & 63);
        u[2] = 0x80 | ((cp >> 6) & 63);
        u[3] = 0x80 | (cp & 63); n = 4;
    }
    for (int i = 0; i < n; i++)
        if (str_deliver_byte(p, u[i])) return -1;
    return 0;
}

/* Emit a lone high surrogate that will not be followed by its low half,
   preserving the character order produced by a standard JSON decoder. */
static int flush_pending_high(struct gwj_parser *p)
{
    if (p->sm_pending < 0) return 0;
    int hi = p->sm_pending;
    p->sm_pending = -1;
    return emit_codepoint(p, (unsigned)hi);
}

/* validate/consume an incremental raw UTF-8 sequence inside a string */
static int str_utf8(struct gwj_parser *p, unsigned c)
{
    unsigned char *u = p->sm_utf;
    int n = p->sm_utf_n;
    if (n == 0) {
        if (c < 0x80) return str_deliver_byte(p, c);
        if (c >= 0xC2 && c <= 0xF4) { u[0] = c; p->sm_utf_n = 1; return 0; }
        goto bad;
    }
    if (c < 0x80 || c > 0xBF) goto bad;
    u[n++] = (unsigned char)c; p->sm_utf_n = n;
    int need;
    unsigned first = u[0];
    if (first < 0xE0) need = 2;
    else if (first < 0xF0) need = 3;
    else need = 4;
    if (n < need) return 0;
    /* reject overlong / out-of-range; WTF-8 surrogate bytes
       (ED A0..BF ..) are accepted to match Python surrogatepass */
    if (need == 3) {
        if (first == 0xE0 && u[1] < 0xA0) goto bad;
        if (first == 0xED && u[1] < 0xA0) goto bad;
    } else if (need == 4) {
        if (first == 0xF0 && u[1] < 0x90) goto bad;
        if (first == 0xF4 && u[1] > 0x8F) goto bad;
    }
    p->sm_utf_n = 0;
    for (int i = 0; i < need; i++)
        if (str_deliver_byte(p, u[i])) return -1;
    return 0;
bad:
    seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
           "invalid UTF-8 byte 0x%02x in string", c);
    return -1;
}

static int str_escape_done(struct gwj_parser *p, unsigned cp)
{
    if (cp >= 0xD800 && cp <= 0xDBFF) {
        /* A high surrogate only pairs with an immediately following low
           surrogate \u escape. Any previously pending high was lone and is
           emitted first. The new high stays pending and is flushed by either
           the next \u escape or the next ordinary byte (see str_byte). */
        if (p->sm_pending >= 0) {
            if (emit_codepoint(p, (unsigned)p->sm_pending)) return -1;
        }
        p->sm_pending = (int)cp;
        return 0;
    }
    if (cp >= 0xDC00 && cp <= 0xDFFF) {
        if (p->sm_pending >= 0) {
            unsigned hi = (unsigned)p->sm_pending;
            cp = 0x10000 + ((hi - 0xD800) << 10) + (cp - 0xDC00);
            p->sm_pending = -1;
            return emit_codepoint(p, cp);
        }
        /* lone low surrogate: emit as its own WTF-8 codepoint */
        return emit_codepoint(p, cp);
    }
    /* any other \u codepoint ends a pending lone high */
    if (p->sm_pending >= 0) {
        if (emit_codepoint(p, (unsigned)p->sm_pending)) return -1;
        p->sm_pending = -1;
    }
    return emit_codepoint(p, cp);
}

/* returns 0 continue, 1 string closed, -1 error */
static int str_byte(struct gwj_parser *p, unsigned c)
{
    if (p->sm_u_n > 0) {
        if (!is_hex(c)) {
            seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
                   "bad hex digit in \\u escape");
            return -1;
        }
        p->sm_u_hex[p->sm_u_n - 1] = hex_val(c);
        p->sm_u_n++;
        if (p->sm_u_n <= 4) return 0;
        p->sm_u_n = 0;
        unsigned cp = 0;
        for (int i = 0; i < 4; i++) cp = (cp << 4) | (unsigned)p->sm_u_hex[i];
        return str_escape_done(p, cp) ? -1 : 0;
    }
    if (p->sm_esc) {
        p->sm_esc = 0;
        if (c != 'u' && flush_pending_high(p)) return -1;
        switch (c) {
        case '"': case '\\': case '/':
            return str_deliver_byte(p, c);
        case 'b': return str_deliver_byte(p, 0x08);
        case 'f': return str_deliver_byte(p, 0x0C);
        case 'n': return str_deliver_byte(p, 0x0A);
        case 'r': return str_deliver_byte(p, 0x0D);
        case 't': return str_deliver_byte(p, 0x09);
        case 'u': p->sm_u_n = 1; return 0;
        default:
            seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
                   "invalid escape \\%c", c);
            return -1;
        }
    }
    if (c == '"') return 1;
    if (c == '\\') { p->sm_esc = 1; return 0; }
    if (c < 0x20) {
        seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
               "unescaped control character 0x%02x in string", c);
        return -1;
    }
    if (flush_pending_high(p)) return -1;
    return str_utf8(p, c);
}

/* ------------------------------------------------------------------ */
/* number validation                                                   */
/* ------------------------------------------------------------------ */

static int valid_number(const char *s, size_t n)
{
    size_t i = 0;
    if (i < n && s[i] == '-') i++;
    if (i >= n) return 0;
    if (s[i] == '0') i++;
    else {
        if (s[i] < '1' || s[i] > '9') return 0;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
    }
    if (i < n && s[i] == '.') {
        i++;
        if (i >= n || s[i] < '0' || s[i] > '9') return 0;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
    }
    if (i < n && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < n && (s[i] == '+' || s[i] == '-')) i++;
        if (i >= n || s[i] < '0' || s[i] > '9') return 0;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
    }
    return i == n;
}

/* ------------------------------------------------------------------ */
/* public: create / free / config                                      */
/* ------------------------------------------------------------------ */

void gwj_config_default(gwj_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->max_images = GWJ_DEFAULT_MAX_IMG;
    cfg->max_image_bytes = GWJ_DEFAULT_MAX_IMG_BYTES;
    cfg->emit_buffer = GWJ_DEFAULT_EMIT;
    cfg->max_string_bytes = GWJ_DEFAULT_MAX_STR;
    cfg->max_depth = GWJ_DEFAULT_DEPTH;
}

struct gwj_parser *gwj_new(const gwj_config *cfg_in)
{
    b64_table_init();
    gwj_config cfg;
    if (cfg_in) cfg = *cfg_in; else gwj_config_default(&cfg);
    if (cfg.max_images < 1) cfg.max_images = 1;
    if (cfg.max_image_bytes == 0) cfg.max_image_bytes = GWJ_DEFAULT_MAX_IMG_BYTES;
    if (cfg.emit_buffer == 0) cfg.emit_buffer = GWJ_DEFAULT_EMIT;
    if (cfg.max_string_bytes == 0) cfg.max_string_bytes = GWJ_DEFAULT_MAX_STR;
    if (cfg.max_depth < 1 || cfg.max_depth > GWJ_HARD_DEPTH)
        cfg.max_depth = GWJ_DEFAULT_DEPTH;

    struct gwj_parser *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    p->alloc_bytes = sizeof *p;
    p->cfg = cfg;
    p->state = S_VALUE;
    p->sm_pending = -1;
    p->ebuf = m_alloc(p, cfg.emit_buffer);
    if (!p->ebuf) { free(p); return NULL; }
    return p;
}

void gwj_free(struct gwj_parser *p)
{
    if (!p) return;
    if (p->root) free_value(p, p->root);
    m_free(p, p->sbuf.p, p->sbuf.cap);
    m_free(p, p->nbuf.p, p->nbuf.cap);
    m_free(p, p->mbuf.p, p->mbuf.cap);
    m_free(p, p->pbuf.p, p->pbuf.cap);
    m_free(p, p->keybuf.p, p->keybuf.cap);
    m_free(p, p->ebuf, p->cfg.emit_buffer);
    free(p);
}

const gwj_error *gwj_error_info(const struct gwj_parser *p) { return &p->err; }
const gwj_value *gwj_root(const struct gwj_parser *p) { return p->root; }
size_t gwj_bytes_allocated(const struct gwj_parser *p) { return p->alloc_bytes; }
int gwj_image_count(const struct gwj_parser *p) { return p->n_images; }

/* ------------------------------------------------------------------ */
/* string lifecycle                                                    */
/* ------------------------------------------------------------------ */

static int begin_string(struct gwj_parser *p)
{
    p->sm_active = 1;
    p->sm_esc = 0; p->sm_u_n = 0; p->sm_pending = -1; p->sm_utf_n = 0;
    gbuf_reset(&p->sbuf);
    int is_url = 0;
    if (p->depth > 0 && p->frames[p->depth - 1].is_obj && p->have_key &&
        p->keybuf.n == 3 && memcmp(p->keybuf.p, "url", 3) == 0)
        is_url = 1;
    if (is_url) {
        p->sm_mode = M_URL;
        p->sm_url_phase = U_PROBE;
        p->sm_probe_k = 0;
        gbuf_reset(&p->mbuf);
        gbuf_reset(&p->pbuf);
    } else {
        p->sm_mode = (p->depth > 0 && p->frames[p->depth - 1].is_obj &&
                      p->state == S_OBJ_OPEN) ? M_KEY : M_TEXT;
    }
    return 0;
}

static int end_image_string(struct gwj_parser *p, int incomplete)
{
    if (!incomplete && p->b_gn != 0) {
        /* Strict RFC 4648: the only legal stream ending is a closed group.
           A trailing partial group of 2 or 3 data chars must have carried
           '=' padding, and a lone data char (length 1 mod 4) is never
           valid. Whitespace is not part of the base64 alphabet. */
        seterr(p, GWJ_ERR_BASE64, p->offset, p->cur_image->img_index,
               p->b_gn == 1
               ? "base64 length 1 mod 4 is illegal in image %d"
               : "missing base64 padding at end of image %d",
               p->cur_image->img_index);
        return -1;
    }
    if (p->sm_pending >= 0) {
        if (emit_codepoint(p, (unsigned)p->sm_pending)) return -1;
        p->sm_pending = -1;
    }
    if (emit_flush(p)) return -1;
    p->cur_image->img_incomplete = incomplete;
    if (emit_cb(p, GWJ_EV_END, NULL, 0, incomplete)) return -1;
    p->cur_image = NULL;
    post_value(p);
    return 0;
}

static int close_string(struct gwj_parser *p)
{
    if (p->sm_utf_n != 0) {
        seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
               "truncated UTF-8 sequence at end of string");
        return -1;
    }
    if (p->sm_pending >= 0) {
        if (emit_codepoint(p, (unsigned)p->sm_pending)) return -1;
        p->sm_pending = -1;
    }
    p->sm_active = 0;

    if (p->sm_mode == M_KEY) {
        gbuf tmp = p->keybuf;
        p->keybuf = p->sbuf; p->sbuf = tmp;
        p->have_key = 1;
        p->state = S_OBJ_COLON;
        return 0;
    }

    if (p->sm_mode == M_URL && p->sm_url_phase == U_B64)
        return end_image_string(p, 0);

    gwj_value *v = val_new(p, GWJ_STR);
    if (!v) return -1;
    v->str = gbuf_take(p, &p->sbuf, &v->slen);
    if (!v->str) { seterr(p, GWJ_ERR_MEM, p->offset, -1, "oom"); return -1; }
    val_attach(p, v);
    post_value(p);
    return 0;
}

/* ------------------------------------------------------------------ */
/* containers / tokens                                                 */
/* ------------------------------------------------------------------ */

static int open_container(struct gwj_parser *p, gwj_type t, int is_obj)
{
    if (p->depth >= p->cfg.max_depth) {
        seterr(p, GWJ_ERR_LIMIT, p->offset - 1, -1,
               "nesting exceeds depth limit %d", p->cfg.max_depth);
        return -1;
    }
    gwj_value *v = val_new(p, t);
    if (!v) return -1;
    val_attach(p, v);
    p->frames[p->depth].container = v;
    p->frames[p->depth].is_obj = is_obj;
    p->depth++;
    p->state = is_obj ? S_OBJ_OPEN : S_ARR_OPEN;
    return 0;
}

static int close_container(struct gwj_parser *p)
{
    p->depth--;
    post_value(p);
    return 0;
}

static int commit_scan_token(struct gwj_parser *p)
{
    if (p->state == S_SCAN_NUM) {
        if (!valid_number(p->nbuf.p, p->nbuf.n)) {
            seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
                   "invalid number %.32s", p->nbuf.p);
            return -1;
        }
        gwj_value *v = val_new(p, GWJ_NUM);
        if (!v) return -1;
        v->str = gbuf_take(p, &p->nbuf, &v->slen);
        if (!v->str) { seterr(p, GWJ_ERR_MEM, p->offset, -1, "oom"); return -1; }
        val_attach(p, v);
        post_value(p);
        return 0;
    }
    if (p->lit_index != p->lit_len) {
        seterr(p, GWJ_ERR_JSON, p->offset - 1, -1, "malformed literal");
        return -1;
    }
    int isnull = p->lit_word[0] == 'n';
    gwj_value *v = val_new(p, isnull ? GWJ_NULL : GWJ_BOOL);
    if (!v) return -1;
    v->boolean = p->lit_word[0] == 't';
    val_attach(p, v);
    post_value(p);
    return 0;
}

/* ------------------------------------------------------------------ */
/* main per-byte machine                                               */
/* ------------------------------------------------------------------ */

static int start_value(struct gwj_parser *p, unsigned c)
{
    switch (c) {
    case '{': return open_container(p, GWJ_OBJ, 1);
    case '[': return open_container(p, GWJ_ARR, 0);
    case '"': return begin_string(p);
    case 't': case 'f': case 'n': {
        const char *w = c == 't' ? "true" : c == 'f' ? "false" : "null";
        p->lit_len = (int)strlen(w);
        memcpy(p->lit_word, w, (size_t)p->lit_len + 1);
        p->lit_index = 1;
        p->state = S_SCAN_LIT;
        return 0;
    }
    default:
        if (c == '-' || (c >= '0' && c <= '9')) {
            gbuf_reset(&p->nbuf);
            if (gbuf_put(p, &p->nbuf, (char)c, GWJ_NUM_CAP)) {
                seterr(p, GWJ_ERR_LIMIT, p->offset - 1, -1,
                       "number token too long");
                return -1;
            }
            p->state = S_SCAN_NUM;
            return 0;
        }
        seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
               "unexpected character 0x%02x", c);
        return -1;
    }
}

/* process one byte in a structural (non-scan, non-string) state */
static int feed_struct_byte(struct gwj_parser *p, unsigned c)
{
    if (is_ws(c)) return 0;
    switch (p->state) {
    case S_OBJ_OPEN:
        /* '}' closes only a genuinely empty object; after a dangling ','
           the state is also OBJ_OPEN but the container already has members,
           so a trailing comma must be rejected (standard JSON). */
        if (c == '}') {
            gwj_value *cont = p->frames[p->depth - 1].container;
            if (cont->count != 0) break;
            return close_container(p);
        }
        if (c == '"') return begin_string(p);
        break;
    case S_OBJ_COLON:
        if (c == ':') { p->state = S_VALUE; return 0; }
        break;
    case S_OBJ_AFTER:
        if (c == ',') { p->state = S_OBJ_OPEN; return 0; }
        if (c == '}') return close_container(p);
        break;
    case S_ARR_OPEN:
        if (c == ']') return close_container(p);
        return start_value(p, c);
    case S_ARR_AFTER:
        if (c == ',') { p->state = S_VALUE; return 0; }
        if (c == ']') return close_container(p);
        break;
    case S_VALUE:
        return start_value(p, c);
    case S_DONE:
        seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
               "trailing data after top-level value");
        return -1;
    }
    seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
           "unexpected character 0x%02x in state %d", c, p->state);
    return -1;
}

/*
 * Fast path for the steady state inside a data URL's base64 payload.
 *
 * Contract with the slow path (b64_byte), which remains the single source
 * of truth for padding, errors and partial groups:
 *   - On entry b_gn/b_g hold an in-flight partial group (0..3 sextets).
 *   - This routine consumes only plain alphabet sextets and the tolerated
 *     whitespace, and only while it can make forward progress. It decodes
 *     completed groups straight into the emit buffer.
 *   - It stops at the first non-sextet byte ('=', '"', '\\', control,
 *     illegal, high byte) WITHOUT consuming it, leaving b_gn/b_g holding
 *     exactly the partial group built from the bytes it consumed.
 *   - p->b_* and p->ebuf_n are updated on every group so an early stop,
 *     flush or limit error leaves the parser fully consistent.
 * Returns the number of input bytes consumed.
 */
static size_t b64_fast_feed(struct gwj_parser *p,
                            const unsigned char *data, size_t len)
{
    const size_t img_cap = p->cfg.max_image_bytes;
    const size_t ebuf_cap = p->cfg.emit_buffer;
    size_t i = 0;
    int gn = p->b_gn;
    int g[4];
    g[0]=p->b_g[0]; g[1]=p->b_g[1]; g[2]=p->b_g[2]; g[3]=p->b_g[3];

    /* Once padding has appeared, every following byte must go through the
       slow path so it can validate the "no data after padding" rule. The
       common payload (no padding yet) stays in the tight loop below. */
    if (p->b_ever_pad || (gn == 3 && g[2] == PAD))
        return 0;

    /* Phase 1: consume a maximal run of plain sextets, completing groups.
       This loop does only a table lookup, a store and the (rare) 4-way
       group counter; no buffer or limit work happens per byte. */
    while (i < len) {
        unsigned c = data[i];
        if (__builtin_expect(c >= 0x80 || b64_class[c] != BC_SEXTET, 0)) {
            if (c == 0x08 || c == 0x0C) { i++; continue; }
            break;
        }
        g[gn] = (int)b64_table[c];
        if (++gn != 4) { i++; continue; }
        gn = 0;
        i++;

        /* Phase 2 (per completed group): size limit then buffered emit.
           Flushing only when the 32 KiB buffer cannot hold this group keeps
           the common case branch-predicted and callback-free. */
        if (p->cur_image->img_nbytes + p->ebuf_n + 3 > img_cap) {
            p->offset += i; p->b_gn = 0;
            p->b_g[0]=g[0]; p->b_g[1]=g[1]; p->b_g[2]=g[2]; p->b_g[3]=g[3];
            seterr(p, GWJ_ERR_LIMIT, p->offset, p->cur_image->img_index,
                   "image %d exceeds %zu byte limit",
                   p->cur_image->img_index, img_cap);
            return i;
        }
        if (p->ebuf_n + 3 > ebuf_cap) {
            p->b_g[0]=g[0]; p->b_g[1]=g[1]; p->b_g[2]=g[2]; p->b_g[3]=g[3];
            p->b_gn = 0;
            if (emit_flush(p)) { p->offset += i; return i; }
        }
        {
            unsigned char *o = p->ebuf + p->ebuf_n;
            int g0=g[0], g1=g[1], g2=g[2], g3=g[3];
            o[0] = (unsigned char)((g0 << 2) | (g1 >> 4));
            o[1] = (unsigned char)(((g1 & 15) << 4) | (g2 >> 2));
            o[2] = (unsigned char)(((g2 & 3) << 6) | g3);
            p->ebuf_n += 3;
        }
        p->b_gn = 0;
    }

    /* Persist the partial group and account for all consumed bytes once. */
    p->offset += i;
    p->b_gn = gn;
    p->b_g[0]=g[0]; p->b_g[1]=g[1]; p->b_g[2]=g[2]; p->b_g[3]=g[3];
    return i;
}

gwj_status gwj_feed(struct gwj_parser *p, const unsigned char *data, size_t len)
{
    if (p->failed) return (gwj_status)p->err.code;

    /* Steady-state base64 streaming: peel whole safe runs before entering
       the general per-byte machine. Bail to the slow path whenever an escape
       sequence or \u scan is mid-flight, or a UTF-8 sequence is buffered. */
    size_t start = 0;
    if (p->sm_active && p->sm_mode == M_URL &&
        p->sm_url_phase == U_B64 && p->cur_image &&
        !p->sm_esc && p->sm_u_n == 0 && p->sm_utf_n == 0) {
        size_t used = b64_fast_feed(p, data, len);
        if (p->failed) return (gwj_status)p->err.code;
        start = used;
        if (used == len)
            return p->state == S_DONE ? GWJ_DONE : GWJ_NEED_MORE;
    }

    for (size_t i = start; i < len; i++) {
        unsigned c = data[i];
        p->offset++;

        if (p->sm_active) {
            int r = str_byte(p, c);
            if (r < 0) return (gwj_status)p->err.code;
            if (r == 1 && close_string(p)) return (gwj_status)p->err.code;
            continue;
        }

        if (p->state == S_SCAN_NUM) {
            if (is_ws(c) || c == ',' || c == ']' || c == '}' || c == ':') {
                if (commit_scan_token(p)) return (gwj_status)p->err.code;
                if (feed_struct_byte(p, c)) return (gwj_status)p->err.code;
            } else {
                if (gbuf_put(p, &p->nbuf, (char)c, GWJ_NUM_CAP)) {
                    seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
                           "number token too long or malformed");
                    return GWJ_ERR_LIMIT;
                }
            }
            continue;
        }

        if (p->state == S_SCAN_LIT) {
            if (is_ws(c) || c == ',' || c == ']' || c == '}' || c == ':') {
                if (commit_scan_token(p)) return (gwj_status)p->err.code;
                if (feed_struct_byte(p, c)) return (gwj_status)p->err.code;
            } else {
                if (p->lit_index >= p->lit_len ||
                    (unsigned char)p->lit_word[p->lit_index] != c) {
                    seterr(p, GWJ_ERR_JSON, p->offset - 1, -1,
                           "malformed literal");
                    return GWJ_ERR_JSON;
                }
                p->lit_index++;
            }
            continue;
        }

        if (feed_struct_byte(p, c)) return (gwj_status)p->err.code;
    }
    return p->state == S_DONE ? GWJ_DONE : GWJ_NEED_MORE;
}

gwj_status gwj_finish(struct gwj_parser *p)
{
    if (p->failed) return (gwj_status)p->err.code;
    if (p->state == S_DONE) return GWJ_OK;

    if (p->state == S_SCAN_NUM || p->state == S_SCAN_LIT) {
        if (commit_scan_token(p)) return (gwj_status)p->err.code;
        return GWJ_OK;
    }

    if (p->sm_active && p->sm_mode == M_URL &&
        p->sm_url_phase == U_B64) {
        /* request broke mid-image: hand over everything decoded so far,
           marked incomplete, then fail the request */
        if (emit_flush(p) == 0 && p->cur_image) {
            p->cur_image->img_incomplete = 1;
            emit_cb(p, GWJ_EV_END, NULL, 0, 1);
            p->cur_image = NULL;
        }
        seterr(p, GWJ_ERR_TRUNCATED, p->offset, p->n_images - 1,
               "request ended in the middle of an image");
        return GWJ_ERR_TRUNCATED;
    }

    seterr(p, GWJ_ERR_TRUNCATED, p->offset, -1,
           "request ended before the JSON document was complete");
    return GWJ_ERR_TRUNCATED;
}

/* ------------------------------------------------------------------ */
/* tree accessors                                                      */
/* ------------------------------------------------------------------ */

gwj_type gwj_value_type(const gwj_value *v) { return v ? v->type : GWJ_NULL; }
int gwj_value_bool(const gwj_value *v) { return v->boolean; }

const char *gwj_value_bytes(const gwj_value *v, size_t *len)
{
    if (len) *len = v->slen;
    return v->str;
}

int gwj_array_count(const gwj_value *v)
{ return v->type == GWJ_ARR ? v->count : 0; }

const gwj_value *gwj_array_at(const gwj_value *v, int i)
{
    if (v->type != GWJ_ARR || i < 0) return NULL;
    for (const gwj_value *c = v->first; c; c = c->next, i--)
        if (i == 0) return c;
    return NULL;
}

int gwj_object_count(const gwj_value *v)
{ return v->type == GWJ_OBJ ? v->count : 0; }

const char *gwj_object_key(const gwj_value *v, int i, size_t *klen)
{
    if (v->type != GWJ_OBJ || i < 0) return NULL;
    for (const gwj_value *c = v->first; c; c = c->next, i--)
        if (i == 0) { if (klen) *klen = c->klen; return c->key; }
    return NULL;
}

const gwj_value *gwj_object_value(const gwj_value *v, int i)
{
    if (v->type != GWJ_OBJ || i < 0) return NULL;
    for (const gwj_value *c = v->first; c; c = c->next, i--)
        if (i == 0) return c;
    return NULL;
}

int gwj_image_index(const gwj_value *v) { return v->img_index; }
const char *gwj_image_media(const gwj_value *v)
{ return v->media ? v->media : ""; }
size_t gwj_image_nbytes(const gwj_value *v) { return v->img_nbytes; }
int gwj_image_incomplete(const gwj_value *v) { return v->img_incomplete; }

/* ================================================================== */
/* checkpoints                                                         */
/* ================================================================== */

#define CK_MAGIC "GWJCKP1\x00"
#define CK_MAGIC_LEN 8

typedef struct {
    unsigned char *p;
    size_t n, cap;
} cw;

static int cw_reserve(struct gwj_parser *p, cw *w, size_t extra)
{
    if (w->n + extra <= w->cap) return 0;
    size_t cap = w->cap ? w->cap : 4096;
    while (cap < w->n + extra) cap <<= 1;
    unsigned char *q = m_realloc(p, w->p, w->cap, cap);
    if (!q) return -1;
    w->p = q; w->cap = cap;
    return 0;
}

static int w8(struct gwj_parser *p, cw *w, uint8_t x)
{ if (cw_reserve(p, w, 1)) return -1; w->p[w->n++] = x; return 0; }
static int w32(struct gwj_parser *p, cw *w, uint32_t x)
{
    if (cw_reserve(p, w, 4)) return -1;
    for (int i = 0; i < 4; i++) w->p[w->n++] = (unsigned char)(x >> (8*i));
    return 0;
}
static int w64(struct gwj_parser *p, cw *w, uint64_t x)
{
    if (cw_reserve(p, w, 8)) return -1;
    for (int i = 0; i < 8; i++) w->p[w->n++] = (unsigned char)(x >> (8*i));
    return 0;
}

static int wraw(struct gwj_parser *p, cw *w, const void *d, size_t n)
{
    if (cw_reserve(p, w, n)) return -1;
    if (n) memcpy(w->p + w->n, d, n);
    w->n += n;
    return 0;
}
static int wgbuf(struct gwj_parser *p, cw *w, const gbuf *b)
{
    if (w64(p, w, (uint64_t)b->n)) return -1;
    return wraw(p, w, b->p, b->n);
}

static uint32_t crc32_buf(const unsigned char *d, size_t n)
{
    static uint32_t tab[256];
    static int init = 0;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tab[i] = c;
        }
        init = 1;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) crc = tab[(crc ^ d[i]) & 255] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

static int write_node(struct gwj_parser *p, cw *w, const gwj_value *v)
{
    if (w8(p, w, (uint8_t)v->type)) return -1;
    if (w32(p, w, (uint32_t)v->id)) return -1;
    if (w32(p, w, v->parent ? (uint32_t)v->parent->id : 0xFFFFFFFFu)) return -1;
    if (w32(p, w, v->next ? (uint32_t)v->next->id : 0xFFFFFFFFu)) return -1;
    if (w32(p, w, v->first ? (uint32_t)v->first->id : 0xFFFFFFFFu)) return -1;
    if (w32(p, w, v->last ? (uint32_t)v->last->id : 0xFFFFFFFFu)) return -1;
    if (w32(p, w, (uint32_t)v->count)) return -1;
    if (w8(p, w, v->key ? 1 : 0)) return -1;
    if (v->key) {
        if (w32(p, w, (uint32_t)v->klen)) return -1;
        if (wraw(p, w, v->key, v->klen)) return -1;
    }
    if (v->type == GWJ_BOOL && w8(p, w, (uint8_t)v->boolean)) return -1;
    if (v->type == GWJ_STR || v->type == GWJ_NUM) {
        if (w64(p, w, (uint64_t)v->slen)) return -1;
        if (wraw(p, w, v->str, v->slen)) return -1;
    }
    if (v->type == GWJ_IMAGE) {
        size_t ml = v->media ? strlen(v->media) : 0;
        if (w32(p, w, (uint32_t)v->img_index)) return -1;
        if (w32(p, w, (uint32_t)ml)) return -1;
        if (ml && wraw(p, w, v->media, ml)) return -1;
        if (w64(p, w, (uint64_t)v->img_nbytes)) return -1;
        if (w8(p, w, (uint8_t)v->img_incomplete)) return -1;
    }
    return 0;
}

/* Serialized layout (all little endian):
 *   header: magic[8], total_len u32, crc32 u32 (over bytes 16..end)
 *   scalars, 5 growable buffers, emit buffer, utf hold, frames, nodes+count
 */
static cw build_checkpoint(struct gwj_parser *p)
{
    cw w = {0};
    if (cw_reserve(p, &w, 16)) { cw z = {0}; return z; }
    w.n = 16;

#define CK(EXPR) do { if (EXPR) { m_free(p, w.p, w.cap); \
                                   cw z = {0}; return z; } } while (0)

    CK(w64(p, &w, (uint64_t)p->offset));
    CK(w8(p, &w, (uint8_t)p->state));
    CK(w32(p, &w, (uint32_t)p->depth));
    CK(w32(p, &w, (uint32_t)p->next_id));
    CK(w32(p, &w, (uint32_t)p->n_images));
    CK(w8(p, &w, (uint8_t)p->have_key));

    CK(w8(p, &w, (uint8_t)p->sm_active));
    CK(w8(p, &w, (uint8_t)p->sm_mode));
    CK(w8(p, &w, (uint8_t)p->sm_esc));
    CK(w8(p, &w, (uint8_t)p->sm_u_n));
    CK(w32(p, &w, (uint32_t)p->sm_pending));
    CK(w8(p, &w, (uint8_t)p->sm_utf_n));
    CK(w8(p, &w, (uint8_t)p->sm_url_phase));
    CK(w32(p, &w, (uint32_t)p->sm_probe_k));

    CK(w32(p, &w, (uint32_t)p->b_gn));
    for (int i = 0; i < 4; i++) CK(w32(p, &w, (uint32_t)p->b_g[i]));
    CK(w32(p, &w, (uint32_t)p->b_ever_pad));
    CK(w32(p, &w, (uint32_t)p->lit_index));
    CK(w64(p, &w, (uint64_t)p->ebuf_n));
    CK(w32(p, &w, p->cur_image ? (uint32_t)p->cur_image->id : 0xFFFFFFFFu));

    CK(wgbuf(p, &w, &p->sbuf));
    CK(wgbuf(p, &w, &p->nbuf));
    CK(wgbuf(p, &w, &p->mbuf));
    CK(wgbuf(p, &w, &p->pbuf));
    CK(wgbuf(p, &w, &p->keybuf));
    CK(wraw(p, &w, p->ebuf, p->ebuf_n));
    CK(wraw(p, &w, p->sm_utf, (size_t)p->sm_utf_n));

    CK(w32(p, &w, (uint32_t)p->depth));
    for (int i = 0; i < p->depth; i++) {
        CK(w32(p, &w, (uint32_t)p->frames[i].container->id));
        CK(w8(p, &w, (uint8_t)p->frames[i].is_obj));
    }

    /* Node count precedes the node block so the loader knows how many to
       read. Every allocated node is reachable from root and ids are dense
       (0 .. next_id-1), so the count equals next_id. */
    CK(w32(p, &w, (uint32_t)p->next_id));
    const gwj_value *stk[GWJ_HARD_DEPTH]; int sn = 0;
    if (p->root) stk[sn++] = p->root;
    while (sn) {
        const gwj_value *v = stk[--sn];
        CK(write_node(p, &w, v));
        for (const gwj_value *c = v->first; c; c = c->next)
            if (sn < GWJ_HARD_DEPTH) stk[sn++] = c;
    }
#undef CK

    memcpy(w.p, CK_MAGIC, CK_MAGIC_LEN);
    uint32_t total = (uint32_t)w.n;
    memcpy(w.p + 8, &total, 4);
    uint32_t crc = crc32_buf(w.p + 16, w.n - 16);
    memcpy(w.p + 12, &crc, 4);
    return w;
}

size_t gwj_checkpoint_size(const struct gwj_parser *p0)
{
    struct gwj_parser *p = (struct gwj_parser *)p0;
    cw w = build_checkpoint(p);
    if (!w.p) return 0;
    size_t n = w.n;
    m_free(p, w.p, w.cap);
    return n;
}

size_t gwj_checkpoint_save(const struct gwj_parser *p0,
                           unsigned char *buf, size_t cap)
{
    struct gwj_parser *p = (struct gwj_parser *)p0;
    if (p->failed) return 0;
    cw w = build_checkpoint(p);
    if (!w.p) return 0;
    if (w.n > cap) { m_free(p, w.p, w.cap); return 0; }
    memcpy(buf, w.p, w.n);
    size_t n = w.n;
    m_free(p, w.p, w.cap);
    return n;
}

/* ---- load ---------------------------------------------------------- */

typedef struct {
    const unsigned char *p;
    size_t n, pos;
} crd;

static int rd8(crd *r, uint8_t *x)
{ if (r->pos + 1 > r->n) return -1; *x = r->p[r->pos++]; return 0; }
static int rd32(crd *r, uint32_t *x)
{
    if (r->pos + 4 > r->n) return -1;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= (uint32_t)r->p[r->pos+i] << (8*i);
    r->pos += 4; *x = v; return 0;
}
static int rd64(crd *r, uint64_t *x)
{
    if (r->pos + 8 > r->n) return -1;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)r->p[r->pos+i] << (8*i);
    r->pos += 8; *x = v; return 0;
}
static int rdbytes(crd *r, size_t n, const unsigned char **out)
{
    if (r->pos + n > r->n) return -1;
    *out = r->p + r->pos; r->pos += n; return 0;
}
static int rdgbuf(struct gwj_parser *p, crd *r, gbuf *b)
{
    uint64_t n; const unsigned char *d;
    if (rd64(r, &n) || rdbytes(r, (size_t)n, &d)) return -1;
    b->p = m_alloc(p, (size_t)n + 1);
    if (!b->p) return -1;
    if (n) memcpy(b->p, d, n);
    b->p[n] = 0;
    b->n = (size_t)n;
    b->cap = (size_t)n;   /* usable capacity excludes the NUL terminator */
    return 0;
}

static void load_fail(gwj_error *err, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void load_fail(gwj_error *err, const char *fmt, ...)
{
    if (!err) return;
    memset(err, 0, sizeof *err);
    err->code = GWJ_ERR_STATE;
    va_list ap; va_start(ap, fmt);
    vsnprintf(err->message, sizeof err->message, fmt, ap);
    va_end(ap);
}

struct gwj_parser *gwj_checkpoint_load(const unsigned char *buf, size_t len,
                                       const gwj_config *cfg, gwj_error *err)
{
    if (len < 16 || memcmp(buf, CK_MAGIC, CK_MAGIC_LEN)) {
        load_fail(err, "bad checkpoint magic (not a gwjson checkpoint)");
        return NULL;
    }
    uint32_t total, crc;
    memcpy(&total, buf + 8, 4);
    memcpy(&crc, buf + 12, 4);
    if (total != len) {
        load_fail(err, "checkpoint truncated: header says %u bytes, got %zu",
                  total, len);
        return NULL;
    }
    if (crc32_buf(buf + 16, len - 16) != crc) {
        load_fail(err, "checkpoint CRC mismatch: contents tampered");
        return NULL;
    }

    struct gwj_parser *p = gwj_new(cfg);
    if (!p) return NULL;
    crd r = { buf, len, 16 };
    uint8_t u8; uint32_t u32; uint64_t u64;
    const unsigned char *d;

#define RD8(DST)   do { if (rd8(&r, &u8)) goto corrupt; (DST) = u8; } while (0)
#define RD32(DST)  do { if (rd32(&r, &u32)) goto corrupt; (DST) = u32; } while (0)
#define RD64(DST)  do { if (rd64(&r, &u64)) goto corrupt; (DST) = u64; } while (0)

    RD64(p->offset);
    RD8(p->state);
    if (rd32(&r, &u32) || u32 > (uint32_t)p->cfg.max_depth)
        goto corrupt;
    p->depth = (int)u32;
    RD32(p->next_id);
    RD32(p->n_images);
    RD8(p->have_key);

    RD8(p->sm_active);
    RD8(p->sm_mode);
    RD8(p->sm_esc);
    RD8(p->sm_u_n);
    RD32(p->sm_pending);
    if (rd8(&r, &u8) || u8 > 4) goto corrupt;
    p->sm_utf_n = u8;
    RD8(p->sm_url_phase);
    RD32(p->sm_probe_k);

    if (rd32(&r, &u32) || u32 > 4) goto corrupt;
    p->b_gn = (int)u32;
    for (int i = 0; i < 4; i++) {
        if (rd32(&r, &u32)) goto corrupt;
        p->b_g[i] = (u32 == (uint32_t)PAD) ? PAD : (int)u32;
    }
    RD32(p->b_ever_pad);
    RD32(p->lit_index);
    if (rd64(&r, &u64) || u64 > p->cfg.emit_buffer)
        goto corrupt;
    p->ebuf_n = (size_t)u64;
    uint32_t cur_id;
    RD32(cur_id);
#undef RD8
#undef RD32
#undef RD64

    if (rdgbuf(p, &r, &p->sbuf)) goto oom;
    if (rdgbuf(p, &r, &p->nbuf)) goto oom;
    if (rdgbuf(p, &r, &p->mbuf)) goto oom;
    if (rdgbuf(p, &r, &p->pbuf)) goto oom;
    if (rdgbuf(p, &r, &p->keybuf)) goto oom;
    if (rdbytes(&r, p->ebuf_n, &d)) goto corrupt;
    memcpy(p->ebuf, d, p->ebuf_n);
    if (rdbytes(&r, (size_t)p->sm_utf_n, &d)) goto corrupt;
    memcpy(p->sm_utf, d, (size_t)p->sm_utf_n);

    uint32_t fdepth;
    if (rd32(&r, &fdepth) || fdepth != (uint32_t)p->depth) goto corrupt;
    uint32_t f_ids[GWJ_HARD_DEPTH]; uint8_t f_obj[GWJ_HARD_DEPTH];
    for (uint32_t i = 0; i < fdepth; i++) {
        if (rd32(&r, &u32)) goto corrupt;
        f_ids[i] = u32;
        if (rd8(&r, &f_obj[i])) goto corrupt;
    }

    uint32_t nnode;
    if (rd32(&r, &nnode) || (int)nnode != p->next_id) goto corrupt;
    gwj_value **byid = NULL;
    uint32_t *lp = NULL, *ln = NULL, *lf = NULL, *ll = NULL;
    uint32_t link_par[4096], link_next[4096], link_first[4096],
             link_last[4096];
    if (nnode > 0) {
        byid = m_alloc(p, sizeof(gwj_value *) * (size_t)nnode);
        if (!byid) goto oom;
        memset(byid, 0, sizeof(gwj_value *) * (size_t)nnode);
        lp = nnode <= 4096 ? link_par :
             m_alloc(p, sizeof(uint32_t) * 4 * (size_t)nnode);
        ln = nnode <= 4096 ? link_next : lp + nnode;
        lf = nnode <= 4096 ? link_first : lp + 2 * nnode;
        ll = nnode <= 4096 ? link_last : lp + 3 * nnode;
        if (nnode > 4096 && !lp) goto oom;
    }

    for (uint32_t k = 0; k < nnode; k++) {
        uint8_t type;
        if (rd8(&r, &type) || type > GWJ_IMAGE) goto corrupt;
        gwj_value *v = m_alloc(p, sizeof *v);
        if (!v) goto oom;
        memset(v, 0, sizeof *v);
        v->type = (gwj_type)type;
        uint32_t id;
        if (rd32(&r, &id) || id >= nnode) goto corrupt;
        v->id = (int)id;
        uint32_t par, nx, first, last, cnt;
        if (rd32(&r, &par) || rd32(&r, &nx) || rd32(&r, &first) ||
            rd32(&r, &last) || rd32(&r, &cnt)) goto corrupt;
        lp[id] = par; ln[id] = nx; lf[id] = first; ll[id] = last;
        v->count = (int)cnt;
        uint8_t haskey;
        if (rd8(&r, &haskey)) goto corrupt;
        if (haskey) {
            uint32_t kl;
            if (rd32(&r, &kl) || rdbytes(&r, kl, &d)) goto corrupt;
            v->key = m_alloc(p, (size_t)kl + 1);
            if (!v->key) goto oom;
            memcpy(v->key, d, kl); v->key[kl] = 0; v->klen = kl;
        }
        if (v->type == GWJ_BOOL) {
            if (rd8(&r, &haskey)) goto corrupt;
            v->boolean = haskey;
        }
        if (v->type == GWJ_STR || v->type == GWJ_NUM) {
            if (rd64(&r, &u64)) goto corrupt;
            v->slen = (size_t)u64;
            if (rdbytes(&r, v->slen, &d)) goto corrupt;
            v->str = m_alloc(p, v->slen + 1);
            if (!v->str) goto oom;
            memcpy(v->str, d, v->slen); v->str[v->slen] = 0;
        }
        if (v->type == GWJ_IMAGE) {
            uint32_t ix, ml;
            if (rd32(&r, &ix) || rd32(&r, &ml)) goto corrupt;
            v->img_index = (int)ix;
            if (rdbytes(&r, ml, &d)) goto corrupt;
            v->media = m_alloc(p, (size_t)ml + 1);
            if (!v->media) goto oom;
            memcpy(v->media, d, ml); v->media[ml] = 0;
            if (rd64(&r, &u64) || rd8(&r, &u8)) goto corrupt;
            v->img_nbytes = (size_t)u64;
            v->img_incomplete = u8;
        }
        if (byid[id]) goto corrupt;
        byid[id] = v;
    }
    if (r.pos != len) goto corrupt;

    if (nnode > 0) {
        for (uint32_t k = 0; k < nnode; k++) {
            gwj_value *v = byid[k];
            if (!v) goto corrupt;
            v->parent = lp[k] == 0xFFFFFFFFu ? NULL : byid[lp[k]];
            v->next   = ln[k] == 0xFFFFFFFFu ? NULL : byid[ln[k]];
            v->first  = lf[k] == 0xFFFFFFFFu ? NULL : byid[lf[k]];
            v->last   = ll[k] == 0xFFFFFFFFu ? NULL : byid[ll[k]];
        }
        if (nnode > 4096) m_free(p, lp, sizeof(uint32_t) * 4 * (size_t)nnode);
        p->root = byid[0];
    }
    for (uint32_t i = 0; i < fdepth; i++) {
        if (f_ids[i] >= nnode) goto corrupt;
        p->frames[i].container = byid[f_ids[i]];
        p->frames[i].is_obj = f_obj[i];
    }
    if (cur_id != 0xFFFFFFFFu) {
        if (cur_id >= nnode) goto corrupt;
        p->cur_image = byid[cur_id];
        /* The image was already open when the checkpoint was taken. Replay
           START so the new process's sink has its context; no previously
           delivered bytes are re-sent (they remain the sink's history). */
        if (emit_cb(p, GWJ_EV_START, NULL, 0, 0)) {
            load_fail(err, "image callback rejected checkpoint resume");
            gwj_free(p);
            return NULL;
        }
    }
    if (byid) m_free(p, byid, sizeof(gwj_value *) * (size_t)nnode);
    return p;

corrupt:
    load_fail(err, "checkpoint payload corrupt or truncated at byte %zu",
              r.pos);
    gwj_free(p);
    return NULL;
oom:
    load_fail(err, "out of memory while restoring checkpoint");
    gwj_free(p);
    return NULL;
}
