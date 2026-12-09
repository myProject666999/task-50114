/*
 * gwjson.h - Incremental, bounded-memory streaming parser for multimodal
 * gateway request bodies.
 *
 * The parser consumes arbitrarily chunked JSON request bodies and:
 *   - decodes JSON strings exactly like a strict standard JSON parser;
 *   - streams image bytes from "data:" URLs (base64) to a user callback
 *     as soon as they are decoded, never buffering a whole image;
 *   - passes non-data URLs (http://..., relative URLs, ...) through as
 *     ordinary decoded string values;
 *   - exposes every other field through a small immutable value tree;
 *   - can serialize its full progress to a checkpoint byte string and
 *     resume on another process.
 *
 * Thread safety: a parser instance is single-threaded, but independent
 * instances share no mutable global state and may run on any threads.
 */
#ifndef GWJSON_H
#define GWJSON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes. < 0 are terminal errors. */
typedef enum {
    GWJ_OK = 0,            /* finish(): document complete */
    GWJ_NEED_MORE = 1,     /* feed(): chunk consumed, document not finished */
    GWJ_DONE = 2,          /* feed(): complete value already parsed */

    GWJ_ERR_BASE64 = -10,  /* illegal base64 encoding */
    GWJ_ERR_JSON = -11,    /* malformed JSON */
    GWJ_ERR_LIMIT = -12,   /* image count / image size / nesting / string cap */
    GWJ_ERR_MEM = -13,     /* allocation failure */
    GWJ_ERR_STATE = -14,   /* checkpoint corrupt / truncated / tampered */
    GWJ_ERR_TRUNCATED = -15, /* input ended in the middle of a value/image */
    GWJ_ERR_CALLBACK = -16   /* image callback aborted parsing */
} gwj_status;

/* Image callback events. */
#define GWJ_EV_START 0 /* image begins; data/len unused */
#define GWJ_EV_DATA  1 /* decoded image bytes; never empty */
#define GWJ_EV_END   2 /* image ends; incomplete != 0 means truncated */

struct gwj_parser;

/*
 * Image sink. Returns 0 to continue; non-zero aborts the request with
 * GWJ_ERR_CALLBACK. Already delivered bytes are never retracted.
 * media_type is NUL-terminated ("" when absent). image_index is the
 * 0-based ordinal of the image within the request.
 */
typedef int (*gwj_image_cb)(int event, int image_index,
                            const char *media_type,
                            const unsigned char *data, size_t len,
                            int incomplete, void *user);

typedef struct {
    gwj_image_cb image_cb;
    void *user;
    int max_images;          /* default 16 */
    size_t max_image_bytes;  /* decoded bytes per image, default 64 MiB */
    size_t emit_buffer;      /* per-image output buffer, default 32 KiB */
    size_t max_string_bytes; /* text/passthrough string cap, default 64 MiB */
    int max_depth;           /* container nesting, default 64 */
} gwj_config;

void gwj_config_default(gwj_config *cfg);

struct gwj_parser *gwj_new(const gwj_config *cfg);
void gwj_free(struct gwj_parser *p);

/* Feed one irregular chunk. Terminal once an error was reported. */
gwj_status gwj_feed(struct gwj_parser *p,
                    const unsigned char *data, size_t len);

/* Call after the final chunk (len 0 is fine). */
gwj_status gwj_finish(struct gwj_parser *p);

typedef struct {
    int code;               /* gwj_status, negative */
    size_t offset;          /* 0-based byte offset in the whole request body */
    int image_index;        /* 0-based image ordinal, -1 when not applicable */
    char message[192];
} gwj_error;

const gwj_error *gwj_error_info(const struct gwj_parser *p);

/* ---- Value tree for everything except streamed image payloads ---------- */

typedef enum {
    GWJ_NULL = 0,
    GWJ_BOOL,
    GWJ_NUM,   /* raw JSON number token, exposed as string */
    GWJ_STR,   /* fully decoded JSON string (may contain NUL) */
    GWJ_ARR,
    GWJ_OBJ,
    GWJ_IMAGE  /* data URL whose bytes went to the callback */
} gwj_type;

typedef struct gwj_value gwj_value;

gwj_type gwj_value_type(const gwj_value *v);
int gwj_value_bool(const gwj_value *v);
const char *gwj_value_bytes(const gwj_value *v, size_t *len); /* STR/NUM */
int gwj_array_count(const gwj_value *v);
const gwj_value *gwj_array_at(const gwj_value *v, int i);
int gwj_object_count(const gwj_value *v);
const char *gwj_object_key(const gwj_value *v, int i, size_t *klen);
const gwj_value *gwj_object_value(const gwj_value *v, int i);

/* GWJ_IMAGE accessors */
int gwj_image_index(const gwj_value *v);
const char *gwj_image_media(const gwj_value *v);
size_t gwj_image_nbytes(const gwj_value *v);
int gwj_image_incomplete(const gwj_value *v);

const gwj_value *gwj_root(const struct gwj_parser *p);

/* ---- Checkpoints ------------------------------------------------------- */

/*
 * Serialize the full parser progress (including half-decoded base64 and
 * not-yet-flushed output bytes) to buf. Returns bytes written, or 0 if
 * cap is too small (size queryable via gwj_checkpoint_size).
 */
size_t gwj_checkpoint_size(const struct gwj_parser *p);
size_t gwj_checkpoint_save(const struct gwj_parser *p,
                           unsigned char *buf, size_t cap);

/*
 * Restore a parser. cfg must carry the same callback the original used.
 * Returns NULL and fills err on truncated/tampered checkpoints.
 */
struct gwj_parser *gwj_checkpoint_load(const unsigned char *buf, size_t len,
                                       const gwj_config *cfg,
                                       gwj_error *err);

/* Bytes currently held by this parser (tree, buffers, struct itself). */
size_t gwj_bytes_allocated(const struct gwj_parser *p);

/* Number of images started so far. */
int gwj_image_count(const struct gwj_parser *p);

#ifdef __cplusplus
}
#endif
#endif
