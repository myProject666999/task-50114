#!/usr/bin/env python3
"""
Differential tests for gwjson against Python's standard json/base64.

Every document is parsed:
  * whole, and through every cut position 1..N (plus random chunkings),
and results must be independent of chunk boundaries:
  * text fields  == json.loads(...) strings (UTF-8, surrogatepass)
  * image bytes  == base64.b64decode of the data URL payload
  * limits, errors, truncation markers and checkpoints behave per spec.
"""
import base64
import ctypes as C
import json
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = C.CDLL(os.path.join(HERE, "..", "build", "libgwjson.so"))

# ---- ctypes signatures ---------------------------------------------------

class GWJError(C.Structure):
    _fields_ = [("code", C.c_int), ("offset", C.c_size_t),
                ("image_index", C.c_int), ("message", C.c_char * 192)]

class GWJConfig(C.Structure):
    _fields_ = [("image_cb", C.c_void_p), ("user", C.c_void_p),
                ("max_images", C.c_int), ("max_image_bytes", C.c_size_t),
                ("emit_buffer", C.c_size_t), ("max_string_bytes", C.c_size_t),
                ("max_depth", C.c_int)]

IMG_CB = C.CFUNCTYPE(C.c_int, C.c_int, C.c_int, C.c_char_p,
                     C.POINTER(C.c_ubyte), C.c_size_t, C.c_int, C.c_void_p)

LIB.gwj_config_default.argtypes = [C.POINTER(GWJConfig)]
LIB.gwj_new.argtypes = [C.POINTER(GWJConfig)]
LIB.gwj_new.restype = C.c_void_p
LIB.gwj_free.argtypes = [C.c_void_p]
LIB.gwj_feed.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
LIB.gwj_feed.restype = C.c_int
LIB.gwj_finish.argtypes = [C.c_void_p]
LIB.gwj_finish.restype = C.c_int
LIB.gwj_error_info.argtypes = [C.c_void_p]
LIB.gwj_error_info.restype = C.POINTER(GWJError)
LIB.gwj_bytes_allocated.argtypes = [C.c_void_p]
LIB.gwj_bytes_allocated.restype = C.c_size_t
LIB.gwj_image_count.argtypes = [C.c_void_p]
LIB.gwj_image_count.restype = C.c_int
LIB.gwj_checkpoint_size.argtypes = [C.c_void_p]
LIB.gwj_checkpoint_size.restype = C.c_size_t
LIB.gwj_checkpoint_save.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
LIB.gwj_checkpoint_save.restype = C.c_size_t
LIB.gwj_checkpoint_load.argtypes = [C.c_char_p, C.c_size_t,
                                    C.POINTER(GWJConfig), C.POINTER(GWJError)]
LIB.gwj_checkpoint_load.restype = C.c_void_p

# value tree accessors
LIB.gwj_value_type.argtypes = [C.c_void_p]; LIB.gwj_value_type.restype = C.c_int
LIB.gwj_value_bool.argtypes = [C.c_void_p]; LIB.gwj_value_bool.restype = C.c_int
LIB.gwj_root.argtypes = [C.c_void_p]; LIB.gwj_root.restype = C.c_void_p
LIB.gwj_array_count.argtypes = [C.c_void_p]; LIB.gwj_array_count.restype = C.c_int
LIB.gwj_array_at.argtypes = [C.c_void_p, C.c_int]; LIB.gwj_array_at.restype = C.c_void_p
LIB.gwj_object_count.argtypes = [C.c_void_p]; LIB.gwj_object_count.restype = C.c_int
LIB.gwj_object_key.argtypes = [C.c_void_p, C.c_int, C.POINTER(C.c_size_t)]
LIB.gwj_object_key.restype = C.c_void_p
LIB.gwj_object_value.argtypes = [C.c_void_p, C.c_int]; LIB.gwj_object_value.restype = C.c_void_p
LIB.gwj_value_bytes.argtypes = [C.c_void_p, C.POINTER(C.c_size_t)]
LIB.gwj_value_bytes.restype = C.c_void_p  # raw pointer: NULs must not truncate
LIB.gwj_image_index.argtypes = [C.c_void_p]; LIB.gwj_image_index.restype = C.c_int
LIB.gwj_image_media.argtypes = [C.c_void_p]; LIB.gwj_image_media.restype = C.c_char_p
LIB.gwj_image_nbytes.argtypes = [C.c_void_p]; LIB.gwj_image_nbytes.restype = C.c_size_t
LIB.gwj_image_incomplete.argtypes = [C.c_void_p]; LIB.gwj_image_incomplete.restype = C.c_int

T_NULL, T_BOOL, T_NUM, T_STR, T_ARR, T_OBJ, T_IMG = range(7)

# ---- python-side reference model -----------------------------------------

def is_image_url(s):
    return isinstance(s, str) and s.startswith("data:") and ";base64," in s

# The gateway spec deliberately tolerates whitespace/newlines inside the
# base64 encoding (they are skipped), while every other byte is strict RFC
# 4648. Model that reference decoder here.
# Whitespace tolerated inside base64 per the gateway spec. The C parser
# skips the four JSON whitespace bytes (space, tab, LF, CR); \b/\f only
# arise from JSON escapes and normalize to 0x08/0x0C, which the reference
# model strips as well so an escaped-whitespace payload stays decodable.
_B64_WS = bytes([0x20, 0x09, 0x0a, 0x0d, 0x08, 0x0c])

def spec_b64decode(payload):
    if isinstance(payload, str):
        payload = payload.encode()
    stripped = bytes(b for b in payload if b not in _B64_WS)
    return base64.b64decode(stripped, validate=True)

def ref_images(obj, out):
    """Collect (media_type, decoded_bytes) for every streamed image."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "url" and is_image_url(v):
                head, payload = v.split(",", 1)
                media = head[len("data:"):].split(";")[0]
                out.append((media, spec_b64decode(payload)))
            else:
                ref_images(v, out)
    elif isinstance(obj, list):
        for v in obj:
            ref_images(v, out)

def ref_tree(node):
    t = LIB.gwj_value_type(node)
    if t == T_NULL: return None
    if t == T_BOOL: return bool(LIB.gwj_value_bool(node))
    if t == T_NUM:
        n = C.c_size_t()
        addr = LIB.gwj_value_bytes(node, C.byref(n))
        return C.string_at(addr, n.value).decode()
    if t == T_STR:
        n = C.c_size_t()
        addr = LIB.gwj_value_bytes(node, C.byref(n))
        return C.string_at(addr, n.value)
    if t == T_ARR:
        return [ref_tree(LIB.gwj_array_at(node, i))
                for i in range(LIB.gwj_array_count(node))]
    if t == T_OBJ:
        d = {}
        for i in range(LIB.gwj_object_count(node)):
            kl = C.c_size_t()
            addr = LIB.gwj_object_key(node, i, C.byref(kl))
            key = C.string_at(addr, kl.value).decode("utf-8", "surrogatepass")
            d[key] = ref_tree(LIB.gwj_object_value(node, i))
        return d
    if t == T_IMG:
        return {"__image__": LIB.gwj_image_index(node),
                "media": LIB.gwj_image_media(node).decode(),
                "nbytes": LIB.gwj_image_nbytes(node),
                "incomplete": LIB.gwj_image_incomplete(node)}
    raise AssertionError(t)

def tree_equal(got, want):
    """Compare the C tree (numbers kept as raw token strings, image nodes as
    marker dicts) against the normalized Python reference. Fully recursive so
    numeric token/value equivalence holds at every nesting depth."""
    if isinstance(want, tuple) and len(want) == 2 and want[0] == "__float__":
        try:
            return isinstance(got, str) and float(got) == want[1]
        except ValueError:
            return False
    if isinstance(want, bool):
        return got is want or got == want
    if isinstance(want, int):
        if isinstance(got, int):
            return got == want          # plain ints inside marker dicts
        try:
            return isinstance(got, str) and int(got) == want  # JSON number token
        except ValueError:
            return False
    if isinstance(want, dict):
        if not isinstance(got, dict) or set(got) != set(want):
            return False
        return all(tree_equal(got[k], v) for k, v in want.items())
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return False
        return all(tree_equal(a, b) for a, b in zip(got, want))
    if want is None:
        return got is None
    return got == want

def normalize(obj, seq=None):
    """Replace streamed images in the reference object with markers matching
    the C tree's GWJ_IMAGE node shape, and strings with surrogatepass bytes.
    Image numbering follows traversal order, which matches the C parser.
    A fresh local counter is used per top-level call."""
    if seq is None:
        seq = [0]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k == "url" and is_image_url(v):
                head = v.split(",", 1)[0]
                media = head[len("data:"):].split(";")[0]
                idx = seq[0]; seq[0] += 1
                out[k] = {"__image__": idx, "media": media,
                          "nbytes": len(spec_b64decode(v.split(",", 1)[1])),
                          "incomplete": 0}
            else:
                out[k] = normalize(v, seq)
        return out
    if isinstance(obj, list):
        return [normalize(v, seq) for v in obj]
    if isinstance(obj, str):
        return obj.encode("utf-8", "surrogatepass")
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return ("__float__", obj)
    return obj

# ---- parser wrapper ------------------------------------------------------

class Events:
    def __init__(self):
        self.starts, self.data, self.ends = [], [], []
    @property
    def blobs(self):
        return [b"".join(parts) for parts in self.data]

@IMG_CB
def _cb(event, idx, media, data, n, incomplete, user):
    ev = C.cast(user, C.POINTER(C.py_object)).contents.value
    chunk = C.string_at(data, n) if n else b""
    if event == 0:
        ev.starts.append((idx, media.decode()))
        ev.data.append([])
    elif event == 1:
        ev.data[idx].append(chunk)
    else:
        ev.ends.append((idx, incomplete))
    return 0

def make_config(ev, **kw):
    cfg = GWJConfig()
    LIB.gwj_config_default(C.byref(cfg))
    cfg.image_cb = C.cast(_cb, C.c_void_p).value
    holder = C.py_object(ev)
    cfg.user = C.cast(C.pointer(holder), C.c_void_p).value
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg, holder

def parse(doc, cuts=None, finish=True, **cfgkw):
    ev = Events()
    cfg, holder = make_config(ev, **cfgkw)
    p = LIB.gwj_new(C.byref(cfg))
    assert p
    status = 1
    err = None
    if cuts is None:
        cuts = [len(doc)]
    pos = 0
    for c in cuts:
        chunk = doc[pos:pos + c]
        status = LIB.gwj_feed(p, chunk, len(chunk))
        pos += len(chunk)
        if status < 0:
            break
    if status >= 0 and finish:
        status = LIB.gwj_finish(p)
    if status < 0:
        e = LIB.gwj_error_info(p).contents
        err = (e.code, e.offset, e.image_index,
               e.message.decode("utf-8", "replace"))
    root = LIB.gwj_root(p)
    tree = ref_tree(root) if root else None
    alloc = LIB.gwj_bytes_allocated(p)
    LIB.gwj_free(p)
    return status, tree, ev, err, alloc

def all_cut_sets(n, cap=400):
    """Exhaustive single cuts for small documents; deterministic random
    multi-cut schedules (including 1-byte and 4KB-ish feeds) for large ones.
    Boundary-adjacent cuts are always included because that is where split
    escape sequences / base64 groups actually happen. Total schedules are
    capped so a 40 MiB document cannot explode the test runtime."""
    yield [n]
    if n <= 1:
        return
    rnd = random.Random(1234 + (n % 100003))
    if n <= 600:
        for k in range(1, n):
            yield [k, n - k]
        for _ in range(12):
            cuts, pos = [], 0
            while pos < n:
                c = rnd.randint(1, max(1, min(7, n - pos)))
                cuts.append(c); pos += c
            yield cuts
        for c in (2, 3, 4):
            cuts, pos = [], 0
            while pos < n:
                k = min(c, n - pos); cuts.append(k); pos += k
            yield cuts
        return
    # large document: every cut near the head/tail plus sampled interior,
    # de-duplicated and hard-capped.
    boundaries = set(range(1, 40)) | set(range(max(1, n - 40), n))
    while len(boundaries) < 120:
        boundaries.add(rnd.randint(1, n - 1))
    for k in sorted(boundaries):
        yield [k, n - k]
    schedules = 0
    for mean in (1, 3, 16, 256, 4096):
        r = random.Random(999 + mean + n % 97)
        for _ in range(2):
            cuts, pos = [], 0
            while pos < n:
                c = max(1, int(r.expovariate(1.0 / mean)))
                c = min(c, n - pos)
                cuts.append(c); pos += c
            yield cuts
            schedules += 1
            if schedules >= 8:
                return

PASS, FAIL = 0, 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL {name}: {detail}")

def check_doc_invariant(name, doc, expect_error=None, **cfgkw):
    """Parse under all chunkings; success runs must be identical, error
    runs must be identical too (same code/offset/image index)."""
    ref = None
    if expect_error is None:
        ref = json.loads(doc.decode("utf-8", "surrogatepass"))
        ref_imgs = []
        ref_images(ref, ref_imgs)
        ref_norm = normalize(ref)
    ok_runs = 0
    first = None
    for cuts in all_cut_sets(len(doc)):
        status, tree, ev, err, _ = parse(doc, list(cuts), **cfgkw)
        if expect_error is None:
            if status != 0:
                check(name, False, f"cuts={cuts[:6]} status={status} err={err}")
                return
            # tree equality (images replaced by markers); numbers are kept
            # as raw tokens, so compare against the raw token text
            want = ref_norm
            if not tree_equal(tree, want):
                check(name, False, f"tree mismatch cuts={cuts[:6]}\n got={tree}\nwant={want}")
                return
            blobs = ev.blobs
            if len(blobs) != len(ref_imgs):
                check(name, False, f"image count {len(blobs)} != {len(ref_imgs)}")
                return
            for i, ((media, want_bytes), got) in enumerate(zip(ref_imgs, blobs)):
                if got != want_bytes:
                    check(name, False,
                          f"img {i} bytes mismatch cuts={cuts[:6]} "
                          f"got {len(got)} want {len(want_bytes)}")
                    return
                if ev.starts[i] != (i, media):
                    check(name, False, f"start event {ev.starts[i]} want ({i},{media})")
                    return
                if ev.ends[i] != (i, 0):
                    check(name, False, f"end event {ev.ends[i]}")
                    return
            run = (status, tree, ev.starts, ev.ends,
                   [len(b) for b in blobs],
                   [b[:8] for b in blobs])
            if first is None:
                first = run
            elif run != first:
                check(name, False, f"non-deterministic across cuts {cuts[:6]}")
                return
            ok_runs += 1
        else:
            if err is None or err[0] != expect_error:
                check(name, False, f"cuts={cuts[:6]} err={err} want code {expect_error}")
                return
            if first is None:
                first = err
            elif err[:3] != first[:3]:
                check(name, False, f"error varies across cuts: {err} vs {first}")
                return
    check(name, True)

# ---- test cases ----------------------------------------------------------

def b64url(b, media="image/png", extra=""):
    return ("data:" + media + extra + ";base64,").encode() + base64.b64encode(b)

def test_basic_doc():
    rnd = random.Random(7)
    img = bytes(rnd.randrange(256) for _ in range(1000))
    doc = json.dumps({
        "engine": "vllm-1",
        "sampling": {"temperature": 0.7, "top_p": 1.0, "max_tokens": 128,
                     "seed": -42, "verbose": False, "note": None},
        "messages": [
            {"role": "user", "content": "hello, world"},
            {"role": "user", "content": [
                {"type": "text", "text": "look:"},
                {"type": "image_url", "image_url": {"url": b64url(img).decode()}},
                {"type": "image_url", "image_url": {"url": "https://example.com/a.jpg"}},
            ]},
        ],
        "trailing": [1, 2, 3, True, False, None, 3.14159e2, -0.001],
    }, separators=(",", ":")).encode()
    check_doc_invariant("basic mixed document", doc)

def test_escapes_in_text():
    cases = [
        r'"a\/b\\cd"',
        r'"line1\nline2\ttab\r\n\b\f end"',
        r'"quote:\"q\""',
        r'"emoji 😀 done"',
        r'"lone high \uD800 end"',
        r'"lone low \uDC00 end"',
        r'"two highs \uD800\uDBFF x"',
        r'"pair then ascii 😀A"',
        r'"null \u0000 inside"',
        r'"raw null? "',
        r'"\u0000\u0001￿"',
        r'"/\\//\\\\"',
    ]
    for i, s in enumerate(cases):
        doc = s.encode()
        # compare raw decoded utf-8 bytes with json module (surrogatepass)
        want = json.loads(doc.decode()).encode("utf-8", "surrogatepass")
        for cuts in all_cut_sets(len(doc)):
            status, tree, ev, err, _ = parse(doc, list(cuts))
            ok = status == 0 and tree == want and ev.blobs == []
            if not ok:
                check(f"escape case {i}", False, f"cuts={cuts[:4]} err={err} got={tree}")
                break
        else:
            check(f"escape case {i} ({s[:24]}...)", True)

def test_raw_utf8():
    s = "中文测试 é 🚀𐍈".encode()
    doc = b'{"k":"' + s + b'"}'
    check_doc_invariant("raw utf-8 strings", doc)

def test_escaped_base64():
    # Build JSON source by hand so the base64 slash genuinely appears as the
    # two-byte escape \/ (split across chunk boundaries by the cut tests).
    raw = bytes(range(256)) * 4
    enc = base64.b64encode(raw).decode()
    src_esc = enc.replace("/", "\\/")
    doc = (b'{"messages":[{"content":[{"type":"image_url","image_url":'
           b'{"url":"data:image/png;base64,' + src_esc.encode() + b'"}}]}]}')
    # sanity: reference decoder must accept it
    ref = json.loads(doc.decode())
    url = ref["messages"][0]["content"][0]["image_url"]["url"]
    assert spec_b64decode(url.split(",", 1)[1]) == raw
    check_doc_invariant("escaped slashes in base64", doc)

    # every base64 character wrapped in a JSON escape where legal: '+' has
    # no short escape so leave it, '/' -> \/, and sprinkle A style
    # escapes for 'A' to exercise \u cuts inside the encoding
    src2 = []
    for ch in enc:
        if ch == "/": src2.append("\\/")
        elif ch == "A": src2.append("\\u0041")
        else: src2.append(ch)
    doc2 = (b'{"url":"data:;base64,' + "".join(src2).encode() + b'"}')
    ref2 = json.loads(doc2.decode())
    assert spec_b64decode(ref2["url"].split(",", 1)[1]) == raw
    check_doc_invariant("per-char \\u and \\/ escapes in base64", doc2)

    # \n / spaces inside the encoding (whitespace must be ignored)
    enc2 = base64.b64encode(raw).decode()
    spaced = "\n".join(enc2[i:i+16] for i in range(0, len(enc2), 16))
    doc2 = json.dumps({"url": "data:image/webp;base64," + spaced},
                      separators=(",", ":")).encode()
    check_doc_invariant("whitespace/newlines in base64", doc2)

def test_media_types():
    raw = b"\x89PNG\r\n\x1a\n fake jpeg webp bytes" * 10
    for media in ["image/png", "image/jpeg", "image/webp", "", "x/weird"]:
        doc = json.dumps([{"url": ("data:" + media + ";base64," +
                                   base64.b64encode(raw).decode())}],
                         separators=(",", ":")).encode()
        check_doc_invariant(f"media type {media or '<none>'}", doc)

def test_non_data_url_passthrough():
    doc = json.dumps({"messages": [{"content": [
        {"type": "image_url", "image_url": {"url": "http://h/x.jpg?a=1&b=2"}},
        {"type": "image_url", "image_url": {"url": "relative/path.png"}},
        {"type": "image_url", "image_url": {"url": "data:text/plain,hello"}},
        {"type": "image_url", "image_url": {"url": "datax:nope"}},
    ]}]} , separators=(",", ":")).encode()
    check_doc_invariant("non-data urls pass through", doc)

def test_empty_and_same_char():
    doc = json.dumps({"a": {"url": "data:image/png;base64,"},
                      "b": {"url": "data:image/png;base64,AAAAAAAA"},
                      "c": {"url": "data:image/png;base64," + "A" * 48}},
                     separators=(",", ":")).encode()
    check_doc_invariant("empty encoding / same-char encoding", doc)

def test_padding_positions():
    # all legal pad shapes (strict RFC 4648, whitespace tolerated per spec),
    # plus illegal ones
    legal = [b"", b"QQ==", b"QUI=", b"QUJD", b"////", b"++++",
             b"QU\nJD", b" QQ== ", b"QUI=\r\n"]
    parts = [{"url": ("data:;base64," + x.decode())} for x in legal]
    doc = json.dumps(parts, separators=(",", ":")).encode()
    check_doc_invariant("legal padding shapes", doc)

    illegal = [b"A===", b"AA=A", b"AAAA=", b"=AAA", b"AA=", b"A=", b"=",
               b"QQ==x", b"QU!=", b"QUI=A", b"ABC", b"A", b"AA", b"AAA",
               b"AB/CD", b"QUI\x00"]
    for j, s in enumerate(illegal):
        # raw NUL is a JSON string error; everything else is a b64 error
        doc = b'{"url":"data:;base64,' + s + b'"}'
        want = -11 if b"\x00" in s else -10
        check_doc_invariant(f"illegal b64 #{j} {s!r}", doc, expect_error=want)

def test_strict_json_errors():
    bad_json = [b'01', b'-01', b'1.', b'1e', b'1e+', b'-', b'00',
                b'falsx', b'nul',
                b'"raw\x01ctrl"', b'"\xff"', b'"\xe0"', b'{"a" 1}',
                b'[1 2]', b'{}x', b'"\x7f ok"', b'[1,2,]', b'{"a":1,}']
    for j, d in enumerate(bad_json):
        try:
            json.loads(d.decode("utf-8", "surrogatepass"))
            # Python accepts this sequence even though it is strict-JSON
            # dubious (e.g. a bare DEL byte); require parser-vs-reference
            # agreement instead of forcing an error.
            check_doc_invariant(f"json lenient case {j} {d[:12]!r}", d,
                                expect_error=None)
            continue
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        check_doc_invariant(f"bad json #{j} {d[:20]!r}", d, expect_error=-11)

    truncated = [b'', b'   ', b'{"a":', b'[1,', b'"abc']
    for j, d in enumerate(truncated):
        check_doc_invariant(f"truncated json #{j} {d[:20]!r}", d,
                            expect_error=-15)
    # cut literals: 'tru'/'fals' are malformed, 'nul' malformed too
    for d in (b'tru', b'fals', b'nul'):
        check_doc_invariant(f"cut literal {d}", d, expect_error=-11)

def test_limits():
    # 17 images -> limit error (default max 16)
    parts = [{"url": "data:;base64,QQ=="} for _ in range(17)]
    doc = json.dumps(parts, separators=(",", ":")).encode()
    check_doc_invariant("17 images rejected", doc, expect_error=-12)

    # exactly 16 images ok
    parts = [{"url": "data:;base64,QQ=="} for _ in range(16)]
    doc = json.dumps(parts, separators=(",", ":")).encode()
    check_doc_invariant("16 images accepted", doc)

    # single image > 64 MiB: only a handful of chunkings are needed — the
    # point is deterministic rejection and bounded memory, not re-parsing
    # 85 MB a hundred times.
    big = b"A" * (64 * 1024 * 1024 + 3)
    enc = base64.b64encode(big)
    doc = b'{"url":"data:;base64,' + enc + b'"}'
    for cuts in ([len(doc)], [64 * 1024, len(doc) - 64 * 1024],
                 [4096] * (len(doc) // 4096) +
                 ([len(doc) % 4096] if len(doc) % 4096 else [])):
        status, tree, ev, err, _ = parse(doc, list(cuts))
        check("image over 64MiB rejected",
              err is not None and err[0] == -12, str(err))

    # custom small image limit
    small = b"x" * 1024
    doc = b'{"url":"data:;base64,' + base64.b64encode(small) + b'"}'
    check_doc_invariant("custom per-image limit", doc, expect_error=-12,
                        max_image_bytes=100)

def test_many_small_images():
    n = 64
    parts = [{"url": "data:image/png;base64," +
                     base64.b64encode(bytes([i & 255]) * 1024).decode()}
             for i in range(n)]
    doc = json.dumps(parts, separators=(",", ":")).encode()
    # raise image cap for this case
    check_doc_invariant("64 small images", doc, max_images=128)

def test_truncation_mid_image():
    raw = os.urandom(5000)
    prefix = b'{"url":"data:image/png;base64,'
    full = prefix + base64.b64encode(raw) + b'"}'
    # only cuts that reach inside the image payload exercise mid-image
    # truncation; earlier cuts fail before any image starts.
    for cut in range(len(prefix), len(full) - 1):
        ev = Events()
        cfg, holder = make_config(ev)
        p = LIB.gwj_new(C.byref(cfg))
        st = LIB.gwj_feed(p, full[:cut], cut)
        if st < 0:
            LIB.gwj_free(p); continue
        st = LIB.gwj_finish(p)
        e = LIB.gwj_error_info(p).contents
        assert ev.data, f"cut {cut}: image should have started"
        blob = b"".join(ev.data[0])
        # delivered bytes must be a prefix of the full image
        prefix_ok = raw.startswith(blob)
        # exactly one END event, marked incomplete
        incomplete_ok = (len(ev.ends) == 1 and ev.ends[0] == (0, 1))
        status_ok = st == -15 and e.image_index == 0
        LIB.gwj_free(p)
        if not (prefix_ok and incomplete_ok and status_ok):
            check(f"truncation cut {cut}", False,
                  f"st={st} prefix={prefix_ok} inc={incomplete_ok} "
                  f"got {len(blob)} bytes ends={ev.ends}")
            break
    else:
        check("truncation mid-image (all cuts)", True)

    # separately: truncating before the image starts must not emit an image
    ev = Events()
    cfg, holder = make_config(ev)
    p = LIB.gwj_new(C.byref(cfg))
    LIB.gwj_feed(p, full[:5], 5)
    st = LIB.gwj_finish(p)
    pre_ok = st == -15 and ev.starts == [] and ev.data == [] and ev.ends == []
    LIB.gwj_free(p)
    check("truncation before image emits nothing", pre_ok, f"st={st} {ev.ends}")

def test_error_offset_stable():
    raw = b"\x00" * 100
    bad = b'{"a":{"url":"data:;base64,QUJD' + b"!" + b'RE=="}}'
    offsets = set()
    for cuts in all_cut_sets(len(bad)):
        status, tree, ev, err, _ = parse(bad, list(cuts))
        if err is None or err[0] != -10:
            check("b64 error code", False, str(err)); return
        offsets.add((err[1], err[2]))
    check("b64 error offset stable & indexed", len(offsets) == 1, str(offsets))
    # offset must point at the '!' byte in the request body
    want_off = bad.index(b"!")
    check("b64 error offset points at bad byte",
          list(offsets)[0][0] == want_off, f"{offsets} vs {want_off}")

def test_bounded_memory():
    # 40 MiB image: parser-owned memory must stay tiny
    raw = os.urandom(40 * 1024 * 1024)
    doc = b'{"url":"data:image/png;base64,' + base64.b64encode(raw) + b'"}'
    rnd = random.Random(99)
    pos, peak = 0, 0
    ev = Events()
    cfg, holder = make_config(ev)
    p = LIB.gwj_new(C.byref(cfg))
    while pos < len(doc):
        c = min(rnd.randint(1, 4096), len(doc) - pos)
        st = LIB.gwj_feed(p, doc[pos:pos+c], c)
        assert st >= 0, st
        peak = max(peak, LIB.gwj_bytes_allocated(p))
        pos += c
    st = LIB.gwj_finish(p)
    assert st == 0, st
    blob = b"".join(ev.data[0])
    LIB.gwj_free(p)
    check("40MiB image: extra memory <= 1.5MiB", peak <= 1_500_000,
          f"peak={peak}")
    check("40MiB image: bytes identical", blob == raw)

def test_checkpoint_roundtrip():
    rnd = random.Random(5)
    raw = bytes(rnd.randrange(256) for _ in range(20000))
    doc = json.dumps({"engine": "eng", "n": 3, "messages": [
        {"role": "u", "content": [
            {"type": "text", "text": "before"},
            {"type": "image_url", "image_url": {"url":
                ("data:image/jpeg;base64," +
                 base64.b64encode(raw).decode())}},
        ]}]}, separators=(",", ":")).encode()

    ref_status, expected_tree, ref_ev, _, _ = parse(doc, [len(doc)])
    ref_blob = b"".join(ref_ev.data[0])
    # exhaustive near boundaries, sampled interior; every cut position class
    # (probe/mime/param/b64, escape mid-sequence, group boundaries) is hit
    cuts = list(range(1, min(60, len(doc))))
    cuts += list(range(max(1, len(doc) - 60), len(doc)))
    rnd = random.Random(31)
    cuts += [rnd.randint(60, len(doc) - 61) for _ in range(120)]
    cuts = sorted(set(c for c in cuts if 0 < c < len(doc)))
    cuts_tested = 0
    for cut in cuts:
        # original parser, feed prefix, checkpoint, free, load, feed rest
        ev1, ev2 = Events(), Events()
        cfg1, h1 = make_config(ev1)
        p1 = LIB.gwj_new(C.byref(cfg1))
        st = LIB.gwj_feed(p1, doc[:cut], cut)
        assert st >= 0
        sz = LIB.gwj_checkpoint_size(p1)
        buf = C.create_string_buffer(sz)
        got = LIB.gwj_checkpoint_save(p1, buf, sz)
        assert got == sz
        LIB.gwj_free(p1)

        err = GWJError()
        cfg2, h2 = make_config(ev2)
        p2 = LIB.gwj_checkpoint_load(buf, sz, C.byref(cfg2), C.byref(err))
        if not p2:
            check("checkpoint load", False, err.message.decode()); return
        rest = doc[cut:]
        st = LIB.gwj_feed(p2, rest, len(rest))
        if st >= 0:
            st = LIB.gwj_finish(p2)
        if st != 0:
            e = LIB.gwj_error_info(p2).contents
            check("checkpoint resume", False, f"cut={cut} st={st} {e.message.decode()}")
            LIB.gwj_free(p2); return
        resumed_tree = ref_tree(LIB.gwj_root(p2))
        blob = b"".join(ev2.data[0]) if ev2.data else b""
        LIB.gwj_free(p2)

        # images: bytes delivered before and after the cut, combined
        before = b"".join(ev1.data[0]) if ev1.data else b""
        if before + blob != ref_blob or resumed_tree != expected_tree:
            check(f"checkpoint cut {cut}", False,
                  f"blob {len(before)+len(blob)} vs {len(ref_blob)}")
            return
        cuts_tested += 1
    check(f"checkpoint roundtrip at every cut ({cuts_tested} cuts)", True)

def test_checkpoint_tamper():
    doc = b'{"url":"data:;base64,QUJDREVGRw=="}'
    ev = Events(); cfg, h = make_config(ev)
    p = LIB.gwj_new(C.byref(cfg))
    LIB.gwj_feed(p, doc[:7], 7)
    sz = LIB.gwj_checkpoint_size(p)
    buf = bytearray(sz)
    assert LIB.gwj_checkpoint_save(p, (C.c_char * sz).from_buffer(buf), sz) == sz
    LIB.gwj_free(p)

    def load(b, n):
        err = GWJError()
        cfg2, h2 = make_config(Events())
        return LIB.gwj_checkpoint_load((C.c_char * n).from_buffer(b), n,
                                       C.byref(cfg2), C.byref(err)), err.message.decode()

    q, m = load(bytearray(buf[:-1]), sz - 1)
    check("truncated checkpoint rejected", q is None and "trunc" in m, m)
    bad = bytearray(buf); bad[20] ^= 0xFF
    q, m = load(bad, sz)
    check("tampered checkpoint rejected", q is None and "CRC" in m, m)
    bad2 = bytearray(b"XXXXXXXX" + bytes(buf[8:]))
    q, m = load(bad2, sz)
    check("bad magic rejected", q is None and "magic" in m, m)
    q, m = load(bytearray(buf), sz)
    check("intact checkpoint loads", q is not None)

def test_top_level_after_messages():
    doc = (b'{"messages":[{"content":[{"type":"image_url","image_url":'
           b'{"url":"data:;base64,QUJDREU="}}]}],'
           b'"engine":"x","sampling":{"temp":0.1}}')
    check_doc_invariant("top-level params after messages", doc)

def test_numbers_and_literals():
    doc = b'{"a":[0,-0,123,-123,0.5,-0.25,1e10,1E-3,2.5e+2,true,false,null]}'
    check_doc_invariant("numbers/literals", doc)

def main():
    random.seed(1)
    fns = [
        test_basic_doc, test_escapes_in_text, test_raw_utf8,
        test_escaped_base64, test_media_types, test_non_data_url_passthrough,
        test_empty_and_same_char, test_padding_positions, test_strict_json_errors,
        test_limits, test_many_small_images, test_truncation_mid_image,
        test_error_offset_stable, test_bounded_memory, test_checkpoint_roundtrip,
        test_checkpoint_tamper, test_top_level_after_messages,
        test_numbers_and_literals,
    ]
    for fn in fns:
        print(f".. {fn.__name__}", flush=True)
        fn()
    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)

if __name__ == "__main__":
    main()
