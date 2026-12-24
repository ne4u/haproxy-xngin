"""fp.c on its own, against nginx-xngin's reference implementations."""
import ctypes as C
import os
import random
import struct
import subprocess

import pytest

import lab
import fp_oracle
import h2fp
import ja4h
import ja4t
import xnap

SRC = lab.ROOT / "build/src/haproxy-3.5.2"
H2_SETTINGS, H2_WU, H2_PRIO, H2_PSEUDO, H3_SETTINGS, H3_CTRL, H3_UNI, H3_HEADERS = range(1, 9)
CUT = 0x80


class Str(C.Structure):
    _fields_ = [("p", C.c_void_p), ("n", C.c_size_t)]


class Buf(C.Structure):
    _fields_ = [("p", C.c_void_p), ("n", C.c_size_t), ("size", C.c_size_t), ("err", C.c_int)]


@pytest.fixture(scope="module")
def lib(tmp_path_factory):
    so = tmp_path_factory.mktemp("c") / "x.so"
    if "LD_PRELOAD" in os.environ:      # the sanitizer's runtime cannot vfork
        subprocess._USE_VFORK = False
    subprocess.run(["gcc", "-O1", "-g", "-Wall", "-Wextra", "-shared", "-fPIC", "-o", so,
                    *os.environ.get("XNGIN_CFLAGS", "").split(), "-Werror", "-I", lab.ROOT / "addon",
                    "-isystem", SRC / "include", lab.ROOT / "addon/fp.c", lab.ROOT / "addon/ja4.c", lab.ROOT / "addon/xnap.c",
                    "-Wno-all", "-Wno-extra", SRC / "src/hpack-huff.c", "-lcrypto"], check=True,
                   env={k: v for k, v in os.environ.items() if k != "LD_PRELOAD"})
    return C.CDLL(str(so))


def exact(data):
    # an exact-size copy, so that a read past the end is one for real
    buf = (C.c_char * max(len(data), 1)).from_buffer_copy(data or b"\0")
    return buf, Str(C.addressof(buf), len(data))


def record(*items):
    out = b""
    for item, data in items:
        out += bytes([item]) + struct.pack(">H", len(data)) + data
    return out


def shape(L, payload):
    """what is recorded of an HTTP/3 request"""
    keep, s = exact(payload)
    out = C.create_string_buffer(288)
    L.xngin_h3_shape.restype = C.c_size_t
    n = L.xngin_h3_shape(C.c_void_p(s.p), C.c_size_t(s.n), out, C.c_size_t(288))
    assert 0 < n < 288
    return out.raw[:n]


def render(L, fn, rec, *gaps):
    keep, s = exact(rec)
    out = Buf()
    ok = getattr(L, fn)(s, *gaps, C.byref(out))
    txt = C.string_at(out.p, out.n).decode("latin-1") if ok else None
    L.xbuf_free(C.byref(out))
    return txt


def kvl(headers):
    out = b""
    for k, v in headers:
        out += xnap.enc_varint(len(k)) + k.encode() + bytes([xnap.VT_STR]) + xnap.enc_varint(len(v)) + v.encode("latin-1")
    return out


class Filter(C.Structure):
    _fields_ = [("include", Str), ("exclude", Str)]


def c_ja4h(L, method, vsn, headers, h3_host=0, raw=None, exclude=None):
    k1, m = exact(method.encode())
    k2, h = exact(kvl(headers))
    out = C.create_string_buffer(52)
    f, buf = Filter(), Buf()
    if exclude:
        k3, f.exclude = exact(exclude.encode())
    assert L.xngin_ja4h(m, vsn // 1000, vsn % 1000, h, h3_host, out, C.byref(buf) if raw else None, C.byref(f)) == 1
    if raw:
        txt = C.string_at(buf.p, buf.n).decode("latin-1") if buf.n else None
        L.xbuf_free(C.byref(buf))
        return txt
    return out.value.decode()


def c_ja4t(L, pkt):
    keep, s = exact(pkt)
    out = C.create_string_buffer(256)
    return out.value.decode() if L.xngin_ja4t(C.c_void_p(s.p), C.c_size_t(s.n), out) else None


def test_ja4h_samples(lib):
    rnd = random.Random(1)
    pool = [("user-agent", "x"), ("accept", "*/*"), ("cookie", "b=2; a=1;c; ;=x"), ("cookie", "a-b=1; a=3"),
            ("referer", "http://r/"), ("accept-language", "en-US,en;q=0.9"), ("accept-language", "de"),
            ("accept-language", "*"), ("accept-language", ""), ("x-y", ""), ("cookie", ""),
            ("accept-language", "x\xe9"), ("accept-language", " -f")]
    for method in [*ja4h.METHOD_CODES, "BREW", "get"]:
        for _ in range(12):
            h = [rnd.choice(pool) for _ in range(rnd.randrange(8))]
            want = ja4h.compute_ja4h(method, 1001, h)
            assert c_ja4h(lib, method, 1001, h) == want[0], (method, h)
            assert c_ja4h(lib, method, 1001, h, raw=True) == want[1], (method, h)
    many = [(f"h{i}", "v") for i in range(120)]
    assert c_ja4h(lib, "GET", 1000, many) == ja4h.compute_ja4h("GET", 1000, many)[0]
    # made of :authority, in HAProxy the first; the last in nginx for HTTP/2 and
    # in Angie for both, not there in nginx for HTTP/3
    for h in ([], [("accept", "*/*"), ("x-b", "1")]):
        for vsn, h3_host, counted in ((2000, 0, 1), (2000, 1, 1), (3000, 0, 0), (3000, 1, 1)):
            want = ja4h.compute_ja4h("GET", vsn, [*h, ("host", "a")] if counted else h)
            assert c_ja4h(lib, "GET", vsn, [("host", "a"), *h], h3_host) == want[0]
            assert c_ja4h(lib, "GET", vsn, [("host", "a"), *h], h3_host, raw=True) == want[1]
    # names the agent must not see are left out, cookies with all of it
    h = [("accept", "*/*"), ("x-secret", "1"), ("cookie", "b=1; a=2")]
    assert c_ja4h(lib, "GET", 1001, h, raw=True, exclude="x-secret").split("_")[1:] == ["accept", "a,b", "a=2,b=1"]
    assert c_ja4h(lib, "GET", 1001, h, raw=True, exclude="cookie") is None


def quic_hello(tp):
    ext = struct.pack(">HH", 0, 3) + b"abc" + struct.pack(">HH", 0x39, len(tp)) + tp
    body = b"\3\3" + b"\0" * 32 + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack(">H", len(ext)) + ext
    return b"\1" + len(body).to_bytes(3, "big") + body


def quic_varint(v):
    for bits, size, tag in ((6, 1, 0), (14, 2, 1), (30, 4, 2), (62, 8, 3)):
        if v < 1 << bits:
            return (v | tag << (8 * size - 2)).to_bytes(size, "big")


def c_quic_tp(L, raw):
    keep, s = exact(raw)
    tp, ids, gir = Str(), C.create_string_buffer(513), C.c_int()
    if not L.xngin_quic_tp(s, C.byref(tp), ids, C.byref(gir)):
        return None
    return C.string_at(tp.p, tp.n), ids.value.decode(), bool(gir.value)


def test_quic_transport_parameters(lib):
    def tp(*ids):
        return b"".join(quic_varint(i) + b"\2ab" for i in ids)
    for ids, want, gir in (((1, 3, 0x3127, 57), "1,3,12583,57", True), ((27, 58, 0, 26), "GREASE,GREASE,0,26", False),
                           ((27 + 31 * 10**15,), "GREASE", False), ((), "", False)):
        assert c_quic_tp(lib, quic_hello(tp(*ids))) == (tp(*ids), want, gir)
    many = [100000 + 31 * i for i in range(100)]
    got = c_quic_tp(lib, quic_hello(tp(*many, 0x3127)))
    assert got[2] and len(got[1]) <= 512 and got[1].split(",") == [str(i) for i in many][:len(got[1].split(","))]
    raw = quic_hello(tp(1, 3))
    assert c_quic_tp(lib, raw.replace(b"\0\x39", b"\0\x38")) is None
    rnd = random.Random(3)
    for i in range(len(raw)):
        c_quic_tp(lib, raw[:i])
    for _ in range(20000):
        b = bytearray(raw)
        for _ in range(3):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        c_quic_tp(lib, bytes(b))


def test_ja4t_samples(lib):
    opts = [b"", b"\x02\x04\x05\xb4", b"\x02\x04\x05\xb4\x01\x03\x03\x07\x04\x02",
            b"\x02\x04\x05\xb4\x04\x02\x08\x0a" + b"\0" * 8 + b"\x01\x03\x03\x07",
            b"\x02\x04\x05\xb4\x00\x03\x03\x07", b"\x03\x03\x00", b"\x01" * 40, b"\x02\x04\x00\x05",
            b"\xfe\x04\x01\x02\x02\x04\x05\xb4"]
    for o in opts:
        for kw in ({}, {"v6": True}, {"v6": True, "ext_headers": b"\x06\x00" + b"\0" * 6, "first_nxt": 0}):
            pkt = ja4t.mk_syn(win=64240, options=o, **kw)
            assert c_ja4t(lib, pkt) == ja4t.compute_ja4t(pkt), (o, kw)
            for n in range(len(pkt)):
                c_ja4t(lib, pkt[:n])


def h2_items(settings, wu, prios, order):
    code = {"a": 1, "m": 2, "p": 3, "s": 4}
    items = [(H2_SETTINGS, b"".join(struct.pack(">HI", i, v) for i, v in settings))]
    if wu:
        items.append((H2_WU, struct.pack(">I", wu)))
    items += [(H2_PRIO, struct.pack(">IIB", sid, ex << 31 | dep, w - 1)) for sid, ex, dep, w in prios]
    return [*items, (H2_PSEUDO, bytes(code[c] for c in order))]


@pytest.mark.parametrize("case", [
    ([(1, 65536), (4, 6291456), (6, 262144)], 15663105, [], "masp"),
    ([(3, 100), (0x1a2a, 7), (0x0a0a, 0), (4, 2**32 - 1)], 0, [(3, 0, 0, 201), (5, 1, 3, 1), (7, 0, 0, 256)], "mpas"),
    ([], 2**31 - 1, [], "ms"), ([], 0, [], "")])
def test_h2(lib, case):
    settings, wu, prios, order = case
    want = h2fp.akamai_fp(settings, wu, prios, list(order))
    assert render(lib, "xngin_h2fp", record(*h2_items(*case))) == want
    assert render(lib, "xngin_h2fp", record(*h2_items(*case)[:-1])) is None
    assert render(lib, "xngin_h2fp", record(*h2_items(*case)[1:])) is None      # lost SETTINGS are not none


def field_sections():
    enc = fp_oracle.enc_string
    ref = lambda i, v, h: bytes([0x50 | i]) + enc(v, 7, h)
    lit = lambda n, v, h: bytes([0x20 | enc(n, 3, h)[0]]) + enc(n, 3, h)[1:] + enc(v, 7, h)
    base = b"\0\0" + bytes([0xd1, 0xd7])
    return [
        base + ref(0, b"www.example.com", True) + ref(1, b"/", True),
        base + ref(0, b"www.example.com", False) + ref(1, b"/", False),
        base + ref(0, b"www.example.com", True) + ref(1, b"\\\\", False),     # each the shorter way
        base + ref(0, b"www.example.com", True) + ref(1, b"\\\\", True),
        base + lit(b"x-a", b"1", True) + lit(b"x-b", b"", False),
        b"\x05\x82" + bytes([0x80 | 5, 0x10 | 3, 0x40 | 2]) + enc(b"v", 7, False),
        b"\x00\x03" + lit(b":method", b"GET", False) + lit(b":path", b"/", True) + bytes([0xc0, 0xd6]),
        b"\x00\x00", base + b"\x51\x81\x00",
    ]


@pytest.mark.parametrize("i", range(9))
def test_h3(lib, i):
    fs = field_sections()[i]
    settings = [(6, 123), (1, 0), (0x21 + 0x1f * 5, 9), (0x33, 2**62 - 1)]
    vi = fp_oracle.enc_qvarint
    items = [(H3_UNI, struct.pack(">Q", 0)), (H3_SETTINGS, b"".join(vi(a) + vi(b) for a, b in settings)),
             (H3_CTRL, struct.pack(">Q", 0xF0700)), (H3_CTRL, struct.pack(">Q", 0x40)),
             (H3_UNI, struct.pack(">Q", 3)), (H3_UNI, struct.pack(">Q", 2)), (H3_HEADERS, shape(lib, fs))]
    got = render(lib, "xngin_h3fp", record(*items), 0).split("|")
    assert got[0] == fp_oracle.h3_settings_list(settings)
    assert got[1:3] == ["984832,GREASE", "0,3,2"]
    assert got[3] == fp_oracle.qpack_summary(fs)
    assert got[5] == fp_oracle.qpack_huffman(fs)
    assert render(lib, "xngin_h3fp", record(*items[:-1]), 0) is None
    assert render(lib, "xngin_h3fp", record(items[-1]), 0) is None
    assert render(lib, "xngin_h3fp", record((H3_SETTINGS | CUT, items[1][1]), items[-1]), 0) is None
    # packets were late: what depends on their order is unknown, the rest is not
    assert render(lib, "xngin_h3fp", record(*items), 1).split("|") == [got[0], "u", "u", *got[3:]]


def test_h3_long_request(lib):
    """only the first 2048 bytes count, as in nginx-xngin; and no value is kept"""
    fs = field_sections()[0] + b"\x21x" + b"\x7f" + fp_oracle.enc_qvarint(0)[:0] + b"\xb9\x16" + b"S3CRET" * 500
    assert len(fs) > 2048 and shape(lib, fs) == b"u|m,s,a,p|u"
    assert shape(lib, b"") == b"u||u"
    raw = b"\0\0" + b"\x50\x06S3CRET" + b"\x51\x01/"
    assert shape(lib, raw) == b"0:0:0:0:2:0:0:0|a,p|" + fp_oracle.qpack_huffman(raw).encode()


def test_mutated_records(lib):
    """whatever the bytes: no read or write out of bounds, bounded output"""
    rnd = random.Random(7)
    vi = fp_oracle.enc_qvarint
    seeds = [record(*h2_items([(3, 100), (0x0a0a, 0)] * 30, 5, [(3, 0, 0, 200)] * 60, "masp"))]
    seeds += [record((H3_UNI, bytes(8)), (H3_SETTINGS, vi(6) + vi(123)), (H3_CTRL, bytes(8)), (H3_HEADERS, shape(lib, fs)))
              for fs in field_sections()]
    sections = field_sections()
    ours = kvl([("cookie", "a=1; b=2"), ("accept-language", "en"), ("x", "y")])
    for _ in range(20000):
        d = bytearray(rnd.choice(seeds))
        for _ in range(rnd.randrange(1, 6)):
            d[rnd.randrange(len(d))] = rnd.choice([0, 1, 0x7f, 0x80, 0xff, rnd.randrange(256)])
        d = bytes(d[:rnd.randrange(len(d) + 1)])
        assert len(render(lib, "xngin_h2fp", d) or "") < 2000
        assert len(render(lib, "xngin_h3fp", d, 0) or "") < 2000
        fs = bytearray(rnd.choice(sections))
        for _ in range(rnd.randrange(4)):
            fs[rnd.randrange(len(fs))] = rnd.randrange(256)
        shape(lib, bytes(fs[:rnd.randrange(len(fs) + 1)]) + bytes(rnd.choice([0, 0, 0, 3000])))
        k = bytearray(ours)
        k[rnd.randrange(len(k))] = rnd.randrange(256)
        keep, s = exact(bytes(k))
        keep2, m = exact(b"GET")
        raw, f = Buf(), Filter()
        lib.xngin_ja4h(m, 1, 1, s, 0, C.create_string_buffer(52), C.byref(raw), C.byref(f))
        lib.xbuf_free(C.byref(raw))
        pkt = bytearray(ja4t.mk_syn(options=b"\x02\x04\x05\xb4\x01\x03\x03\x07"))
        pkt[rnd.randrange(len(pkt))] = rnd.randrange(256)
        c_ja4t(lib, bytes(pkt))
