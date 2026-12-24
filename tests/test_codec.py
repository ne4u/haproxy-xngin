"""xnap.c and ja4.c on their own, against nginx-xngin's codec and vectors."""
import ctypes as C
import json
import os
import random
import struct
import subprocess
from pathlib import Path

import pytest

import lab  # noqa: F401 (puts the harness on sys.path)
import ja4 as oracle
import xnap

ADDON = lab.ROOT / "addon"


class Str(C.Structure):
    _fields_ = [("p", C.c_void_p), ("n", C.c_size_t)]

    def get(self):
        return C.string_at(self.p, self.n) if self.p else None


class Frame(C.Structure):
    _fields_ = [("type", C.c_uint8), ("flags", C.c_uint32), ("sid", C.c_uint64),
                ("fid", C.c_uint64), ("payload", Str)]


class Verdict(C.Structure):
    _fields_ = [("action", C.c_int), ("has_status", C.c_int), ("has_score", C.c_int),
                ("body_stream", C.c_int), ("status", C.c_int64), ("score", C.c_int64)] + [
        (n, Str) for n in ("body", "content_type", "location", "reason", "hdr_set", "hdr_unset",
                           "res_hdr_set", "res_hdr_unset", "vars", "res_body", "req_body",
                           "req_uri", "req_args")] + [("cache_ttl", C.c_uint64)]


@pytest.fixture(scope="module")
def lib(tmp_path_factory):
    so = tmp_path_factory.mktemp("c") / "x.so"
    if "LD_PRELOAD" in os.environ:      # the sanitizer's runtime cannot vfork
        subprocess._USE_VFORK = False
    subprocess.run(["gcc", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", so,
                    *os.environ.get("XNGIN_CFLAGS", "").split(),
                    ADDON / "xnap.c", ADDON / "ja4.c", "-lcrypto"], check=True,
                   env={k: v for k, v in os.environ.items() if k != "LD_PRELOAD"})
    L = C.CDLL(str(so))
    L.xngin_ja4.restype = C.c_size_t
    L.xngin_ja4.argtypes = [C.c_char_p, C.c_size_t, C.c_char, C.c_char_p, C.c_char_p]
    return L


def frame(L, data, cap=16384):
    # an exact-size copy, so that a read past the end is one for real
    buf = (C.c_char * max(len(data), 1)).from_buffer_copy(data or b"\0")
    f, used = Frame(), C.c_size_t()
    ret = L.xnap_frame_get(buf, C.c_size_t(len(data)), C.c_size_t(cap), C.byref(f), C.byref(used))
    return ret, f, used.value, buf


def verdict(L, payload):
    buf = (C.c_char * max(len(payload), 1)).from_buffer_copy(payload or b"\0")
    v = Verdict()
    ret = L.xnap_verdict_get(Str(C.addressof(buf), len(payload)), C.byref(v))
    v.keep = buf
    return ret, v


def vectors():
    p = Path(os.environ.get("XNGIN_VECTORS", Path(lab.HARNESS).parent / "conformance/vectors.json"))
    if not p.exists():
        pytest.skip(f"no {p}")
    return json.loads(p.read_text())["vectors"]


def test_shared_vectors(lib):
    n = 0
    for v in vectors():
        if v["kind"] not in ("frame", "malformed-frame"):
            continue
        raw = bytes.fromhex(v["hex"])
        ret, f, used, _keep = frame(lib, raw)
        assert ret == 1 and used == len(raw), v["name"]
        assert f.type == v["ftype"]
        if v["kind"] == "frame":
            assert (f.flags, f.sid, f.fid) == (v["flags"], v["sid"], v["fid"])
        for cut in range(len(raw)):
            assert frame(lib, raw[:cut])[0] == 0, (v["name"], cut)
        if f.type != xnap.FT_VERDICT:
            continue
        n += 1
        ret, got = verdict(lib, f.payload.get())
        assert (ret < 0) == (v["kind"] == "malformed-frame"), v["name"]
        if ret < 0:
            continue
        want = dict(v["expect_kv"])
        assert got.action == {"allow": 1, "deny": 2, "redirect": 3}[want["action"]]
        assert (got.status if got.has_status else None) == want.get("status")
        for name in ("location", "reason"):
            assert getattr(got, name).get() == (want[name].encode() if name in want else None)
        for name in ("body", "res-body", "req-body"):
            w = bytes.fromhex(want[name]["$bytes"]) if name in want else None
            assert getattr(got, name.replace("-", "_")).get() == w
        assert bool(got.body_stream) == bool(want.get("body-stream"))
    assert n >= 7


def test_wrong_types_neither_set_nor_clear(lib):
    kv = xnap.enc_kv
    uint = xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(7))
    names = {"action": "action", "location": "location", "res-body": "res_body", "body": "body",
             "hdr-set": "hdr_set", "req-body": "req_body", "content-type": "content_type"}
    for name, attr in names.items():
        good = [("k", "v")] if name == "hdr-set" else "allow"
        bad = "str" if name == "hdr-set" else uint
        ret, v = verdict(lib, bytes(kv(name, bad)))
        assert ret == 0
        assert (v.action == 0) if name == "action" else getattr(v, attr).get() is None
        ret, v = verdict(lib, bytes(kv(name, good) + kv(name, bad)))
        assert ret == 0
        assert (v.action == 1) if name == "action" else getattr(v, attr).get() is not None
    ret, v = verdict(lib, bytes(kv("location", "a\r\nb") + kv("action", "redirect")))
    assert ret == 0 and v.action == 0 and v.location.get() is None


def test_mutated_frames_never_crash(lib):
    rnd = random.Random(7)
    seeds = [bytes.fromhex(v["hex"]) for v in vectors() if "frame" in v["kind"]]
    for _ in range(20000):
        b = bytearray(rnd.choice(seeds))
        for _ in range(rnd.randint(1, 4)):
            k = rnd.randrange(3)
            if k == 0 and b:
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            elif k == 1 and b:
                del b[rnd.randrange(len(b)):]
            else:
                b[rnd.randrange(len(b) + 1):0] = bytes([rnd.choice((0, 0x7f, 0x80, 0xff))])
        ret, f, used, _keep = frame(lib, bytes(b))
        if ret == 1:
            assert used <= len(b)
            verdict(lib, f.payload.get() or b"")


def ch(ciphers, exts, legacy=0x0303):
    e = b"".join(struct.pack(">HH", t, len(d)) + d for t, d in exts)
    body = (struct.pack(">H", legacy) + b"\0" * 32 + b"\0"
            + struct.pack(">H", 2 * len(ciphers)) + b"".join(struct.pack(">H", c) for c in ciphers)
            + b"\1\0" + (struct.pack(">H", len(e)) + e if exts is not None and exts != [] else b""))
    return b"\1" + len(body).to_bytes(3, "big") + body


def ja4(lib, raw, t="t"):
    out, one = C.create_string_buffer(37), C.create_string_buffer(37)
    buf = (C.c_char * len(raw)).from_buffer_copy(raw)
    n = lib.xngin_ja4(C.cast(buf, C.c_char_p), len(raw), t.encode(), out, one)
    return (out.value.decode(), one.value.decode()) if n else None


def test_ja4_against_the_oracle(lib):
    rnd = random.Random(4)
    grease = [0x0a0a, 0x1a1a, 0xfafa]
    alpns = [b"\0\3\2h2", b"\0\x0c\2h2\x08http/1.1", b"\0\2\1x", b"\0\1\0", b"", b"\0\3\2\x1a\x1a",
             b"\0\3\2a-"]
    for i in range(4000):
        ciphers = [rnd.choice(grease + [rnd.randrange(65536)]) for _ in range(rnd.choice((0, 1, 17, 120)))]
        exts = []
        for t in rnd.sample([0, 5, 10, 13, 16, 21, 23, 41, 43, 51, 0xfe0d, 0x4469] + grease, rnd.randint(0, 12)):
            d = bytes(rnd.randrange(256) for _ in range(rnd.randrange(6)))
            if t == 16:
                d = rnd.choice(alpns)
            if t == 13:
                a = [rnd.choice(grease + [0x0403, 0x0804, 0x0401]) for _ in range(rnd.randrange(5))]
                d = struct.pack(">H", 2 * len(a)) + b"".join(struct.pack(">H", x) for x in a)
            if t == 43:
                a = [rnd.choice(grease + [0x0304, 0x0303, 0x0301]) for _ in range(rnd.randrange(1, 5))]
                d = bytes([2 * len(a)]) + b"".join(struct.pack(">H", x) for x in a)
            exts.append((t, d))
        raw = ch(ciphers, exts, rnd.choice((0x0303, 0x0301, 0x0300, 0x1234)))
        t = rnd.choice("tq")
        assert ja4(lib, raw, t) == (oracle.compute_ja4(raw, t)[0], oracle.compute_ja4one(raw, t)[0]), (i, raw.hex())


def test_ja4_of_broken_hellos(lib):
    raw = ch([0x1301, 0x1302], [(0, b"abc"), (43, b"\2\3\4"), (13, b"\0\2\4\3")])
    assert ja4(lib, raw)
    for cut in range(1, len(raw)):
        ja4(lib, raw[:cut])
    rnd = random.Random(5)
    for _ in range(20000):
        b = bytearray(raw)
        for _ in range(3):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        ja4(lib, bytes(b))
