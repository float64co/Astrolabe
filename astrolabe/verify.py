"""Signature verification for DNSSEC, standard library only.

This checks public signatures and handles no secrets, so it makes no attempt to
run in constant time. Do not reuse it for signing.
"""

import base64
import hashlib


class Unsupported(Exception):
    pass


# DER prefix that PKCS#1 v1.5 puts in front of each digest
RSA_DIGESTS = {
    5: ("sha1", "3021300906052b0e03021a05000414"),
    7: ("sha1", "3021300906052b0e03021a05000414"),
    8: ("sha256", "3031300d060960864801650304020105000420"),
    10: ("sha512", "3051300d060960864801650304020305000440"),
}


def _rsa(algorithm, key, data, signature):
    if key[0]:
        exponent_length, start = key[0], 1
    else:
        exponent_length, start = int.from_bytes(key[1:3], "big"), 3
    e = int.from_bytes(key[start:start + exponent_length], "big")
    n = int.from_bytes(key[start + exponent_length:], "big")
    size = (n.bit_length() + 7) // 8
    name, prefix = RSA_DIGESTS[algorithm]
    tail = bytes.fromhex(prefix) + hashlib.new(name, data).digest()
    s = int.from_bytes(signature, "big")
    if len(signature) != size or s >= n or size < len(tail) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
    return pow(s, e, n).to_bytes(size, "big") == expected


class Curve:
    """A short Weierstrass curve with a = -3."""

    def __init__(self, p, n, b, gx, gy, digest):
        self.p, self.n, self.b, self.g, self.digest = p, n, b, (gx, gy), digest

    def add(self, a, c):
        if a is None:
            return c
        if c is None:
            return a
        p = self.p
        if a[0] == c[0]:
            if (a[1] + c[1]) % p == 0:
                return None
            slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, p) % p
        else:
            slope = (c[1] - a[1]) * pow(c[0] - a[0], -1, p) % p
        x = (slope * slope - a[0] - c[0]) % p
        return x, (slope * (a[0] - x) - a[1]) % p

    def multiply(self, k, point):
        result = None
        while k:
            if k & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            k >>= 1
        return result

    def verify(self, key, data, signature):
        size = (self.p.bit_length() + 7) // 8
        if len(key) != 2 * size or len(signature) != 2 * size:
            return False
        q = int.from_bytes(key[:size], "big"), int.from_bytes(key[size:], "big")
        if (q[1] ** 2 - q[0] ** 3 + 3 * q[0] - self.b) % self.p:
            return False  # not a point on the curve
        r, s = int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
        if not (0 < r < self.n and 0 < s < self.n):
            return False
        z = int.from_bytes(hashlib.new(self.digest, data).digest(), "big")
        w = pow(s, -1, self.n)
        point = self.add(self.multiply(z * w % self.n, self.g), self.multiply(r * w % self.n, q))
        return point is not None and point[0] % self.n == r


P256 = Curve(
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    "sha256")
P384 = Curve(
    2**384 - 2**128 - 2**96 + 2**32 - 1,
    int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
        "581a0db248b0a77aecec196accc52973", 16),
    int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
        "c656398d8a2ed19d2a85c8edd3ec2aef", 16),
    int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
        "5502f25dbf55296c3a545e3872760ab7", 16),
    int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
        "0a60b1ce1d7e819d7a431d7c90ea0e5f", 16),
    "sha384")


# Ed25519, following RFC 8032
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P


def _ed_add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    e1, e2 = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    c, d = 2 * t1 * t2 * D % P, 2 * z1 * z2 % P
    e, f, g, h = e2 - e1, d - c, d + c, e2 + e1
    return e * f % P, g * h % P, f * g % P, e * h % P


def _ed_multiply(k, point):
    result = (0, 1, 1, 0)
    while k:
        if k & 1:
            result = _ed_add(result, point)
        point = _ed_add(point, point)
        k >>= 1
    return result


def _ed_point(raw):
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = _ed_point((4 * pow(5, -1, P) % P).to_bytes(32, "little"))


def _ed25519(key, data, signature):
    if len(key) != 32 or len(signature) != 64:
        return False
    a, r = _ed_point(key), _ed_point(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + key + data).digest(), "little") % L
    left, right = _ed_multiply(s, BASE), _ed_add(r, _ed_multiply(h, a))
    return ((left[0] * right[2] - right[0] * left[2]) % P == 0
            and (left[1] * right[2] - right[1] * left[2]) % P == 0)


def verify(algorithm, key, data, signature):
    """Check a DNSSEC signature. key and signature are in DNSKEY/RRSIG form."""
    try:
        if algorithm in RSA_DIGESTS:
            return _rsa(algorithm, key, data, signature)
        if algorithm in (13, 14):
            return (P256 if algorithm == 13 else P384).verify(key, data, signature)
        if algorithm == 15:
            return _ed25519(key, data, signature)
    except (ValueError, IndexError, OverflowError):
        return False
    raise Unsupported(f"algorithm {algorithm} is not supported")
