"""SHA-256 and ECDSA over secp256k1, written from scratch (no crypto libraries)."""
import secrets

# ---------------- SHA-256 (FIPS 180-4) ----------------
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
M32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def sha256(data: bytes) -> bytes:
    # Padding: 0x80, zeros, then the message length in bits as 8 bytes.
    data = bytearray(data)
    bitlen = len(data) * 8
    data.append(0x80)
    data.extend(b"\x00" * ((56 - len(data) % 64) % 64))
    data.extend(bitlen.to_bytes(8, "big"))

    h = H0[:]
    for chunk in range(0, len(data), 64):
        w = [int.from_bytes(data[chunk + i:chunk + i + 4], "big") for i in range(0, 64, 4)]
        for t in range(16, 64):
            s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
            s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
        a, b, c, d, e, f, g, hh = h
        for t in range(64):
            t1 = (hh + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t]) & M32
            t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & M32
            a, b, c, d, e, f, g, hh = (t1 + t2) & M32, a, b, c, (d + t1) & M32, e, f, g
        h = [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return b"".join(x.to_bytes(4, "big") for x in h)


# ---------------- ECDSA over secp256k1 ----------------
P = 2**256 - 2**32 - 977  # field prime
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # group order
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def point_add(p1, p2):
    """Add two curve points (None is the point at infinity)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        m = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return x3, (m * (x1 - x3) - y1) % P


def point_mul(k, point=G):
    """k * point by double-and-add."""
    result = None
    while k:
        if k & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        k >>= 1
    return result


def generate_private_key() -> int:
    return secrets.randbelow(N - 1) + 1


def public_key(priv: int) -> str:
    """Public key as hex of x || y (64 bytes)."""
    x, y = point_mul(priv)
    return f"{x:064x}{y:064x}"


def sign(priv: int, msg_hash: bytes) -> str:
    """Signature as hex of r || s."""
    z = int.from_bytes(msg_hash, "big")
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = point_mul(k)[0] % N
        s = pow(k, -1, N) * (z + r * priv) % N
        if r and s:
            return f"{r:064x}{s:064x}"


def verify(pub: str, msg_hash: bytes, sig: str) -> bool:
    try:
        q = (int(pub[:64], 16), int(pub[64:], 16))
        r, s = int(sig[:64], 16), int(sig[64:], 16)
        if len(pub) != 128 or len(sig) != 128 or not (0 < r < N and 0 < s < N):
            return False
        z = int.from_bytes(msg_hash, "big")
        w = pow(s, -1, N)
        point = point_add(point_mul(z * w % N), point_mul(r * w % N, q))
        return point is not None and point[0] % N == r
    except (ValueError, TypeError):
        return False
