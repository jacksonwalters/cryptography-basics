"""Educational secp256k1 arithmetic. Variable-time, for disposable keys only.

Points are canonical (x, y) tuples or O for infinity. ECDH takes a compressed
public key and returns the raw 32-byte shared x-coordinate.
"""

import secrets

p = 2**256 - 2**32 - 977
a = 0
b = 7
O = None
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
h = 1


def sqrt_mod(a, p):
    assert p % 4 == 3

    a %= p
    y = pow(a, (p + 1) // 4, p)

    if (y**2) % p != a:
        return None

    return y


def points_from_x(x):
    x %= p
    rhs = (x**3 + 7) % p

    y = sqrt_mod(rhs, p)

    if y is None:
        return []

    if y == 0:
        return [(x, 0)]

    return [(x, y), (x, -y % p)]


def is_on_curve(P):
    if P is O:
        return True

    x, y = P
    return (y**2 - x**3 - 7) % p == 0


def neg(P):
    if P is O:
        return O

    x, y = P
    return (x, -y % p)


def add(P, Q):
    # Identity
    if P is O:
        return Q
    if Q is O:
        return P

    x1, y1 = P
    x2, y2 = Q

    # Additive inverses
    if x1 == x2 and (y1 + y2) % p == 0:
        return O

    # Tangent
    if P == Q:
        m = (3 * x1**2 * pow(2 * y1, -1, p)) % p

    # Chord
    else:
        m = ((y2 - y1) * pow(x2 - x1, -1, p)) % p

    x3 = (m**2 - x1 - x2) % p
    y3 = (m * (x1 - x3) - y1) % p

    return (x3, y3)


def scalar_mul(k, P):
    if k < 0:
        return scalar_mul(-k, neg(P))

    R = O
    Q = P

    while k > 0:
        if k & 1:
            R = add(R, Q)

        Q = add(Q, Q)
        k >>= 1

    return R


def generate_private_key():
    return secrets.randbelow(n - 1) + 1


def generate_public_key(d):
    if not 1 <= d < n:
        raise ValueError("Invalid private key")

    return scalar_mul(d, G)


def generate_keypair():
    d = generate_private_key()
    Q = generate_public_key(d)

    return d, Q


def is_valid_public_key(Q):
    if Q is O:
        return False

    x, y = Q

    return 0 <= x < p and 0 <= y < p and is_on_curve(Q)


def serialize_uncompressed(Q):
    if not is_valid_public_key(Q):
        raise ValueError("Invalid public key")

    x, y = Q

    return (
        b"\x04"
        + x.to_bytes(32, "big")
        + y.to_bytes(32, "big")
    )


def compress(Q):
    if not is_valid_public_key(Q):
        raise ValueError("Invalid public key")

    x, y = Q

    prefix = b"\x02" if y % 2 == 0 else b"\x03"

    return prefix + x.to_bytes(32, "big")


def decompress(data):
    if len(data) != 33:
        raise ValueError("Invalid compressed key length")

    prefix = data[0]

    if prefix not in (0x02, 0x03):
        raise ValueError("Invalid compressed key prefix")

    x = int.from_bytes(data[1:], "big")

    if x >= p:
        raise ValueError("Invalid x-coordinate")

    rhs = (x**3 + 7) % p

    y = sqrt_mod(rhs, p)

    if y is None:
        raise ValueError("No point exists for this x-coordinate")

    # Select the root with the correct parity
    if y % 2 != prefix % 2:
        y = p - y

    return (x, y)


def deserialize_uncompressed(data):
    if len(data) != 65:
        raise ValueError("Invalid uncompressed key length")

    if data[0] != 0x04:
        raise ValueError("Invalid uncompressed key prefix")

    x = int.from_bytes(data[1:33], "big")
    y = int.from_bytes(data[33:], "big")

    Q = (x, y)

    if not is_valid_public_key(Q):
        raise ValueError("Invalid public key")

    return Q


def ecdh(d, peer_public_key):
    # Validate private key
    if not 1 <= d < n:
        raise ValueError("Invalid private key")

    # Deserialize and validate peer's public key
    Q = decompress(peer_public_key)

    if not is_valid_public_key(Q):
        raise ValueError("Invalid public key")

    # Compute shared point
    S = scalar_mul(d, Q)

    if S is O:
        raise ValueError("Invalid shared point")

    # Extract shared secret
    return S[0].to_bytes(32, "big")
