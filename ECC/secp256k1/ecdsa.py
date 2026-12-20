"""Educational secp256k1 ECDSA. Variable-time arithmetic, disposable keys only."""

import hashlib

from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

if __package__:
    from . import secp256k1 as ec
    from .bitcoin_addresses import hash160
else:
    import secp256k1 as ec
    from bitcoin_addresses import hash160


def sign_digest(d, digest):
    """Sign an already hashed 32-byte digest and return a low-s (r, s) pair."""
    if not 1 <= d < ec.n or len(digest) != 32:
        raise ValueError("Expected a valid private scalar and a 32-byte digest")

    z = int.from_bytes(digest, "big")
    while True:
        k = ec.generate_private_key()
        R = ec.scalar_mul(k, ec.G)
        r = R[0] % ec.n
        if r == 0:
            continue
        s = pow(k, -1, ec.n) * (z + r * d) % ec.n
        if s:
            return r, min(s, ec.n - s)


def verify_digest(Q, digest, signature):
    """Verify an integer pair against a curve point and a 32-byte digest."""
    if len(digest) != 32 or not ec.is_valid_public_key(Q):
        return False
    r, s = signature
    if not (1 <= r < ec.n and 1 <= s < ec.n):
        return False

    z = int.from_bytes(digest, "big")
    w = pow(s, -1, ec.n)
    u1 = z * w % ec.n
    u2 = r * w % ec.n
    X = ec.add(ec.scalar_mul(u1, ec.G), ec.scalar_mul(u2, Q))
    return X is not ec.O and X[0] % ec.n == r


def verify_p2wpkh(preimage, program, public_key, witness_sig):
    """Check a BIP 143 SIGHASH_ALL example against a supplied 20-byte program.

    The caller supplies the serialized signing preimage, including the hash
    type. This does not reconstruct the preimage or validate a transaction.
    """
    if not preimage.endswith(b"\x01\x00\x00\x00") or witness_sig[-1:] != b"\x01":
        return False
    if hash160(public_key) != program:
        return False
    try:
        Q = ec.decompress(public_key)
        signature = decode_dss_signature(witness_sig[:-1])
    except ValueError:
        return False
    digest = hashlib.sha256(hashlib.sha256(preimage).digest()).digest()
    return verify_digest(Q, digest, signature)
