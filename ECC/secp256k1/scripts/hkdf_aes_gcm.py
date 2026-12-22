"""Educational HMAC, HKDF and AES-256-GCM packets for the ECDH demo."""

import hashlib
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BLOCK_SIZE = hashlib.sha256().block_size
HASH_LEN = hashlib.sha256().digest_size
IPAD = b"\x36" * BLOCK_SIZE
OPAD = b"\x5c" * BLOCK_SIZE
PROTOCOL = b"ecdh-demo/v1/AES-256-GCM/"


def H(data):
    return hashlib.sha256(data).digest()


def normalize_key(K):
    if len(K) > BLOCK_SIZE:
        K = H(K)

    return K + b"\x00" * (BLOCK_SIZE - len(K))


def xor_bytes(x, y):
    if len(x) != len(y):
        raise ValueError("Byte strings must have equal length")

    return bytes(a ^ b for a, b in zip(x, y))


def hmac_sha256(K, M):
    K0 = normalize_key(K)

    K_inner = xor_bytes(K0, IPAD)
    K_outer = xor_bytes(K0, OPAD)

    inner_hash = H(K_inner + M)
    outer_hash = H(K_outer + inner_hash)

    return outer_hash


def hkdf_extract(salt, ikm):
    if salt is None:
        salt = bytes(HASH_LEN)

    return hmac_sha256(salt, ikm)


def hkdf_expand(prk, info, length):
    hash_len = HASH_LEN

    if len(prk) < hash_len:
        raise ValueError("PRK is too short")

    if not 0 <= length <= 255 * hash_len:
        raise ValueError("Invalid output length")

    # Number of HMAC blocks required
    N = (length + hash_len - 1) // hash_len

    T = b""
    OKM = bytearray()

    for i in range(1, N + 1):
        T = hmac_sha256(prk, T + info + bytes([i]))
        OKM.extend(T)

    return bytes(OKM[:length])


def reference_hkdf(ikm, salt, info, length):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info
    ).derive(ikm)


def derive_directional_keys(shared_secret, salt, pk_A, pk_B):
    """Return (Alice to Bob, Bob to Alice) using Alice-first compressed keys."""
    if len(pk_A) != 33 or len(pk_B) != 33:
        raise ValueError("Expected two compressed public keys")
    prk = hkdf_extract(salt, shared_secret)
    return (
        hkdf_expand(prk, PROTOCOL + b"A->B" + pk_A + pk_B, 32),
        hkdf_expand(prk, PROTOCOL + b"B->A" + pk_A + pk_B, 32),
    )


def _aes256(key):
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    return AESGCM(key)


def encrypt(key, plaintext, aad):
    """Return nonce || ciphertext || tag, using a fresh 12-byte nonce."""
    nonce = secrets.token_bytes(12)
    return nonce + _aes256(key).encrypt(nonce, plaintext, aad)


def decrypt(key, packet, aad):
    """Authenticate a packet and return plaintext. InvalidTag signals failure."""
    if len(packet) < 28:
        raise ValueError("Missing nonce or authentication tag")
    return _aes256(key).decrypt(packet[:12], packet[12:], aad)
