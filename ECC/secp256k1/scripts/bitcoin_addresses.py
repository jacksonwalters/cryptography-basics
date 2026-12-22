"""Bitcoin witness-v0 P2WPKH scripts and Bech32 addresses (BIP 141/173)."""

import hashlib

if __package__:
    from . import secp256k1 as ec
else:
    import secp256k1 as ec


def hash160(data):
    sha256_hash = hashlib.sha256(data).digest()
    return hashlib.new("ripemd160", sha256_hash).digest()


CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bytes_to_5bits(data):
    bits = "".join(f"{byte:08b}" for byte in data)

    # Pad to a multiple of five bits
    bits += "0" * (-len(bits) % 5)

    return [
        int(bits[i:i+5], 2)
        for i in range(0, len(bits), 5)
    ]


def hrp_expand(hrp):
    return (
        [ord(c) >> 5 for c in hrp]
        + [0]
        + [ord(c) & 31 for c in hrp]
    )


GEN = [
    0x3b6a57b2,
    0x26508e6d,
    0x1ea119fa,
    0x3d4233dd,
    0x2a1462b3
]


def bech32_polymod(values):
    chk = 1

    for v in values:
        top = chk >> 25

        chk = ((chk & 0x1ffffff) << 5) ^ v

        for i in range(5):
            if (top >> i) & 1:
                chk ^= GEN[i]

    return chk


def bech32_create_checksum(hrp, data):
    values = hrp_expand(hrp) + data + [0] * 6

    polymod = bech32_polymod(values) ^ 1

    return [
        (polymod >> (5 * (5 - i))) & 31
        for i in range(6)
    ]


def bech32_encode(hrp, data):
    checksum = bech32_create_checksum(hrp, data)

    combined = data + checksum

    return hrp + "1" + "".join(
        CHARSET[i] for i in combined
    )


def p2wpkh_script(Q):
    """Return the witness-v0 locking script for a curve point."""
    return b"\x00\x14" + hash160(ec.compress(Q))


def p2wpkh_address(Q, hrp="bc"):
    """Encode a compressed public key's hash for mainnet, testnet or regtest."""
    if hrp not in ("bc", "tb", "bcrt"):
        raise ValueError("Unknown Bitcoin network prefix")
    program = hash160(ec.compress(Q))
    return bech32_encode(hrp, [0] + bytes_to_5bits(program))
