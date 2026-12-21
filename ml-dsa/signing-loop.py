"""Trace signing and verification in a scalar model of ML-DSA."""

from hashlib import sha256

from toy_rounding import GAMMA2, Q, decompose, make_hint, use_hint

# A*s1 + s2 = 5 = 1*8 + (-3).
A = 4
S1 = 1
S2 = 1
PUBLIC_T = 8  # t1 * 2^d
T0 = -3

GAMMA1 = 10
BETA = 2


def show_response_distribution():
    # A uniform mask gives each candidate response in the shifted range one
    # preimage. The strict cutoff keeps a common range for either shift.
    masks = range(1 - GAMMA1, GAMMA1 + 1)
    print("Response distributions for two fixed c*s1 values")
    for shift in (-BETA, BETA):
        responses = [mask + shift for mask in masks]
        accepted = [z for z in responses if abs(z) < GAMMA1 - BETA]
        print(f"  c*s1={shift:+}: before [{min(responses)}, {max(responses)}], "
              f"after [{min(accepted)}, {max(accepted)}]")
        assert accepted == list(range(1 - GAMMA1 + BETA, GAMMA1 - BETA))


def challenge_hash(message, commitment):
    """Hash a fixed-width message digest and a one-byte commitment."""
    message_digest = sha256(message).digest()
    return sha256(b"ML-DSA scalar demo\x00" + message_digest + bytes([commitment])).digest()


def challenge_from_hash(digest):
    """Map a digest to a scalar challenge of either +1 or -1."""
    return 1 if digest[0] & 1 else -1


def trace_attempt(mask, challenge):
    """Return the response and hint for an accepted candidate."""
    w = A * mask % Q
    z = mask + challenge * S1
    if abs(z) >= GAMMA1 - BETA:
        print(f"  y={mask:+}: reject response z={z}")
        return None

    target = decompose(w)[0]
    adjusted = (w - challenge * S2) % Q
    _, low = decompose(adjusted)
    if abs(low) >= GAMMA2 - BETA:
        print(f"  y={mask:+}: reject LowBits(w - c*s2)={low}")
        return None

    correction = challenge * T0
    r = (adjusted + correction) % Q
    hint = make_hint(-correction, r)
    high, low = decompose(r)
    recovered = use_hint(hint, r)
    print(f"  y={mask:+}: accept z={z}, HighBits(w)={target}, "
          f"r={r}, (high, low)=({high}, {low}), hint={hint}, recovered={recovered}")
    assert recovered == target
    return z, hint


def sign(message, masks):
    """Try the supplied teaching masks and return (challenge hash, z, hint)."""
    for mask in masks:
        commitment = decompose(A * mask)[0]
        digest = challenge_hash(message, commitment)
        challenge = challenge_from_hash(digest)
        print(f"  commitment={commitment}, hash={digest.hex()[:12]}..., c={challenge:+}")
        candidate = trace_attempt(mask, challenge)
        if candidate is not None:
            z, hint = candidate
            return digest, z, hint
    raise ValueError("the example ran out of masks")


def verify(message, signature, matrix, public_t):
    """Check a signature using only the message, signature, and public key."""
    digest, z, hint = signature
    if (len(digest) != sha256().digest_size
            or abs(z) >= GAMMA1 - BETA
            or hint not in (0, 1)):
        return False

    challenge = challenge_from_hash(digest)
    r = (matrix * z - challenge * public_t) % Q
    commitment = use_hint(hint, r)
    expected_digest = challenge_hash(message, commitment)
    valid = expected_digest == digest
    print(f"  message={message!r}, c={challenge:+}, r={r}, commitment={commitment}")
    print(f"  signed hash={digest.hex()[:12]}..., computed hash={expected_digest.hex()[:12]}...")
    print(f"  accepted={valid}")
    return valid


if __name__ == "__main__":
    show_response_distribution()
    print("\nIllustrative attempts with c=+1")
    for mask in (8, 2, 0, -3):
        trace_attempt(mask, challenge=1)

    message = b"version=2\n"
    print(f"\nSigning {message!r}")
    signature = sign(message, masks=(8, 3, -3))
    print("\nVerifying the original message")
    if not verify(message, signature, A, PUBLIC_T):
        raise SystemExit("the original message should verify")
    print("\nVerifying a changed message with the same signature")
    if verify(b"version=1\n", signature, A, PUBLIC_T):
        raise SystemExit("the changed message should fail verification")
