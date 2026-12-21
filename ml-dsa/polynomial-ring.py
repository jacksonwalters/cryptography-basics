"""Trace one toy ML-DSA ring element in Z_41[x]/(x^4 + 1)."""

from hashlib import sha256

from toy_rounding import GAMMA2, Q, decompose, make_hint, use_hint

N = 4
GAMMA1 = 10
BETA = 2
OMEGA = 2

# Tuples store coefficients in order (constant, x, x^2, x^3).
A = (4, 1, 0, 0)
S1 = (1, 0, 1, 0)
S2 = (1, 0, 0, 0)
# A*S1 + S2 = (5, 1, 4, 1) = PUBLIC_T + T0.
PUBLIC_T = (8, 0, 0, 0)
T0 = (-3, 1, 4, 1)


def multiply(left, right):
    """Multiply signed coefficients, reducing x^4 to -1 before reducing mod q."""
    product = [0] * N
    for i, left_coefficient in enumerate(left):
        for j, right_coefficient in enumerate(right):
            term = left_coefficient * right_coefficient
            degree = i + j
            if degree < N:
                product[degree] += term
            else:
                product[degree - N] -= term
    return tuple(product)


def commitment_hash(message, commitment):
    """Bind the message digest and the four encoded commitment coefficients."""
    return sha256(b"ML-DSA ring demo\x00" + sha256(message).digest() + bytes(commitment)).digest()


def sparse_challenge(digest):
    """Choose two distinct positions and a sign for each from the digest."""
    positions = list(range(N))
    first = positions.pop(digest[0] % N)
    second = positions[digest[1] % (N - 1)]
    challenge = [0] * N
    challenge[first] = 1 if digest[2] & 1 else -1
    challenge[second] = 1 if digest[2] & 2 else -1
    return tuple(challenge)


def sign_attempt(message, mask):
    """Trace an attempt and return its signature if every check passes."""
    w = tuple(value % Q for value in multiply(A, mask))
    commitment = tuple(decompose(value)[0] for value in w)
    digest = commitment_hash(message, commitment)
    c = sparse_challenge(digest)
    cs1 = multiply(c, S1)
    cs2 = multiply(c, S2)
    z = tuple(y + shift for y, shift in zip(mask, cs1))
    adjusted = tuple(value - shift for value, shift in zip(w, cs2))
    low = tuple(decompose(value)[1] for value in adjusted)

    print(f"\ny={mask}, w={w}, commitment={commitment}, c={c}")
    print(" i |    y  cs1    z    w  cs2  low")
    for i, row in enumerate(zip(mask, cs1, z, w, cs2, low)):
        print(f" {i} |" + "".join(f"{value:5d}" for value in row))

    bad_z = [i for i, value in enumerate(z) if abs(value) >= GAMMA1 - BETA]
    bad_low = [i for i, value in enumerate(low) if abs(value) >= GAMMA2 - BETA]
    if bad_z or bad_low:
        print(f"reject: response indices {bad_z}, low-part indices {bad_low}")
        return None

    ct0 = multiply(c, T0)
    r = tuple((value + correction) % Q for value, correction in zip(adjusted, ct0))
    hint = tuple(make_hint(-correction, value) for correction, value in zip(ct0, r))
    print(f"c*t0={ct0}, hint={hint}, hint weight={sum(hint)}")
    bad_correction = [i for i, value in enumerate(ct0) if abs(value) >= GAMMA2]
    if bad_correction or sum(hint) > OMEGA:
        print(f"reject: correction indices {bad_correction}, hint weight {sum(hint)} (limit {OMEGA})")
        return None
    return digest, z, hint


def verify(message, signature, matrix, public_t):
    """Recover each commitment coefficient using only public inputs."""
    digest, z, hint = signature
    if any(abs(value) >= GAMMA1 - BETA for value in z) or sum(hint) > OMEGA:
        return False
    c = sparse_challenge(digest)
    az = multiply(matrix, z)
    ct_public = multiply(c, public_t)
    r = tuple((left - right) % Q for left, right in zip(az, ct_public))
    recovered = tuple(use_hint(bit, value) for bit, value in zip(hint, r))

    print(f"\nVerifying {message!r}")
    print(" i |   r  high  low  hint  recovered")
    for i, (value, bit, result) in enumerate(zip(r, hint, recovered)):
        high, low = decompose(value)
        print(f" {i} | {value:3d} {high:5d} {low:4d} {bit:5d} {result:10d}")

    matches = commitment_hash(message, recovered) == digest
    print(f"challenge hash matches: {matches}")
    return matches


if __name__ == "__main__":
    message = b"version=1\n"
    # Fixed masks make each kind of rejection and the accepted hint reproducible.
    masks = [(-6, -9, -1, -2), (-4, 4, 1, -1), (1, -3, 6, 3), (0, -8, 5, -1)]
    for mask in masks:
        signature = sign_attempt(message, mask)
        if signature is not None:
            break
    else:
        raise SystemExit("the example ran out of masks")

    if not verify(message, signature, A, PUBLIC_T):
        raise SystemExit("the original message should verify")
    if verify(b"version=2\n", signature, A, PUBLIC_T):
        raise SystemExit("the changed message should fail verification")
