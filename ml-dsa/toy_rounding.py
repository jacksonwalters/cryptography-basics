"""Coefficient rounding shared by the scalar and polynomial ML-DSA lessons."""

Q = 41
GAMMA2 = 5
BUCKET_WIDTH = 2 * GAMMA2
BUCKET_COUNT = (Q - 1) // BUCKET_WIDTH


def decompose(value):
    """Return the high part and centered remainder, including wrap at q - 1."""
    residue = value % Q
    low = (residue + GAMMA2 - 1) % BUCKET_WIDTH - GAMMA2 + 1
    if residue - low == Q - 1:
        return 0, low - 1
    return (residue - low) // BUCKET_WIDTH, low


def make_hint(correction, value):
    """Return one bit indicating whether the correction changes the high part."""
    return int(decompose(value)[0] != decompose(value + correction)[0])


def use_hint(hint, value):
    """Recover the high part using the bit and the local remainder's sign."""
    high, low = decompose(value)
    if hint == 0:
        return high
    step = 1 if low > 0 else -1
    return (high + step) % BUCKET_COUNT
