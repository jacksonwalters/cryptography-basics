# ML-DSA signing and verification

Run this lesson from the repository root with Bash and OpenSSL 3.5 or later.

```sh
openssl version
bash examples/ml-dsa/sign-and-verify.sh
```

The script generates an ML-DSA-44 key pair, signs a one-line manifest, and
verifies the detached signature. Expect a successful verification, a signature
size of 2,420 bytes, and an OpenSSL verification failure after the script changes
one byte. The script succeeds as a whole when both checks behave as expected.
It creates fresh keys on each run and removes its temporary files on exit.

## Follow the data

| Operation | Inputs | Output |
| --- | --- | --- |
| Generate | ML-DSA-44 and randomness from OpenSSL | Private key in `signer.pem` |
| Export | `signer.pem` | Public key in `verifier.pem` |
| Sign | `signer.pem` and the exact bytes of `manifest.txt` | Detached binary signature in `manifest.sig` |
| Verify | `verifier.pem`, the message bytes, and `manifest.sig` | Success or failure |

The `-rawin` flag passes the message bytes to pure ML-DSA, which handles its own
hashing. The default context is empty. The `-pubin` flag tells OpenSSL to read
the verification key as a public key. You trust that key in this example because
you exported it from the key you generated. An update service would need to
provision a trusted verification key independently of the downloaded manifest.

## Connect the commands to FIPS 204

1. **Generate the key.** As in ML-KEM, a public seed expands to a polynomial
   matrix `A`. ML-DSA samples short vectors `s1` and `s2` and computes
   `t = A*s1 + s2` modulo `q`. It splits `t` as `t1*2^d + t0`. The public
   key carries the matrix seed and `t1`. The signing key retains the short
   vectors and `t0`.
2. **Sign the message.** Form a message representative that binds the public key,
   context, and message. Sample a temporary mask `y`, compute `w = A*y`, and
   hash the message representative with the high bits of `w`. Expand the
   resulting challenge hash into a sparse polynomial `c` and form
   `z = y + c*s1`. Retry candidates that fail the standard's bounds. The
   signature encodes the challenge hash, `z`, and a hint.
3. **Verify the signature.** Decode the signature, check the response bound,
   and derive `c` from the challenge hash. The verifier calculates
   `A*z - c*t1*2^d`, which expands to `A*y - c*s2 + c*t0`. The secret
   `s1` cancels. The verifier uses the hint to recover the high bits of
   `A*y`, hashes those bits with its own message representative, and compares
   the result with the challenge hash carried in the signature.

The second verification keeps the key and signature fixed. Replacing `1` with
`2` changes the message representative, so the challenge check fails. Try
changing the second `printf` format from `'%s\\n'` to `'%s'` and using
`version=1` again. Predict the result before running it.

## Trace the signing loop

```sh
python3 examples/ml-dsa/signing-loop.py
```

The Python example starts with one scalar coefficient, small parameters, and
a fixed challenge to make the arithmetic visible. It then runs a complete toy
round with a hash-derived challenge. Real ML-DSA uses vectors of ring
polynomials and packs the challenge hash, response, and hint into the signature.

### Why the signer retries

- **Response bound.** In `z = y + c*s1`, adding `c*s1` shifts the distribution
  of the mask `y`. The endpoints of that shifted distribution depend on the
  secret. FIPS 204 bounds every coefficient of `c*s1` by `beta` and accepts
  only responses with `|z| < gamma1 - beta` in every coefficient. For a fixed
  shift and uniform mask, each response in that common interior has exactly
  one preimage. The script enumerates the masks for shifts of −2 and +2 and
  shows how both give the same uniform interior. This illustrates the response
  check in isolation. In ML-DSA, the challenge is derived from the commitment.
- **Rounding margin.** The signer committed to `HighBits(w)`. It checks that
  `LowBits(w - c*s2)` is strictly inside `gamma2 - beta` coefficientwise.
  Since `c*s2` is bounded by `beta`, adding it back stays within the rounding
  bucket, giving `HighBits(w - c*s2) = HighBits(w)`.
- **Hint bounds.** ML-DSA also rejects if any coefficient of `c*t0` has
  magnitude at least `gamma2` or if more than `omega` hint bits are set.
  These checks bound the correction and keep the sparse hint within its
  encoding budget. In the scalar model `c*t0` is always −3 and there is
  only one hint bit, so the trace focuses on the first two checks.

### What one hint bit tells the verifier

The verifier computes `r = A*z - c*t1*2^d = w - c*s2 + c*t0`. The signer
uses `MakeHint(-c*t0, r)` to say whether removing `c*t0` changes the high
part. A zero bit keeps the current high part. With a one bit, the verifier
moves one bucket up if `LowBits(r) > 0` and one down otherwise, wrapping
the bucket index modulo the bucket count.

In the final trace row, the signer has `w = 29`, whose high part is 3.
The verifier sees `r = 25 = 2*10 + 5`, whose high part is 2. The signer
knows the correction is +3 and observes that `HighBits(28)` is 3, so it
sets the hint bit. The verifier sees the positive remainder +5 and moves
from bucket 2 to bucket 3. In real verification, those recovered high
parts go into the hash that must match the signature's challenge hash.

Try evaluating `use_hint(1, 26)`. Compare the result with `use_hint(1, 25)`.
These adjacent residues fall on opposite sides of a rounding boundary.

### Sign and verify a message end to end

The second half of the script signs the exact bytes `b"version=2\n"`.
For each mask, it computes `w = A*y` and hashes a demo-specific tag, the
SHA-256 digest of the message, and the one-byte encoding of `HighBits(w)`.
It uses one bit of the resulting hash to choose the scalar `c` from
`{-1, +1}`. The signature carries the **full challenge hash**, the accepted
response `z`, and the hint bit. The trace displays only hash prefixes.

| Mask `y` | Commitment | Challenge `c` | Result |
| ---: | ---: | ---: | --- |
| 8 | 3 | +1 | Reject `z = 9` |
| 3 | 1 | −1 | Reject `LowBits(w - c*s2) = 3` |
| −3 | 3 | +1 | Accept `z = -2`, hint 1 |

The verifier takes `c = +1` from the signature's hash. With public values
`A = 4` and `t1*2^d = 8`, it computes `r = (4*(-2) - 8) mod 41 = 25`.
The hint recovers commitment 3. Rehashing that commitment and the original
message gives the full hash carried in the signature, so verification succeeds.

With `b"version=1\n"` and the same signature, the verifier still gets
`c = +1`, `r = 25`, and commitment 3. The fresh hash changes because the
message changed. Verification compares the full digests and rejects. As an
exercise, replace the final input with `b"version=2"` to test the newline by
itself.

The fixed masks, SHA-256 inputs, and one-bit challenge mapping are teaching
choices. FIPS 204 derives masks from a private seed and counter, binds the
public key and message context into its message representative, and uses
SHAKE256 and a sparse polynomial challenge.

[FIPS 204, algorithms 6–8 and 36–40](https://csrc.nist.gov/pubs/fips/204/final) ·
[OpenSSL pkeyutl documentation](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)

## Move from scalars to a polynomial ring

```sh
python3 -B examples/ml-dsa/polynomial-ring.py
```

The script uses one element of `Z_41[x]/(x^4 + 1)`. A tuple lists the
coefficients of `1, x, x², x³` in that order. Multiplication folds terms
of degree four or higher back with a minus sign because `x^4 = -1`.
The trace keeps small products such as `c*s1` in signed integer form so
the bounds are easy to check by eye.

The hash of the message and the four commitment coefficients selects
two distinct challenge positions and their signs. In the accepted
attempt, `c = x² - x³` and `s1 = 1 + x²`, so

```text
c*s1 = x² - x³ + x⁴ - x⁵
     = -1 + x + x² - x³
```

The two nonzero challenge coefficients give four nonzero coefficients
in this product. Add them to the mask `(0, -8, 5, -1)` to get
`z = (-1, -7, 6, -2)`.

| Attempt | What to look for |
| --- | --- |
| 1 | At index 1, `z = -9` fails the strict response bound `abs(z) < 8`. |
| 2 | Indices 0 and 1 have low parts −4 and 3. Both fail the strict rounding margin `abs(low) < 3`. |
| 3 | The first checks pass, but index 3 of `c*t0` is 7, exceeding the strict correction bound `abs(c*t0) < 5`. |
| 4 | All bounds pass. The hint `(0, 0, 0, 1)` has weight 1, within the toy limit of 2. |

In the verification table, index 3 is the only one with a correction.
The public calculation gives `r[3] = 6 = 1*10 - 4`. The set hint and
negative remainder tell the verifier to step down from high part 1 to 0.
The other three high parts stay as they are. The recovered commitment
`(0, 1, 1, 0)` recreates the original challenge hash. Changing the message
leaves these coefficient rows identical and changes the final hash check.

This model uses fixed masks, a four-coefficient ring, and a simple
SHA-256-based challenge mapping. FIPS 204 uses degree-256 ring elements
in module vectors, SHAKE256-based sampling, and encoded signatures.

[FIPS 204, algorithms 7–8 and 36–40](https://csrc.nist.gov/pubs/fips/204/final)
