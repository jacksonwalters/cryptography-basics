# Cryptography basics

These notebooks, scripts, and labs explore elliptic curves, lattice-based
cryptography, homomorphic encryption, and TLS 1.3. My current focus is
post-quantum key establishment and digital signatures.

## Repository guide

| Topic | Where to start |
| --- | --- |
| Elliptic curves | [ECC examples](ECC/ecc_examples.ipynb) and the [secp256k1 series](#secp256k1-in-python) |
| Lattice and polynomial arithmetic | [LLL basis reduction](LLL_algorithm/LLL_algorithm.ipynb) and the [number theoretic transform](NTT/number_theoretic_transform.ipynb) |
| Lattice-based encryption | [NTRU](NTRU/), [Ring-LWE](ring-LWE/), and [Module-LWE](module-LWE/) |
| Key encapsulation | [ML-KEM foundations](ml-kem/00-foundations.ipynb) and [Kyber in Python](kyber-py/kyber-py.ipynb) |
| Digital signatures | [ML-DSA notebooks](ml-dsa/) and [Lamport one-time signatures](slh-dsa/lamport.ipynb) |
| Secure transport | [TLS 1.3 handshake and proxy labs](tls13/README.md) |
| Fully homomorphic encryption | [Examples with Concrete](FHE_concrete/fhe_examples_concrete.ipynb) |

## Learning goals

The goal is to understand FIPS 203, 204, and 205 well enough to trace each
algorithm from its inputs to its encoded outputs, explain the design choices,
and check an implementation against published test vectors.

### [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · ML-KEM

Read the [six-page ML-KEM overview (PDF)](ml-kem/docs/ML-KEM-overview.pdf).
The notebooks run independently with Python 3.9+. Lessons 4 and 7 also use OpenSSL 3.5+.

0. [Foundations](ml-kem/00-foundations.ipynb)
1. [Learning With Errors and Module-LWE](ml-kem/01-lwe-and-module-lwe.ipynb)
2. [SHAKE, SampleNTT, and centered binomial sampling](ml-kem/02-shake-and-sampling.ipynb)
3. [Compression, decompression, and message encoding](ml-kem/03-compression-and-encoding.ipynb)
4. [K-PKE key generation](ml-kem/04-k-pke-key-generation.ipynb)
5. [K-PKE encryption and decryption](ml-kem/05-k-pke-encryption.ipynb)
6. [The Fujisaki–Okamoto transform](ml-kem/06-fujisaki-okamoto.ipynb)
7. [ML-KEM from start to finish](ml-kem/07-ml-kem.ipynb)

The final lesson checks both directions of a Python–OpenSSL key exchange
for ML-KEM-512, ML-KEM-768, and ML-KEM-1024.

### [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · ML-DSA

Read the [eight-page ML-DSA walkthrough (PDF)](ml-dsa/docs/ML-DSA-overview.pdf), then start
with the worked examples in lesson 0 or jump directly to key generation.
The final lesson uses OpenSSL 3.5+ for signing and Python for independent verification.

0. [Foundations](ml-dsa/00-foundations.ipynb) — compute a module product by hand and with the NTT.
1. [Key generation and Power2Round](ml-dsa/01-key-generation.ipynb) — reconstruct the ML-DSA-44 public key and compare it with OpenSSL.
2. [Commitments and responses](ml-dsa/02-commitments-and-responses.ipynb) — derive the verifier's equation from the identification protocol.
3. [Fiat–Shamir and sparse challenges](ml-dsa/03-fiat-shamir.ipynb) — bind the message and commitment to a sparse polynomial challenge.
4. [Decompose, HighBits, and LowBits](ml-dsa/04-decompose.ipynb) — trace the rounding rule used for commitments.
5. [Rejection sampling](ml-dsa/05-rejection-sampling.ipynb) — follow the bounds that decide whether the signer retries.
6. [MakeHint and UseHint](ml-dsa/06-makehint-and-usehint.ipynb) — reconstruct the commitment's high bits from the rounded public key.
7. [End-to-end ML-DSA](ml-dsa/07-ml-dsa.ipynb) — parse and verify an OpenSSL signature and account for each byte.

### [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · SLH-DSA

Read the [six-page SLH-DSA overview (PDF)](slh-dsa/docs/SLH-DSA-overview.pdf).

Start with [Lamport one-time signatures](slh-dsa/lamport.ipynb) to see how a
hash function can authenticate a message. Continue with [Winternitz signatures](slh-dsa/winternitz.ipynb)
to explore hash chains and checksums. Then follow a key through a
[Merkle tree and its authentication path](slh-dsa/merkle_trees.ipynb).
Combine both ideas in the [XMSS notebook](slh-dsa/xmss.ipynb) to verify
successive releases against one trusted root. In the [FORS notebook](slh-dsa/fors.ipynb),
use digest bits to select one leaf per tree and reconstruct the forest public key.
Follow that key through [two XMSS layers](slh-dsa/hypertrees.ipynb) to the trusted root.
Finish with [SLH-DSA signing and verification](slh-dsa/slh_dsa.ipynb). Sign a manifest
with OpenSSL 3.5+ and reconstruct the trusted root in Python for SHAKE-128f and SHAKE-128s.

- Trace how the message digest selects the FORS indices, tree, and leaf.
- Show how the verifier reconstructs the FORS public key, then follows
  WOTS+ signatures and Merkle authentication paths through the hypertree.
- Identify the root that must match the public key. Explain what state the
  signer would otherwise need to track in a stateful scheme.

Compare a small-signature and a fast-signing parameter set at the same
security category. Record signature sizes and signing and verification
times under the same conditions. Explain which tradeoff matters most for
a release signed once and verified on many devices.

### TLS 1.3 and hybrid key establishment

Use the [TLS lab](tls13/README.md) to answer a separate question.
**When a connection negotiates hybrid key establishment, what still
depends on classical signatures?**

Run the comparison from the repository root with OpenSSL 3.5 or later.

```sh
bash tls13/compare-groups.sh --trace
```

For each connection, record the selected group, handshake signature, and
certificate verification result. Explain what changed while the ECDSA
certificate stayed fixed. Repeat the comparison on both sides of the
TLS-terminating proxy, then use the private CA exercise to distinguish
issuer trust from hostname verification.

## secp256k1 in Python

The [blog post on secp256k1 and its applications](https://jacksonwalters.com/blog/?p=248) follows the curve from its defining equation to a Bitcoin address. The four companion notebooks follow the same order and share [Python modules](ECC/secp256k1/scripts/).

1. [Curve arithmetic and key exchange](ECC/secp256k1/01_secp256k1.ipynb) — Construct the curve, implement point addition and scalar multiplication, and use ECDH to agree on a shared secret.
2. [Key derivation and authenticated encryption](ECC/secp256k1/02_hkdf_aes_gcm.ipynb) — Implement HMAC and HKDF with SHA-256, derive a key for each direction of communication, and exchange a message using AES-256-GCM.
3. [ECDSA signatures](ECC/secp256k1/03_ecdsa.ipynb) — Sign and verify a message, then verify a Bitcoin transaction input’s signature using the BIP 143 example.
4. [Bitcoin addresses](ECC/secp256k1/04_bitcoin_addresses.ipynb) — Hash a compressed public key with HASH160, construct a P2WPKH locking script, and encode the corresponding address with Bech32.

## Resources

- [PyCryptodome ECC](https://pycryptodome.readthedocs.io/en/latest/src/public_key/ecc.html)
- [Elliptic curves in Python’s cryptography library](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/)
- [Practical Cryptography for Developers — ECC](https://github.com/nakov/Practical-Cryptography-for-Developers-Book/blob/master/asymmetric-key-ciphers/elliptic-curve-cryptography-ecc.md)
- [ring-LWE in Python](https://blog.openmined.org/build-an-homomorphic-encryption-scheme-from-scratch-with-python/)
- [ring-LWE math](https://math.colorado.edu/~kstange/teaching-resources/crypto/RingLWE-notes.pdf)
- [module-LWE in Python](https://cryptographycaffe.sandboxaq.com/posts/kyber-01/)
- [Red Hat introduction to post-quantum lattices](https://www.redhat.com/en/blog/post-quantum-cryptography-lattice-based-cryptography)
- [NIST Post-Quantum](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [The Lattice Club](https://thelatticeclub.com)

### wolfSSL ML-KEM source files

- C implementation — [`wc_mlkem.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/wc_mlkem.c)
- Polynomial arithmetic — [`wc_mlkem_poly.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/wc_mlkem_poly.c)
- Assembly — [`wc_mlkem_asm.S`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/wc_mlkem_asm.S)
- Armv8 (32-bit) — [`armv8-32-mlkem-asm.S`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/port/arm/armv8-32-mlkem-asm.S), [`armv8-32-mlkem-asm_c.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/port/arm/armv8-32-mlkem-asm_c.c)
- Armv8 (64-bit) — [`armv8-mlkem-asm.S`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/port/arm/armv8-mlkem-asm.S), [`armv8-mlkem-asm_c.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/port/arm/armv8-mlkem-asm_c.c)
- Thumb-2 — [`thumb2-mlkem-asm.S`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/port/arm/thumb2-mlkem-asm.S), [`thumb2-mlkem-asm_c.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/src/port/arm/thumb2-mlkem-asm_c.c)
