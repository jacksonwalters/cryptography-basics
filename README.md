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
| Key encapsulation | [Kyber in Python](kyber-py/kyber-py.ipynb) |
| Digital signatures | [ML-DSA signing and verification](ml-dsa/README.md) and [Lamport one-time signatures](slh-dsa/lamport.ipynb) |
| Secure transport | [TLS 1.3 handshake and proxy labs](tls13/README.md) |
| Fully homomorphic encryption | [Examples with Concrete](FHE_concrete/fhe_examples_concrete.ipynb) |

## Learning goals

The goal is to understand FIPS 203, 204, and 205 well enough to trace each
algorithm from its inputs to its encoded outputs, explain the design choices,
and check an implementation against published test vectors.

### [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · ML-KEM — foundation

I've implemented ML-KEM in Rust. I'll use that experience as a reference
when studying the two signature standards. The first distinction is what
each algorithm produces. ML-KEM lets two parties establish a shared secret.
ML-DSA and SLH-DSA let a signer authenticate a message to a verifier.

### [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · ML-DSA

Start with the [ML-DSA lessons](ml-dsa/README.md). Sign a manifest with
ML-DSA-44, verify it, and observe what happens when one byte changes.

- Compare key generation with ML-KEM. Identify where both use polynomial
  arithmetic and the NTT, then explain why ML-DSA splits the public vector
  into high and low bits.
- Trace one signing attempt. Follow the commitment, challenge, response,
  and hints. Explain what makes the signer retry.
- Walk through verification using only the public key, message, context,
  and signature. Show how the verifier reconstructs the high bits needed
  to check the challenge.

Finish by annotating a signature with the byte ranges for the challenge
hash, response, and hints. Account for its total size using the parameter set.

### [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · SLH-DSA

Start with [Lamport one-time signatures](slh-dsa/lamport.ipynb) to see how a
hash function can authenticate a message. Continue with [Winternitz signatures](slh-dsa/winternitz.ipynb)
to explore hash chains and checksums. Then study how SLH-DSA uses WOTS+
and trees to build a stateless signature scheme.
Draw the verification path for one parameter set.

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

The [blog post on secp256k1 and its applications](https://jacksonwalters.com/blog/?p=248) follows the curve from its defining equation to a Bitcoin address. The four companion notebooks follow the same order.

1. [Curve arithmetic and key exchange](ECC/secp256k1/secp256k1.ipynb) — Construct the curve, implement point addition and scalar multiplication, and use ECDH to agree on a shared secret.
2. [Key derivation and authenticated encryption](ECC/secp256k1/hkdf_aes_gcm.ipynb) — Implement HMAC and HKDF with SHA-256, derive a key for each direction of communication, and exchange a message using AES-256-GCM.
3. [ECDSA signatures](ECC/secp256k1/ecdsa.ipynb) — Sign and verify a message, then verify a Bitcoin transaction input’s signature using the BIP 143 example.
4. [Bitcoin addresses](ECC/secp256k1/bitcoin_addresses.ipynb) — Hash a compressed public key with HASH160, construct a P2WPKH locking script, and encode the corresponding address with Bech32.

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
