# cryptography

Learning cryptography. Focusing on elliptic curves, NTRU, ring-LWE.

- https://pycryptodome.readthedocs.io/en/latest/src/public_key/ecc.html
- https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/
- https://github.com/nakov/Practical-Cryptography-for-Developers-Book/blob/master/asymmetric-key-ciphers/elliptic-curve-cryptography-ecc.md

## secp256k1 in Python

The [blog post on secp256k1 and its applications](https://jacksonwalters.com/blog/?p=248) follows the curve from its defining equation to a Bitcoin address. The four companion notebooks follow the same order.

1. [Curve arithmetic and key exchange](ECC/secp256k1/secp256k1.ipynb) — Construct the curve, implement point addition and scalar multiplication, and use ECDH to agree on a shared secret.
2. [Key derivation and authenticated encryption](ECC/secp256k1/hkdf_aes_gcm.ipynb) — Implement HMAC and HKDF with SHA-256, derive a key for each direction of communication, and exchange a message using AES-256-GCM.
3. [ECDSA signatures](ECC/secp256k1/ecdsa.ipynb) — Sign and verify a message, then verify a Bitcoin transaction input’s signature using the BIP 143 example.
4. [Bitcoin addresses](ECC/secp256k1/bitcoin_addresses.ipynb) — Hash a compressed public key with HASH160, construct a P2WPKH locking script, and encode the corresponding address with Bech32.

## Resources

- ring-LWE in Python: https://blog.openmined.org/build-an-homomorphic-encryption-scheme-from-scratch-with-python/
- ring-LWE math: https://math.colorado.edu/~kstange/teaching-resources/crypto/RingLWE-notes.pdf
- module-LWE in Python: https://cryptographycaffe.sandboxaq.com/posts/kyber-01/
- Red Hat Post-Quantum/Lattices: https://www.redhat.com/en/blog/post-quantum-cryptography-lattice-based-cryptography
- NIST Post-Quantum: https://csrc.nist.gov/projects/post-quantum-cryptography
- Latticed-based cryptography: https://thelatticeclub.com
