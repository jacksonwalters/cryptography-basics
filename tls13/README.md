# TLS 1.3 with a fixed ECDSA certificate

Run from the repository root with Bash and OpenSSL 3.5 or later. The lab
listens only on IPv4 loopback at `127.0.0.1:14433`. Pass a different port as
the final script argument if that port is in use.

```sh
openssl version
bash examples/tls13/compare-groups.sh
```

The script generates one self-signed P-256 certificate for `localhost` and
prints its SHA-256 fingerprint. It starts one server that accepts both groups
and uses that certificate for both connections. Each client explicitly trusts
the lab certificate, checks the hostname, and offers a single group. The
script stops the server and removes the temporary key material when it exits.

## Read the connection summaries

Read the output from `s_client -brief` for each connection. The script checks
the observed group and exits with an error if it differs from the intended one.

| Field | X25519 connection | X25519MLKEM768 connection |
| --- | --- | --- |
| Protocol version | TLS 1.3 | TLS 1.3 |
| Key establishment in OpenSSL 3.6.3 | `Peer Temp Key: X25519, 253 bits` | `Negotiated TLS1.3 group: X25519MLKEM768` |
| Server handshake signature | `ecdsa_secp256r1_sha256` | `ecdsa_secp256r1_sha256` |
| Certificate verification | OK | OK |

- **Group.** The `-groups` flag sets the client's offer. The negotiated group
  in the connection summary is the observed result. The hybrid group supplies
  both an X25519 and an ML-KEM-768 secret to the TLS 1.3 key schedule.
- **Handshake signature.** OpenSSL may show `Signature type` and `Hash used`.
  These describe the server's signature on the TLS handshake transcript.
  The server explicitly allows `ecdsa_secp256r1_sha256` for both handshakes.
  The printed fingerprint identifies the one certificate configured on the server.
- **Verification.** `Verification: OK` reports that certificate verification
  succeeded. The client enables hostname checking for `localhost` and aborts
  the handshake on a certificate verification error.
- **Cipher suite.** A value such as `TLS_AES_256_GCM_SHA384` identifies the
  symmetric cipher and the TLS key schedule hash. Read the group and handshake
  signature fields separately to determine key establishment and authentication.

## Read the actual ClientHello and ServerHello

```sh
bash examples/tls13/compare-groups.sh --trace
```

Trace mode uses Python 3 and OpenSSL's `-msg` output from the same connections
you see in the summaries. For each connection it prints both serialized Hello
messages in hex, with an annotation for the actual `key_share` extension.
The hex dump's left column is the hexadecimal offset from the start of the
four-byte handshake header. The annotation gives the absolute location of
`key_exchange` in the Hello as a decimal byte offset. The bracketed ranges
below are relative to the beginning of `key_exchange` and exclude the end.

| Connection | Hello | Group ID | Bytes within `key_exchange` |
| --- | --- | --- | --- |
| Classical | ClientHello | `0x001d` | `[0:32]` client X25519 public share |
| Classical | ServerHello | `0x001d` | `[0:32]` server X25519 public share |
| Hybrid | ClientHello | `0x11ec` | `[0:1184]` ML-KEM-768 encapsulation key, `[1184:1216]` client X25519 public share |
| Hybrid | ServerHello | `0x11ec` | `[0:1088]` ML-KEM-768 ciphertext, `[1088:1120]` server X25519 public share |

1. **Find extension type `00 33`.** Use the printed extension offset. The
   next two bytes give the extension's payload length. In the ClientHello the
   payload starts with a two-byte length for the offered share list. In the
   ServerHello it starts directly with the selected share entry.
2. **Read the entry.** Its first two bytes encode the group. The next two give
   the length of `key_exchange`. In the hybrid run, expect `11 ec 04 c0`
   for the client's 1,216-byte share and `11 ec 04 60` for the server's
   1,120-byte share. Read the ServerHello entry to see the server's choice.
3. **Split the payload.** In the hybrid ClientHello, the ML-KEM key comes
   first. The server encapsulates to that key and puts the resulting
   ciphertext first in its response. The final 32 bytes of each payload are
   that sender's X25519 public share. The trace prints a short hex preview
   for each component so you can find it in the full dump. Each run generates
   fresh share bytes.

[OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/) ·
[OpenSSL s_server](https://docs.openssl.org/3.5/man1/openssl-s_server/) ·
[TLS hybrid key agreement, RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)

## Derive the hybrid key outside the handshake

```sh
python3 examples/tls13/derive-hybrid-key.py
```

This lab uses OpenSSL 3.5 or later for the two key exchanges and Python 3's
standard library for HKDF-SHA-384. The endpoints are modeled as two sets of
files in one temporary directory. The script compares the resulting bytes
without printing them and removes the files at exit.

| Step | Client | Server |
| --- | --- | --- |
| ML-KEM-768 | Generate an ML-KEM key pair and decapsulate the server's ciphertext with the private key. | Encapsulate to the client's public key, keeping its copy of `K` and sending the ciphertext. |
| X25519 | Derive `Z` with the client's private key and server's public key. | Derive `Z` with the server's private key and client's public key. |
| Combine | Concatenate its own `K || Z`. | Concatenate its own `K || Z`. |
| HKDF | Use its own combined input and the agreed public salt and context label. | Use its own combined input and the same public parameters. |

HKDF-Extract computes `PRK = HMAC-SHA-384(salt, K || Z)`. The requested key
is 32 bytes, so one 48-byte SHA-384 output block is enough. HKDF-Expand
computes `HMAC-SHA-384(PRK, info || 0x01)` and takes its first 32 bytes.
The `0x01` is a single byte marking the first expansion block.

This example models the hybrid secret ordering and derives one demonstration
key with a fixed public salt and label. TLS feeds the hybrid secret into
its full key schedule, which uses transcript-bound derivations to produce
separate handshake and application traffic keys. The group comparison
above exercises that schedule through a real TLS connection.

[RFC 10024, §4.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.3) ·
[HKDF, RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html#section-2) ·
[OpenSSL pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)

## Measure both legs of a TLS-terminating proxy

```sh
python3 examples/tls13/proxy-legs.py
```

This lab needs the `openssl` CLI and Python's `ssl` module built with
OpenSSL 3.5 or later. Check the latter with
`python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'`. Both listeners bind
to automatically assigned ports on `127.0.0.1` and close when the lab exits.

```text
client  -- TLS 1.3 / X25519MLKEM768 -->  proxy.local
                                         decrypts the request
                                         opens a new TLS connection
        origin.local <-- TLS 1.3 / group measured per case --+
```

The script generates one ECDSA certificate for each server and reuses both
across the two cases. The outer client always allows only
`X25519MLKEM768`. The proxy terminates TLS and makes a fresh connection
to the origin with the same group list in both cases, `X25519MLKEM768:X25519`.
Each client verifies its own peer certificate and hostname.

The first origin context allows only `X25519`. The second uses OpenSSL's
default list, which includes the hybrid group. The lab checks the group
actually negotiated on each connection.

| Case | Leg | Key establishment line | Verified peer |
| --- | --- | --- | --- |
| Classical origin | Client to proxy | `Negotiated TLS1.3 group: X25519MLKEM768` | `proxy.local` |
| Classical origin | Proxy to origin | `Peer Temp Key: X25519` | `origin.local` |
| Hybrid-capable origin | Client to proxy | `Negotiated TLS1.3 group: X25519MLKEM768` | `proxy.local` |
| Hybrid-capable origin | Proxy to origin | `Negotiated TLS1.3 group: X25519MLKEM768` | `origin.local` |

1. **Compare the two `Client -> proxy` summaries.** Both report hybrid key
   establishment. The proxy used the same certificate and TLS settings in
   both cases.
2. **Compare the two `Proxy -> origin` summaries.** The client group list
   is identical. Look for the change from `Peer Temp Key: X25519` to
   `Negotiated TLS1.3 group: X25519MLKEM768`. These fields report the result
   of each handshake. The client group list reports the configuration.
3. **Check authentication and delivery.** Both cases report ECDSA signatures
   and `Verification: OK` on both legs. The origin serves
   `/migration-check` and its response reaches the outer client in both
   cases.

The output format shown above is from OpenSSL 3.6.3. The conclusions come
from the two connection summaries, each collected where TLS terminates.

[OpenSSL client diagnostics](https://docs.openssl.org/3.5/man1/openssl-s_client/) ·
[Python TLS context configuration](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_ecdh_curve) ·
[OpenSSL TLS configuration](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)

## Verify both peers with a private CA

```sh
python3 examples/tls13/proxy-legs.py --private-ca
```

This mode starts with two ECDSA server certificates issued by one temporary
ECDSA root, `lab-root`. The leaf certificates have DNS subject alternative names
(SANs) of `proxy.local` and `origin.local`. The outer client and the
proxy's upstream client each load the **root certificate** as a trust
anchor via `-verifyCAfile`. The root private key is used for issuance.
The server on each leg presents its own leaf and uses its own private key
for the TLS handshake signature.

| Case | What the client checks | Expected result |
| --- | --- | --- |
| Before and after origin rotation | The proxy and origin leaves chain to `lab-root` and match the expected names on their respective legs. | Both legs show `Verification: OK`, negotiate `X25519MLKEM768`, and carry the HTTP response. The origin leaf fingerprint changes. |
| Untrusted issuer | The client expects `proxy.local` but trusts only a separate root, `unrelated-root`. | `unable to get local issuer certificate` |
| Hostname mismatch | The client trusts `lab-root` but checks the same proxy leaf against `wrong.local`. | `hostname mismatch` |

### Follow the origin certificate rotation

1. **Before rotation**, find the `Proxy -> origin` summary. It reports
   `Verification: OK` and `Verified peername: origin.local`. Record the
   `Origin leaf SHA-256 seen by proxy (before rotation)` value.
2. **After rotation**, find the same lines under the new heading. The
   lab issues a new P-256 key and leaf for `origin.local` under the same
   root. It simulates redeployment by starting a fresh origin TLS
   context with that leaf and key, then opening a fresh connection.
3. **Compare fingerprints.** The script hashes the leaf actually received
   by the proxy's OpenSSL client in the TLS Certificate message, checks
   it against the issued leaf, and requires the before and after values
   to differ. The peer name and trust anchor still match, so the proxy
   accepts the replacement using its existing configuration.

### Compare the ECDSA and ML-DSA origin

In the same run, the `ML-DSA origin` case loads a third origin leaf for
`origin.local`. It carries an ML-DSA-44 public key and is issued by the
same ECDSA root. Compare the **Proxy -> origin** summary and the X.509
fields printed immediately after the request.

| Field | ECDSA origin | ML-DSA origin |
| --- | --- | --- |
| Leaf public key algorithm | EC P-256 (`id-ecPublicKey`) | ML-DSA-44 |
| X.509 signature algorithm on the leaf | `ecdsa-with-SHA256` | `ecdsa-with-SHA256` |
| TLS handshake signature at the origin | `ecdsa_secp256r1_sha256` | `mldsa44` |
| Verified peer and key establishment | `origin.local`, `X25519MLKEM768` | `origin.local`, `X25519MLKEM768` |

The X.509 signature is made by the **CA's private key** and covers the
leaf certificate. The TLS `CertificateVerify` signature is made by the
**origin's private key** and covers the handshake transcript. Replacing
the origin key changes the latter signature to ML-DSA. The issuing CA
continues to use ECDSA, and the client-to-proxy handshake also uses ECDSA.
OpenSSL 3.6.3 reports `Hash used: UNDEF` for `mldsa44` because the
signature scheme has no separate digest selector. ML-DSA hashes internally,
and the cipher suite still reports SHA-384 for the TLS key schedule.

[RFC 9881, ML-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9881.html) ·
[TLS 1.3 CertificateVerify](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3)

### Reissue the same origin key under an ML-DSA CA

The next case creates a second root, `mldsa-root`, with its own ML-DSA-44
key. It reissues the leaf for `origin.local` using the **exact same
origin private key** as the preceding case. Only the proxy's upstream
trust store switches to the new root. The outer client continues to
verify `proxy.local` using the original ECDSA root.

Compare the `ML-DSA origin` and `ML-DSA CA` cases in the same run.

| Evidence from the upstream leg | ECDSA issuer | ML-DSA issuer |
| --- | --- | --- |
| Leaf issuer | `lab-root` | `mldsa-root` |
| CA signature on the leaf | `ecdsa-with-SHA256` | `ML-DSA-44` |
| Leaf SHA-256 | Original value | Different value |
| Public key SHA-256 (DER SubjectPublicKeyInfo) | Original value | Same value |
| TLS handshake signature | `mldsa44` | `mldsa44` |
| Verified peer and negotiated group | `origin.local`, `X25519MLKEM768` | `origin.local`, `X25519MLKEM768` |

The equal public key fingerprints show that the proxy received certificates
for the same origin key. The different leaf fingerprints show that it
received different certificates. On the new connection, the proxy verifies
the leaf signature with the new **CA public key** and verifies the TLS
handshake signature with the same **origin public key**. The lab selects
the new upstream trust anchor before connecting. This models a coordinated
issuer change with fresh handshakes. [RFC 9881, ML-DSA signatures and public keys](https://www.rfc-editor.org/rfc/rfc9881.html#section-3)

### Read the expected verification failures

The two failure probes target the proxy's TLS listener configuration
independently. They reuse the proxy certificate and hybrid group settings.
The hostname probe keeps SNI set to `proxy.local` and changes only the
reference identity passed to `-verify_hostname`. That isolates the name
check from certificate selection.

Read the verification error rather than inferring it from the exit code.
`-verify_return_error` makes either certificate error fatal. The lab
requires the expected diagnostic, a nonzero exit, and an empty HTTP response.
A hybrid-capable client and server still need a trusted certificate chain
and a matching service identity to complete the connection.

[OpenSSL certificate issuance](https://docs.openssl.org/3.5/man1/openssl-req/) ·
[OpenSSL peer verification options](https://docs.openssl.org/3.5/man1/openssl-s_client/) ·
[TLS 1.3 Certificate message](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.1)
