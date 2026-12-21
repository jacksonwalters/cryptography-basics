"""Compute the two hybrid shares and derive a demonstration key on each side."""

import hmac
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


def openssl(directory, *args):
    """Run an OpenSSL command in the temporary lab directory."""
    subprocess.run(["openssl", *args], cwd=directory, check=True)


def derive_demo_key(directory, endpoint):
    """Combine this endpoint's secrets and use one block of HKDF-SHA-384."""
    kem_secret = (directory / f"{endpoint}.kem-secret").read_bytes()
    x25519_secret = (directory / f"{endpoint}.x25519-secret").read_bytes()
    if len(kem_secret) != 32 or len(x25519_secret) != 32:
        raise ValueError("each component must yield a 32-byte shared secret")

    combined = kem_secret + x25519_secret  # RFC 10024 order: K || Z
    # HKDF-Extract: use the public salt as the HMAC key.
    prk = hmac.digest(b"pqc-standards demo salt", combined, "sha384")
    # HKDF-Expand: for 32 bytes with SHA-384, only T(1) is needed.
    info = b"pqc-standards hybrid demo key"
    key = hmac.digest(prk, info + b"\x01", "sha384")[:32]
    return kem_secret, x25519_secret, combined, key


def main():
    # TemporaryDirectory keeps this run's private keys and secrets together.
    with TemporaryDirectory(prefix="hybrid-key-") as lab:
        directory = Path(lab)
        openssl(directory, "genpkey", "-algorithm", "ML-KEM-768", "-out", "client.kem.pem")
        openssl(directory, "pkey", "-in", "client.kem.pem", "-pubout", "-out", "client.kem.pub.pem")

        # The server gets its K while writing the ciphertext for the client.
        openssl(directory, "pkeyutl", "-encap", "-pubin", "-inkey", "client.kem.pub.pem",
                "-out", "kem.ciphertext", "-secret", "server.kem-secret")
        openssl(directory, "pkeyutl", "-decap", "-inkey", "client.kem.pem",
                "-in", "kem.ciphertext", "-secret", "client.kem-secret")

        for endpoint in ("client", "server"):
            openssl(directory, "genpkey", "-algorithm", "X25519", "-out", f"{endpoint}.x25519.pem")
            openssl(directory, "pkey", "-in", f"{endpoint}.x25519.pem",
                    "-pubout", "-out", f"{endpoint}.x25519.pub.pem")

        # Each endpoint gets Z from its own private key and its peer's public key.
        for endpoint, peer in (("client", "server"), ("server", "client")):
            openssl(directory, "pkeyutl", "-derive", "-inkey", f"{endpoint}.x25519.pem",
                    "-peerkey", f"{peer}.x25519.pub.pem", "-out", f"{endpoint}.x25519-secret")

        client = derive_demo_key(directory, "client")
        server = derive_demo_key(directory, "server")
        for label, client_value, server_value in zip(
            ("ML-KEM secret K", "X25519 secret Z", "Combined input K || Z", "HKDF-SHA-384 demo key"),
            client,
            server,
        ):
            if client_value != server_value:
                raise SystemExit(f"{label}: client and server differ")
            print(f"{label}: client and server match ({len(client_value)} bytes)")


if __name__ == "__main__":
    main()
