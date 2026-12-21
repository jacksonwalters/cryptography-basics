"""Compare origin TLS policy across two requests through a loopback proxy."""

import argparse
import base64
import hashlib
import re
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory


def certificate(
    directory, name, issuer=None, *, is_ca=False, stem=None, key_algorithm="ec", existing_key=None,
):
    """Issue a certificate for a new key or a key from an earlier issuance."""
    stem = stem or name
    cert, key = directory / f"{stem}.pem", directory / f"{stem}.key"
    if is_ca:
        extensions = ["-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign"]
    else:
        extensions = ["-addext", "basicConstraints=critical,CA:FALSE",
                      "-addext", "keyUsage=critical,digitalSignature",
                      "-addext", "extendedKeyUsage=serverAuth",
                      "-addext", f"subjectAltName=DNS:{name}"]
    signing = ["-x509"]
    if issuer is not None:
        issuer_cert, issuer_key = issuer
        signing = ["-CA", str(issuer_cert), "-CAkey", str(issuer_key)]
    if existing_key is None:
        key_options = ["-newkey", key_algorithm, "-noenc", "-keyout", str(key)]
        if key_algorithm == "ec":
            key_options += ["-pkeyopt", "ec_paramgen_curve:P-256"]
    else:
        key = existing_key
        key_options = ["-key", str(key)]
    # Use the issuer's default signing digest. ML-DSA handles hashing internally.
    result = subprocess.run(
        ["openssl", "req", *signing, *key_options, "-days", "1",
         "-subj", f"/CN={name}", *extensions, "-out", str(cert)],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode:
        raise RuntimeError(f"could not issue {name}: {result.stderr}")
    return cert, key


def tls_server(handler, cert, key, group=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    if group is not None:
        context.set_ecdh_curve(group)
    # Port zero gives each leg its own available loopback port.
    server = HTTPServer(("127.0.0.1", 0), handler)
    server.timeout = 10
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def request(
    port, name, trust, offered_groups, path, *, verify_name=None, expected_error=None, trace=None,
):
    """Make one HTTPS request and keep the initiating client's TLS summary."""
    http_request = f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n"
    trace_args = []
    if trace is not None:
        trace_args = ["-no_rx_cert_comp", "-msg", "-msgfile", str(trace)]
    result = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-tls1_3", "-groups", offered_groups, "-brief", "-ign_eof",
         "-ignore_unexpected_eof", "-servername", name, "-verify_hostname", verify_name or name,
         "-verify_return_error", "-verifyCAfile", str(trust), *trace_args],
        input=http_request.encode("ascii"), capture_output=True, timeout=10,
    )
    summary = result.stderr.decode("utf-8", errors="replace")
    if expected_error is not None:
        if not result.returncode or expected_error not in summary or result.stdout:
            raise RuntimeError(f"expected {expected_error!r} before any HTTP response:\n{summary}")
    elif result.returncode:
        raise RuntimeError(f"TLS request to {name} failed:\n{summary}")
    return result.stdout, summary


def report(leg, offered_groups, summary, expected_group):
    print(f"\n{leg}\nClient allowed groups: {offered_groups}\n{summary.rstrip()}")
    if not re.search(
        rf"^(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*"
        rf"{expected_group}(?=[, \t\n]|$)",
        summary, re.MULTILINE | re.IGNORECASE,
    ):
        raise RuntimeError(f"{leg}: expected negotiated group {expected_group}")


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"origin served {self.path}\n".encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_case(
    proxy_credentials, origin_credentials, origin_curve, expected_group, *,
    ca_cert=None, origin_ca_cert=None, upstream_trace=None, upstream_signature=None,
):
    proxy_cert, proxy_key = proxy_credentials
    origin_cert, origin_key = origin_credentials
    edge_groups = "X25519MLKEM768"
    # Use the same preference order in both cases. The classical origin can
    # select X25519, and the default origin can select the preferred hybrid.
    upstream_groups = "X25519MLKEM768:X25519"
    upstream_summary = []

    with tls_server(Origin, origin_cert, origin_key, origin_curve) as origin:
        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                # Inbound TLS terminates here. Open a new upstream connection.
                response, summary = request(
                    origin.server_port, "origin.local", origin_ca_cert or ca_cert or origin_cert,
                    upstream_groups, self.path, trace=upstream_trace,
                )
                upstream_summary.append(summary)
                self.wfile.write(response)

        with tls_server(Proxy, proxy_cert, proxy_key) as proxy:
            with ThreadPoolExecutor(max_workers=2) as workers:
                origin_request = workers.submit(origin.handle_request)
                proxy_request = workers.submit(proxy.handle_request)
                response, summary = request(
                    proxy.server_port, "proxy.local", ca_cert or proxy_cert,
                    edge_groups, "/migration-check",
                )
                proxy_request.result()
                origin_request.result()

    report("Client -> proxy", edge_groups, summary, "X25519MLKEM768")
    if not upstream_summary:
        raise RuntimeError("the proxy did not complete an upstream request")
    report("Proxy -> origin", upstream_groups, upstream_summary[0], expected_group)
    if upstream_signature is not None and not re.search(
        rf"^(?:Peer )?Signature type:\s*(?:{upstream_signature})\s*$",
        upstream_summary[0], re.MULTILINE | re.IGNORECASE,
    ):
        raise RuntimeError("the origin used an unexpected TLS handshake signature")
    headers, _, body = response.partition(b"\r\n\r\n")
    if not headers.startswith(b"HTTP/1.0 200 ") or body != b"origin served /migration-check\n":
        raise RuntimeError(f"unexpected response through proxy: {response!r}")
    print(f"\nResponse received through both legs: {body.decode().strip()}")


def check_rejection(proxy_credentials, trust, verify_name, expected_error):
    """Probe the proxy's TLS listener and require rejection before HTTP."""
    with tls_server(BaseHTTPRequestHandler, *proxy_credentials) as proxy:
        with ThreadPoolExecutor(max_workers=1) as workers:
            listener = workers.submit(proxy.handle_request)
            _, summary = request(
                proxy.server_port, "proxy.local", trust, "X25519MLKEM768",
                "/migration-check", verify_name=verify_name, expected_error=expected_error,
            )
            listener.result()
    print(summary.rstrip())
    print("Expected rejection before any HTTP response.")


def received_leaf(trace):
    """Read the first DER certificate in the upstream TLS Certificate message."""
    match = re.search(
        r"^<<< TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], Certificate\n"
        r"((?:[ \t]+[0-9a-fA-F ]+\n)+)",
        trace.read_text(),
        flags=re.MULTILINE,
    )
    if match is None:
        raise ValueError("upstream trace has no incoming TLS 1.3 Certificate message")
    message = bytes.fromhex(match[1])
    # Header: type (1 byte) and body length (3). Server context is empty (1).
    # Then come the certificate-list length (3) and first certificate length (3).
    list_size = int.from_bytes(message[5:8], "big")
    leaf_size = int.from_bytes(message[8:11], "big")
    leaf_end = 11 + leaf_size
    if (
        len(message) < 13 or message[0] != 11 or message[4] != 0
        or int.from_bytes(message[1:4], "big") != len(message) - 4
        or list_size != len(message) - 8 or not leaf_size or leaf_end + 2 > len(message)
    ):
        raise ValueError("invalid upstream TLS Certificate message")
    return message[11:leaf_end]


def verify_origin_leaf(
    directory, proxy, origin, ca_cert, phase, *,
    signature="ecdsa_secp256r1_sha256", origin_ca_cert=None,
):
    trace = directory / f"origin-{phase}.trace"
    run_case(
        proxy, origin, None, "X25519MLKEM768", ca_cert=ca_cert,
        origin_ca_cert=origin_ca_cert, upstream_trace=trace, upstream_signature=signature,
    )
    presented = received_leaf(trace)
    issued = ssl.PEM_cert_to_DER_cert(origin[0].read_text())
    if presented != issued:
        raise RuntimeError(f"the proxy received an unexpected origin certificate ({phase})")

    # These X.509 fields describe the leaf key and the CA's signature on it.
    # The client's Signature type line describes the TLS CertificateVerify.
    description = subprocess.check_output(
        ["openssl", "x509", "-inform", "DER", "-noout", "-text"], input=presented, timeout=10,
    ).decode("utf-8")
    for field in ("Issuer", "Public Key Algorithm", "Signature Algorithm"):
        value = re.search(rf"^\s*{field}: ([^\n]+)", description, re.MULTILINE)
        if value is None:
            raise RuntimeError(f"missing {field} in the origin certificate")
        print(f"Origin leaf X.509 {field}: {value[1]}")

    fingerprint = hashlib.sha256(presented).hexdigest()
    print(f"Origin leaf SHA-256 seen by proxy ({phase}): {fingerprint}")
    public_key_pem = subprocess.check_output(
        ["openssl", "x509", "-inform", "DER", "-noout", "-pubkey"], input=presented, timeout=10,
    )
    public_key_der = base64.b64decode(b"".join(public_key_pem.splitlines()[1:-1]), validate=True)
    key_fingerprint = hashlib.sha256(public_key_der).hexdigest()
    print(f"Origin public key SHA-256 seen by proxy ({phase}): {key_fingerprint}")
    return fingerprint, key_fingerprint


def private_ca_lab(directory):
    root = certificate(directory, "lab-root", is_ca=True)
    unrelated_root = certificate(directory, "unrelated-root", is_ca=True)
    proxy = certificate(directory, "proxy.local", issuer=root)
    origin = certificate(directory, "origin.local", issuer=root)

    print("\n=== Before rotation: trusted CA and matching hostnames ===", flush=True)
    before, _ = verify_origin_leaf(directory, proxy, origin, root[0], "before rotation")

    # Issue a fresh leaf and key for the same name. Load them into a new origin
    # context, as an origin restart would, and perform a fresh handshake.
    replacement = certificate(directory, "origin.local", issuer=root, stem="origin-rotated")
    print("\n=== After rotation: new origin leaf, same CA and hostname ===", flush=True)
    after, _ = verify_origin_leaf(directory, proxy, replacement, root[0], "after rotation")
    if before == after:
        raise RuntimeError("the origin leaf fingerprint did not change")
    print("Rotation verified: the proxy accepted two distinct origin leaf certificates.")

    # The ECDSA CA signs an ML-DSA leaf for the same origin identity.
    mldsa = certificate(
        directory, "origin.local", issuer=root, stem="origin-mldsa", key_algorithm="ML-DSA-44",
    )
    print("\n=== ML-DSA origin: same ECDSA CA and hybrid group ===", flush=True)
    mldsa_signature = "mldsa44|(?:id-)?ml-dsa-44"
    ecdsa_issued_leaf, original_key = verify_origin_leaf(
        directory, proxy, mldsa, root[0], "ECDSA issuer", signature=mldsa_signature,
    )

    # Replace only the upstream issuer and trust anchor. Reuse the leaf key.
    mldsa_root = certificate(directory, "mldsa-root", is_ca=True, key_algorithm="ML-DSA-44")
    reissued = certificate(
        directory, "origin.local", issuer=mldsa_root, stem="origin-mldsa-reissued",
        existing_key=mldsa[1],
    )
    print("\n=== ML-DSA CA: reissued origin leaf, same origin key and hybrid group ===", flush=True)
    mldsa_issued_leaf, reissued_key = verify_origin_leaf(
        directory, proxy, reissued, root[0], "ML-DSA issuer",
        signature=mldsa_signature, origin_ca_cert=mldsa_root[0],
    )
    if ecdsa_issued_leaf == mldsa_issued_leaf or original_key != reissued_key:
        raise RuntimeError("expected a new origin certificate with the same origin public key")
    print("CA change verified: the origin certificate changed and its public key stayed the same.")

    print("\n=== Untrusted issuer: client trusts unrelated-root ===", flush=True)
    check_rejection(proxy, unrelated_root[0], "proxy.local", "unable to get local issuer certificate")

    print("\n=== Hostname mismatch: client expects wrong.local ===", flush=True)
    check_rejection(proxy, root[0], "wrong.local", "hostname mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-ca", action="store_true", help="run the certificate trust lab")
    args = parser.parse_args()
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise SystemExit(f"Python needs OpenSSL 3.5 or newer. It uses {ssl.OPENSSL_VERSION}.")

    with TemporaryDirectory(prefix="pqc-proxy-") as lab:
        directory = Path(lab)
        if args.private_ca:
            private_ca_lab(directory)
            return

        proxy_credentials = certificate(directory, "proxy.local")
        origin_credentials = certificate(directory, "origin.local")

        print("\n=== Classical origin: X25519 only ===", flush=True)
        run_case(proxy_credentials, origin_credentials, "X25519", "X25519")

        # A fresh context restores OpenSSL's hybrid-capable default group list.
        # Python's set_ecdh_curve() accepts X25519, an EC curve name.
        print("\n=== Hybrid-capable origin: OpenSSL default groups ===", flush=True)
        run_case(proxy_credentials, origin_credentials, None, "X25519MLKEM768")


if __name__ == "__main__":
    main()
