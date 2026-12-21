#!/usr/bin/env bash
set -euo pipefail

# Trace mode decodes the actual Hello bytes from each s_client connection.
trace=
if [[ ${1:-} == --trace ]]; then
  trace=1
  shift
  script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fi

# Bind only to loopback and keep the ephemeral private key local.
endpoint="127.0.0.1:${1:-14433}"
umask 077
lab_dir=$(mktemp -d /tmp/pqc-tls.XXXXXX)
server_pid=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -r -- "$lab_dir"
}
trap cleanup EXIT

cert="$lab_dir/cert.pem"
key="$lab_dir/key.pem"
server_log="$lab_dir/server.log"

# Create one self-signed P-256 certificate with a localhost identity.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -sha256 -noenc -days 1 -subj /CN=localhost -addext 'subjectAltName=DNS:localhost' \
  -keyout "$key" -out "$cert"
printf '\nCertificate used for both handshakes\n'
openssl x509 -in "$cert" -noout -subject -sha256 -fingerprint

# The same server, certificate, and signature policy handle both connections.
openssl s_server -accept "$endpoint" -cert "$cert" -key "$key" \
  -tls1_3 -groups X25519:X25519MLKEM768 -sigalgs ecdsa_secp256r1_sha256 \
  -www -naccept 2 </dev/null >"$server_log" 2>&1 &
server_pid=$!

for ((attempt=0; attempt<50; attempt++)); do
  grep -q "^ACCEPT" "$server_log" && break
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 0.1
done
if ! grep -q "^ACCEPT" "$server_log"; then
  printf 'TLS server could not listen on %s.\n' "$endpoint" >&2
  cat "$server_log" >&2
  exit 1
fi

for group in X25519 X25519MLKEM768; do
  printf '\nClient offering only %s\n' "$group"
  client_output=(-brief)
  if [[ -n "$trace" ]]; then
    client_output+=(-msg -msgfile "$lab_dir/$group.messages")
  fi
  # Trust this lab certificate explicitly and require hostname verification.
  if ! summary=$(openssl s_client -connect "$endpoint" -tls1_3 -groups "$group" \
    -servername localhost -verify_hostname localhost -verify_return_error \
    -CAfile "$cert" "${client_output[@]}" </dev/null 2>&1); then
    printf '%s\n' "$summary" >&2
    cat "$server_log" >&2
    exit 1
  fi
  printf '%s\n' "$summary"

  # Check the observed group, rather than assuming -groups was negotiated.
  if ! printf '%s\n' "$summary" | grep -Eiq \
    "^(Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):[[:space:]]*${group}([,[:space:]]|$)"; then
    printf 'The client summary did not report the expected group %s.\n' "$group" >&2
    exit 1
  fi
  if [[ -n "$trace" ]]; then
    python3 "$script_dir/show-hellos.py" "$lab_dir/$group.messages"
  fi
done

wait "$server_pid"
server_pid=
