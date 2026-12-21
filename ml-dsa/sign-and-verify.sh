#!/usr/bin/env bash
set -euo pipefail

# Keep each run's keys and messages in its own private directory.
umask 077
lab_dir=$(mktemp -d "${TMPDIR:-/tmp}/mldsa.XXXXXX")
trap 'rm -r -- "$lab_dir"' EXIT
cd "$lab_dir"

# The newline appended by printf is part of the signed message.
printf '%s\n' 'version=1' > manifest.txt

# Generate a fresh signing key, then export only its public part.
openssl genpkey -algorithm ML-DSA-44 -out signer.pem
openssl pkey -in signer.pem -pubout -out verifier.pem

# Pass the message bytes directly to pure ML-DSA with the default empty context.
# OpenSSL writes the detached binary signature to manifest.sig.
openssl pkeyutl -sign -rawin -inkey signer.pem \
  -in manifest.txt -out manifest.sig

# Verification uses the public key, the message, and the detached signature.
openssl pkeyutl -verify -rawin -pubin -inkey verifier.pem \
  -in manifest.txt -sigfile manifest.sig
printf 'Signature bytes: %s\n' "$(wc -c < manifest.sig | tr -d '[:space:]')"

# Change one byte while keeping the key and signature from the successful check.
printf '%s\n' 'version=2' > changed.txt
printf 'Checking the changed message (verification failure expected).\n'
if openssl pkeyutl -verify -rawin -pubin -inkey verifier.pem \
  -in changed.txt -sigfile manifest.sig; then
  printf 'Unexpected result: the changed message verified.\n' >&2
  exit 1
else
  status=$?
  if [[ $status -ne 1 ]]; then
    exit "$status"
  fi
  printf 'Changed message rejected (OpenSSL exit status %s).\n' "$status"
fi
