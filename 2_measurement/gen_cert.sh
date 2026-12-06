#!/usr/bin/env bash
# Generate the throwaway self-signed certificate for the loopback test server.
# Run from the repo root:  bash 2_measurement/gen_cert.sh
# cert.pem is committed; key.pem is git-ignored (regenerate as needed).
set -euo pipefail
cd "$(dirname "$0")/.."
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
echo "wrote cert.pem + key.pem"
