#!/usr/bin/env bash
# Capture one ClientHello per TLS library into caps/<lib>.pcap.
# Run from the repo root:  bash 1_capture/capture_handshakes.sh
# Requires: cert.pem/key.pem (2_measurement/gen_cert.sh), the built native
# clients, and (for libressl) a local LibreSSL under $GHOST_BUILD_ROOT.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${GHOST_BUILD_ROOT:=$PWD}"
PORT=4443
CLI="$GHOST_BUILD_ROOT/1_capture/clients"
mkdir -p caps

openssl s_server -quiet -accept "$PORT" -cert cert.pem -key key.pem &
SV=$!
trap 'kill $SV 2>/dev/null || true' EXIT
sleep 1

cap() {            # cap <name> <command...>
  local name=$1; shift
  tcpdump -i lo -w "caps/$name.pcap" "tcp port $PORT" -c 20 >/dev/null 2>&1 &
  local TD=$!; sleep 0.5
  "$@" </dev/null >/dev/null 2>&1 || true
  sleep 0.5; kill "$TD" 2>/dev/null || true; wait "$TD" 2>/dev/null || true
  echo "  caps/$name.pcap"
}

echo "Capturing ClientHellos on 127.0.0.1:$PORT ..."
cap openssl   openssl s_client -connect 127.0.0.1:$PORT
cap gnutls    gnutls-cli --insecure -p $PORT 127.0.0.1
cap mbedtls   "$CLI/mbed_cli"
cap wolfssl   "$CLI/wolf_cli"
cap bearssl   "$CLI/bear_cli"
cap libressl  env LD_LIBRARY_PATH="$GHOST_BUILD_ROOT/libressl/lib" \
                  "$GHOST_BUILD_ROOT/libressl/bin/openssl" s_client -connect 127.0.0.1:$PORT
# BoringSSL: the committed caps/boringssl.pcap is a Chrome ClientHello (Chrome
# links BoringSSL), captured by pointing Chrome at https://127.0.0.1:$PORT while
# tcpdump ran. It is NOT regenerated here. clients/goclient uses Go's own
# crypto/tls, which is a different TLS implementation with a different
# ClientHello, so it must not be saved as "boringssl". Set CAPTURE_GO=1 to record
# it separately as caps/gotls.pcap (not used by the analysis).
if [ "${CAPTURE_GO:-0}" = 1 ]; then cap gotls "$CLI/goclient"; fi
echo "  caps/boringssl.pcap left as committed (Chrome capture; see comment above)"
echo "done."
