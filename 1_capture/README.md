# 1 · Capture & feature extraction

**Owner: Brendan Greenberg**

Generates TLS ClientHellos from each library's own client, captures them, and
parses the handshake bytes into the protocol features the classifiers use.

## Files
- `clients/` — native clients used to emit ClientHellos: `mbed_cli.c`,
  `wolf_cli.c`, `bear_cli.c` (C), and a `Makefile` to build them.
  `goclient.go` is a Go `crypto/tls` client; Go's TLS stack is **not**
  BoringSSL, so it is optional and not part of the 7-library corpus.
- `capture_handshakes.sh` — starts the loopback server and records one
  `caps/<lib>.pcap` per library with `tcpdump` (all except BoringSSL).
- `caps/boringssl.pcap` was captured from Chrome (which links BoringSSL)
  browsing to the loopback server; the script leaves it untouched.
- `parse_features.py` — parses the first ClientHello in each capture and writes
  the per-library feature vectors.

## Inputs / outputs
- in: `caps/*.pcap`
- out: `data/protocol_features.json`

## Run
```bash
make -C 1_capture/clients ...        # build clients (see ENVIRONMENT.md)
bash 1_capture/capture_handshakes.sh # (re)capture; needs cert.pem + built libs
python 1_capture/parse_features.py   # parse caps/ -> data/protocol_features.json
```
The committed `caps/` lets you run `parse_features.py` without rebuilding
anything.

## BearSSL client and the committed timing data
BearSSL has no "skip certificate check" switch, so `bear_cli.c` loads the
server's self-signed `cert.pem` at run time and installs it as a trust anchor
(`bear_cli [path/to/cert.pem]`, default `./cert.pem`). With that, the handshake
completes: `caps/bearssl.pcap` shows the Client Key Exchange and Finished
messages. The client exits non-zero if the handshake fails.

An earlier version of the client had no trust anchor and aborted after the
server's certificate. The ClientHello is identical in both versions, so the
protocol features are unaffected. Its timing was ~4 ms (an aborted handshake);
`data/handshake_timing.json` now holds BearSSL re-measured with the fixed
client (median ~65 ms). Only the 40 BearSSL samples were replaced; the other
five libraries' samples are from the original measurement run.
