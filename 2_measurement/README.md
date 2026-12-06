# 2 · Timing & build measurement

**Owner: Ot Moya Vidal**

Measures the timing side of the fingerprint: handshake latency per library, the
AES-NI throughput gap between two builds of one OpenSSL, and per-version capture
plus timing for three OpenSSL releases.

## Files
- `measure_timing.py` — handshake completion time per library (40 reps each).
- `measure_aesni.py` — AES-128-GCM throughput (`openssl speed`) with AES-NI
  enabled vs masked at run time (`OPENSSL_ia32cap`), establishing the ~62×
  gap. This is one binary with the CPU feature masked, not two compiled builds,
  and it is a local benchmark, not a handshake or network measurement.
- `version_experiment.py` — reads the per-version captures in `vcaps/` and
  times OpenSSL 1.1.1w / 3.0.13 / 3.3.2. 3.0.13 is the distribution's system
  OpenSSL while the other two are local builds, so the timing difference mixes
  version with how the binary was built and installed.
- `vcaps/*.pcap` were recorded by hand with `tcpdump`, the same way
  `1_capture/capture_handshakes.sh` records `caps/`; no script regenerates them.
- `gen_cert.sh` — regenerates the loopback server's `cert.pem` / `key.pem`.

## Inputs / outputs
- in: built libraries (`GHOST_BUILD_ROOT`, see `ENVIRONMENT.md`), `cert.pem`
- out: `data/handshake_timing.json`, `data/aesni_timing.json`,
  `data/version_dataset.csv`, `data/version_results.json`, `vcaps/*.pcap`

## Run
```bash
bash 2_measurement/gen_cert.sh            # once, if cert.pem/key.pem missing
python 2_measurement/measure_timing.py
python 2_measurement/measure_aesni.py
python 2_measurement/version_experiment.py
```
These need the local TLS builds and the loopback server, so they run on the test
machine, not from a bare checkout.

**What "handshake time" means here:** wall-clock time (`time.perf_counter`) to
run one client process to completion against the loopback server, so it
includes process start-up and library initialisation as well as the TLS
exchange itself. It is a consistent per-build signature on one machine, not a
network-observable round-trip time.
