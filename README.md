# Ghost in the Handshake

**Fingerprinting Cryptographic Programs on an IoT Device**

Brendan Greenberg · Ot Moya Vidal · Nick Kennedy Komons · Kyle Neid
ECE 50877 — Introduction to Applied Cryptography, Fall 2026

This repository holds the full testing codebase and data behind the final
report: <https://github.com/nkomons/ECE50877>. Every classification result and
figure in the report's evaluation is regenerated from the committed captures and
data; re-measuring timing needs the lab toolchain (see below).

## Overview

Securing data with TLS does not hide **which** software generated the
ciphertexts, and the identity and version of a device's TLS library tells an
observer which known vulnerabilities (e.g. Heartbleed in OpenSSL 1.0.1–1.0.1f)
may apply. Device fingerprinting work usually stops at device type, OS, or
application; we go one level lower, to the cryptographic program, its version,
and its build options.

We build a corpus of known TLS libraries, versions, and build configurations;
capture their ClientHellos and handshake timings over loopback; extract protocol
and timing features; and train classifiers that recover the library, its
version, and its build options.

## Research questions

- **RQ1 — Granularity.** From the unencrypted handshake and its timing alone,
  can a passive observer identify the cryptographic program, and further
  distinguish its version and build options?
- **RQ2 — Resilience and scalability.** How robust is this identification to
  network jitter, and how many handshake observations are needed to identify a
  target reliably?
- **RQ3 — Generalization.** Does the identification generalize across build and
  compilation environments (compiler and optimization level), or must it be
  retrained for each platform?

## Threat model

- **Adversary:** anyone able to observe network traffic to and from the target
  device (e.g. on the same access point or on-path).
- **Goal:** identify the TLS library, version, and build on the device, to
  narrow down which CVEs apply before any further attack.
- **Capabilities:** passive observation only — the plaintext parts of the
  handshake (the ClientHello) and handshake timing. Ciphertext-only.
- **Assumptions:** no access to keys or firmware, no ability to break or
  subvert the encryption, and no cooperation or instrumentation from the
  device, which makes standard TLS handshakes with its embedded library.

## Data set

| Axis | Members | Samples |
|------|---------|---------|
| Programs | OpenSSL, BoringSSL, LibreSSL, mbedTLS, wolfSSL, BearSSL, GnuTLS | 7 ClientHellos; 40 timed handshakes each for 6 (BoringSSL is a Chrome ClientHello only, not timed) |
| Versions | OpenSSL 1.1.1w, 3.0.13, 3.3.2 | 40 each |
| Builds | OpenSSL: AES-NI on vs masked at run time (12 each); 3.3.2 built with gcc -O3, clang, gcc -O0 (40 each) | 12–40 each |

All captures were taken with `tcpdump` over loopback against a fixed
`openssl s_server`, on one Ubuntu 24.04 machine (Intel Xeon 2.30 GHz with
AES-NI; gcc 13.3, clang 18.1; Python 3.13, scikit-learn 1.9). Library versions
are listed in [`ENVIRONMENT.md`](ENVIRONMENT.md).

## Features

| Type | Feature | Source |
|------|---------|--------|
| Protocol | number of cipher suites, value of the first | ClientHello |
| Protocol | number of extensions, values of the first and last | ClientHello |
| Protocol | number of supported groups, value of the first | `supported_groups` |
| Protocol | number of EC point formats | `ec_point_formats` |
| Protocol | number of signature algorithms | `signature_algorithms` |
| Protocol | GREASE offered | any extension |
| Protocol | TLS 1.3 offered | `supported_versions` |
| Timing | time to complete the handshake (ms) | client run |
| Timing | AES-128-GCM throughput (build experiments only) | `openssl speed` |

GREASE values are stripped before counting, so randomised GREASE does not
change the fingerprint. Tree ensembles (Random Forest, Gradient Boosting) are
used for protocol features; k-NN and an RBF SVM for timing; a Random Forest for
the combination. Everything is evaluated with 5-fold stratified
cross-validation, reporting accuracy and macro-F1.

## Results (reproduced by the code here)

| Task | Protocol features | Timing only | Combined |
|------|------------------:|------------:|---------:|
| Library family (6 timed libraries) | **1.000** | 0.762 (k-NN) / 0.554 (SVM) | 1.000 |
| 3 OpenSSL versions | **1.000** | 0.825 | 1.000 |
| AES-NI on vs masked (identical ClientHello) | 0.50 (chance, by construction) | **1.000** (AES-128-GCM throughput) | not run |
| Across compilers (3.3.2, unseen gcc -O0) | **1.000** | 0.425 | 1.000 |

All 7 libraries, BoringSSL included, have distinct protocol fingerprints.

- **RQ1:** protocol features alone separate every library and every OpenSSL
  version. Configurations whose ClientHellos are identical need a timing
  signal: with AES-NI masked, AES-128-GCM throughput (`openssl speed`) drops
  ~62×, which separates the two perfectly. That is a local benchmark of bulk
  encryption speed, not a handshake time (see Limitations).
- **RQ2:** with simulated jitter of N(0, s), timing-only accuracy falls from
  0.55 at s = 0 to 0.22 at s = 40 ms, while protocol and combined models stay at
  1.00. Averaging handshakes helps timing: 0.55 with 1, 0.73 with 12 (one
  random seed).
- **RQ3:** the ClientHello fingerprint is identical across gcc -O3, clang, and
  gcc -O0 (only the per-connection random, session id, and key share differ).
  A version classifier trained on the default builds still identifies 3.3.2
  built with clang or -O0 using protocol features (1.00), but timing alone drops
  to 0.425 on the -O0 build, whose handshakes take about twice as long.

![Timing-only confusion matrix](figures/fig_confusion_timing.png)

![Accuracy under simulated network jitter](figures/fig_jitter.png)

**Device demo.** `3_classification/bulb_demo.py` shows the end use: an
identified library is mapped to candidate CVEs (for mbedTLS e.g.
CVE-2024-23170, CVE-2025-66442). ESP32 boards running ESP-IDF ship mbedTLS, and
ESP8266 boards running the Arduino core or Tasmota ship BearSSL. No traffic was
captured from a physical bulb: each board's documented library is classified
from its lab capture. Running this against real devices is future work.

## Repository layout

The code is split into four modules, each owned by one team member (see
[`CONTRIBUTORS.md`](CONTRIBUTORS.md)):

| Module | Owner | What it does |
|--------|-------|--------------|
| [`1_capture/`](1_capture/) | Brendan Greenberg | Native TLS clients + ClientHello capture and feature extraction |
| [`2_measurement/`](2_measurement/) | Ot Moya Vidal | Handshake-timing, AES-NI throughput, and per-version measurement |
| [`3_classification/`](3_classification/) | Nick Kennedy Komons | ML pipeline, cross-validation, metrics, and the device demo |
| [`4_robustness_viz/`](4_robustness_viz/) | Kyle Neid | Jitter / scalability / cross-environment experiments and all figures |

Shared, generated artifacts live at the root:

```
caps/      ClientHello captures, one .pcap per library
vcaps/     Version and build-environment captures
data/      Extracted features and every experiment's results (.json / .csv)
figures/   Figures used in the report (regenerated by module 4)
cert.pem   Public test certificate for the loopback server (key.pem is NOT committed)
```

## Quick start — regenerate results and figures from the captured data

The analysis half of the pipeline needs only Python and the committed
captures/data; no TLS libraries to build:

```bash
git clone https://github.com/nkomons/ECE50877.git
cd ECE50877
pip install -r requirements.txt
make figures          # features -> ML -> robustness -> figures/
```

or step by step:

```bash
python 1_capture/parse_features.py         # caps/*.pcap -> data/protocol_features.json
python 3_classification/ml_pipeline.py      # family classification + confusion matrix
python 3_classification/bulb_demo.py        # device -> library -> CVE demo
python 4_robustness_viz/jitter_experiment.py
python 4_robustness_viz/q2_experiments.py   # jitter (ms) + sample scalability
python 4_robustness_viz/make_plots.py       # figures
python 4_robustness_viz/make_all_plots.py
```

Every script can be run from anywhere; each resolves paths against the repo
root. Feature importances may differ in the third decimal place across
scikit-learn versions; all accuracies reproduce exactly.

## Full pipeline (requires the built toolchain)

Capturing fresh handshakes and measuring timing needs the seven TLS libraries,
three OpenSSL versions, and three build environments compiled locally. See
[`ENVIRONMENT.md`](ENVIRONMENT.md) for the build steps, then point the scripts
at them with `GHOST_BUILD_ROOT`. Run order follows the module numbers:
`1_capture` → `2_measurement` → `3_classification` → `4_robustness_viz`.

## Limitations

- **Protocol accuracy is easy by construction.** Each library (and each OpenSSL
  version) emits a fixed ClientHello, so 100 % on protocol features reflects
  deterministic differences, not a hard learning problem. The ML is really
  exercised by the timing-only and cross-environment cases.
- **Timing is machine-specific.** Absolute times come from one 2-core VM, and
  "handshake time" is the wall-clock time to run a client process to
  completion, so it includes process start-up, not just the TLS exchange.
- **BearSSL completes the handshake (client fix applied).** The BearSSL test
  client originally had no trust anchor, rejected the server certificate, and
  dropped the connection after the server's first flight (BearSSL error 62). It
  now loads `cert.pem` as a trust anchor and the handshake completes (see
  `caps/bearssl.pcap`), with an unchanged ClientHello. BearSSL was re-measured
  with the completing client: its median handshake time is now ~65 ms, not the
  ~4 ms of the earlier aborted handshake. The timing-only results (now
  0.762 / 0.554) and the confusion, jitter, and scalability figures reflect
  this. Only the 40 BearSSL samples were replaced; the other five libraries'
  samples are from the original run. Protocol results are unaffected.
- **Timing may partly reflect the test setup.** Median times for OpenSSL
  (32.3 ms), mbedTLS (64.5 ms), GnuTLS (64.7 ms), and BearSSL (64.9 ms) sit
  almost exactly on multiples of ~32 ms, which suggests a timer or scheduling effect on the VM
  rather than library computation alone. In the version experiment, 3.0.13 is
  the system OpenSSL and the other two are local builds, so version is mixed
  with how the binary was built.
- **The AES-NI result is not network-observable.** It uses one OpenSSL binary
  with AES-NI masked at run time (`OPENSSL_ia32cap`) and classifies
  `openssl speed` throughput measured on the machine itself. Handshake time
  with and without AES-NI was not measured, and the 0.50 protocol-only figure
  is assumed (identical ClientHello), not computed.
- **Jitter is simulated.** Gaussian noise is added to the measured handshake
  time; it is not applied with `netem` and does not model reordering, loss, or
  retransmission.
- **Coverage is narrow.** One version for most libraries, three for OpenSSL,
  and client-side handshakes only.
- **No hardware captures yet.** The device demo maps boards to their documented
  libraries rather than classifying traffic captured from real devices.

## Responsible use

This work is for research and defensive assessment, such as auditing devices
you own or administer for outdated cryptographic libraries. All captures here
were taken on loopback in a lab environment. Do not use it to fingerprint or
target devices you are not authorised to test.

## Report

The final report is *"Ghost in the Handshake: Fingerprinting Cryptographic
Programs on an IoT Device"* (ECE 50877, Fall 2026), written in LaTeX using the
USENIX template. Code and data: <https://github.com/nkomons/ECE50877>.
