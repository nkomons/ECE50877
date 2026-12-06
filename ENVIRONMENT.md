# Build environment

The **analysis** pipeline (feature extraction, ML, robustness experiments,
figures) needs only Python and the committed `caps/`, `vcaps/`, and `data/`.
See the Quick start in the README.

The **capture / measurement** pipeline (`1_capture`, `2_measurement`, and the
timing part of `4_robustness_viz/q3_experiment.py`) needs the TLS libraries,
OpenSSL versions, and build variants compiled locally. Point the scripts at
them with one environment variable:

```bash
export GHOST_BUILD_ROOT=/path/to/your/builds
```

Scripts expect this layout under `$GHOST_BUILD_ROOT`:

```
$GHOST_BUILD_ROOT/
├── 1_capture/clients/        # compiled native clients (defaults to the repo copy)
│   ├── mbed_cli  wolf_cli  bear_cli  goclient
├── libressl/                 # LibreSSL 3.9.x install  (bin/openssl, lib/)
└── ossl/                     # OpenSSL builds, one dir each:
    ├── v1_1_1w/bin/openssl
    ├── v3_3_2/bin/openssl
    ├── e_clang/bin/openssl   # 3.3.2 compiled with clang
    └── e_gccO0/bin/openssl   # 3.3.2 compiled with gcc -O0
```

If `GHOST_BUILD_ROOT` is unset it defaults to the repo root.

## Libraries used in the paper

| Library | Version | Notes |
|---------|---------|-------|
| OpenSSL | 3.0.13 (system), 1.1.1w, 3.3.2 | 3.3.2 also built with clang and `gcc -O0` |
| BoringSSL | via Chrome | GREASE enabled; captured from the browser, not from `goclient` (Go's `crypto/tls` is not BoringSSL) |
| LibreSSL | 3.9.2 | OpenBSD fork |
| mbedTLS | 2.28 | ESP32 / ESP-IDF default |
| wolfSSL | 5.6 | constrained/industrial IoT |
| BearSSL | 0.6 | constant-time; ESP8266 / Tasmota |
| GnuTLS | 3.8 | Linux distributions |

## Building the native clients

```bash
make -C 1_capture/clients \
  MBEDTLS_DIR=/path/to/mbedtls \
  WOLFSSL_DIR=/path/to/wolfssl \
  BEARSSL_DIR=/path/to/bearssl
```

Adjust the `*_DIR` variables to your installs; link flags may vary by version.

## Test certificate

The loopback server uses a throwaway self-signed certificate. `cert.pem` (the
public cert) is committed; the private key is not. Regenerate the pair with:

```bash
bash 2_measurement/gen_cert.sh
```

## Reference test machine

Ubuntu 24.04, Intel Xeon @ 2.30 GHz (AES-NI), gcc 13.3 / clang 18.1,
Python 3.13, scikit-learn 1.x.
