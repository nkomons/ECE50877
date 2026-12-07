# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import json, pandas as pd
from sklearn.ensemble import RandomForestClassifier
PROTO_NUM=["n_ciphers","n_ext","n_curves","n_sigalgs","n_ecpf","has_grease",
           "tls13","first_ext","last_ext","first_cipher","first_curve"]
proto=json.load(open("data/protocol_features.json"))
df=pd.read_csv("data/family_dataset.csv")
clf=RandomForestClassifier(300,random_state=0).fit(df[PROTO_NUM].values, df["label"].values)

# Example CVEs per identified stack (illustrative mapping)
CVE={
 "mbedtls":["CVE-2024-23170 (RSA private-key timing side channel)",
            "CVE-2025-66442 (compiler-induced constant-time violation, RSA timing)",
            "CVE-2021-44732 (use-after-free)"],
 "bearssl":["(BearSSL is constant-time by design; few CVEs. Audit version against NVD.)"],
 "openssl":["CVE-2014-0160 Heartbleed (OpenSSL 1.0.1 series)"],
}
# Device demo. NOTE: no traffic was captured from a physical bulb. Each board is
# mapped to the TLS library it is documented to ship (ESP32/ESP-IDF -> mbedTLS;
# ESP8266 Arduino core/Tasmota -> BearSSL), and that library's loopback-captured
# ClientHello (caps/<lib>.pcap) stands in for the bulb's. The demo shows the
# identification -> CVE-triage workflow, not a hardware result.
bulbs={"Smart bulb (ESP32 / ESP-IDF)":"mbedtls",
       "Smart bulb (ESP8266 / Tasmota)":"bearssl"}
print("=== Smart-bulb identification demo (stand-in ClientHellos, no hardware capture) ===")
for name,true_lib in bulbs.items():
    v=[[proto[true_lib][k] for k in PROTO_NUM]]
    pred=clf.predict(v)[0]; conf=max(clf.predict_proba(v)[0])
    print(f"\nDevice under test: {name}")
    print(f"  Stand-in ClientHello (lab {true_lib} capture) -> identified stack: {pred}  (confidence {conf:.2f})")
    print(f"  Known vulnerabilities to check for this stack:")
    for c in CVE.get(pred,["(look up version in NVD)"]): print(f"     - {c}")
