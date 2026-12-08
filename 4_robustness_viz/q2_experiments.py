# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import json, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import cross_val_score, StratifiedKFold
PROTO=["n_ciphers","n_ext","n_curves","n_sigalgs","n_ecpf","has_grease",
       "tls13","first_ext","last_ext","first_cipher","first_curve"]
df=pd.read_csv("data/family_dataset.csv"); y=df["label"].values
cv=StratifiedKFold(5,shuffle=True,random_state=0); rng=np.random.default_rng(0)
base=df["handshake_ms"].values
proto_acc=cross_val_score(RandomForestClassifier(200,random_state=0),df[PROTO].values,y,cv=cv).mean()

# --- Simulated jitter: add N(0, s) ms to each handshake time (approximates netem
#     delay jitter; does not model reordering or loss). Not applied with netem. ---
jit_ms=[0,2,5,10,20,40]
J={"jitter_ms":[],"timing_only":[],"combined":[],"protocol_only":[]}
for s in jit_ms:
    noisy=base+rng.normal(0,s,size=base.shape)
    t=cross_val_score(make_pipeline(StandardScaler(),SVC()),noisy.reshape(-1,1),y,cv=cv).mean()
    c=cross_val_score(RandomForestClassifier(200,random_state=0),
                      np.column_stack([df[PROTO].values,noisy]),y,cv=cv).mean()
    J["jitter_ms"].append(s);J["timing_only"].append(t);J["combined"].append(c);J["protocol_only"].append(proto_acc)
    print(f"  jitter={s:3d}ms  timing-only={t:.3f}  combined={c:.3f}  protocol={proto_acc:.3f}")
json.dump(J,open("data/jitter_netem_results.json","w"))

# --- Sample scalability: aggregate N handshakes (mean timing) per observation ---
print("\nSample scalability (timing-only, aggregate N handshakes):")
S={"n_handshakes":[],"timing_acc":[]}
libs=sorted(df.label.unique())
for N in [1,2,3,5,8,12]:
    rows=[]; labs=[]
    for lib in libs:
        v=df[df.label==lib]["handshake_ms"].values
        for _ in range(60):  # 60 aggregated observations per lib
            samp=rng.choice(v,size=N,replace=True).mean()
            rows.append(samp); labs.append(lib)
    acc=cross_val_score(make_pipeline(StandardScaler(),SVC()),
                        np.array(rows).reshape(-1,1),np.array(labs),cv=cv).mean()
    S["n_handshakes"].append(N);S["timing_acc"].append(acc)
    print(f"  N={N:2d} handshakes -> timing-only acc={acc:.3f}")
json.dump(S,open("data/scalability_results.json","w"))
print("saved jitter_netem_results.json, scalability_results.json")
