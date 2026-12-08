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

PROTO_NUM=["n_ciphers","n_ext","n_curves","n_sigalgs","n_ecpf","has_grease",
           "tls13","first_ext","last_ext","first_cipher","first_curve"]
df=pd.read_csv("data/family_dataset.csv")
y=df["label"].values
cv=StratifiedKFold(5,shuffle=True,random_state=0)
base_time=df["handshake_ms"].values
rng=np.random.default_rng(0)

# jitter levels as multiplicative Gaussian noise (sigma in %) added to the timing feature
sigmas=[0,5,10,20,40,80,160]  # percent
res={"sigma_pct":[],"timing_only":[],"combined":[],"protocol_only":[]}
# protocol-only is invariant to timing jitter
proto_acc=cross_val_score(RandomForestClassifier(200,random_state=0), df[PROTO_NUM].values, y, cv=cv).mean()
for s in sigmas:
    noisy = base_time*(1+rng.normal(0,s/100.0,size=base_time.shape))
    Xt=noisy.reshape(-1,1)
    Xc=np.column_stack([df[PROTO_NUM].values, noisy])
    t=cross_val_score(make_pipeline(StandardScaler(),SVC()), Xt, y, cv=cv).mean()
    c=cross_val_score(RandomForestClassifier(200,random_state=0), Xc, y, cv=cv).mean()
    res["sigma_pct"].append(s); res["timing_only"].append(t)
    res["combined"].append(c); res["protocol_only"].append(proto_acc)
    print(f"  jitter sigma={s:4d}%   timing-only={t:.3f}   combined={c:.3f}   protocol-only={proto_acc:.3f}")
json.dump(res, open("data/jitter_results.json","w"))
print("saved data/jitter_results.json")
