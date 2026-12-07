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
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import cross_val_predict, StratifiedKFold
from sklearn.metrics import accuracy_score, f1_score, confusion_matrix

PROTO_NUM = ["n_ciphers","n_ext","n_curves","n_sigalgs","n_ecpf","has_grease",
             "tls13","first_ext","last_ext","first_cipher","first_curve"]
proto = json.load(open("data/protocol_features.json"))
timing = json.load(open("data/handshake_timing.json"))["rows"]

# family dataset: libs with real per-sample timing
libs_timed = ["openssl","libressl","mbedtls","wolfssl","bearssl","gnutls"]
rows=[]
for lib,dt in timing:
    if lib in libs_timed and proto.get(lib):
        r={k:proto[lib][k] for k in PROTO_NUM}; r["handshake_ms"]=dt; r["label"]=lib
        rows.append(r)
df=pd.DataFrame(rows)
print(f"Family dataset: {len(df)} samples, {df.label.nunique()} libraries, {len(PROTO_NUM)} protocol + 1 timing feature")

cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=0)
def evaluate(X, y, clf, name):
    yp=cross_val_predict(clf, X, y, cv=cv)
    acc=accuracy_score(y,yp); f1=f1_score(y,yp,average="macro")
    print(f"  {name:38} acc={acc:.3f}  macroF1={f1:.3f}")
    return acc,f1,yp

y=df["label"].values
Xproto=df[PROTO_NUM].values
Xtime=df[["handshake_ms"]].values
Xall=df[PROTO_NUM+["handshake_ms"]].values

print("\n[Family identification, 6 libraries, 5-fold CV]")
print(" PROTOCOL-ONLY features:")
evaluate(Xproto,y, RandomForestClassifier(n_estimators=200,random_state=0), "RandomForest (protocol)")
evaluate(Xproto,y, GradientBoostingClassifier(random_state=0), "GradientBoosting (protocol)")
print(" TIMING-ONLY feature (handshake latency):")
evaluate(Xtime,y, make_pipeline(StandardScaler(),KNeighborsClassifier(5)), "kNN (timing)")
_,_,yp_time=evaluate(Xtime,y, make_pipeline(StandardScaler(),SVC()), "SVM (timing)")
print(" COMBINED features:")
_,_,yp_comb=evaluate(Xall,y, RandomForestClassifier(n_estimators=200,random_state=0), "RandomForest (combined)")

# confusion matrix for timing-only (shows collisions)
labels=sorted(df.label.unique())
cm=confusion_matrix(y,yp_time,labels=labels)
print("\nTiming-only confusion matrix (rows=true, cols=pred):")
print("            "+" ".join(f"{l[:4]:>5}" for l in labels))
for i,l in enumerate(labels):
    print(f"  {l:10}"+" ".join(f"{cm[i,j]:5d}" for j in range(len(labels))))

# feature importance (combined RF on full data)
rf=RandomForestClassifier(n_estimators=300,random_state=0).fit(Xall,y)
imp=sorted(zip(PROTO_NUM+["handshake_ms"], rf.feature_importances_), key=lambda x:-x[1])
print("\nTop feature importances (combined RF):")
for f,v in imp[:6]: print(f"  {f:16} {v:.3f}")

# all-7 protocol distinctness (including boringssl)
allv={k:tuple(proto[k][x] for x in PROTO_NUM) for k in proto if proto[k]}
uniq=len(set(allv.values()))
print(f"\nAll-7 protocol vectors distinct: {uniq}/{len(allv)} unique")

json.dump({"labels":labels,"cm_timing":cm.tolist(),
           "feat_imp":[(f,float(v)) for f,v in imp]},
          open("data/family_results.json","w"))
# save dataset for the report/repro
df.to_csv("data/family_dataset.csv", index=False)
print("\nsaved data/family_results.json and data/family_dataset.csv")
