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
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import cross_val_score, StratifiedKFold

plt.rcParams.update({"font.size":10,"figure.dpi":150})

# ---- Build-config (AES-NI) classification ----
aes=json.load(open("data/aesni_timing.json"))
Xa=np.array(aes["aesni_on"]+aes["aesni_off"]).reshape(-1,1)
ya=np.array(["AES-NI on"]*len(aes["aesni_on"])+["AES-NI off"]*len(aes["aesni_off"]))
cv=StratifiedKFold(5,shuffle=True,random_state=0)
acc=cross_val_score(make_pipeline(StandardScaler(),SVC()),Xa,ya,cv=cv).mean()
print(f"Build-config (AES-NI on/off) timing-only accuracy: {acc:.3f}  (protocol-only = 0.50 by construction; identical ClientHello)")
json.dump({"timing_acc":acc,"protocol_acc":0.5}, open("data/buildconfig_results.json","w"))

# ---- Plot 1: handshake latency distribution per library ----
df=pd.read_csv("data/family_dataset.csv")
libs=["bearssl","wolfssl","libressl","openssl","mbedtls","gnutls"]
fig,ax=plt.subplots(figsize=(6.4,3.6))
data=[df[df.label==l]["handshake_ms"].values for l in libs]
bp=ax.boxplot(data,tick_labels=libs,patch_artist=True)
for p in bp['boxes']: p.set_facecolor("#cccccc")
ax.set_ylabel("handshake latency (ms)"); ax.set_title("Per-library handshake latency (timing feature)")
ax.tick_params(axis='x',rotation=20)
fig.tight_layout(); fig.savefig("figures/fig_latency.png"); plt.close(fig)

# ---- Plot 2: timing-only confusion matrix ----
fr=json.load(open("data/family_results.json"))
labels=fr["labels"]; cm=np.array(fr["cm_timing"])
fig,ax=plt.subplots(figsize=(5.2,4.6))
im=ax.imshow(cm,cmap="Greys")
ax.set_xticks(range(len(labels))); ax.set_yticks(range(len(labels)))
ax.set_xticklabels(labels,rotation=40,ha="right"); ax.set_yticklabels(labels)
for i in range(len(labels)):
    for j in range(len(labels)):
        ax.text(j,i,cm[i,j],ha="center",va="center",color="white" if cm[i,j]>cm.max()/2 else "black",fontsize=9)
ax.set_xlabel("predicted"); ax.set_ylabel("true")
ax.set_title("Timing-only confusion matrix\nBearSSL/GnuTLS/mbedTLS collide; LibreSSL/wolfSSL collide", fontsize=9)
fig.tight_layout(); fig.savefig("figures/fig_confusion_timing.png"); plt.close(fig)

# ---- Plot 3: jitter robustness ----
jr=json.load(open("data/jitter_results.json"))
fig,ax=plt.subplots(figsize=(6.0,3.6))
ax.plot(jr["sigma_pct"],jr["protocol_only"],"o-",color="black",label="protocol-only")
ax.plot(jr["sigma_pct"],jr["combined"],"s--",color="#555555",label="combined")
ax.plot(jr["sigma_pct"],jr["timing_only"],"^:",color="#999999",label="timing-only")
ax.set_xlabel("injected timing jitter ($\\sigma$, % of latency)"); ax.set_ylabel("accuracy")
ax.set_ylim(0,1.05); ax.set_title("Robustness to timing jitter"); ax.legend()
fig.tight_layout(); fig.savefig("figures/fig_jitter_pct.png"); plt.close(fig)  # % variant; fig_jitter.png (ms) comes from make_all_plots.py

# ---- Plot 4: AES-NI throughput distributions ----
fig,ax=plt.subplots(figsize=(5.6,3.6))
ax.boxplot([np.array(aes["aesni_on"])/1e6, np.array(aes["aesni_off"])/1e6],
           tick_labels=["AES-NI on","AES-NI off"],patch_artist=True)
ax.set_ylabel("AES-128-GCM throughput (GB/s)")
ax.set_title(f"Same OpenSSL, build-config differs\ntiming-only classifier acc={acc:.2f}, protocol-only=0.50")
fig.tight_layout(); fig.savefig("figures/fig_aesni.png"); plt.close(fig)

# ---- Plot 5: feature importance ----
imp=fr["feat_imp"][:8]
fig,ax=plt.subplots(figsize=(6.0,3.4))
names=[f for f,_ in imp][::-1]; vals=[v for _,v in imp][::-1]
ax.barh(names,vals,color="#888888")
ax.set_xlabel("importance"); ax.set_title("Top features (combined RF)")
fig.tight_layout(); fig.savefig("figures/fig_importance.png"); plt.close(fig)

print("wrote 5 figures to figures/")
