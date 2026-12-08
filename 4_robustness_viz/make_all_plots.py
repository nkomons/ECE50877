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
plt.rcParams.update({"font.size":10,"figure.dpi":150})
import os; os.makedirs("figures",exist_ok=True)

# 1 version identification (bar: proto/timing/combined)
vr=json.load(open("data/version_results.json"))
fig,ax=plt.subplots(figsize=(5.2,3.4))
ax.bar(["protocol","timing","combined"],[vr["proto"],vr["timing"],vr["combined"]],color=["#333","#999","#555"])
ax.set_ylim(0,1.05); ax.set_ylabel("accuracy")
ax.set_title("Version identification (OpenSSL 1.1.1w / 3.0.13 / 3.3.2)")
for i,v in enumerate([vr["proto"],vr["timing"],vr["combined"]]): ax.text(i,v+0.02,f"{v:.2f}",ha="center")
fig.tight_layout(); fig.savefig("figures/fig_version.png"); plt.close(fig)

# 2 Q2 jitter (simulated additive N(0,s) ms; the jitter figure used in the paper)
jr=json.load(open("data/jitter_netem_results.json"))
fig,ax=plt.subplots(figsize=(6.0,3.4))
ax.plot(jr["jitter_ms"],jr["protocol_only"],"o-",color="black",label="protocol-only")
ax.plot(jr["jitter_ms"],jr["combined"],"s--",color="#555",label="combined")
ax.plot(jr["jitter_ms"],jr["timing_only"],"^:",color="#999",label="timing-only")
ax.set_xlabel("modeled network jitter (ms, std added to handshake latency)")
ax.set_ylabel("accuracy"); ax.set_ylim(0,1.05); ax.set_title("Robustness to network jitter"); ax.legend()
fig.tight_layout(); fig.savefig("figures/fig_jitter.png"); plt.close(fig)

# 3 Q2 sample scalability
sr=json.load(open("data/scalability_results.json"))
fig,ax=plt.subplots(figsize=(5.4,3.4))
ax.plot(sr["n_handshakes"],sr["timing_acc"],"o-",color="#333")
ax.set_xlabel("number of aggregated handshakes"); ax.set_ylabel("timing-only accuracy")
ax.set_ylim(0.5,1.0); ax.set_title("Sample scalability (timing-only)")
fig.tight_layout(); fig.savefig("figures/fig_scalability.png"); plt.close(fig)

# 4 Q3 transfer across build environments
q3=json.load(open("data/q3_results.json"))
tr=q3["transfer"]; envs=list(next(iter(tr.values())).keys())
fig,ax=plt.subplots(figsize=(6.2,3.6))
x=np.arange(len(envs)); w=0.25
for i,(fs,lab,col) in enumerate([("protocol-only","protocol","#333"),("timing-only","timing","#999"),("combined","combined","#666")]):
    ax.bar(x+(i-1)*w,[tr[fs][e] for e in envs],w,label=lab,color=col)
ax.set_xticks(x); ax.set_xticklabels(envs); ax.set_ylim(0,1.1); ax.set_ylabel("accuracy identifying 3.3.2")
ax.set_title("Cross-environment transfer\n(train on gcc default, test on unseen build)", fontsize=10)
ax.legend(loc="upper center", bbox_to_anchor=(0.5,-0.12), ncol=3, frameon=False)
for i,(fs,_,_) in enumerate([("protocol-only","",""),("timing-only","",""),("combined","","")]):
    for j,e in enumerate(envs): ax.text(j+(i-1)*w,tr[fs][e]+0.02,f"{tr[fs][e]:.2f}",ha="center",fontsize=7)
fig.tight_layout(); fig.savefig("figures/fig_q3_transfer.png"); plt.close(fig)

# 5 Q3 env timing
em=q3["env_median_ms"]
fig,ax=plt.subplots(figsize=(5.2,3.4))
ks=list(em.keys()); ax.bar(ks,[em[k] for k in ks],color="#888")
ax.set_ylabel("median handshake latency (ms)"); ax.set_title("Same OpenSSL 3.3.2, different build environment")
ax.tick_params(axis='x',rotation=15)
fig.tight_layout(); fig.savefig("figures/fig_q3_timing.png"); plt.close(fig)
print("regenerated version, jitter, scalability, q3 figures")
