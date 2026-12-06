# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import json, subprocess, time, os, numpy as np, pandas as pd
from scapy.all import rdpcap, TCP, Raw
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import cross_val_score, cross_val_predict, StratifiedKFold
from sklearn.metrics import confusion_matrix, accuracy_score
GREASE={0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,0x5a5a,0x6a6a,0x7a7a,0x8a8a,0x9a9a,0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa}
def u16(b,i): return (b[i]<<8)|b[i+1]
def parse(p):
    if len(p)<6 or p[0]!=0x16 or p[5]!=0x01: return None
    b=p;i=9;ver=u16(b,i);i+=2;i+=32;sl=b[i];i+=1+sl
    cl=u16(b,i);i+=2;ciph=[u16(b,i+j) for j in range(0,cl,2)];i+=cl
    cm=b[i];i+=1+cm;exts=[];curves=[];sig=[];ecpf=[]
    if i+2<=len(b):
        et=u16(b,i);i+=2;end=i+et
        while i+4<=end:
            t=u16(b,i);l=u16(b,i+2);i+=4;d=b[i:i+l];i+=l;exts.append(t)
            if t==10 and len(d)>=2: n=u16(d,0);curves=[u16(d,2+j) for j in range(0,n,2)]
            elif t==11 and len(d)>=1: n=d[0];ecpf=list(d[1:1+n])
            elif t==13 and len(d)>=2: n=u16(d,0);sig=[u16(d,2+j) for j in range(0,n,2)]
    st=lambda xs:[x for x in xs if x not in GREASE]
    e,c,cu=st(exts),st(ciph),st(curves)
    return dict(n_ciphers=len(c),n_ext=len(e),n_curves=len(cu),n_sigalgs=len(sig),n_ecpf=len(ecpf),
                first_ext=e[0] if e else -1,last_ext=e[-1] if e else -1,
                first_cipher=c[0] if c else -1,first_curve=cu[0] if cu else -1,
                ext_sig=hash(tuple(e))%100000, cipher_sig=hash(tuple(c))%100000)
def first(path):
    for pkt in rdpcap(path):
        if TCP in pkt and Raw in pkt:
            f=parse(bytes(pkt[Raw].load))
            if f: return f
versions={"1.1.1w":("vcaps/v111.pcap",[f"{BUILD_ROOT}/ossl/v1_1_1w/bin/openssl","s_client","-connect","127.0.0.1:4443"]),
          "3.0.13":("vcaps/v30.pcap",["openssl","s_client","-connect","127.0.0.1:4443"]),
          "3.3.2": ("vcaps/v33.pcap",[f"{BUILD_ROOT}/ossl/v3_3_2/bin/openssl","s_client","-connect","127.0.0.1:4443"])}
proto={k:first(v[0]) for k,v in versions.items()}
PROTO=["n_ciphers","n_ext","n_curves","n_sigalgs","n_ecpf","first_ext","last_ext","first_cipher","first_curve"]
print("Protocol fingerprints by version:")
for k in versions: print(f"  {k:8} n_ciph={proto[k]['n_ciphers']} n_ext={proto[k]['n_ext']} n_sig={proto[k]['n_sigalgs']} first_ext={proto[k]['first_ext']}")
distinct=len(set(tuple(proto[k][x] for x in PROTO) for k in versions))
print(f"  distinct protocol vectors: {distinct}/3")
# timing
sv=subprocess.Popen(["openssl","s_server","-quiet","-accept","4443","-cert","cert.pem","-key","key.pem"],
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(1.2)
rows=[];M=40
for k,(pc,cmd) in versions.items():
    subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6)
    for _ in range(M):
        t0=time.perf_counter()
        subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6)
        dt=(time.perf_counter()-t0)*1000
        r={x:proto[k][x] for x in PROTO}; r["handshake_ms"]=dt; r["label"]=k; rows.append(r)
sv.terminate()
df=pd.DataFrame(rows); df.to_csv("data/version_dataset.csv",index=False)
y=df["label"].values; cv=StratifiedKFold(5,shuffle=True,random_state=0)
print(f"\n[Version identification, 3 OpenSSL versions, {len(df)} samples, 5-fold CV]")
pa=cross_val_score(RandomForestClassifier(200,random_state=0),df[PROTO].values,y,cv=cv).mean()
ta=cross_val_score(make_pipeline(StandardScaler(),SVC()),df[["handshake_ms"]].values,y,cv=cv).mean()
ca=cross_val_score(RandomForestClassifier(200,random_state=0),df[PROTO+["handshake_ms"]].values,y,cv=cv).mean()
print(f"  protocol-only : {pa:.3f}\n  timing-only   : {ta:.3f}\n  combined      : {ca:.3f}")
yp=cross_val_predict(RandomForestClassifier(200,random_state=0),df[PROTO+["handshake_ms"]].values,y,cv=cv)
labs=sorted(df.label.unique()); cm=confusion_matrix(y,yp,labels=labs)
json.dump({"proto":pa,"timing":ta,"combined":ca,"labels":labs,"cm":cm.tolist(),"distinct_proto":distinct},
          open("data/version_results.json","w"))
import collections
med={k:float(np.median(df[df.label==k]["handshake_ms"])) for k in versions}
print("  median handshake ms:", {k:round(v,2) for k,v in med.items()})
print("saved data/version_dataset.csv, data/version_results.json")
