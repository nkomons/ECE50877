# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import json, subprocess, time, numpy as np, pandas as pd
from scapy.all import rdpcap, TCP, Raw
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
GREASE={0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,0x5a5a,0x6a6a,0x7a7a,0x8a8a,0x9a9a,0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa}
def u16(b,i): return (b[i]<<8)|b[i+1]
def raw_ch(path):
    """Canonical ClientHello fingerprint: everything the client chooses to offer,
    with the per-connection values removed (random, session id, key_share public
    keys). Raw bytes can never match across two handshakes because of those."""
    for pkt in rdpcap(path):
        if TCP in pkt and Raw in pkt:
            b=bytes(pkt[Raw].load)
            if len(b)<6 or b[0]!=0x16 or b[5]!=0x01: continue
            i=9;ver=u16(b,i);i+=2;i+=32;sl=b[i];i+=1+sl
            cl=u16(b,i);i+=2;ciph=b[i:i+cl];i+=cl
            cm=b[i];comp=b[i+1:i+1+cm];i+=1+cm;exts=[]
            if i+2<=len(b):
                et=u16(b,i);i+=2;end=i+et
                while i+4<=end:
                    t=u16(b,i);l=u16(b,i+2);i+=4;d=b[i:i+l];i+=l
                    exts.append(f"{t}:{'' if t==51 else d.hex()}")
            return f"{ver:04x}|{ciph.hex()}|{comp.hex()}|{','.join(exts)}"
def feats(path):
    for pkt in rdpcap(path):
        if TCP in pkt and Raw in pkt:
            b=bytes(pkt[Raw].load)
            if len(b)<6 or b[0]!=0x16 or b[5]!=0x01: continue
            i=9;ver=u16(b,i);i+=2;i+=32;sl=b[i];i+=1+sl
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
                        first_cipher=c[0] if c else -1,first_curve=cu[0] if cu else -1)

# 1) Protocol invariance across environments
envs={"gcc-O3 (3.3.2)":"vcaps/v33.pcap","clang (3.3.2)":"vcaps/env_clang.pcap","gcc-O0 (3.3.2)":"vcaps/env_gccO0.pcap"}
chs={k:raw_ch(v) for k,v in envs.items()}
allsame=len(set(chs.values()))==1
print("Q3a - ClientHello across build environments (same OpenSSL 3.3.2):")
for k in envs: print(f"  {k:16} fingerprint length = {len(chs[k])}")
print(f"  -> ClientHello fingerprints identical (ignoring random, session id, key share): {allsame}")

# 2) Timing differs across environments (handshake latency)
bins={"gcc-O3 (3.3.2)":[f"{BUILD_ROOT}/ossl/v3_3_2/bin/openssl","s_client","-connect","127.0.0.1:4443"],
      "clang (3.3.2)":[f"{BUILD_ROOT}/ossl/e_clang/bin/openssl","s_client","-connect","127.0.0.1:4443"],
      "gcc-O0 (3.3.2)":[f"{BUILD_ROOT}/ossl/e_gccO0/bin/openssl","s_client","-connect","127.0.0.1:4443"]}
sv=subprocess.Popen(["openssl","s_server","-quiet","-accept","4443","-cert","cert.pem","-key","key.pem"],
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(1.2)
envtime={}
for k,cmd in bins.items():
    subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6)
    v=[]
    for _ in range(40):
        t0=time.perf_counter(); subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6)
        v.append((time.perf_counter()-t0)*1000)
    envtime[k]=v
sv.terminate()
print("\nQ3b - handshake latency per environment (ms):")
for k,v in envtime.items(): print(f"  {k:16} median={np.median(v):6.2f}")

# 3) Transfer test: train version classifier on gcc versions, test on 3.3.2 built in UNSEEN environments
PROTO=["n_ciphers","n_ext","n_curves","n_sigalgs","n_ecpf","first_ext","last_ext","first_cipher","first_curve"]
train=pd.read_csv("data/version_dataset.csv")   # 1.1.1w, 3.0.13, 3.3.2 (all gcc default)
ytr=train["label"].values
# build test sets for the two unseen environments (protocol constant + measured timing)
pf={"clang (3.3.2)":feats("vcaps/env_clang.pcap"),"gcc-O0 (3.3.2)":feats("vcaps/env_gccO0.pcap")}
def testset(envname):
    f=pf[envname]; rows=[]
    for dt in envtime[envname]:
        r={x:f[x] for x in PROTO}; r["handshake_ms"]=dt; rows.append(r)
    return pd.DataFrame(rows)
res={}
for feat_set,name in [(PROTO,"protocol-only"),(["handshake_ms"],"timing-only"),(PROTO+["handshake_ms"],"combined")]:
    if name=="timing-only":
        clf=make_pipeline(StandardScaler(),SVC()).fit(train[feat_set].values,ytr)
    else:
        clf=RandomForestClassifier(200,random_state=0).fit(train[feat_set].values,ytr)
    row={}
    for envname in pf:
        te=testset(envname); pred=clf.predict(te[feat_set].values)
        acc=(pred=="3.3.2").mean()  # correct answer is 3.3.2 for both unseen envs
        row[envname]=acc
    res[name]=row
    print(f"\nTransfer ({name}): identify 3.3.2 on UNSEEN build environment")
    for envname,acc in row.items():
        print(f"  {envname:16} accuracy={acc:.3f}")
json.dump({"proto_fingerprint_identical":allsame,
           "env_median_ms":{k:float(np.median(v)) for k,v in envtime.items()},
           "transfer":res}, open("data/q3_results.json","w"))
print("\nsaved data/q3_results.json")
