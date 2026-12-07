# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import sys, json
from scapy.all import rdpcap, TCP, Raw
GREASE={0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,0x5a5a,0x6a6a,0x7a7a,0x8a8a,0x9a9a,0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa}
def u16(b,i): return (b[i]<<8)|b[i+1]
def parse(p):
    if len(p)<6 or p[0]!=0x16 or p[5]!=0x01: return None
    b=p;i=9;ver=u16(b,i);i+=2;i+=32
    sl=b[i];i+=1+sl
    cl=u16(b,i);i+=2;ciphers=[u16(b,i+j) for j in range(0,cl,2)];i+=cl
    cm=b[i];i+=1+cm
    exts=[];curves=[];sigalgs=[];ecpf=[];v13=0
    if i+2<=len(b):
        et=u16(b,i);i+=2;end=i+et
        while i+4<=end:
            t=u16(b,i);l=u16(b,i+2);i+=4;d=b[i:i+l];i+=l
            exts.append(t)
            if t==10 and len(d)>=2:
                n=u16(d,0);curves=[u16(d,2+j) for j in range(0,n,2)]
            elif t==11 and len(d)>=1:
                n=d[0];ecpf=list(d[1:1+n])
            elif t==13 and len(d)>=2:
                n=u16(d,0);sigalgs=[u16(d,2+j) for j in range(0,n,2)]
            elif t==43:
                # supported_versions: list of versions; detect 0x0304
                if len(d)>=1:
                    n=d[0]
                    for j in range(0,n,2):
                        if 1+j+1<len(d) and u16(d,1+j)==0x0304: v13=1
    st=lambda xs:[x for x in xs if x not in GREASE]
    exts_s=st(exts); ciph_s=st(ciphers); curv_s=st(curves)
    return dict(legacy_ver=ver, n_ciphers=len(ciph_s), n_ext=len(exts_s),
                n_curves=len(curv_s), n_sigalgs=len(sigalgs), n_ecpf=len(ecpf),
                has_grease=int(any(x in GREASE for x in exts)),
                tls13=v13,
                first_ext=exts_s[0] if exts_s else -1,
                last_ext=exts_s[-1] if exts_s else -1,
                first_cipher=ciph_s[0] if ciph_s else -1,
                first_curve=curv_s[0] if curv_s else -1,
                ext_list="-".join(map(str,exts_s)),
                cipher_list="-".join(map(str,ciph_s)),
                curve_list="-".join(map(str,curv_s)))
def first(path):
    for pkt in rdpcap(path):
        if TCP in pkt and Raw in pkt:
            f=parse(bytes(pkt[Raw].load))
            if f: return f
    return None
libs=["openssl","boringssl","libressl","mbedtls","wolfssl","bearssl","gnutls"]
out={}
for k in libs:
    f=first(f"caps/{k}.pcap")
    out[k]=f
    print(f"{k:12} {'OK' if f else 'NO CLIENTHELLO':14} "
          + (f"n_ext={f['n_ext']} n_ciph={f['n_ciphers']} tls13={f['tls13']} grease={f['has_grease']}" if f else ""))
json.dump(out, open("data/protocol_features.json","w"), indent=2)
print("\nsaved data/protocol_features.json;", sum(1 for v in out.values() if v), "of 7 parsed")
