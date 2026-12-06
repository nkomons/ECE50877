# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import subprocess, re, json, statistics, os
def throughput(disable_aesni):
    env=dict(os.environ)
    if disable_aesni: env["OPENSSL_ia32cap"]="~0x200000200000000"  # clear AES-NI + PCLMULQDQ
    out=subprocess.run(["openssl","speed","-elapsed","-evp","aes-128-gcm","-seconds","1"],
                       capture_output=True,text=True,env=env,timeout=60).stdout
    # parse the aes-128-gcm line; take the largest-block throughput (last number, in 1000s B/s)
    for line in out.splitlines():
        if "aes-128-gcm" in line.lower():
            nums=re.findall(r"([\d.]+)k", line)
            if nums: return float(nums[-1])  # 1000s of bytes/sec at 16384B blocks
    return None
N=12
data={"aesni_on":[], "aesni_off":[]}
# verify the mask actually changes throughput
on0=throughput(False); off0=throughput(True)
if not on0 or not off0:
    raise SystemExit("could not parse 'openssl speed' output for aes-128-gcm; check the openssl on PATH")
print(f"sanity: AES-NI on={on0:.0f}k/s  off={off0:.0f}k/s  ratio={on0/off0:.1f}x")
for r in range(N):
    on,off=throughput(False),throughput(True)
    if on is None or off is None: raise SystemExit(f"rep {r}: unparseable 'openssl speed' output")
    data["aesni_on"].append(on); data["aesni_off"].append(off)
for k in data:
    v=data[k]; print(f"  {k:10} median={statistics.median(v):8.0f}k/s  [{min(v):.0f}-{max(v):.0f}]  sd={statistics.pstdev(v):.0f}")
json.dump(data, open("data/aesni_timing.json","w"))
print("saved data/aesni_timing.json")
