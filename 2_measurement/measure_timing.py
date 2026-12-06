# --- repo bootstrap: run this script from anywhere ---------------------------
# Resolves all relative paths (data/, caps/, vcaps/, figures/) against the repo
# root, and points library paths at GHOST_BUILD_ROOT (the locally-built TLS
# libraries / OpenSSL versions). See ENVIRONMENT.md for how to build those.
import os as _os
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_os.chdir(_ROOT)
BUILD_ROOT = _os.environ.get("GHOST_BUILD_ROOT", _ROOT)
# ---------------------------------------------------------------------------

import subprocess, time, os, json, statistics
# persistent server
def start_server():
    return subprocess.Popen(["openssl","s_server","-quiet","-accept","4443",
                             "-cert","cert.pem","-key","key.pem"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
CL=f"{BUILD_ROOT}/1_capture/clients"
clients = {
  "openssl": ["openssl","s_client","-connect","127.0.0.1:4443"],
  "gnutls":  ["gnutls-cli","--insecure","-p","4443","127.0.0.1"],
  "mbedtls": [f"{CL}/mbed_cli"],
  "wolfssl": [f"{CL}/wolf_cli"],
  "bearssl": [f"{CL}/bear_cli"],
  "libressl":[f"{BUILD_ROOT}/libressl/bin/openssl","s_client","-connect","127.0.0.1:4443"],
}
env_libre = dict(os.environ, LD_LIBRARY_PATH=f"{BUILD_ROOT}/libressl/lib")
M=40
sv=start_server(); time.sleep(1.2)
rows=[]
for lib,cmd in clients.items():
    env = env_libre if lib=="libressl" else os.environ
    # warmup
    subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=6)
    for r in range(M):
        t0=time.perf_counter()
        subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=6)
        dt=(time.perf_counter()-t0)*1000.0  # ms
        rows.append((lib,dt))
sv.terminate()
# summary
import collections
byl=collections.defaultdict(list)
for lib,dt in rows: byl[lib].append(dt)
print("handshake latency (ms): median [min-max] over",M,"reps")
for lib in clients:
    v=byl[lib]; print(f"  {lib:10} {statistics.median(v):6.2f}  [{min(v):5.2f}-{max(v):6.2f}]  sd={statistics.pstdev(v):.2f}")
json.dump({"reps":M,"rows":rows}, open("data/handshake_timing.json","w"))
print("saved data/handshake_timing.json  (",len(rows),"samples )")
