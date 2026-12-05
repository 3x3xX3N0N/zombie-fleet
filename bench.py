#!/usr/bin/env python3
"""Size/speed table for README: v1 vs v2 records. python3 bench.py [DEMO_DIR]  (sizes from a demo store if given)"""
import json, os, statistics, sys, tempfile, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import zf


def med(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter(); fn(); ts.append((time.perf_counter() - t) * 1000)
    return statistics.median(ts)


def main():
    d = tempfile.mkdtemp()
    v1, v2 = (zf.Signer.create(os.makedirs(os.path.join(d, n)) or os.path.join(d, n), v1=(n == "a")) for n in "ab")
    body = {"uuids": ["GPU-a14a8cc9-7b54-9982-7d7e-042f4ba3c6d2"]}
    owner = {"name": "x", "user_type": "lab", "lat": 1.0, "lon": 2.0}
    rows = []
    # v1 record
    e1 = v1.make([], "heartbeat", body)
    rows.append(("v1 record (Ed25519, no id byte)", 32, 64, len(json.dumps(e1)),
                 med(lambda: v1.make([], "heartbeat", body), 200), med(lambda: zf.Store().offer(e1), 200)))
    # v2 hybrid record (needs the owner cert in the store to verify)
    own = v2.make([], "owner", owner)
    st = zf.Store(); st.offer(own)
    e2 = v2.make([own], "heartbeat", body)

    def ver2():
        s = zf.Store(); s.logs[own["pub"]] = [own]; s.certs[own["pub"]] = own; assert s.offer(e2) == "new"
    rows.append(("v2 record (hybrid Ed25519+ML-DSA-44)", zf.HYB_PK, zf.HYB_SIG, len(json.dumps(e2)),
                 med(lambda: v2.make([own], "heartbeat", body), 30), med(ver2, 30)))
    rows.append(("v2 owner/cert (SLH-DSA-SHA2-128s + hybrid cosig)", 33, 1 + 7856, len(json.dumps(own)),
                 med(lambda: v2.make([], "owner", owner), 3), med(lambda: zf.Store().offer(own), 10)))
    print("| record | pk B | sig B (incl. id byte) | JSON B | sign ms | verify ms |")
    print("|---|---:|---:|---:|---:|---:|")
    for r in rows:
        print(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]:.2f} | {r[5]:.2f} |")
    if len(sys.argv) > 1:
        st = json.load(open(os.path.join(sys.argv[1], "tyo", "store.json")))
        es = [e for l in st["logs"].values() for e in l]
        b1, b2 = [len(json.dumps(e)) for e in es if "v" not in e], [len(json.dumps(e)) for e in es if "v" in e]
        tot = len(json.dumps(st))
        print(f"\ndemo store (tyo): {len(es)} records, {tot / 1e6:.2f} MB JSON; median record v1 "
              f"{statistics.median(b1):.0f} B ({len(b1)}), v2 {statistics.median(b2):.0f} B ({len(b2)})")


if __name__ == "__main__":
    main()
