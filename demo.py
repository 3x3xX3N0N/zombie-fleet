#!/usr/bin/env python3
"""Live demo (v2, post-quantum): 5 headless peers on this box, simulated geography, then kill the first node.

  python3 demo.py [OUT]      (OUT default: a fresh scratch dir; kept for g1.py)

Nodes (declared position; sim = where it really is, demo-only wire delay):
  alice  hobbyist   Virginia    real local GPU via nvidia-smi      <- the seed every other node starts from
  orlab  lab        Oregon      starts as a CLASSICAL v1 node (Ed25519), upgrades to hybrid mid-run
  fra    host       Frankfurt
  tyo    enterprise Tokyo
  smug   host       CLAIMS Virginia, really Shanghai             <- the smuggler
Everyone else is v2: SLH-DSA identity, every record signed hybrid Ed25519+ML-DSA-44.
Script: everyone gossips -> orlab upgrades its v1 log -> fra makes a one-time claim key and gives alice only its
sha256 -> alice sells her card to that commitment, fra accepts by revealing the key -> kill alice (the seed) ->
the 4 survivors keep gossiping -> all 4 must report the SAME verdict digest, flag smug, show the card at fra, and a
--require-pq reload must reach the same verdicts (orlab's v1 history accepted because PQ witnesses pinned it).
"""
import json, os, subprocess, sys, tempfile, time, urllib.request
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zf  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ZF = [sys.executable, "-u", os.path.join(HERE, "zf.py")]
BASE = 47100
NODES = [  # name, type, country, declared lat/lon, sim lat/lon, cards
    ("alice", "hobbyist", "US", (38.9, -77.0), (38.9, -77.0), "nvidia"),
    ("orlab", "lab", "US", (45.5, -122.7), (45.5, -122.7), [("RTX 6000 Ada", 1)]),  # v1, upgrades
    ("fra", "host", "DE", (50.1, 8.7), (50.1, 8.7), [("H100 80GB HBM3", 2)]),
    ("tyo", "enterprise", "JP", (35.7, 139.7), (35.7, 139.7), [("B200", 2)]),
    ("smug", "host", "US", (39.0, -77.5), (31.2, 121.5), [("H100 80GB HBM3", 4)]),
]


def get(port, path):
    return json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5).read())


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="zf-demo-")
    os.makedirs(out, exist_ok=True)
    pubs, procs = {}, {}
    for i, (name, typ, cc, decl, sim, cards) in enumerate(NODES):
        d = os.path.join(out, name)
        args = ["init", d, "--name", name, "--type", typ, "--port", str(BASE + i), "--lat", str(decl[0]),
                "--lon", str(decl[1]), "--country", cc]
        if cards == "nvidia":
            args.append("--nvidia")
        else:
            f = os.path.join(out, f"{name}-cards.json")
            json.dump([{"uuid": f"GPU-{name[:4].ljust(4, '0').encode().hex()}-0000-0000-0000-{k:012d}",
                        "serial": f"SIM{name}{k}", "name": f"NVIDIA {model}", "vbios": "sim",
                        "id_strength": "simulated"} for model, n in cards for k in range(n)], open(f, "w"))
            args += ["--cards", f]
        if name == "orlab":
            args.append("--v1")
        if i:
            args += ["--peer", f"http://127.0.0.1:{BASE}"]     # everyone only knows the seed
        pubs[name] = subprocess.run(ZF + args, capture_output=True, text=True, check=True).stdout.strip()
    for i, (name, *_r, sim, _c) in enumerate(NODES):
        log = open(os.path.join(out, name, "node.log"), "w")
        procs[name] = subprocess.Popen(ZF + ["run", os.path.join(out, name), "--sim-lat", str(sim[0]),
                                             "--sim-lon", str(sim[1])], stdout=log, stderr=subprocess.STDOUT)
    print(f"5 nodes up in {out}; seed = alice :{BASE}")
    time.sleep(10)                                     # PQ witnesses see (and pin) orlab's v1 log first
    subprocess.run(ZF + ["upgrade", os.path.join(out, "orlab")], check=True)
    commit = subprocess.run(ZF + ["claim", os.path.join(out, "fra")], capture_output=True, text=True,
                            check=True).stdout.strip()
    print("fra's claim commitment (all alice sees):", commit[:16], "..")
    card = json.load(open(os.path.join(out, "alice", "config.json")))["cards"][0]["uuid"]
    subprocess.run(ZF + ["transfer", os.path.join(out, "alice"), "--card", card, "--to-commit", commit], check=True)
    time.sleep(3)
    subprocess.run(ZF + ["accept", os.path.join(out, "fra"), "--card", card, "--country", "DE"], check=True)
    time.sleep(6)
    print("killing alice (the seed every node bootstrapped from)")
    procs.pop("alice").terminate()
    time.sleep(12)
    open(os.path.join(out, "QUIET"), "w").close()      # stop producing, keep gossiping: compare on equal data
    for _ in range(20):                                # until every survivor holds the same data (max ~40 s)
        time.sleep(2)
        digests, roots = {}, {}
        for i, (name, *_r) in enumerate(NODES):
            if name in procs:
                v = get(BASE + i, "/verdicts")
                digests[name] = v["digest"]
                roots[name] = v["view_root"][:16]
                last = v
        if len(set(roots.values())) == 1 and len(set(digests.values())) == 1:
            break
    for p in procs.values():
        p.terminate()
    for p in procs.values():
        p.wait()
    json.dump(pubs, open(os.path.join(out, "pubs.json"), "w"), indent=1)
    print("verdicts (from tyo; every survivor computed its own):")
    for row in last["verdicts"]:
        print("  ", "  ".join(row))
    print("view roots:", roots)
    print("digests:   ", digests)
    os.remove(os.path.join(out, "QUIET"))
    store = json.load(open(os.path.join(out, "tyo", "store.json")))
    algs, sizes = Counter(), {}
    for p, log in store["logs"].items():
        for e in log:
            k = "v1 ed25519" if "v" not in e else " & cosig ".join(zf.ALG_NAMES[zf.alg_of(x)] for x in (e["sig"], e.get("cosig")) if x)
            algs[k] += 1
            sizes.setdefault((k, e["type"]), len(json.dumps(e)))
    print("records by signature (tyo's copy):", dict(algs))
    print("JSON bytes per record:", {f"{t}/{k}": n for (k, t), n in sorted(sizes.items())})
    orlab = store["logs"][pubs["orlab"]]
    u = next(i for i, e in enumerate(orlab) if e["type"] == "upgrade")
    pq_v = zf.verdicts(zf.Store.load(store, require_pq=True))
    kinds = {r[0] for r in last["verdicts"]}
    cardrow = [r for r in last["verdicts"] if r[0] == "CARD" and r[1] == card]
    checks = [
        ("all 4 survivors agree after the seed died", len(set(digests.values())) == 1 and len(set(roots.values())) == 1
                                                       and len(digests) == 4),
        ("smuggler flagged LOCATION_LIE", any(r[0] == "LOCATION_LIE" and r[1].startswith("smug") for r in last["verdicts"])),
        ("no honest node flagged on location", not any(r[0] == "LOCATION_LIE" and not r[1].startswith("smug")
                                                       for r in last["verdicts"])),
        ("alice's real GPU now owned by fra in DE", bool(cardrow) and "owner=fra" in cardrow[0][2] and "country=DE" in cardrow[0][2]),
        ("orlab: v1 records, then upgrade, then only hybrid", u > 1 and all("v" not in e for e in orlab[:u])
                                                              and all(zf.has_pq(e) for e in orlab[u:])),
        ("every other record carries a PQ signature", all(zf.has_pq(e) for p, l in store["logs"].items()
                                                         if p != pubs["orlab"] for e in l)),
        ("--require-pq reload reaches the same verdicts", zf.verdict_digest(pq_v) == zf.verdict_digest(
            zf.verdicts(zf.Store.load(store)))),
        ("dead seed shows SILENT", any(r[0] == "SILENT" and r[1].startswith("alice") for r in last["verdicts"])),
        ("no forks / rewrites / disputes in an honest run", not kinds & {"FORK", "REWRITE", "DOUBLE_SALE",
                                                                         "DOUBLE_REGISTRATION", "ORPHAN_ACCEPT"}),
    ]
    for name, ok in checks:
        print(f"{'ok ' if ok else 'BAD'}  {name}")
    ok = all(c for _, c in checks)
    print(f"DEMO {'OK' if ok else 'FAIL'} ({out})")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
