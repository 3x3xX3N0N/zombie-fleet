#!/usr/bin/env python3
"""Live demo: 5 headless peers on this box, simulated geography, then kill the first node.

  python3 demo.py [OUT]      (OUT default: a fresh scratch dir; kept for g1.py)

Nodes (declared position; sim = where it really is, demo-only wire delay):
  alice  hobbyist   Virginia    real local GPU via nvidia-smi      <- the seed every other node starts from
  orlab  lab        Oregon
  fra    host       Frankfurt
  tyo    enterprise Tokyo
  smug   host       CLAIMS Virginia, really Shanghai             <- the smuggler
Script: everyone gossips -> alice sells her card to fra (fra accepts) -> kill alice (the seed, no head) ->
the 4 survivors keep gossiping -> all 4 must report the SAME verdict digest, flag smug IMPLAUSIBLE, show the card at fra.
"""
import json, os, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ZF = [sys.executable, "-u", os.path.join(HERE, "zf.py")]
BASE = 47100
NODES = [  # name, type, country, declared lat/lon, sim lat/lon, cards
    ("alice", "hobbyist", "US", (38.9, -77.0), (38.9, -77.0), "nvidia"),
    ("orlab", "lab", "US", (45.5, -122.7), (45.5, -122.7), [("RTX 6000 Ada", 1)]),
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
        if i:
            args += ["--peer", f"http://127.0.0.1:{BASE}"]     # everyone only knows the seed
        pubs[name] = subprocess.run(ZF + args, capture_output=True, text=True, check=True).stdout.strip()
    for i, (name, *_r, sim, _c) in enumerate(NODES):
        log = open(os.path.join(out, name, "node.log"), "w")
        procs[name] = subprocess.Popen(ZF + ["run", os.path.join(out, name), "--sim-lat", str(sim[0]),
                                             "--sim-lon", str(sim[1])], stdout=log, stderr=subprocess.STDOUT)
    print(f"5 nodes up in {out}; seed = alice :{BASE}")
    time.sleep(8)
    card = json.load(open(os.path.join(out, "alice", "config.json")))["cards"][0]["uuid"]
    subprocess.run(ZF + ["transfer", os.path.join(out, "alice"), "--card", card, "--to", pubs["fra"]], check=True)
    time.sleep(3)
    subprocess.run(ZF + ["accept", os.path.join(out, "fra"), "--card", card, "--country", "DE"], check=True)
    time.sleep(5)
    print("killing alice (the seed every node bootstrapped from)")
    procs.pop("alice").terminate()
    time.sleep(12)
    open(os.path.join(out, "QUIET"), "w").close()      # stop producing, keep gossiping: compare on equal data
    time.sleep(4)
    digests, roots = {}, {}
    for i, (name, *_r) in enumerate(NODES):
        if name in procs:
            v = get(BASE + i, "/verdicts")
            digests[name] = v["digest"]
            roots[name] = v["view_root"][:16]
            last = v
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
    kinds = {r[0] for r in last["verdicts"]}
    cardrow = [r for r in last["verdicts"] if r[0] == "CARD" and r[1] == card]
    checks = [
        ("all 4 survivors agree after the seed died", len(set(digests.values())) == 1 and len(set(roots.values())) == 1
                                                       and len(digests) == 4),
        ("smuggler flagged LOCATION_LIE", any(r[0] == "LOCATION_LIE" and r[1].startswith("smug") for r in last["verdicts"])),
        ("no honest node flagged on location", not any(r[0] == "LOCATION_LIE" and not r[1].startswith("smug")
                                                       for r in last["verdicts"])),
        ("alice's real GPU now owned by fra in DE", bool(cardrow) and "owner=fra" in cardrow[0][2] and "country=DE" in cardrow[0][2]),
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
