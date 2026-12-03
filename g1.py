#!/usr/bin/env python3
"""G1 for zombie-fleet: every check must go red under sabotage, baseline green. Offline, on a finished demo.

  python3 g1.py DEMO_DIR      (uses the survivors' stores and the demo nodes' own keys to forge with)

BikeChainz claim labels in the output:
  |-  derived by the code on every node     |=  held in every sabotage row below     |/-  not claimed
"""
import copy, json, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import zf

BAD_KINDS = {"FORK", "REWRITE", "DOUBLE_SALE", "DOUBLE_REGISTRATION", "ORPHAN_ACCEPT"}


def main():
    out = sys.argv[1]
    pubs = json.load(open(os.path.join(out, "pubs.json")))
    keys = {n: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(open(os.path.join(out, n, "node.key")).read().strip()))
            for n in pubs}
    base = json.load(open(os.path.join(out, "tyo", "store.json")))
    real_card = json.load(open(os.path.join(out, "alice", "config.json")))["cards"][0]["uuid"]
    now = max(e["ts"] for l in base["logs"].values() for e in l)

    def store(d=None):
        return zf.Store.load(copy.deepcopy(d or base))

    def kinds(s):
        return {r[0] for r in zf.verdicts(s)}

    def append(s, who, etype, body):
        log = s.logs[pubs[who]]
        e = zf.make(keys[who], log, etype, body, ts=now + 1 + len(log) / 1000)
        return s.offer(e), e

    def last(s, who, etype, pred=lambda e: True):
        return [e for e in s.logs[pubs[who]] if e["type"] == etype and pred(e)][-1]

    rows = []

    def row(name, fn, want):
        try:
            got = fn()
        except Exception as ex:
            got = f"error {ex!r}"
        ok = got == want
        rows.append(ok)
        print(f"{'ok ' if ok else 'BAD'}  {name:62} -> {got} (expected {want})")

    # baseline: honest data has none of the bad kinds and the smuggler is named
    row("baseline: no fork/rewrite/dispute", lambda: sorted(kinds(store()) & BAD_KINDS) == [], True)

    def tamper():
        d = copy.deepcopy(base)
        d["logs"][pubs["fra"]][2]["body"]["planted"] = 1          # edit, keep old signature
        s = zf.Store.load(d)
        return len(s.logs[pubs["fra"]]) == 2                       # chain stops at the bad entry
    row("edited entry (old signature) is refused, log cut there", tamper, True)

    def fork():
        s = store()
        orig = s.logs[pubs["fra"]][3]
        alt = zf.make(keys["fra"], s.logs[pubs["fra"]][:3], "heartbeat", {"uuids": []}, ts=orig["ts"])
        return s.offer(alt), "FORK" in kinds(s)
    row("fra signs a second, different entry at seq 3", fork, ("fork", True))

    def late_rewrite():
        # v0's open case: the history-holder rewrites and shows a newcomer ONLY the new version (no fork visible).
        d = copy.deepcopy(base)
        log = d["logs"][pubs["fra"]][:2]
        for i in range(2, len(base["logs"][pubs["fra"]])):
            log.append(zf.make(keys["fra"], log, "heartbeat", {"uuids": [], "rewritten": i}, ts=now - 100 + i))
        d["logs"][pubs["fra"]] = log
        d["proofs"] = []
        s = zf.Store.load(d)
        return sorted(kinds(s) & {"FORK", "REWRITE"})
    row("fra rewrites its whole history; newcomer sees only the new one", late_rewrite, ["REWRITE"])

    def double_sale():
        s = store()
        acc = last(s, "fra", "accept", lambda e: e["body"]["uuid"] == real_card)
        for buyer in ("tyo", "orlab"):
            append(s, "fra", "transfer", {"uuid": real_card, "to": pubs[buyer], "after": acc["hash"]})
        return "DOUBLE_SALE" in kinds(s)
    row("fra sells alice's card twice from one link", double_sale, True)

    def double_reg():
        s = store()
        append(s, "tyo", "register", {"country": "JP", "cards": [{"uuid": real_card, "name": "NVIDIA GeForce RTX 3080"}]})
        return "DOUBLE_REGISTRATION" in kinds(s)
    row("tyo registers alice's (now fra's) real card", double_reg, True)

    def orphan():
        s = store()
        append(s, "orlab", "accept", {"uuid": real_card, "transfer": "f" * 64, "country": "US"})
        v = zf.verdicts(s)
        stolen = any(r[0] == "CARD" and r[1] == real_card and "owner=orlab" in r[2] for r in v)
        return "ORPHAN_ACCEPT" in {r[0] for r in v}, stolen
    row("orlab 'accepts' the card with no transfer", orphan, (True, False))

    def stranger_sells():
        s = store()
        reg = [e for e in s.logs[pubs["alice"]] if e["type"] == "register"][0]
        append(s, "tyo", "transfer", {"uuid": real_card, "to": pubs["tyo"], "after": reg["hash"]})
        tr = s.logs[pubs["tyo"]][-1]
        append(s, "tyo", "accept", {"uuid": real_card, "transfer": tr["hash"], "country": "JP"})
        return [r[2].split()[0] for r in zf.verdicts(s) if r[0] == "CARD" and r[1] == real_card]
    row("tyo transfers a card it never held, to itself", stranger_sells, [f"owner=fra:{pubs['fra'][:8]}"])

    def framing():
        s = store()
        append(s, "smug", "probe", {"rtt": {pubs["orlab"]: 900.0, pubs["fra"]: 900.0}})
        return [r[1].split(":")[0] for r in zf.verdicts(s) if r[0] == "LOCATION_LIE"]
    row("smug reports 900 ms to orlab + fra to frame them", framing, ["smug"])

    def forged_proof():
        s = store()
        a = s.logs[pubs["fra"]][3]
        b = copy.deepcopy(a); b["body"] = {"uuids": ["x"]}           # no valid signature
        return s.offer_proof({"pub": a["pub"], "seq": 3, "a": a, "b": b}), "FORK" in kinds(s)
    row("someone forges a fork 'proof' against fra", forged_proof, (False, False))

    def dead_seed_alone():
        d = copy.deepcopy(base)
        d["logs"] = {p: l for p, l in d["logs"].items() if p != pubs["alice"]}
        s = zf.Store.load(d)
        return [r[2].split()[0] for r in zf.verdicts(s) if r[0] == "CARD" and r[1] == real_card]
    row("control: drop the seed's whole log -> its card's history is gone", dead_seed_alone, [])

    ok = all(rows)
    print("G1: every sabotage went red, baseline green" if ok else "G1 FAILED")
    print("|-  forks, double sales/registrations, orphan accepts and rewrites contradicted by a witness are derived\n"
          "    from signed data alone, identically on every node\n"
          "|=  a single liar cannot clear itself or frame others on location (majority of OTHER observers)\n"
          "|/- a rewrite before ANY peer witnessed it; a majority of colluding observers; a fake nvidia-smi;\n"
          "    a card whose only holder's log disappears with every copy (last row: keep >= 2 peers alive)")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
