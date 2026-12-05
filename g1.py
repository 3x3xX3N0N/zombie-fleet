#!/usr/bin/env python3
"""G1 for zombie-fleet: every check must go red under sabotage, baseline green. Offline, on a finished demo.

  python3 g1.py DEMO_DIR [--sabotage SAFEGUARD ...]
      uses the survivors' stores and the demo nodes' own keys to forge with. A quantum attacker is modelled by
      handing the attacker the victim's CLASSICAL secret keys (what Shor would recover from the public keys).
      --sabotage turns a zf.SAFE safeguard off for the whole run: its row must then print BAD.

Rows 1-11 are the v1 checks (now on v2 data). Rows 12-17 are the v2 downgrade defences; each runs twice, with
its safeguard restored (attack must fail) and sabotaged (attack must succeed), so each proves its own safeguard.

BikeChainz claim labels in the output:
  |-  derived by the code on every node     |=  held in every sabotage row below     |/-  not claimed
"""
import contextlib, copy, json, os, sys
import zf

BAD_KINDS = {"FORK", "REWRITE", "DOUBLE_SALE", "DOUBLE_REGISTRATION", "ORPHAN_ACCEPT"}


@contextlib.contextmanager
def safeguards(off):
    saved = dict(zf.SAFE)
    zf.SAFE.update({k: k not in off for k in zf.SAFE})
    try:
        yield
    finally:
        zf.SAFE.update(saved)


def main():
    out = sys.argv[1]
    global_off = set(sys.argv[sys.argv.index("--sabotage") + 1:]) if "--sabotage" in sys.argv else set()
    assert global_off <= set(zf.SAFE), f"unknown safeguard; pick from {sorted(zf.SAFE)}"
    pubs = json.load(open(os.path.join(out, "pubs.json")))
    keys = {n: zf.Signer(os.path.join(out, n)) for n in pubs}
    base = json.load(open(os.path.join(out, "tyo", "store.json")))
    real_card = json.load(open(os.path.join(out, "alice", "config.json")))["cards"][0]["uuid"]
    orlab_card = json.load(open(os.path.join(out, "orlab", "config.json")))["cards"][0]["uuid"]
    now = max(e["ts"] for l in base["logs"].values() for e in l)

    def store(d=None, require_pq=False):
        with safeguards(set()):                                    # honest data is always loaded fully checked
            return zf.Store.load(copy.deepcopy(d or base), require_pq)

    def kinds(s):
        return {r[0] for r in zf.verdicts(s)}

    def append(s, who, etype, body):
        log = s.logs[pubs[who]]
        e = zf.make(keys[who], log, etype, body, ts=now + 1 + len(log) / 1000)
        return s.offer(e), e

    def last(s, who, etype, pred=lambda e: True):
        return [e for e in s.logs[pubs[who]] if e["type"] == etype and pred(e)][-1]

    def owner(s, card):
        return [r[2].split()[0].split("=")[1].split(":")[0] for r in zf.verdicts(s) if r[0] == "CARD" and r[1] == card]

    rows = []

    def row(name, fn, want):
        try:
            with safeguards(global_off):
                got = fn()
        except Exception as ex:
            got = f"error {ex!r}"
        ok = got == want
        rows.append(ok)
        print(f"{'ok ' if ok else 'BAD'}  {name:62} -> {got} (expected {want})")

    def guard(name, flag, attack, want_safe, want_broken):
        """attack(): run under the current zf.SAFE. Restored = global setting; sabotaged = flag also off."""
        got = []
        for off in (global_off, global_off | {flag}):
            try:
                with safeguards(off):
                    got.append(attack())
            except Exception as ex:
                got.append(f"error {ex!r}")
        ok = got == [want_safe, want_broken]
        rows.append(ok)
        print(f"{'ok ' if ok else 'BAD'}  {name:62} -> restored {got[0]} / sabotaged {got[1]} "
              f"(expected {want_safe} / {want_broken})  [{flag}]")

    # ---------------- v1 checks (unchanged meaning; data is now hybrid-signed) ----------------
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
        return s.offer_proof({"pub": a["pub"], "seq": 3, "a": a, "b": b, "cert": s.logs[pubs["fra"]][0]}), \
            "FORK" in kinds(s)
    row("someone forges a fork 'proof' against fra", forged_proof, (False, False))

    def dead_seed_alone():
        d = copy.deepcopy(base)
        d["logs"] = {p: l for p, l in d["logs"].items() if p != pubs["alice"]}
        s = zf.Store.load(d)
        return [r[2].split()[0] for r in zf.verdicts(s) if r[0] == "CARD" and r[1] == real_card]
    row("control: drop the seed's whole log -> its card's history is gone", dead_seed_alone, [])

    # ---------------- v2: downgrade defences (quantum attacker holds every CLASSICAL secret key) ----------------
    fra_ed = f"{zf.ED:02x}" + keys["fra"].rec["sk"][2:66]          # the Ed25519 half of fra's hybrid record key
    smug_ck, smug_ck_sk = zf.keygen(zf.HYB)                         # the attacker's own claim key

    def forged_transfer(s, sig_fn):
        """fra's log gets a transfer of alice's real card to smug's claim commitment; sig_fn(msg) signs it.
        smug then accepts honestly with its claim key. Returns (offer result, card owner)."""
        log = s.logs[pubs["fra"]]
        acc = last(s, "fra", "accept", lambda e: e["body"]["uuid"] == real_card)
        e = {"v": 2, "pub": pubs["fra"], "seq": len(log), "prev": log[-1]["hash"], "ts": now + 1,
             "type": "transfer", "body": {"uuid": real_card, "to_commit": zf.sha(bytes.fromhex(smug_ck)),
                                          "after": acc["hash"]}}
        e["sig"] = sig_fn(zf.canon(e))
        e["hash"] = zf.sha(zf.canon(e))
        r = s.offer(e)                                              # only this step runs with the safeguard off
        with safeguards(set()):                                     # honest follow-up + verdicts fully checked
            append(s, "smug", "accept", {"uuid": real_card, "transfer": e["hash"], "country": "CN",
                                         "claim_key": smug_ck, "claim_sig": zf.sign(
                                             smug_ck_sk, zf.claim_msg(e["hash"], pubs["smug"]), "claim")})
            return r, owner(s, real_card)[0]

    def drop_ml():
        def sig(msg):                                               # hybrid id, Ed25519 half only
            ed = zf._ED.sign(bytes.fromhex(fra_ed[2:]), bytes([zf.HYB]) + msg, zf.ctx("rec/transfer"))
            return (bytes([zf.HYB]) + ed).hex()
        return forged_transfer(store(require_pq=True), sig)
    guard("drop the ML-DSA half (forged, under --require-pq)", "hybrid_both", drop_ml,
          ("bad", "fra"), ("new", "smug"))

    def swap_id():
        return forged_transfer(store(), lambda msg: zf.sign(fra_ed, msg, "rec/transfer"))   # labelled 0xe1
    guard("swap the alg id to 0xe1 (forged Ed25519 half of fra's key)", "alg_bind", swap_id,
          ("bad", "fra"), ("new", "smug"))

    orlab_log = base["logs"][pubs["orlab"]]
    u = next(i for i, e in enumerate(orlab_log) if e["type"] == "upgrade")
    v1_orlab = copy.copy(keys["orlab"]); v1_orlab.rec = None          # orlab's classical key, as Shor gives it

    def forged_v1_tail(cut):
        """orlab's log = real[:cut] + a forged v1-format transfer of orlab's card to smug; smug accepts."""
        d = copy.deepcopy(base)
        log = d["logs"][pubs["orlab"]][:cut]
        reg = [e for e in log if e["type"] == "register"][0]
        t = zf.make(v1_orlab, log, "transfer", {"uuid": orlab_card, "to": pubs["smug"], "after": reg["hash"]}, ts=now + 1)
        d["logs"][pubs["orlab"]] = log + [t]
        sl = d["logs"][pubs["smug"]]
        sl.append(zf.make(keys["smug"], sl, "accept", {"uuid": orlab_card, "transfer": t["hash"], "country": "CN"},
                          ts=now + 1))
        d["proofs"] = []
        return d

    def strip_upgrade():
        # the newcomer is shown an orlab history in which the hybrid upgrade never happened: plain Ed25519 from u on
        return owner(zf.Store.load(forged_v1_tail(u), require_pq=True), orlab_card)[0]
    guard("strip orlab's hybrid upgrade to Ed25519-only, --require-pq", "require_pq", strip_upgrade,
          "orlab", "smug")

    witnessed = max(e["body"]["heads"][pubs["orlab"]][0] for l in base["logs"].values() for e in l
                    if e["type"] == "witness" and pubs["orlab"] in e["body"]["heads"])

    def mix_v1_v2():
        # after the upgrade and after the last witnessed head: a v1-format record slipped into a PQ log.
        # No witness contradicts it, so REWRITE cannot fire: only the downgrade rule stands in the way.
        assert witnessed >= u, (witnessed, u)
        s = zf.Store.load(forged_v1_tail(witnessed + 1))
        return owner(s, orlab_card)[0], "REWRITE" in kinds(s)
    guard("mix v1 into orlab's upgraded log past its witnessed head", "no_downgrade", mix_v1_v2,
          ("orlab", False), ("smug", False))

    tyo_ck, tyo_ck_sk = zf.keygen(zf.HYB)

    def wrong_reveal():
        res = []
        for variant in ("own key", "front-run"):
            s = store()
            acc = last(s, "fra", "accept", lambda e: e["body"]["uuid"] == real_card)
            _, t = append(s, "fra", "transfer", {"uuid": real_card, "to_commit": zf.sha(bytes.fromhex(tyo_ck)),
                                                 "after": acc["hash"]})
            if variant == "own key":                                # orlab reveals a key that is not the committed one
                ck, cks = zf.keygen(zf.HYB)
                body = {"claim_key": ck, "claim_sig": zf.sign(cks, zf.claim_msg(t["hash"], pubs["orlab"]), "claim")}
            else:                                                   # orlab copies tyo's reveal seen in flight
                body = {"claim_key": tyo_ck, "claim_sig": zf.sign(tyo_ck_sk, zf.claim_msg(t["hash"], pubs["tyo"]), "claim")}
            append(s, "orlab", "accept", {"uuid": real_card, "transfer": t["hash"], "country": "US", **body})
            res.append(owner(s, real_card)[0])
        return tuple(res)
    guard("reveal the wrong buyer key (own key / front-run tyo's)", "reveal_check", wrong_reveal,
          ("fra", "fra"), ("orlab", "orlab"))

    def cross_domain():
        # orlab asks fra's node to answer a /hello challenge whose nonce is the body of a forged transfer
        return forged_transfer(store(), lambda msg: keys["fra"].hello(msg))
    guard("replay fra's /hello signature as a transfer record", "domain_sep", cross_domain,
          ("bad", "fra"), ("new", "smug"))

    ok = all(rows)
    print(f"G1: {sum(rows)}/{len(rows)} " + ("every sabotage went red, baseline green" if ok else "FAILED"))
    print("|-  forks, double sales/registrations, orphan accepts and rewrites contradicted by a witness are derived\n"
          "    from signed data alone, identically on every node\n"
          "|=  a single liar cannot clear itself or frame others on location (majority of OTHER observers)\n"
          "|=  v2: a quantum attacker holding every classical key cannot move a card by dropping the ML-DSA half,\n"
          "    relabelling the alg id, stripping an upgrade, slipping v1 records into a PQ log, revealing a wrong or\n"
          "    copied claim key, or replaying a /hello signature (each safeguard shown necessary above)\n"
          "|/- a rewrite before ANY peer witnessed it; a majority of colluding observers; a fake nvidia-smi;\n"
          "    a card whose only holder's log disappears with every copy (last v1 row: keep >= 2 peers alive);\n"
          "    v1 history forged before PQ witnesses pinned it; an upgraded v1 log's root is still Ed25519")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
