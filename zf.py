#!/usr/bin/env python3
"""zombie-fleet v1: a headless, voluntary GPU fleet registry. No root key, no central log, no blockchain.

Every node is a full peer: it keeps its OWN hash-chained, signed log, gossips everyone's logs, probes peers' RTT,
witnesses the view root, and runs the same deterministic watcher. Kill any node (the first one too) and the rest
carry on with identical verdicts.

Trust comes from outside readers (BikeChainz rule: a chain cannot vouch for its own head):
  - a key that signs two different entries at the same seq has forked: both entries are a portable PROOF
  - witnesses sign {pub: (seq, hash)} heads; a log that later disagrees with a witnessed head = REWRITE
  - card ownership is a hash-linked chain per card (register -> transfer -> accept), so no global order is needed;
    two transfers spending the same link = DOUBLE SALE, two keys registering one card = DOUBLE REGISTRATION
  - location: peers time each other. Too FAST for the claimed distance = IMPOSSIBLE (hard, light speed);
    too SLOW from every nearby peer = IMPLAUSIBLE (soft: a relay can add delay, never remove it)

  zf.py init DIR --name N --type hobbyist --port P --lat .. --lon .. [--cards f.json|--nvidia] [--peer URL ...]
  zf.py run DIR [--sim-lat .. --sim-lon ..]   run the node (HTTP gossip on --port); sim = demo-only true position
  zf.py transfer DIR --card GPU-.. --to PUB   (node running or not; it gossips on next tick)
  zf.py accept DIR --card GPU-..
  zf.py verdicts DIR                           print this node's verdicts from its own copy of every log
"""
import argparse, hashlib, json, math, os, socket, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as ser

USER_TYPES = ("hobbyist", "lab", "host", "enterprise", "reseller")
TYPES = ("owner", "register", "heartbeat", "probe", "witness", "transfer", "accept")
GENESIS = "0" * 64
FIBRE_KM_PER_MS = 200.0
SLACK_KM = 500              # declared point vs real building
SLOW_FACTOR, SLOW_PAD_MS = 2.0, 40.0
SILENT_S = 8                # demo scale; real deployments: days
TICK = 0.5


# ---------- crypto / events ----------
def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pubhex(priv):
    return priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def sig_ok(e):
    try:
        body = {k: v for k, v in e.items() if k not in ("sig", "hash")}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["pub"])).verify(bytes.fromhex(e["sig"]), canon(body))
        return sha(canon({k: v for k, v in e.items() if k != "hash"})) == e["hash"]
    except Exception:
        return False


def make(priv, log, etype, body, ts=None):
    e = {"pub": pubhex(priv), "seq": len(log), "prev": log[-1]["hash"] if log else GENESIS,
         "ts": ts if ts is not None else round(time.time(), 3), "type": etype, "body": body}
    e["sig"] = priv.sign(canon(e)).hex()
    e["hash"] = sha(canon(e))
    return e


def km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    d = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(min(1, d)))


# ---------- store: everyone's logs + fork proofs ----------
class Store:
    """logs: {pub: [events]} accepted chain per key. proofs: list of fork proofs (two signed entries, same seq)."""

    def __init__(self):
        self.logs, self.proofs, self.lock = {}, [], threading.RLock()

    def offer(self, e):
        """take one event from anywhere. returns 'new' | 'have' | 'fork' | 'bad' | 'gap'"""
        with self.lock:
            if not isinstance(e, dict) or e.get("type") not in TYPES or not sig_ok(e):
                return "bad"
            log = self.logs.setdefault(e["pub"], [])
            s = e["seq"]
            if s < len(log):
                if log[s]["hash"] == e["hash"]:
                    return "have"
                p = {"pub": e["pub"], "seq": s, "a": log[s], "b": e}
                key = (e["pub"], s, frozenset((log[s]["hash"], e["hash"])))
                if key not in {(x["pub"], x["seq"], frozenset((x["a"]["hash"], x["b"]["hash"]))) for x in self.proofs}:
                    self.proofs.append(p)
                return "fork"
            if s > len(log):
                return "gap"
            if e["prev"] != (log[-1]["hash"] if log else GENESIS):
                return "bad"
            log.append(e)
            return "new"

    def offer_proof(self, p):
        """a fork proof is self-verifying: same key, same seq, two valid signatures, different content"""
        a, b = p.get("a", {}), p.get("b", {})
        if sig_ok(a) and sig_ok(b) and a["pub"] == b["pub"] == p.get("pub") and a["seq"] == b["seq"] \
                and a["hash"] != b["hash"]:
            with self.lock:
                if not any(x["a"]["hash"] in (a["hash"], b["hash"]) and x["b"]["hash"] in (a["hash"], b["hash"])
                           for x in self.proofs):
                    self.proofs.append(p)
            return True
        return False

    def heads(self):
        with self.lock:
            return {p: [len(l) - 1, l[-1]["hash"]] for p, l in self.logs.items() if l}

    def view_root(self):
        return sha(canon(sorted(self.heads().items())))

    def dump(self):
        with self.lock:
            return {"logs": self.logs, "proofs": self.proofs}

    @classmethod
    def load(cls, d):
        s = cls()
        for p, log in d.get("logs", {}).items():
            for e in log:
                s.offer(e)
        for p in d.get("proofs", []):
            s.offer_proof(p)
        return s


# ---------- the watcher: deterministic verdicts from the store alone ----------
def verdicts(store):
    """Same data in -> same verdicts out, on every node. 'now' = newest ts seen anywhere (not the wall clock)."""
    with store.lock:
        logs = {p: list(l) for p, l in store.logs.items()}
        proofs = list(store.proofs)
    out = []
    forked = sorted({p["pub"] for p in proofs})
    for p in forked:
        out.append(("FORK", p[:12], "signed two different entries at the same seq (proof held)"))
    events = [e for l in logs.values() for e in l]
    now = max((e["ts"] for e in events), default=0)
    owners = {p: l[0]["body"] for p, l in logs.items() if l and l[0]["type"] == "owner"}
    name = lambda p: f"{owners.get(p, {}).get('name', '?')}:{p[:8]}"

    # REWRITE: a witnessed head that the log we now hold contradicts
    for e in events:
        if e["type"] != "witness":
            continue
        for p, (s, h) in e["body"]["heads"].items():
            have = logs.get(p, [])
            if s < len(have) and have[s]["hash"] != h:
                out.append(("REWRITE", name(p), f"seq {s} differs from what {name(e['pub'])} witnessed"))
    # card ownership chains
    regs = {}
    for e in events:
        if e["type"] == "register":
            for c in e["body"]["cards"]:
                regs.setdefault(c["uuid"], []).append(e)
    transfers = {}                                            # spent link hash -> [transfer events]
    for e in events:
        if e["type"] == "transfer":
            transfers.setdefault(e["body"]["after"], []).append(e)
    accepts = {}                                              # transfer hash -> accept event (by named buyer)
    for e in events:
        if e["type"] == "accept":
            accepts.setdefault(e["body"]["transfer"], []).append(e)
    cards = {}
    for u, rs in sorted(regs.items()):
        if len({r["pub"] for r in rs}) > 1:
            out.append(("DOUBLE_REGISTRATION", u, "registered by " + ", ".join(sorted(name(r["pub"]) for r in rs))))
            cards[u] = {"owner": None, "status": "DISPUTED"}
            continue
        link, holder, country, status = rs[0], rs[0]["pub"], rs[0]["body"]["country"], "ok"
        while True:
            ts = [t for t in transfers.get(link["hash"], []) if t["pub"] == holder and t["body"]["uuid"] == u]
            if not ts:
                break
            if len({t["hash"] for t in ts}) > 1:
                out.append(("DOUBLE_SALE", u, f"{name(holder)} transferred it {len(ts)} times from one link"))
                status = "DISPUTED"
                break
            t = ts[0]
            acc = [a for a in accepts.get(t["hash"], []) if a["pub"] == t["body"]["to"]]
            if not acc:
                status = f"pending -> {name(t['body']['to'])}"
                break
            link, holder, country = acc[0], acc[0]["pub"], acc[0]["body"]["country"]
        cards[u] = {"owner": holder if status != "DISPUTED" else None, "country": country, "status": status}
    for e in events:                                          # accepts that point at nothing we know
        if e["type"] == "accept" and not any(t["hash"] == e["body"]["transfer"] and t["body"]["to"] == e["pub"]
                                             for ts in transfers.values() for t in ts):
            out.append(("ORPHAN_ACCEPT", name(e["pub"]), f"accepts {e['body']['uuid']} with no matching transfer"))
    # liveness
    last = {p: max((e["ts"] for e in l if e["type"] in ("heartbeat", "witness")), default=l[0]["ts"])
            for p, l in logs.items() if l}
    for p, t in sorted(last.items()):
        if now - t > SILENT_S:
            out.append(("SILENT", name(p), f"nothing for {now - t:.0f}s"))
    # location from peer probes; the claim is the node's declared position
    pos = {p: (o["lat"], o["lon"]) for p, o in owners.items() if "lat" in o}
    best = {}                                                 # (prober, target) -> min rtt
    for e in events:
        if e["type"] == "probe" and e["pub"] in pos:
            for tgt, r in e["body"]["rtt"].items():
                if r is not None and tgt in pos:
                    k = (e["pub"], tgt)
                    best[k] = min(best.get(k, r), r)
    # IMPOSSIBLE (hard): RTT shorter than light needs for the two CLAIMED positions. One of the pair lies;
    # the pair is reported, and a node in such pairs with >= 2 different counterparts is named.
    imp = {}
    for (a, b), r in sorted(best.items()):
        d = km(pos[a], pos[b]) - 2 * SLACK_KM
        if d > r / 2 * FIBRE_KM_PER_MS:
            out.append(("IMPOSSIBLE", f"{name(a)}<->{name(b)}",
                        f"{r:.1f} ms RTT = max {r / 2 * FIBRE_KM_PER_MS:.0f} km, claims {d + 2 * SLACK_KM:.0f} km apart"))
            imp.setdefault(a, set()).add(b); imp.setdefault(b, set()).add(a)
    # LOCATION_LIE: most OTHER observers of b see it either impossibly fast or implausibly slow for its claim.
    # Only measurements by others count toward b, so b cannot clear itself and one liar cannot frame anyone.
    for b in sorted(pos):
        seen = [(a, r) for (a, t), r in best.items() if t == b and a != b]
        if len(seen) < 2:
            continue
        fast = [a for a, _ in seen if a in imp.get(b, set())]
        slow = [a for a, r in seen if a not in fast and
                r > SLOW_FACTOR * km(pos[a], pos[b]) * 2 / FIBRE_KM_PER_MS + SLOW_PAD_MS]
        if (len(fast) + len(slow)) * 2 > len(seen):
            out.append(("LOCATION_LIE", name(b), f"{len(fast)} impossible + {len(slow)} implausible of {len(seen)} "
                        f"observers, claim ({pos[b][0]:.0f},{pos[b][1]:.0f})"))
    for u, c in sorted(cards.items()):
        out.append(("CARD", u, f"owner={name(c['owner']) if c['owner'] else '-'} country={c.get('country')} "
                               f"{c['status']}"))
    return sorted(set(out))


def verdict_digest(v):
    return sha(canon([x for x in v if x[0] != "SILENT"]))[:16]   # silence depends on when you stop: exclude


# ---------- node ----------
class Node:
    def __init__(self, d):
        self.d = d
        self.cfg = json.load(open(os.path.join(d, "config.json")))
        self.priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(open(os.path.join(d, "node.key")).read().strip()))
        self.pub = pubhex(self.priv)
        sp = os.path.join(d, "store.json")
        self.store = Store.load(json.load(open(sp))) if os.path.exists(sp) else Store()
        self.peers = set(self.cfg.get("peers", []))
        self.sim = None

    def me(self):
        return self.store.logs.get(self.pub, [])

    def emit(self, etype, body):
        with self.store.lock:
            e = make(self.priv, self.me(), etype, body)
            r = self.store.offer(e)
            assert r == "new", r
            self.save()
            return e

    def do_transfer(self, card, to):
        link = None
        for e in sorted((e for l in self.store.logs.values() for e in l), key=lambda e: e["ts"]):
            if e["pub"] == self.pub and ((e["type"] == "register" and any(c["uuid"] == card for c in e["body"]["cards"]))
                                         or (e["type"] == "accept" and e["body"]["uuid"] == card)):
                link = e
        if not link:
            return "you don't hold that card"
        return self.emit("transfer", {"uuid": card, "to": to, "after": link["hash"]})["hash"]

    def do_accept(self, card, country):
        t = [e for l in self.store.logs.values() for e in l
             if e["type"] == "transfer" and e["body"]["uuid"] == card and e["body"]["to"] == self.pub]
        if not t:
            return None                                   # not seen yet: keep it in the outbox
        return self.emit("accept", {"uuid": card, "transfer": t[-1]["hash"], "country": country.upper()})["hash"]

    def drain_outbox(self):
        ob = os.path.join(self.d, "outbox")
        for f in sorted(os.listdir(ob)) if os.path.isdir(ob) else []:
            req = json.load(open(os.path.join(ob, f)))
            r = self.do_transfer(req["card"], req["to"]) if req["cmd"] == "transfer" else self.do_accept(req["card"], req["country"])
            if r is not None:
                os.remove(os.path.join(ob, f))
                print(f"[{self.cfg['name']}] {req['cmd']} {req['card']}: {r}", flush=True)

    def save(self):
        tmp = os.path.join(self.d, "store.json.tmp")
        json.dump(self.store.dump(), open(tmp, "w"))
        os.replace(tmp, os.path.join(self.d, "store.json"))

    # -- gossip (pull) --
    def get(self, url, path, timeout=3):
        req = urllib.request.Request(url + path)
        req.add_header("X-From", self.cfg["url"])
        if self.sim:
            req.add_header("X-Sim-Pos", json.dumps(self.sim))
        return json.loads(urllib.request.urlopen(req, timeout=timeout).read())

    def pull(self, url):
        try:
            info = self.get(url, "/heads")
        except Exception:
            return False
        self.peers |= set(info.get("peers", [])) - {self.cfg["url"]}
        changed = False
        for p, (s, h) in info["heads"].items():
            mine = self.store.logs.get(p, [])
            if len(mine) - 1 < s or (len(mine) > s and mine[s]["hash"] != h):
                start = 0 if len(mine) > s else len(mine)
                try:
                    for e in self.get(url, f"/log/{p}?from={start}"):
                        changed |= self.store.offer(e) in ("new", "fork")
                except Exception:
                    pass
        try:
            for pr in self.get(url, "/proofs"):
                changed |= self.store.offer_proof(pr) and True
        except Exception:
            pass
        return changed

    def probe(self, url):
        best = None
        for _ in range(3):
            t0 = time.perf_counter()
            try:
                self.get(url, "/ping")
            except Exception:
                continue
            r = (time.perf_counter() - t0) * 1000
            best = r if best is None else min(best, r)
        return best

    def loop(self, stop):
        n = 0
        while not stop.is_set():
            quiet = os.path.exists(os.path.join(os.path.dirname(os.path.abspath(self.d)), "QUIET"))
            self.drain_outbox()
            for url in sorted(self.peers):
                if self.pull(url):
                    self.save()
            if not quiet and n % 4 == 0:
                self.emit("heartbeat", {"uuids": [c["uuid"] for c in self.cfg.get("cards", [])]})
            if not quiet and n % 6 == 2:
                rtt = {}
                for url in sorted(self.peers):
                    try:
                        pub = self.get(url, "/heads")["pub"]
                    except Exception:
                        continue
                    rtt[pub] = self.probe(url)
                if rtt:
                    self.emit("probe", {"rtt": {k: (round(v, 2) if v is not None else None) for k, v in rtt.items()}})
            if not quiet and n % 6 == 4:
                hs = {p: h for p, h in self.store.heads().items() if p != self.pub}
                if hs:
                    self.emit("witness", {"view_root": self.store.view_root(), "heads": hs})
            n += 1
            stop.wait(TICK)

    def serve(self):
        node = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, obj):
                b = json.dumps(obj).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

            def do_GET(self):
                path, _, q = self.path.partition("?")
                frm_url = self.headers.get("X-From")
                if frm_url and frm_url.startswith("http://127.0.0.1:") and frm_url != node.cfg["url"]:
                    node.peers.add(frm_url)
                if path == "/ping":
                    sp = self.headers.get("X-Sim-Pos")
                    if sp and node.sim:          # DEMO ONLY: fake the wire delay between two true positions
                        time.sleep(km(json.loads(sp), node.sim) * 2 / FIBRE_KM_PER_MS * 1.3 / 1000)
                    return self.send({"pong": node.pub})
                if path == "/heads":
                    return self.send({"pub": node.pub, "heads": node.store.heads(),
                                      "peers": sorted(node.peers | {node.cfg["url"]})})
                if path.startswith("/log/"):
                    frm = int(dict(x.split("=") for x in q.split("&") if "=" in x).get("from", 0))
                    return self.send(node.store.logs.get(path[5:], [])[frm:])
                if path == "/proofs":
                    return self.send(node.store.proofs)
                if path == "/verdicts":
                    v = verdicts(node.store)
                    return self.send({"digest": verdict_digest(v), "verdicts": v, "view_root": node.store.view_root()})
                self.send_response(404); self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", self.cfg["port"]), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv


def probe_nvidia():
    out = subprocess.run(["nvidia-smi", "--query-gpu=uuid,serial,name,vbios_version", "--format=csv,noheader"],
                         capture_output=True, text=True, check=True).stdout
    cards = []
    for line in out.strip().splitlines():
        u, s, n, v = [x.strip() for x in line.split(",")]
        s = None if s in ("[N/A]", "N/A", "") else s
        cards.append({"uuid": u, "serial": s, "name": n, "vbios": v,
                      "id_strength": "serial+uuid" if s else "uuid-only"})
    return cards


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    i = sp.add_parser("init"); i.add_argument("dir")
    for a in ("--name", "--type", "--port", "--lat", "--lon", "--country"):
        i.add_argument(a, required=True)
    i.add_argument("--cards"); i.add_argument("--nvidia", action="store_true"); i.add_argument("--peer", action="append", default=[])
    r = sp.add_parser("run"); r.add_argument("dir"); r.add_argument("--sim-lat", type=float); r.add_argument("--sim-lon", type=float)
    t = sp.add_parser("transfer"); t.add_argument("dir"); t.add_argument("--card", required=True); t.add_argument("--to", required=True)
    a = sp.add_parser("accept"); a.add_argument("dir"); a.add_argument("--card", required=True); a.add_argument("--country", required=True)
    v = sp.add_parser("verdicts"); v.add_argument("dir")
    x = ap.parse_args()

    if x.cmd == "init":
        assert x.type in USER_TYPES, USER_TYPES
        os.makedirs(x.dir, exist_ok=True)
        priv = Ed25519PrivateKey.generate()
        fd = os.open(os.path.join(x.dir, "node.key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()).hex().encode())
        os.close(fd)
        cards = probe_nvidia() if x.nvidia else (json.load(open(x.cards)) if x.cards else [])
        cfg = {"name": x.name, "port": int(x.port), "url": f"http://127.0.0.1:{x.port}", "peers": x.peer, "cards": cards}
        json.dump(cfg, open(os.path.join(x.dir, "config.json"), "w"), indent=1)
        n = Node(x.dir)
        n.emit("owner", {"name": x.name, "user_type": x.type, "lat": float(x.lat), "lon": float(x.lon)})
        if cards:
            n.emit("register", {"country": x.country.upper(), "cards": cards})
        print(n.pub)
    elif x.cmd == "run":
        n = Node(x.dir)
        if x.sim_lat is not None:
            n.sim = [x.sim_lat, x.sim_lon]
        n.serve()
        stop = threading.Event()
        try:
            n.loop(stop)
        except KeyboardInterrupt:
            pass
    elif x.cmd in ("transfer", "accept"):
        # the running node owns its store: queue the request, the node signs it on its next tick
        ob = os.path.join(x.dir, "outbox"); os.makedirs(ob, exist_ok=True)
        req = {"cmd": x.cmd, "card": x.card, "to": getattr(x, "to", None), "country": getattr(x, "country", None)}
        json.dump(req, open(os.path.join(ob, f"{time.time_ns()}.json"), "w"))
        print("queued", x.cmd)
    elif x.cmd == "verdicts":
        v = verdicts(Node(x.dir).store)
        for row in v:
            print("  ".join(row))
        print("digest", verdict_digest(v))


if __name__ == "__main__":
    main()
