#!/usr/bin/env python3
"""zombie-fleet v2: a headless, voluntary GPU fleet registry. No root key, no central log, no blockchain.
v2 = post-quantum signatures (research-grade, NOT audited).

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

v2 signatures (every key and signature is hex of ALG_ID_BYTE || bytes; ids from pqchain where pqchain has one):
  0xe1 Ed25519 (classical; v1 records carry no id byte and are read as 0xe1)
  0xc1 hybrid Ed25519 + ML-DSA-44 (zombie-fleet id; BOTH halves must verify) <- every v2 record
  0x11 SLH-DSA-SHA2-128s <- long-lived node identity; it signs only the owner record that certifies the record key
A v2 log is keyed by its identity ("11" + 32-byte SLH-DSA pk). A v1 log (raw Ed25519 pk) can `upgrade` once to a
hybrid record key; after that no classical record is accepted in it. Signed message = alg_id || canon(record),
FIPS 204/205 context = "zf/v2/rec/<type>" (and "zf/v2/hello", "zf/v2/claim"): no signature crosses domains.
Transfers commit to sha256 of a fresh one-time buyer claim key (BIP 360 idea); the accept reveals it and signs with it.

  zf.py init DIR --name N --type hobbyist --port P --lat .. --lon .. [--cards f.json|--nvidia] [--peer URL ...] [--v1]
  zf.py run DIR [--require-pq] [--sim-lat .. --sim-lon ..]   run the node (HTTP gossip on --port)
  zf.py claim DIR                              make a one-time claim key; prints the commitment to give the seller
  zf.py transfer DIR --card GPU-.. (--to-commit HEX | --to PUB)
  zf.py accept DIR --card GPU-.. --country CC
  zf.py upgrade DIR                            v1 node: move this log to a hybrid post-quantum record key
  zf.py verdicts DIR [--require-pq]            print this node's verdicts from its own copy of every log
"""
import argparse, hashlib, json, math, os, socket, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as ser
from pqchain.crypto import SCHEMES

USER_TYPES = ("hobbyist", "lab", "host", "enterprise", "reseller")
TYPES = ("owner", "register", "heartbeat", "probe", "witness", "transfer", "accept", "upgrade")
GENESIS = "0" * 64
FIBRE_KM_PER_MS = 200.0
SLACK_KM = 500              # declared point vs real building
SLOW_FACTOR, SLOW_PAD_MS = 2.0, 40.0
SILENT_S = 8                # demo scale; real deployments: days
TICK = 0.5

# ---------- algorithms ----------
ED, MLDSA44, SLH, HYB = 0xE1, 0x01, 0x11, 0xC1       # ED/MLDSA44/SLH = pqchain ids; HYB = zombie-fleet composite
ALG_NAMES = {ED: "ed25519", HYB: "ed25519+ml-dsa-44", SLH: "slh-dsa-sha2-128s"}
PQ_ALGS = {HYB, SLH}
_ED, _ML, _SLH = SCHEMES[ED], SCHEMES[MLDSA44], SCHEMES[SLH]
HYB_PK, HYB_SIG = 1 + _ED.pk_size + _ML.pk_size, 1 + _ED.sig_size + _ML.sig_size

# Downgrade safeguards. Always True in real use; g1.py flips one at a time to prove its check goes red without it.
SAFE = {
    "hybrid_both": True,    # a hybrid signature needs BOTH halves (no 'optional' ML-DSA half)
    "alg_bind": True,       # the signature's alg id must equal the certified key's alg id (no picking a component)
    "require_pq": True,     # enforce the --require-pq node policy when it is set
    "no_downgrade": True,   # v1-format records are valid only while their log is still classical (not upgraded)
    "reveal_check": True,   # an accept must reveal the committed claim key and sign with it, bound to its own log
    "domain_sep": True,     # per-domain FIPS 204/205 context string (record type / hello / claim)
}


def ctx(domain):
    return b"zf/v2/" + domain.encode() if SAFE["domain_sep"] else b"zf/v2"


def keygen(alg):
    """-> (pk_hex, sk_hex), both prefixed with the alg id byte"""
    if alg == HYB:
        (epk, esk), (mpk, msk) = _ED.keygen(), _ML.keygen()
        return (bytes([HYB]) + epk + mpk).hex(), (bytes([HYB]) + esk + msk).hex()
    pk, sk = SCHEMES[alg].keygen()
    return (bytes([alg]) + pk).hex(), (bytes([alg]) + sk).hex()


def sign(sk_hex, msg, domain):
    sk = bytes.fromhex(sk_hex)
    alg, m, c = sk[0], bytes([sk[0]]) + msg, ctx(domain)
    if alg == HYB:
        return (bytes([HYB]) + _ED.sign(sk[1:33], m, c) + _ML.sign(sk[33:], m, c)).hex()
    return (bytes([alg]) + SCHEMES[alg].sign(sk[1:], m, c)).hex()


def verify_sig(key_hex, msg, sig_hex, domain):
    """never raises. The message signed is alg_id || msg, under the domain's context string."""
    try:
        kb, sb = bytes.fromhex(key_hex), bytes.fromhex(sig_hex)
        if not kb or not sb:
            return False
        if kb[0] != sb[0]:
            if SAFE["alg_bind"] or not (kb[0] == HYB and sb[0] == ED):
                return False
            kb = bytes([ED]) + kb[1:33]          # SABOTAGED: 'be liberal', verify with the matching component
        alg, m, c = sb[0], bytes([sb[0]]) + msg, ctx(domain)
        if alg == HYB:
            if len(kb) != HYB_PK:
                return False
            ed_ok = _ED.verify(kb[1:33], m, sb[1:65], c)
            if SAFE["hybrid_both"]:
                return len(sb) == HYB_SIG and ed_ok and _ML.verify(kb[33:], m, sb[65:], c)
            return ed_ok and (len(sb) == 65 or _ML.verify(kb[33:], m, sb[65:], c))   # SABOTAGED: PQ half optional
        if alg in (ED, SLH):
            return SCHEMES[alg].verify(kb[1:], m, sb[1:], c)
        return False
    except Exception:
        return False


def alg_of(hexstr):
    return int(hexstr[:2], 16) if isinstance(hexstr, str) and len(hexstr) >= 2 else None


# ---------- records ----------
def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pubhex(priv):
    return priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def is_v2_pub(p):
    return isinstance(p, str) and len(p) == 2 + 64 and p[:2] == f"{SLH:02x}"


def is_v1_pub(p):
    return isinstance(p, str) and len(p) == 64


def hash_ok(e):
    return sha(canon({k: v for k, v in e.items() if k != "hash"})) == e["hash"]


def v1_sig_ok(e):
    """v1 frozen format: raw Ed25519 over canon(record minus sig/hash), no id byte, no context"""
    try:
        body = {k: v for k, v in e.items() if k not in ("sig", "hash")}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["pub"])).verify(bytes.fromhex(e["sig"]), canon(body))
        return True
    except Exception:
        return False


def sig_ok(e):
    """v1-compatible name: a v1 record that verifies on its own (no log context needed)."""
    return "v" not in e and is_v1_pub(e.get("pub")) and hash_ok(e) and v1_sig_ok(e)


def is_cert(e):
    """records that certify a hybrid record key: v2 owner at seq 0, or a v1 log's upgrade"""
    return e.get("v") == 2 and ((is_v2_pub(e["pub"]) and e["seq"] == 0) or e["type"] == "upgrade")


def has_pq(e):
    return e.get("v") == 2 and (alg_of(e.get("sig")) in PQ_ALGS or alg_of(e.get("cosig")) in PQ_ALGS)


def expected_key(pub, seq, cert):
    """the key that must have signed record `seq` of log `pub`, given the log's cert record (or None)"""
    if is_v2_pub(pub):
        return pub if seq == 0 else (cert["body"]["rec_key"] if cert else None)
    if is_v1_pub(pub):
        return cert["body"]["rec_key"] if cert and cert["seq"] < seq else f"{ED:02x}" + pub
    return None


def rec_valid(e, cert):
    """signature + structure of one record at its seq, given the log's cert. Never raises."""
    try:
        pub, s = e["pub"], e["seq"]
        key = expected_key(pub, s, cert)
        if key is None or not hash_ok(e):
            return False
        if "v" not in e:                                   # v1 record (implicit alg 0xe1)
            if SAFE["no_downgrade"] and key != f"{ED:02x}" + pub:
                return False                               # the log went PQ: no classical record after that
            return is_v1_pub(pub) and v1_sig_ok(e)
        if e["v"] != 2:
            return False
        if is_v2_pub(pub) and (s == 0) != (e["type"] == "owner"):
            return False
        if e["type"] == "upgrade" and not (is_v1_pub(pub) and alg_of(key) == ED):
            return False                                   # only a classical v1 log can upgrade, once
        msg = canon({k: v for k, v in e.items() if k not in ("sig", "cosig", "hash")})
        dom = "rec/" + e["type"]
        if not verify_sig(key, msg, e["sig"], dom):
            return False
        if is_cert(e):                                     # proof of possession of the certified record key
            rk = e["body"]["rec_key"]
            return alg_of(rk) == HYB and len(rk) == 2 * HYB_PK and verify_sig(rk, msg, e["cosig"], dom)
        return "cosig" not in e
    except Exception:
        return False


def shape_ok(e):
    return isinstance(e, dict) and e.get("type") in TYPES and isinstance(e.get("seq"), int) and e["seq"] >= 0 \
        and isinstance(e.get("pub"), str) and isinstance(e.get("body"), dict) and isinstance(e.get("hash"), str) \
        and isinstance(e.get("prev"), str) and isinstance(e.get("sig"), str)


class Signer:
    """a node's keys. v2: SLH-DSA identity + hybrid record key. v1: Ed25519 node.key (+ record.key once upgraded)."""

    def __init__(self, d):
        self.d = d
        idp, rkp = os.path.join(d, "identity.key"), os.path.join(d, "record.key")
        if os.path.exists(idp):
            self.v, self.id = 2, json.load(open(idp))
            self.pub = self.id["pk"]
        else:
            self.v = 1
            raw = open(os.path.join(d, "node.key")).read().strip()
            self.ed = f"{ED:02x}" + raw
            self.pub = pubhex(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw)))
        self.rec = json.load(open(rkp)) if os.path.exists(rkp) else None

    @staticmethod
    def write_key(path, pk, sk):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, json.dumps({"pk": pk, "sk": sk}).encode())
        os.close(fd)

    @classmethod
    def create(cls, d, v1=False):
        if v1:
            priv = Ed25519PrivateKey.generate()
            fd = os.open(os.path.join(d, "node.key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()).hex().encode())
            os.close(fd)
        else:
            cls.write_key(os.path.join(d, "identity.key"), *keygen(SLH))
            cls.write_key(os.path.join(d, "record.key"), *keygen(HYB))
        return cls(d)

    def new_record_key(self):
        assert self.v == 1 and self.rec is None
        self.write_key(os.path.join(self.d, "record.key"), *keygen(HYB))
        self.rec = json.load(open(os.path.join(self.d, "record.key")))

    def make(self, log, etype, body, ts=None):
        e = {"pub": self.pub, "seq": len(log), "prev": log[-1]["hash"] if log else GENESIS,
             "ts": ts if ts is not None else round(time.time(), 3), "type": etype, "body": body}
        if self.rec is None:                                   # v1 node, not upgraded: frozen v1 format
            priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.ed[2:]))
            e["sig"] = priv.sign(canon(e)).hex()
        else:
            e["v"] = 2
            if etype == "upgrade" or (self.v == 2 and e["seq"] == 0):
                e["body"] = dict(body, rec_key=self.rec["pk"])
            msg, dom = canon(e), "rec/" + etype
            if self.v == 2 and e["seq"] == 0:
                e["sig"], e["cosig"] = sign(self.id["sk"], msg, dom), sign(self.rec["sk"], msg, dom)
            elif etype == "upgrade":
                e["sig"], e["cosig"] = sign(self.ed, msg, dom), sign(self.rec["sk"], msg, dom)
            else:
                e["sig"] = sign(self.rec["sk"], msg, dom)
        e["hash"] = sha(canon(e))
        return e

    def hello(self, nonce):
        """peer-auth challenge response: signs the caller's nonce, in its own domain"""
        return sign(self.rec["sk"] if self.rec else self.ed, nonce, "hello")


def make(signer, log, etype, body, ts=None):
    return signer.make(log, etype, body, ts)


def claim_msg(transfer_hash, buyer_pub):
    return canon({"transfer": transfer_hash, "buyer": buyer_pub})


def accept_ok(a, t):
    """does accept `a` legitimately take transfer `t`?"""
    try:
        tb, ab = t["body"], a["body"]
        if "to" in tb:                                        # v1 transfer: named buyer
            return a["pub"] == tb["to"]
        if not SAFE["reveal_check"]:
            return True                                       # SABOTAGED: trust the accept
        ck = ab["claim_key"]
        return alg_of(ck) in PQ_ALGS and sha(bytes.fromhex(ck)) == tb["to_commit"] \
            and verify_sig(ck, claim_msg(t["hash"], a["pub"]), ab["claim_sig"], "claim")
    except Exception:
        return False


def km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    d = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(min(1, d)))


# ---------- store: everyone's logs + fork proofs ----------
class Store:
    """logs: {pub: [events]} accepted chain per key. proofs: list of fork proofs (two signed entries, same seq).
    require_pq: a record without a PQ half is accepted only if a PQ-signed witness pinned it (a head at or after it),
    i.e. it existed before anyone could have forged it; until then it waits in `pending`."""
    PENDING_MAX = 5000

    def __init__(self, require_pq=False):
        self.logs, self.proofs, self.lock = {}, [], threading.RLock()
        self.require_pq = require_pq
        self.pins, self.pending, self.certs = {}, {}, {}

    def enforce_pq(self):
        return self.require_pq and SAFE["require_pq"]

    def cert(self, pub, seq):
        c = self.certs.get(pub)
        return c if c is not None and c["seq"] < seq else None

    def pinned(self, pub, h):
        pins = self.pins.get(pub, set())
        if h in pins:
            return True
        pend = self.pending.get(pub, {})
        for p in pins:
            cur = p
            while cur in pend:
                if cur == h:
                    return True
                cur = pend[cur]["prev"]
        return False

    def trusted(self, pub, e):
        return not self.enforce_pq() or has_pq(e) or self.pinned(pub, e["hash"])

    def _append(self, e):
        pub = e["pub"]
        log = self.logs.setdefault(pub, [])
        if e["seq"] != len(log) or e["prev"] != (log[-1]["hash"] if log else GENESIS):
            return "gap" if e["seq"] > len(log) else "bad"
        if not rec_valid(e, self.cert(pub, e["seq"])):
            return "bad"
        if not self.trusted(pub, e):
            return "wait"
        log.append(e)
        if is_cert(e):
            self.certs[pub] = e
        if e["type"] == "witness" and has_pq(e):
            for p, (_s, h) in e["body"]["heads"].items():
                self.pins.setdefault(p, set()).add(h)
        return "new"

    def _drain(self):
        progress = True
        while progress:
            progress = False
            for pub, pend in list(self.pending.items()):
                log = self.logs.get(pub, [])
                head = log[-1]["hash"] if log else GENESIS
                for h, e in list(pend.items()):
                    if e["seq"] < len(log):
                        del pend[h]
                    elif e["seq"] == len(log) and e["prev"] == head:
                        r = self._append(e)
                        if r != "wait":
                            del pend[h]
                        if r == "new":
                            progress = True
                            break

    def offer(self, e):
        """take one event from anywhere. returns 'new' | 'have' | 'fork' | 'bad' | 'gap' | 'pending'"""
        with self.lock:
            if not shape_ok(e):
                return "bad"
            pub, s = e["pub"], e["seq"]
            log = self.logs.setdefault(pub, [])
            if s < len(log):
                if log[s]["hash"] == e["hash"]:
                    return "have"
                cert = self.cert(pub, s)
                if not rec_valid(e, cert) or not self.trusted(pub, e):
                    return "bad"                       # incl. an unpinned classical 'fork' under --require-pq
                p = {"pub": pub, "seq": s, "a": log[s], "b": e, "cert": cert}
                key = (pub, s, frozenset((log[s]["hash"], e["hash"])))
                if key not in {(x["pub"], x["seq"], frozenset((x["a"]["hash"], x["b"]["hash"]))) for x in self.proofs}:
                    self.proofs.append(p)
                return "fork"
            if not self.enforce_pq():
                r = self._append(e)
                return r if r != "wait" else "bad"
            if not hash_ok(e):
                return "bad"
            pend = self.pending.setdefault(pub, {})
            if len(pend) < self.PENDING_MAX:
                pend[e["hash"]] = e
            self._drain()
            n = len(self.logs.get(pub, []))
            if n > s and self.logs[pub][s]["hash"] == e["hash"]:
                return "new"
            return "pending" if e["hash"] in pend else "bad"

    def offer_proof(self, p):
        """a fork proof is self-verifying: same key, same seq, two valid signatures (under the log's cert), different
        content. Under --require-pq a classical side must also be pinned or already in our log."""
        try:
            a, b, cert, pub = p["a"], p["b"], p.get("cert"), p["pub"]
            if not (a["pub"] == b["pub"] == pub and a["seq"] == b["seq"] and a["hash"] != b["hash"]):
                return False
            if cert is not None:
                if not (is_cert(cert) and cert["pub"] == pub and cert["seq"] < a["seq"] and rec_valid(cert, None)):
                    return False
                mine = self.certs.get(pub)
                if mine is not None and mine["hash"] != cert["hash"]:
                    return False
            with self.lock:
                log = self.logs.get(pub, [])
                for x in (a, b):
                    if not rec_valid(x, cert):
                        return False
                    if not has_pq(x) and self.enforce_pq() and not (
                            x["seq"] < len(log) and log[x["seq"]]["hash"] == x["hash"]) \
                            and x["hash"] not in self.pins.get(pub, set()):
                        return False
                if not any(x["a"]["hash"] in (a["hash"], b["hash"]) and x["b"]["hash"] in (a["hash"], b["hash"])
                           for x in self.proofs):
                    self.proofs.append(p)
            return True
        except Exception:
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
    def load(cls, d, require_pq=False):
        s = cls(require_pq)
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
    # quantum exposure: a log whose records are still signed by Ed25519 alone
    for p, l in sorted(logs.items()):
        if l and is_v1_pub(p) and not any(e["type"] == "upgrade" for e in l):
            out.append(("CLASSICAL", name(p), "Ed25519-only log: forgeable by a quantum attacker until upgraded"))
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
    accepts = {}                                              # transfer hash -> accept events
    for e in events:
        if e["type"] == "accept":
            accepts.setdefault(e["body"]["transfer"], []).append(e)
    to_name = lambda t: name(t["body"]["to"]) if "to" in t["body"] else f"commit:{t['body']['to_commit'][:8]}"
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
            acc = sorted((a for a in accepts.get(t["hash"], []) if accept_ok(a, t)), key=lambda a: a["hash"])
            if not acc:
                status = f"pending -> {to_name(t)}"
                break
            link, holder, country = acc[0], acc[0]["pub"], acc[0]["body"]["country"]
        cards[u] = {"owner": holder if status != "DISPUTED" else None, "country": country, "status": status}
    for e in events:                                          # accepts that point at nothing we know
        if e["type"] == "accept" and not any(t["hash"] == e["body"]["transfer"] and accept_ok(e, t)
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
    def __init__(self, d, require_pq=False):
        self.d = d
        self.cfg = json.load(open(os.path.join(d, "config.json")))
        self.signer = Signer(d)
        self.pub = self.signer.pub
        if require_pq and self.signer.rec is None:
            sys.exit("--require-pq: this node's own log is classical; run `zf.py upgrade` first")
        sp = os.path.join(d, "store.json")
        self.store = Store.load(json.load(open(sp)), require_pq) if os.path.exists(sp) else Store(require_pq)
        self.peers = set(self.cfg.get("peers", []))
        self.sim = None

    def me(self):
        return self.store.logs.get(self.pub, [])

    def emit(self, etype, body):
        with self.store.lock:
            e = make(self.signer, self.me(), etype, body)
            r = self.store.offer(e)
            assert r == "new", r
            self.save()
            return e

    def claims(self):
        p = os.path.join(self.d, "claims.json")
        return json.load(open(p)) if os.path.exists(p) else {}

    def do_transfer(self, card, to=None, to_commit=None):
        link = None
        for e in sorted((e for l in self.store.logs.values() for e in l), key=lambda e: e["ts"]):
            if e["pub"] == self.pub and ((e["type"] == "register" and any(c["uuid"] == card for c in e["body"]["cards"]))
                                         or (e["type"] == "accept" and e["body"]["uuid"] == card)):
                link = e
        if not link:
            return "you don't hold that card"
        dest = {"to_commit": to_commit} if to_commit else {"to": to}
        return self.emit("transfer", {"uuid": card, **dest, "after": link["hash"]})["hash"]

    def do_accept(self, card, country):
        claims = self.claims()
        t = [e for l in self.store.logs.values() for e in l
             if e["type"] == "transfer" and e["body"]["uuid"] == card
             and (e["body"].get("to") == self.pub or e["body"].get("to_commit") in claims)]
        if not t:
            return None                                   # not seen yet: keep it in the outbox
        t = t[-1]
        body = {"uuid": card, "transfer": t["hash"], "country": country.upper()}
        if "to_commit" in t["body"]:
            ck = claims[t["body"]["to_commit"]]
            body.update(claim_key=ck["pk"], claim_sig=sign(ck["sk"], claim_msg(t["hash"], self.pub), "claim"))
        return self.emit("accept", body)["hash"]

    def do_upgrade(self):
        if self.signer.rec is not None:
            return "already post-quantum"
        self.signer.new_record_key()
        return self.emit("upgrade", {"note": "v1 -> hybrid ed25519+ml-dsa-44"})["hash"]

    def drain_outbox(self):
        ob = os.path.join(self.d, "outbox")
        for f in sorted(os.listdir(ob)) if os.path.isdir(ob) else []:
            req = json.load(open(os.path.join(ob, f)))
            if req["cmd"] == "transfer":
                r = self.do_transfer(req["card"], req.get("to"), req.get("to_commit"))
            elif req["cmd"] == "upgrade":
                r = self.do_upgrade()
            else:
                r = self.do_accept(req["card"], req["country"])
            if r is not None:
                os.remove(os.path.join(ob, f))
                print(f"[{self.cfg['name']}] {req['cmd']} {req.get('card') or ''}: {r}", flush=True)

    def save(self):
        tmp = os.path.join(self.d, "store.json.tmp")
        json.dump(self.store.dump(), open(tmp, "w"))
        os.replace(tmp, os.path.join(self.d, "store.json"))

    # -- gossip (pull) --
    def get(self, url, path, timeout=5):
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
                qs = dict(x.split("=", 1) for x in q.split("&") if "=" in x)
                frm_url = self.headers.get("X-From")
                if frm_url and frm_url.startswith("http://127.0.0.1:") and frm_url != node.cfg["url"]:
                    node.peers.add(frm_url)
                if path == "/ping":
                    sp = self.headers.get("X-Sim-Pos")
                    if sp and node.sim:          # DEMO ONLY: fake the wire delay between two true positions
                        time.sleep(km(json.loads(sp), node.sim) * 2 / FIBRE_KM_PER_MS * 1.3 / 1000)
                    return self.send({"pong": node.pub})
                if path == "/hello":             # challenge-response: proves this URL holds the log's record key
                    nonce = bytes.fromhex(qs.get("nonce", ""))[:4096]
                    return self.send({"pub": node.pub, "sig": node.signer.hello(nonce)})
                if path == "/heads":
                    return self.send({"pub": node.pub, "heads": node.store.heads(),
                                      "peers": sorted(node.peers | {node.cfg["url"]})})
                if path.startswith("/log/"):
                    frm = int(qs.get("from", 0))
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
    i.add_argument("--v1", action="store_true", help="classical v1 node (compatibility; upgrade later)")
    r = sp.add_parser("run"); r.add_argument("dir"); r.add_argument("--sim-lat", type=float); r.add_argument("--sim-lon", type=float)
    r.add_argument("--require-pq", action="store_true")
    c = sp.add_parser("claim"); c.add_argument("dir")
    t = sp.add_parser("transfer"); t.add_argument("dir"); t.add_argument("--card", required=True)
    g = t.add_mutually_exclusive_group(required=True); g.add_argument("--to"); g.add_argument("--to-commit")
    a = sp.add_parser("accept"); a.add_argument("dir"); a.add_argument("--card", required=True); a.add_argument("--country", required=True)
    u = sp.add_parser("upgrade"); u.add_argument("dir")
    v = sp.add_parser("verdicts"); v.add_argument("dir"); v.add_argument("--require-pq", action="store_true")
    x = ap.parse_args()

    if x.cmd == "init":
        assert x.type in USER_TYPES, USER_TYPES
        os.makedirs(x.dir, exist_ok=True)
        Signer.create(x.dir, v1=x.v1)
        cards = probe_nvidia() if x.nvidia else (json.load(open(x.cards)) if x.cards else [])
        cfg = {"name": x.name, "port": int(x.port), "url": f"http://127.0.0.1:{x.port}", "peers": x.peer, "cards": cards}
        json.dump(cfg, open(os.path.join(x.dir, "config.json"), "w"), indent=1)
        n = Node(x.dir)
        n.emit("owner", {"name": x.name, "user_type": x.type, "lat": float(x.lat), "lon": float(x.lon)})
        if cards:
            n.emit("register", {"country": x.country.upper(), "cards": cards})
        print(n.pub)
    elif x.cmd == "run":
        n = Node(x.dir, require_pq=x.require_pq)
        if x.sim_lat is not None:
            n.sim = [x.sim_lat, x.sim_lon]
        n.serve()
        stop = threading.Event()
        try:
            n.loop(stop)
        except KeyboardInterrupt:
            pass
    elif x.cmd == "claim":
        pk, sk = keygen(HYB)
        p = os.path.join(x.dir, "claims.json")
        claims = json.load(open(p)) if os.path.exists(p) else {}
        commit = sha(bytes.fromhex(pk))
        claims[commit] = {"pk": pk, "sk": sk}
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, json.dumps(claims).encode()); os.close(fd)
        os.replace(p + ".tmp", p)
        print(commit)
    elif x.cmd in ("transfer", "accept", "upgrade"):
        # the running node owns its store: queue the request, the node signs it on its next tick
        ob = os.path.join(x.dir, "outbox"); os.makedirs(ob, exist_ok=True)
        req = {"cmd": x.cmd, "card": getattr(x, "card", None), "to": getattr(x, "to", None),
               "to_commit": getattr(x, "to_commit", None), "country": getattr(x, "country", None)}
        json.dump(req, open(os.path.join(ob, f"{time.time_ns()}.json"), "w"))
        print("queued", x.cmd)
    elif x.cmd == "verdicts":
        v = verdicts(Node(x.dir, require_pq=x.require_pq).store)
        for row in v:
            print("  ".join(row))
        print("digest", verdict_digest(v))


if __name__ == "__main__":
    main()
