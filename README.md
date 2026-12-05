# zombie-fleet

A headless, voluntary GPU fleet registry: no head, and it keeps running after any node dies.
v1 of an earlier registry (v0, kept frozen as the reference). v0 had a root key that countersigned
everything, and its own G1 reported the gap (|/-): "whoever holds the root can rewrite history". v1 has no root.
v2 (this branch) adds post-quantum signatures: see [v2: post-quantum](#v2-post-quantum).
**Research-grade, not audited.** The PQ code is pure Python and has not had a security review.

## Why
At a US Senate hearing on AI chip smuggling, NVIDIA's CEO said NVIDIA had built "fleet intelligence" to "verify the
identity and the location of our chip[s] ... not [at] our customers, but our customers' customers". He gave no
technical detail. He also said that knowing "the end users several layers down the supply chain" is "nearly
impossible". A senator asked for a chain-of-custody framework.

A vendor-run system has one head. It sees everything, and everyone has to trust its report. zombie-fleet is a
voluntary, open alternative that anyone can check: owners register their own cards, peers witness each other and
time each other, and no single party (including whoever started it) can quietly rewrite the record.
What it is not: it doesn't catch smugglers who never join, and it doesn't have hardware-attested chip identity yet.
Its value is that gaps stand out.

Next (design, not built):
- **Know your end user, one hop at a time**: each seller signs "I know this buyer" into the transfer, and chained
  hops reach the end user. An unsigned hop shows up as a gap.
- **Protected source**: a buyer's identity is published only as a salted hash and sealed with the seller. It is
  opened only on a trigger (fork, double sale, location lie) and only by a threshold of peers (e.g. 3 of 5).
  Honest buyers stay private; cheaters lose their privacy.
- Optional hardware-attested identity for data-center cards. Optional daily OpenTimestamps anchor of the view root.
- **Protected source, sealed with ML-KEM** (next after v2, not in v2): seal the buyer identity to a threshold of
  peers with ML-KEM-768 (FIPS 203), so the sealed copies stay confidential against harvest-now-decrypt-later.

## Where this comes from
- [BikeChainz](https://github.com/3x3xX3N0N/BikeChainz): a chain cannot vouch for its own head, so trust comes from
  outside readers (here: other peers' witnesses and fork proofs). Every green check must go red when the thing it checks
  is sabotaged (G1, `g1.py`). Claims carry labels: |- derived, |= held in every model checked, |/- not claimed.
- [mapsync](https://github.com/3x3xX3N0N/mapsync): each owner signs their own map, and an index of maps (not one
  merged map) rolls up into a top root that anyone can rebuild. Here, each owner's log plays the part of their map. v0
  published the fleet as a mapsync index; that hasn't been ported to v1 yet, so v1's witnesses sign a plain hash of
  the log heads.

## Shape
- Every node is a full peer. It keeps its OWN signed, hash-chained log (v2: hybrid Ed25519+ML-DSA-44), stores a copy of everyone's
  logs, pulls gossip from its peers over HTTP, times its peers (probes), signs the heads it has seen (witness),
  and runs the same deterministic watcher. The registry is the union of all logs, and anyone can rebuild it.
- Joining needs no sign-off: `init` with one peer's URL, and peers learn each other through gossip.
- Not a blockchain. No PoW, no PoS, no token, no global order. Records need no consensus: only a card's holder
  can sign its next link, and a transfer needs two parties (seller signs, buyer accepts).
  Trust comes from outside readers (the BikeChainz rule):
  | attack | caught by |
  |---|---|
  | edit a signed entry | signature / hash chain: the log is cut at that entry |
  | sign two versions of history | FORK: both signed entries form a portable proof any node can check |
  | rewrite history, show newcomers only the new one | REWRITE: contradicts heads that other peers already witnessed |
  | sell one card twice | DOUBLE_SALE: two transfers spend the same link of the card's hash chain |
  | register someone else's card | DOUBLE_REGISTRATION -> card DISPUTED |
  | accept a card nobody sent | ORPHAN_ACCEPT, ownership does not move |
  | lie about location | IMPOSSIBLE (RTT faster than light allows for the claimed distance: hard proof for the pair); LOCATION_LIE when most OTHER observers see it impossibly fast or implausibly slow |
- Ownership per card = register -> transfer(after = link hash) -> accept(transfer = hash) -> ... Following the links
  gives the current holder, with no clock and no ordering needed.
- Verdicts use the newest ts in the data as "now", never the wall clock: same data in, same verdicts out.

## Run
    uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt   # pqchain, pinned commit
    .venv/bin/python demo.py [OUT]   # 5 peers: alice (real local GPU, the seed), orlab (starts as a v1 node, then
                            # upgrades), fra, tyo, smug (claims Virginia, really Shanghai: demo-only simulated wire
                            # delay). fra hands alice only the sha256 of a one-time claim key; alice sells her card
                            # to it, fra accepts by revealing the key; then alice is killed. The 4 survivors must
                            # agree (same view root + verdict digest), flag smug, show the card at fra/DE, and a
                            # --require-pq reload must reach the same verdicts.
    .venv/bin/python g1.py OUT [--sabotage SAFEGUARD]   # 17 rows: every sabotage red, baseline green
    .venv/bin/python bench.py [OUT]                     # size/speed table below
    .venv/bin/python zf.py init|run|claim|transfer|accept|upgrade|verdicts ...   (see zf.py --help)

Result v1 2026-12-03: DEMO OK, G1 11/11.
Result v2 2026-12-05: DEMO OK (~50 s). Survivors agree on view root adabfa7f.. and digest be9af36d... 119 of 130
records carry a PQ signature; orlab's 11 v1 records still verify, including under --require-pq. smug was caught
with hard proof again (23.4 ms RTT to Tokyo vs 10,873 km claimed). G1 17/17 (11 v1 rows + 6 v2 downgrade rows).

## Claims
- |- forks, double sales and registrations, orphan accepts, and rewrites contradicted by a witness are derived
  from signed data alone, identically on every node.
- |= one liar can't clear itself or frame others on location (G1: smug reporting 900 ms to two honest peers
  only names smug).
- |/- not claimed:
  - a rewrite made before any peer witnessed it
  - a majority of colluding observers
  - a fake nvidia-smi (GeForce reports no serial: uuid-only)
  - a card whose every log copy is gone (keep >= 2 peers alive)
  - outside anchoring: an optional daily OpenTimestamps anchor of the view root, not built yet

## Limits of v1 (honest)
- Demo geography is simulated on localhost, with sleeps standing in for distance. Real use needs nodes on real
  networks.
- Gossip is pull-only, plain HTTP, localhost-only peer learning (X-From is accepted only from 127.0.0.1). The
  internet version needs peer addresses that are authenticated by the node key.
- Anyone can join, so spam/Sybil weight isn't handled yet. Planned: weight observers by how long they have been
  witnessed.
- Reuses fleet-registry v0 ideas: the nvidia-smi probe, the RTT bound, the claim labels. The code is rewritten
  because v0's is built around the root key.
- Python prototype: stdlib + `cryptography` (v1), + `pqchain` (v2).

## v2: post-quantum
Goal: every signature (node logs, transfers, accepts, witnesses, and so fork and rewrite proofs) holds against an
attacker with a quantum computer, who can recover any Ed25519 secret key from its public key.
Still **not a blockchain**: no consensus, no mining, no token, no global order. Each log is its own, and v2 only
changes how its records are signed.

**Algorithms.** Every v2 public key and signature is hex of `alg_id byte || bytes`. The ids are pqchain's where
pqchain has one:

| id | scheme | role |
|---|---|---|
| `0xe1` | Ed25519 (classical) | v1 records. v1 never wrote an id byte, so v1 records stay byte-for-byte as they were and are read as `0xe1` (pqchain's Ed25519 id). Also the classical half of the hybrid |
| `0xc1` | hybrid Ed25519 + ML-DSA-44 (FIPS 204) | default for every v2 record. Both halves must verify. zombie-fleet's own id: pqchain has no composite id, because it expresses a hybrid as two script items |
| `0x11` | SLH-DSA-SHA2-128s (FIPS 205) | long-lived node identity. A v2 log is keyed by it (`11` + 32-byte pk). It signs one record only: the owner record at seq 0, which certifies the hybrid record key (cosigned by that key as proof of possession) |

The schemes come from [pqchain](https://github.com/verdantbloom/pqchain) as a pip dependency pinned to commit
`bbf5832` (`requirements.txt`). Nothing is copied. pqchain pins dilithium-py 1.5.1 and slh-dsa 0.2.5 and checks
them against NIST ACVP vectors. zombie-fleet uses its `Scheme` interface (FIPS 204/205 pure, hedged signing,
context strings) and builds the hybrid on top.

**Signed bytes.** `alg_id || canon(record minus sig/cosig/hash)`, with the FIPS 204/205 context string
`zf/v2/rec/<type>`. Two non-record domains have their own contexts: `zf/v2/hello` (peer challenge-response) and
`zf/v2/claim` (buyer claim). So a signature cannot cross record types or domains, and the alg id is part of
what's signed.

**v1 compatibility and migration.** v1 records verify as before. `zf.py upgrade` lets a v1 node append one
`upgrade` record. It's signed by the old Ed25519 key and cosigned by a new hybrid key, and from then on the log
accepts only hybrid records. Its root is still the Ed25519 key, so an upgraded log is only as strong as the PQ
witnesses that pinned the upgrade. A fresh SLH-DSA identity is stronger.

**`--require-pq` (node policy).** Any record without a PQ half is refused unless a PQ-signed witness already pinned
it: a witnessed head at or after it, found by walking back the hash chain. Only then do we know it existed before
anyone could have forged it. So old v1 history stays readable (the demo checks that a `--require-pq` reload reaches
the same verdicts), and anything classical and new waits in `pending` forever.

**Hidden buyer keys (the BIP 360 idea).** `zf.py claim` creates a fresh hybrid claim key. The seller sees only
`sha256(claim pk)` and transfers to `to_commit`. The accept reveals the key and signs `{transfer, buyer log key}`
with it. A reveal that doesn't match the commitment is rejected, and so is a reveal copied into another log
(front-running), because the claim signature names the buyer's log. The claim key is never exposed before it is
used. v1 transfers to a named `to` key still work.

**Downgrade defences** (`zf.SAFE`). Each one is a G1 row that runs the attack twice: with the safeguard restored,
where the attack must fail, and with it sabotaged, where the attack must succeed. `g1.py OUT --sabotage NAME`
leaves it off for the whole run, and that row prints BAD. In all of these the attacker holds every classical
secret key:

| attack | safeguard | restored / sabotaged |
|---|---|---|
| drop the ML-DSA half of a forged hybrid transfer (even under --require-pq) | `hybrid_both` | refused / card stolen |
| swap the alg id to `0xe1`, sign with the Ed25519 half of fra's hybrid key | `alg_bind` | refused / card stolen |
| strip orlab's hybrid upgrade, show a newcomer an Ed25519-only history (--require-pq) | `require_pq` | card stays / stolen |
| slip a v1-format record into orlab's upgraded log after its last witnessed head (no REWRITE can fire) | `no_downgrade` | card stays / stolen, unseen |
| reveal the wrong claim key; front-run with tyo's revealed key | `reveal_check` | card stays / stolen |
| get fra's node to sign a /hello nonce that is a forged transfer, replay it as a record | `domain_sep` | refused / card stolen |

All 11 v1 rows still pass on hybrid-signed data. Sabotaging `domain_sep` for the whole run also turns several v1
rows red, because honest v2 data was signed with tagged contexts and no longer verifies without them.

**Size and speed** (`bench.py`, Python 3.13 x86_64, pure-Python ML-DSA/SLH-DSA, median ms; optimised C would be
10-100x faster):

| record | pk B | sig B (incl. id byte) | JSON B | sign ms | verify ms |
|---|---:|---:|---:|---:|---:|
| v1 record (Ed25519, no id byte) | 32 | 64 | 483 | 0.07 | 0.11 |
| v2 record (hybrid Ed25519+ML-DSA-44) | 1345 | 2485 | 5336 | 22.41 | 5.99 |
| v2 owner/cert (SLH-DSA-SHA2-128s + hybrid cosig) | 33 | 7857 | 23766 | 2411.73 | 8.58 |

Demo store: 130 records, 0.76 MB of JSON. The median record is 608 B for v1 and 5,519 B for v2, about 9x. The
signature dominates, and hex doubles it on the wire; a binary or base64 encoding is an easy 2x. SLH-DSA signing
takes 2.4 s, which is why it signs only the once-per-node identity cert.

**Claims (v2).**
- |= every safeguard above is necessary: G1 turns its row red without it, and green again when it is restored.
- |- a `--require-pq` node and a default node reach the same verdicts on honest mixed v1/v2 data (demo).
- |/- not claimed:
  - v1 history forged *before* any PQ witness pinned it
  - a PQ witness that itself accepted a forged v1 record
  - an upgraded v1 log's root is still Ed25519, so a quantum attacker can forge a competing upgrade at the same
    seq. That shows up as a FORK, but it can frame the honest owner
  - record-key rotation is not built
  - side channels: the pure-Python implementations are not constant-time
  - an audit: this is research-grade and has not been audited
- Out of scope, next: protected-source ML-KEM sealing (see Next).
