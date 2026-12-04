# zombie-fleet

A headless, voluntary GPU fleet registry: no head, and it keeps running after any node dies.
v1 of an earlier registry (v0, kept frozen as the reference). v0 had a root key that countersigned
everything, and its own G1 reported the gap (|/-): "whoever holds the root can rewrite history". v1 has no root.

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

## Where this comes from
- [BikeChainz](https://github.com/3x3xX3N0N/BikeChainz): a chain cannot vouch for its own head, so trust comes from
  outside readers (here: other peers' witnesses and fork proofs). Every green check must go red when the thing it checks
  is sabotaged (G1, `g1.py`). Claims carry labels: |- derived, |= held in every model checked, |/- not claimed.
- [mapsync](https://github.com/3x3xX3N0N/mapsync): each owner signs their own map, and an index of maps (not one
  merged map) rolls up into a top root that anyone can rebuild. Here, each owner's log plays the part of their map. v0
  published the fleet as a mapsync index; that hasn't been ported to v1 yet, so v1's witnesses sign a plain hash of
  the log heads.

## Shape
- Every node is a full peer. It keeps its OWN signed, hash-chained log (Ed25519), stores a copy of everyone's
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
    python3 demo.py [OUT]   # 5 peers: alice (real local GPU, the seed), orlab, fra, tyo, smug (claims Virginia,
                            # really Shanghai: demo-only simulated wire delay). Alice sells her card to fra, then
                            # alice is killed. The 4 survivors must agree (same view root + verdict digest), flag
                            # smug, and show the card at fra/DE.
    python3 g1.py OUT       # 11 rows: every sabotage red, baseline green
    python3 zf.py init|run|transfer|accept|verdicts ...   (see zf.py --help)

Result 2026-12-03: DEMO OK. Survivors agree on view root 2397995d.. and digest de09e10a... smug was caught with
hard proof: 23.8 ms RTT to Tokyo means at most ~2,400 km, but it claims 10,873 km. G1 11/11.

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
- Python prototype, stdlib + `cryptography` only.
