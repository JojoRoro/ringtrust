# Ringtrust networking: three proposals

Status: design proposal, 30 Nov 2026. Not binding. Wire, crypto and record-type choices below need a council decision before anyone builds them (see the end).

## Shared baseline (applies to all three)

The spec keeps transport out of scope, so every option carries the same verified packets (`{envelope, payload}`). Each receiver re-verifies against the KEL. The proposals differ only in who stores the packets, who forwards them and who vouches for time. The sync primitives below are the same in every option:

- **Log head** = the latest admitted record in an `(author, device, stream)` log. A head is itself signed, so heads can be gossiped without a separate head-signing step.
- **Gap repair** = fetch `seq` ranges by log ID. Out-of-order input returns missing dependency IDs (as the relay's 409 already does). A log with a known gap stays *stale* (spec §7).
- **Set reconciliation** on `(log ID → head seq, head ID)` maps, so two parties only exchange the logs that differ.
- **Equivocation** gossips as evidence. Seeing two different records at one `seq` produces a `trust.equivocation` packet, and that packet is flooded with priority, just like KEL events.
- **Tombstones**: the envelope and tombstone are kept, and the payload is served as `null`.
- **Priority classes**: KEL events, closures, equivocation proofs and witness receipts are small, rare and critical, and they sync first. Content syncs last.

Sizes drive the bandwidth math. One suite-1 signature is 3,373 B, so an ordinary record is about 4 KB. A circle record costs about 1.2 KB per recipient device slot (X-Wing ciphertext 1,120 B + nonce + wrapped key), up to about 40 KB at 32 slots. For scale: 1 M records ≈ 4–5 GB.

## Proposal A: chain-anchored transparency (blockchain + decentralized nodes)

**Topology and data flow.** Relays or nodes keep serving records as today. Each node keeps a **sparse Merkle tree (SMT)** keyed by log ID, whose leaves are the head the node currently admits. Every epoch (e.g. 10 min), the node signs the SMT root with a suite-1 node identity and writes the 32-byte root to a public chain. That chain could be an existing L2 rollup, a data-availability layer, or Ethereum L1 if fees allow batching. Clients receive inclusion proofs ("as of epoch E, node N's head for log L was h"). Records themselves never go on chain.

A stronger variant posts **KEL events** (not edges or content) to a DA layer, so a revocation cannot be withheld at all. Users pay per KEL event, which is rare.

**Sync.** Same as the baseline. In addition, a client checks that the head it was served matches the head committed on-chain for that epoch.

**Threat model.**
- *Withholding and split view:* a node cannot show client X head 41 and client Y head 40 for the same epoch without one of them holding an inclusion proof against a root the node can't deny. Withholding a revocation *from the root itself* is still possible unless the author (or the DA variant) anchors it.
- *Eclipse:* reduced, because the chain is a shared reference point. An eclipsed client still needs an honest chain RPC.
- *Spam/DoS:* unchanged off-chain. On-chain spam costs fees.
- *Privacy:* roots leak nothing. The KEL-on-DA variant leaks identity creation times, device counts and rotation patterns, permanently. Circle records must never touch the chain: even their outer envelope shows author, type, time and recipient count.

**Witnesses and time.** A chain timestamp gives an objective *existed-before* bound that does not depend on the viewer trusting any witness. It could become an extra time-evidence class beside the spec's three-lineage witness median. The spec's eligibility rule (witness T ≥ 0.5) does not cover it today.

**What a chain buys over witnesses.** Witnesses are subjective and few, and a colluding witness can sign two inconsistent views. A chain gives (1) one globally agreed, append-only ordering of node commitments, so equivocation by a node is publicly provable, (2) a timestamp that is the same for every viewer, and (3) in the DA variant, availability of revocations. It does **not** prove completeness: something never anchored stays invisible.

**PQ.** Ringtrust's own commitments are hash-based (BLAKE2b) and keep their meaning. The chain's own signatures and consensus are classical. Ethereum's post-quantum team targets initial upgrades around 2029, as of early 2026 ([pq.ethereum.org](https://pq.ethereum.org/), [ethereum.org quantum resistance](https://ethereum.org/roadmap/security/quantum-resistance/)). A quantum adversary able to rewrite chain history would weaken the timestamps. Mitigation: archive anchored roots and their block headers locally, and treat the chain as one source of evidence, not as the root of trust.

**Cost and operators.** Fees per epoch per node (small with batching on an L2). Chain RPC dependence. Token, wallet and legal exposure for node operators. A purpose-built chain is not recommended: Ringtrust would have to bootstrap validators and their incentives just to get a timestamp.

**Risks.** It conflicts in spirit with "no global authority": consensus is a global authority over *ordering*, though not over trust. It brings governance and fee volatility from someone else's chain, a permanent metadata record, and user confusion with "crypto token" products.

## Proposal B: federated community nodes (fediverse-like)

**Topology and data flow.** Libraries, newsrooms, neighbourhood groups and households run **nodes** (the current relay, grown up). Each user is homed on one or more nodes and publishes there. Nodes peer by operator choice and replicate signed records node-to-node over HTTPS. Unlike ActivityPub, identity is not bound to a domain: it is the KEL. A new signed device record (proposed `identity.home {nodes:[url]}`) tells others where to fetch an author, and a user can move nodes without losing identity.

**What a node replicates.**
- *Public records:* the logs of anyone within D = 3 public-edge hops of its local users, plus authors those users explicitly follow.
- *Circle records:* recipient IDs are sealed, so they cannot be routed to recipients' nodes. Instead the author's home node holds them, and a recipient's node pulls all circle logs of authors in its users' combined reach. Clients then try their slots locally. The node learns at most "one of my users may be in this author's circle".

**Sync.** Node-to-node set reconciliation on head maps, with streaming push of new heads between peers. Gap repair pulls from the author's home node first, then from any peer. Equivocation proofs and KEL events flood across the federation.

**Threat model.**
- *Withholding:* clients cross-check KEL heads against at least one node they are not homed on. Nodes publish signed **head checkpoints** (SMT root plus heads, as in A but without the chain), and peers gossip and compare them, which is the transparency-log pattern. A node caught serving two checkpoints for one epoch has signed its own equivocation.
- *Eclipse:* the home node can eclipse its users. Clients with two or more independent nodes cannot be eclipsed by any single node.
- *Spam/DoS:* **reachability-gated storage**. Identities reachable from local users get full quota. Unknown identities get a small, rate-limited quarantine area. Per-IP and per-identity buckets are applied *before* ML-DSA verification (already the relay rule). Nodes can also defederate abusive peers.
- *Privacy:* the home node sees which logs its users pull, which leaks the social graph to a locally trusted party. This is the explicit trade-off. Batching pulls across all local users gives some k-anonymity.

**Witnesses and time.** This is the strongest fit of the three. Each node runs a **witness device** that signs `trust.witness` on admission, and users vouch for their library or newspaper witness like any identity. The spec's rule (three or more lineages, T ≥ 0.5) then works naturally across different community nodes.

**PQ.** Client↔node and node↔node use TLS 1.3 with X25519MLKEM768 (already decided), which protects confidentiality against harvest-now-decrypt-later. Certificates stay ECDSA, which is only a live-authentication risk. Node identity at the application layer is a suite-1 Ringtrust identity, so checkpoints and witness receipts are already hybrid-PQ signed.

**Cost and operators.** A small VM or a Raspberry-Pi-class box with SQLite or Postgres. Roughly 5–50 GB for a town-scale node. A volunteer admin.

**Risks.** Operator burden and churn (dead nodes; mitigated because identity survives node loss). Drift toward a few large nodes. Moderation and legal handling of media (nodes decide which media hashes to store). Federation politics. Discovery of distant authors stays weak by design.

## Proposal C: local-first peer-to-peer with friend-to-friend gossip

**Topology and data flow.** Each user's devices are nodes. Devices sync pairwise with the devices of their ring-1 contacts (friend-to-friend), and each device stores logs out to D = 3 rings. Transports are interchangeable: WebRTC data channels with a minimal signalling or rendezvous server, LAN/mDNS, Bluetooth, even QR/USB sneakernet. Records verify regardless of path, which suits power outages and censorship. Optional **pinners** (a household always-on box) give availability.

**Sync.** Pairwise set reconciliation on head maps, filtered to logs the *peer* has a policy to store. Gap repair is opportunistic from any contact who has the range. Equivocation proofs are forwarded to all contacts.

**Threat model.**
- *Eclipse:* peers are chosen by your own trust edges, so strangers cannot surround you. A small circle can still withhold, collectively.
- *Withholding:* revocations reach you only as fast as your social graph does. Edge expiry and stale-log handling carry more weight.
- *Spam:* minimal, because you only accept from contacts and only for in-reach logs.
- *Privacy:* the best graph privacy of the three, since no server sees pull patterns. Network observers do see IP-level peer links. Circle records go only to contacts, though contacts forward ciphertexts they cannot open.
- *Availability:* the worst of the three. Offline friends mean stale data, and browser and mobile background limits make it worse.

**Witnesses and time.** Contacts' devices naturally produce receipts while syncing. Three independent lineages with T ≥ 0.5 may be hard to reach in small circles, so first-seen falls back to local time more often.

**PQ.** A search (Nov 2026) turned up no published libp2p post-quantum Noise spec. I2P has a hybrid ML-KEM NTCP2 spec in progress ([i2p.net](https://i2p.net/en/docs/specs/ntcp2-hybrid/)), and research hybrid Noise implementations exist ([arXiv 2608.00954](https://arxiv.org/pdf/2608.00954)). A custom hybrid handshake would be new crypto surface. WebRTC DTLS hybrid support depends on the browser. Assumption to verify: this path is classical-only today.

**Cost and operators.** Near-zero infrastructure apart from signalling and TURN. The complexity sits in the clients: NAT traversal, battery use, storage limits on phones.

**Risks.** Unreliable delivery, hard debugging, and browser constraints. Without pinners or nodes it degrades into Proposal B anyway.

## Comparison

| | A: chain anchoring | B: federated nodes | C: F2F P2P |
|---|---|---|---|
| Anti-withholding / split view | Strong for anchored heads; DA variant covers revocations | Good with multi-node checks + gossiped checkpoints | Weak; depends on your contacts |
| Eclipse resistance | Medium (needs honest RPC) | Medium; good with 2+ nodes | Good against strangers |
| Spam / DoS | Unchanged off-chain | Good (reachability-gated) | Very good |
| Graph privacy (circle) | Off-chain same as relay; KEL metadata public in DA variant | Home node sees pull set | Best (IP links visible) |
| Availability | Same as underlying nodes | Good | Poor without pinners |
| Witness / first-seen fit | Adds objective time bound | Natural (node witnesses) | Weak for small circles |
| Transport PQ today | Chain signatures classical (target ~2029) | Hybrid TLS already decided | No standard hybrid handshake found |
| Ops cost | Fees + wallets + RPC | Small VM per community | Client complexity |
| Fits "no global authority" | Partly conflicts | Yes | Yes |

## Recommendation: phased path

1. **Next (after the single relay): sync protocol v1 + multi-relay clients.** Specify head-map reconciliation, range fetch, priority classes and equivocation flooding as a transport-independent message set over the existing `/api/sync`. Clients publish to and read from at least two relays and cross-check KEL heads. Each relay runs a witness device. This is cheap, testable, and every later phase reuses it.
2. **Then: federation (B).** Add node-to-node replication, `identity.home`, reachability-gated storage, and signed head checkpoints gossiped between nodes. That gets most of what a chain offers against split views, without a chain.
3. **Later, optional:**
   - *Chain anchoring (A), commitment-only.* Nodes anchor their checkpoint roots to a public L2 or DA layer as an opt-in, extra time-evidence class. Revisit once the chain's PQ migration has landed. No KEL or circle data on chain.
   - *P2P (C).* The same v1 messages over WebRTC/LAN for offline and local resilience, not as the primary network.

**Assumptions.** Record sizes are taken from council decision 01. Scale is town-level (10³–10⁵ users per federation) at first. Browsers stay the primary client.

**Open questions for the council (the Astra council process).** New record types `identity.home` and node checkpoint. Whether chain timestamps or node checkpoints can count as time evidence beside the three-lineage witness rule. The node identity and checkpoint signing format. The P2P handshake, if C is pursued.
