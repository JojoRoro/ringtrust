# Ringtrust: Decentralized Web-of-Trust Architecture (source spec)

Nov 30, 2026 · @Izzi — captured verbatim in substance from the project brief.

## Overview and principles
Ringtrust is a signed, append-only record layer plus a local trust engine. Every user computes their own view of who to trust, starting from the people they personally vouch for and spreading outward in rings. No global reputation score, no authority. Spec covers identity, cryptography, record formats and the trust engine. Transport, storage and sync are out of scope, so any record must be verifiable no matter how it arrived. Same trust view powers: reviews, local news feed, ground-up journalism with corroboration.

Principles:
1. Trust is subjective. Scores computed by and for one viewer.
2. Everything is a signed record (identities, edges, flags, reviews, posts), immutable, signed (spec: Ed25519), addressed by hash. Changing your mind = new superseding record.
3. Logs, not loose messages. Each device writes a hash-chained log. Gaps detectable; equivocation provable.
4. Trust is bounded, not just weighted. Introducer budgets.
5. Vouching has consequences (vouch liability).
6. Time comes from what you saw (local first-seen), not author claims.
7. Explainable by construction: every score traced to concrete chains; unexplainable → not shown.

## Threat model
| Attack | Goal | Defenses |
|---|---|---|
| Sybil farm | flood reviews/votes | trust flows from viewer outward; introducer quotas; lineage-diversity on votes |
| Compromised account | vouch for fakes / lie | device keys separate from root; device revocation with cutoff seq; edge warm-up; edge rate limits |
| Root key theft | permanent takeover | pre-rotation: next root committed by hash |
| Brigading | mass-flag | votes weighted by viewer trust; strong actions need multiple independent lineages; distrust counts only from closer rings |
| Equivocation | different records to different people | hash-chained device logs; two signed records same seq = proof |
| Backdating | skip cooldowns | local first-seen time; ts must increase along chain; optional witness co-signatures |
| Hiding a revocation | keep serving old edge | seq gaps visible; peer missing records treated stale; edges expire |
| Replay / cross-context reuse | reuse signature | domain-separated signing input: version, type, author all signed |
| Graph surveillance | map social circle | per-edge visibility public/circle/private; private never published |
Out of scope: network attacks (eclipse, DoS), data availability, physical location verification.

Layers: transport → store (accepts only records whose signatures, device authorization, chains check out) → trust engine (viewer policy).

## Identity and keys (simplified KERI)
| Key | Alg (spec) | Lives on | Signs |
|---|---|---|---|
| Root | Ed25519 | offline/enclave/paper | key events only |
| Next-root | Ed25519 | offline, separate | nothing until rotation; only hash published |
| Device | Ed25519 | each device | all everyday records |
| Encryption | X25519 (per device) | each device | none; sealed boxes for circle edges |

identity_id = H(inception_event), H = BLAKE2b-256, multibase base32 (e.g. `rt1b…`). Never changes.

KEL (hash-chained, signed by root in force):
1. Inception `{root_pub, next_root_hash, created_at}` signed by root_pub; next_root_hash = H(next_root_pub).
2. Rotation `{new_root_pub, next_root_hash', devices:[...]}` valid only if H(new_root_pub) == previously committed next_root_hash, signed by new_root_pub. Resets device set to listed devices.
3. Device add `{device_pub, label, capabilities, expires_at}` — capabilities restrict what device may sign (e.g. post but not vouch).
4. Device revoke `{device_pub, valid_until_seq: N}` — records seq ≤ N stay valid, > N rejected.

Recovery: device stolen → revoke with cutoff. Root stolen → thief can't rotate; owner rotates with next key, dropping thief devices. KEL fork at same seq: branch with valid pre-committed rotation wins. Both keys lost → new identity + succession record signed by new identity; optional social recovery M-of-N co-signed succession.

Verifying any record: resolve author KEL → current device set → device authorized and not past cutoff → check signature.

## Signed records and logs
Envelope: `v` int, `type` string, `author` identity_id, `device` pubkey, `seq` uint (from 1), `prev` record_id|null, `ts` int ms (≥ prev.ts, informational), `body` object, `refs` record_id[], `sig` bytes.

Canonical encoding: deterministic CBOR (RFC 8949 §4.2); canonical JSON (RFC 8785) as debug view. No floats; weights in integer basis points.

```
sig = Sign(device_sk, "ringtrust/v1/" || type || 0x00 || canonical(envelope_without_sig))
record_id = BLAKE2b-256(canonical(envelope_with_sig))
```
Per-device logs: completeness (gap detection), equivocation proofs (same device+seq, different hash), supersession by (device, seq) within device and KEL order across devices, never wall clock. Deletion: tombstone supersedes; nodes stop serving body, keep hash + tombstone.

## Trust edges (`trust.edge`)
subject identity_id; source int −10000..10000 bp; introduce 0..10000 bp; depth 0–4; scopes string[] (`*`, `food`, `local-news`, `geo:u4pr`, `journalism`); visibility public|circle|private; expires_at ms (default 12 months); note optional private.
Rules: one live edge per (author, subject, scope); revoke = source 0, introduce 0. Scopes narrow along path (intersection). Geo scopes = geohash prefixes. Remaining depth = min(edge depth, previous remaining) − 1. Negative source never propagates.

## Trust computation: rings
Per person T (believe) and P (pass on), per scope, in [0,1]. Ring 0 viewer (T=P=1). Ring k = first reached from ring k−1. Only outward edges (k−1→k) carry trust (DAG).
For edge u→v passing scope, depth, expiry, maturation, quota checks:
```
c_T(u→v) = P(u)·source(u→v)        c_P(u→v) = P(u)·introduce(u→v)·β(u)
T(v) = 1 − Π(1 − c_T)              P(v) = δ·(1 − Π(1 − c_P))
```
δ = 0.7. Worked example: you→Ana (0.9/0.8), you→Ben (0.7/0.5): Ana T .90 P .56, Ben T .70 P .35; Cleo via Ana only (source .8) T .45; via Ana+Ben T .60.
Quota Q_k: introducer at ring k−1 passes to ≤ Q_k people in ring k (150 into ring 2, 40 into ring 3); highest-weighted and longest-standing win.
Budget β: if sum of introducer's introduce weights > B (20.0), scale outgoing P contributions by B/total.
Lineage: set of ring-1 contacts trust flows through; ring-1 lineage = self.
Explanations: keep top three contributing paths per person.
Cost O(E) per scope; incremental recompute from changed ring outward.

## Distrust and flags
Distrust edges (negative source): own distrust absolute (T=P=0, content collapsed). Others' distrust one hop only, counts only if ring(u) < ring(v):
`T(v) ← T(v) · Π_{u: ring(u)<ring(v)} (1 − γ·T(u)·|source(u→v)|)`, same for P(v), applied before v passes trust; γ = 0.5. No further propagation.

Flags (`trust.flag`): target (record or identity), stance against|for, reason (spam, false_info, harassment, impersonation, sybil, scam, off_topic, illegal), severity 1–3, scope, evidence refs.
Weight w = T(flagger)·severity/3 (× credibility). Group by primary lineage (ring-1 contact on strongest path); each lineage counts its heaviest flagger:
`F(x) = Σ_L max w_against − Σ_L max w_for`
Defaults: Label F ≥ 0.5; Hide F ≥ 1.0 from ≥ 2 lineages; Sanction F ≥ 2.0 from ≥ 3 lineages (identity targets); own flag → hidden immediately.
Credibility factor (starts 1.0), drops when viewer or ring 1 dispute that flagger's flags, recovers slowly. Flag rate limit 20/day/identity. Equivocation proof = special flag, triggers sanction directly.

## Cooldowns, warm-up, vouch liability
Clock: first-seen time (own devices via signed observation records, or trusted witnesses: median witness time from witnesses with T ≥ 0.5). Author ts never used.
- Edge warm-up: new/strengthened edges ramp 0→full over 7 days; weakening/revoking immediate.
- New-identity probation: first 14 days after first-seen, P capped at 25%.
- Edge rate limit: first 10 new edges/day, 50/week (log order) count; extras queue.
- Sanction cooldown: P=0, T halved 30 days, then 30-day linear recovery; repeats double (30, 60, 120).
- Equivocation lockout: device records ignored, identity sanctioned until root revokes device with cutoff before fork; strike stays.
- Flag rate limit: 20/day.
Vouch liability: `β(u) ← β(u)·(1 − λ·c_P(u→v)/Σ c_P(u'→v))`, λ = 0.5, recovers linearly over 90 days, one hop only. Notify u.

## Content layer
Identity profiles: `identity.profile` `{name}` — public relay-only (`stream="relay"`, `visibility="public"`), prunable, exact `identity.profile` capability, `name` is a single 1–64 UTF-8 byte string; display names are strictly self-asserted (never used for authorization, grants, voting, or recipient selection; latest live value per author by §3 edit order).
Subjects: external IDs (osm:, wikidata:, isbn:, gtin:) or `content.subject` record {name, kind, geohash}; merges via `content.same_as` accepted when author T ≥ 0.5.
Reviews `content.review` {subject, rating bp, text, media hashes, scopes}; one live per author per subject. Aggregate = trust-weighted mean, weight T × freshness, per-lineage total weight capped at 1.0. Out-of-web reviews separate, not in score. Ring-1 pinned.
Local feed `content.post` {text, media, geo (5–6 char geohash), kind news|event|alert|question|lost-found, tags, expires_at}.
`rank = T_local(author) · 2^(−age/h_kind) · locality · (1 + endorse) · flagpenalty`; beyond-web tab separate.
Journalism: claims with local IDs. `content.corroborate` {target claim, stance confirm|dispute|context, basis witnessed|documents|secondhand, evidence}; `content.correction` {target, new_text, reason}; `content.retraction` {target, reason}; `trust.witness` {record, seen_at}. Claim confidence = lineage-diverse noisy-OR of confirmations weighted by T and basis (1.0/0.8/0.3) minus disputes same way.
Source protection: pseudonymous identity vouched in journalism scope with depth 0.

## Privacy
public (propagates for all) / circle (body sealed per recipient X25519, or symmetric key wrapped per recipient; subject encrypted too; propagates only in recipients' views) / private (never leaves device). Distrust defaults private/circle. Flag pseudonyms per scope via circle edge. Round geohashes.

## Parameters
D 3; δ 0.7; Q₂/Q₃ 150/40; B 20.0; γ 0.5; flag thresholds 0.5 / 1.0+2L / 2.0+3L; warm-up 7d; probation 14d @25% P; edge rate 10/day 50/week; sanction 30d doubling; λ 0.5 recover 90d; edge expiry 12 months.
