# Gerany Secret space — External Cryptographic Review Brief

**Version**: 1.0 · 2026-07-21 · **Status**: pre-engagement handoff package
**Contact**: info@gerany.com

> **Note on paths (public repo):** this brief was originally written for a
> reviewer handoff bundle with a different layout. In this repository: `artifact/`
> is the crate root itself (`src/`, `tests/`, top-level `README.md`);
> `prior-review/REVIEW-2026-07-21-claude.md` is `docs/internal-pre-review.md`;
> `protocol-context/` is this `docs/` folder. References to
> `docs/secret-chat-plan.md` and `crypto/gerany-e2ee-core/` point to Gerany's
> internal design repository — the crypto-relevant parts are excerpted here.

This is the document to read first. It is a written protocol specification plus
the engagement scope — deliberately front-loaded so the review is *"is this
construction sound and correctly wired?"*, not *"reverse-engineer the protocol
from a codebase."* The concrete artifact (a small, compiling, tested Rust crate)
is included as the reference implementation of exactly what is specified here;
you should be able to review the spec first and consult the code second.

---

## 0. How to use this package

| Path | What it is |
|---|---|
| `EXTERNAL-REVIEW-BRIEF.md` (this file) | Protocol spec + threat/trust model + engagement scope. Read first. |
| `prior-review/REVIEW-2026-07-21-claude.md` | An internal pre-review (findings F1–F7, all fixed). Not a substitute for your review — a map of where we already looked. |
| `artifact/` | `gerany-e2ee-core`: the entire bespoke crypto surface as Rust. `README.md` there is the code-level map. |
| `protocol-context/` | Source design docs: the Phase 0 spike findings and the relevant plan sections (rationale, threat model, server storage, key distribution, the moderation carve-out). |

The single question we need answered: **is the Gerany hybrid v1 handshake (§4)
sound, and does the artifact (`artifact/`) implement it correctly and seed the
audited ratchet without weakening it?** Everything else in this brief exists to
let you answer that efficiently.

---

## 1. The target (answering the scoping question directly)

The recommendation we were given asks which layer is under review — **1:1
messaging, group-call media encryption, or escrow/payment data at rest** —
because the shortlist differs. Our answer:

> **The target is the 1:1 asynchronous messaging layer** — specifically the
> *initial key-agreement handshake* for "Secret space," an opt-in end-to-end
> encrypted room inside an existing 1:1 neighbor chat, for handing over
> short secrets (a door code, a password, an account detail).

Explicitly **out of scope**, and why:

- **Group messaging / group calling** — the feature is 1:1 only, structurally
  (a space is a child of a 1:1 conversation; creation is refused for group
  conversations). No MLS-style group-keying question arises.
- **Call media encryption** — voice/video calls are a *separate, already-shipped*
  feature using WebRTC (DTLS-SRTP, P2P). They are **not** E2EE by our own
  description and make no E2EE promise; they are not part of this review.
- **Payment / escrow data at rest** — Gerany holds no payments. Money never
  moves through the platform. There is no at-rest escrow layer to review.

So the "don't roll your own → review becomes wiring-correctness" advice is
exactly the posture we have deliberately engineered *toward*; §2 explains how
far we took it and where the irreducible bespoke surface remains.

---

## 2. Scope shrinkage: what we bought vs. what we built

We took the recommendation's core point — the fastest way to shrink a review is
to not roll your own — as a design constraint from the start. The result:

| Layer | Choice | Provenance |
|---|---|---|
| Message ratchet (root/chain KDF, message keys, encrypt/decrypt, pickling) | **vodozemac 0.10** (Olm/Double Ratchet) | Bought. Independently audited (Least Authority); ships to iOS/Android in matrix-rust-sdk. **Untouched** except one additive constructor (§4.4). |
| Post-quantum hybrid KEM combiner (X25519 + ML-KEM-768) | **X-Wing** (`x-wing` crate) | Bought. Published construction (`draft-connolly-cfrg-xwing-kem`); we never hand-combine the two KEMs. |
| Classical signatures / DH primitives | Ed25519 + X25519 (`ed25519-dalek`, `x25519-dalek`) | Bought. Stock dalek. |
| **The handshake wiring** | **Gerany hybrid v1** | **Built — this is the review target.** The X3DH-style authentication DHs, the transcript binding, the single HKDF that produces `(root_key, chain_key)`, and the seam that seeds vodozemac. |

**Why we did not take one of the "don't roll your own" shortlist wholesale:**

- **libsignal** — would have made the messaging layer entirely bought (including
  a maintained PQXDH). Rejected for a **licensing** reason, not a technical one:
  libsignal is AGPL-3.0, incompatible with our distribution. This is the single
  decision that created a bespoke surface at all. Documented in
  `protocol-context/` (plan §1). We accept the resulting risk and are paying for
  it with this review.
- **MLS (RFC 9420)** — a group-messaging protocol; 1:1-only Secret space does
  not need TreeKEM, and MLS's PQ story is still maturing. Adopting it would add
  scope, not remove it, for a two-party channel.
- **WebRTC DTLS-SRTP + insertable streams** — that is a *media-transport*
  construction for calls, not an asynchronous store-and-forward messaging
  handshake. Wrong layer for this target (and, as above, calls are out of scope).

**Net bespoke surface for you to review:** one stateless key-agreement function
and its seam into vodozemac. It is ~250 lines of Rust, has no persistent state
of its own, and is fully covered by known-answer tests plus **pinned wire
vectors** that freeze the byte-level encoding. Everything stateful is inside the
audited ratchet; everything novel in the KEM combination is inside X-Wing.

---

## 3. Threat model and trust model

### 3.1 What we are defending

- **Confidentiality and integrity of Secret-space message content** against:
  - the Gerany server and anyone who fully compromises it (honest-but-curious
    *and* actively malicious server — see §3.3);
  - a network adversary;
  - a **harvest-now-decrypt-later quantum adversary** — records ciphertext
    today, has a CRQC later. This is the *stated* PQ threat model; it is what
    the ML-KEM leg defends. (An *active, live* quantum MITM is explicitly a
    later-suite concern — see §5.3.)
- **Forward secrecy** and **post-compromise security (healing)** for the session,
  to the classical Double Ratchet standard.
- **Authentication**: each party is talking to the intended neighbor's device,
  verifiable out-of-band (safety number / QR, §5.4).

### 3.2 What we explicitly do NOT defend in v1 (stated, not hidden)

- **Metadata.** The server sees who talks to whom, when, how often, message
  sizes, device-registration times, prekey-fetch patterns, and *that* a
  conversation has a secret space. No sealed sender, no cover traffic in v1.
- **Endpoint compromise.** A compromised device reads that device's messages.
  The device-bound design (§3.4) is the deliberate consequence, not a gap.
- **Active live-quantum MITM.** Out of the harvest-now model; motivates a future
  ML-DSA (PQ signature) suite bump (§5.3).
- **Group confidentiality / multi-device sync.** One active device per user by
  product guarantee; no key backup, no multi-device fan-out in v1.

### 3.3 Server trust model — what the server can and cannot do

The server is treated as **untrusted for content** and relied on only for
availability and metadata transport. Concretely:

- It stores **opaque ciphertext** (`secret_messages.ciphertext`, ≤64 KiB, no
  server-side plaintext, ever) and public key material (identity keys, signed
  prekeys, one-time prekeys, X-Wing KEM prekeys). It never holds a private key.
- It **distributes prekey bundles** and **pops** one-time prekeys transactionally
  (`DELETE … RETURNING`) so a one-time prekey is never served twice.
- **A malicious server's powers are bounded to exactly two moves**, and the
  review should confirm both are contained:
  1. **Withhold one-time prekeys** → forces the last-resort path (loses one-time
     freshness on the KEM leg, never authentication). Same trade Signal accepts.
  2. **Substitute prekeys.** The signed prekey and the X-Wing KEM prekey are
     **Ed25519-signed by the identity key and verified before use** (§4.2), so a
     substitution of those is caught. The **one-time EC prekey is unsigned**
     (as in Signal/X3DH); a swap there does not break authentication because the
     transcript binds it and derivation fails closed (diverged keys → no
     decryption). Confirming this containment is a core review item.
- The **safety number** (§5.4) is the out-of-band check that closes the
  server-substitutes-*identity*-key attack: if the server lies about an identity
  key, the safety numbers do not match.

### 3.4 Device-bound by design

Keys are generated on-device, private halves never leave, stored in
Keychain/Keystore with `ThisDeviceOnly`/no-backup flags (platform glue is Phase
2/3, not in this crate). There is **no key backup and no multi-device sync in
v1** — losing the device loses the history, irreversibly, including for us.
Closing a space **hard-deletes** its ciphertext (a deliberate divergence from
our soft-delete convention; retained ciphertext is pure harvest-now surface with
no product value).

---

## 4. Protocol specification — Gerany hybrid v1 handshake (suite = 1)

This is the bespoke surface. It is PQXDH-style: a classical X3DH authentication
chain concatenated with one X-Wing encapsulation, bound to a transcript hash,
run through a single HKDF-SHA256 to produce the `(root_key, chain_key)` that
seeds the vodozemac ratchet. Notation: `||` = concatenation; `DH(a, B)` =
X25519; all lengths big-endian.

### 4.1 Key hierarchy

Per device (one active device per user):

- **Identity**: `IK = (IK.dh : X25519, IK.sig : Ed25519)`. Long-term. `IK.sig`
  signs this device's prekeys and nothing else (deniability — §4.6). `IK.dh`
  participates in the authentication DH.
- **Signed prekey** `SPK : X25519`, medium-term, Ed25519-signed by `IK.sig`.
- **One-time EC prekeys** `OPK : X25519`, single-use, **unsigned**, popped by the
  server. Optional (last-resort path when the pool is empty).
- **X-Wing KEM prekeys** `KEMPK` (ML-KEM-768 + X25519, 1216 B pub), single-use +
  a signed **last-resort** key, Ed25519-signed by `IK.sig`.

Prekey signature blob (review F3): `len(context)‖context‖key_id(4B)‖created_at(8B)‖pubkey`.
Binding `key_id` and `created_at` prevents a server re-serving an old prekey
under a fresh id/time; staleness rejection against a rotation window is left to
the caller (the crate takes no clock dependency).

### 4.2 Initiator (A → B)

1. Fetch B's bundle. **Verify before use** (load-bearing):
   `verify(IK_B.sig, SPK_CONTEXT, SPK_B_id, SPK_B_created_at, SPK_B)` and the
   same over the KEM prekey. Reject on failure. *(Confirm this gate is
   sufficient to bind the PQ leg to B's identity.)*
2. Generate ephemeral `EK_A : X25519`.
3. Classical DHs (each rejected if non-contributory — identity-point output —
   review F4):
   - `DH1 = DH(IK_A.dh, SPK_B)`   — authenticates A to B
   - `DH2 = DH(EK_A, IK_B.dh)`    — authenticates B, FS from A's ephemeral
   - `DH3 = DH(EK_A, SPK_B)`      — forward secrecy
   - `DH4 = DH(EK_A, OPK_B)`      — optional, extra one-time FS
4. PQ leg: `(ct, SS) = XWing.Encaps(KEMPK_B)`.
5. `master = DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ SS`.
6. `transcript = SHA256( TRANSCRIPT_LABEL ‖ Σ len-prefixed fields )`, fields in
   order (§4.3).
7. `(root_key, chain_key) = HKDF-SHA256(salt = HKDF_SALT, ikm = F ‖ master,
   info = HKDF_INFO ‖ transcript)`, 64-byte output split 32/32.
   `F = 0xFF × 32` (X3DH convention; see the open question in §6).
8. Send `InitialMessage { IK_A, EK_A, SPK_B_id, OPK_B_id?, KEMPK_B_id, ct }`.

### 4.3 Transcript binding (review F2/F6 — the anti-MITM / anti-UKS core)

`transcript` binds, each 4-byte-length-prefixed (empty field = length 0,
unambiguous):

```
IK_initiator.dh, IK_initiator.sig, IK_responder.dh, IK_responder.sig,
EK, SPK_id, SPK, OPK_id(or ∅), OPK(or ∅), KEM_id, last_resort_flag(1B),
KEM_prekey_bytes, KEM_ciphertext
```

Binding both full identities gives unknown-key-share resistance; binding the KEM
public key *and* ciphertext addresses the re-encapsulation issue the PQXDH
formal analysis surfaced. The responder binds **its own stored** ids/flag, so a
server lie about any of them diverges the transcript and fails closed.

### 4.4 Responder (B) and the vodozemac seam

B looks up the prekeys named by the `InitialMessage` ids (mismatched ids →
explicit error, not silent divergence), runs the mirror DHs, `XWing.Decaps(ct)`,
rebuilds the identical `master` and `transcript`, and derives the same
`(root_key, chain_key)`.

Both sides then hand `(root_key, chain_key)` to vodozemac through **one added
public constructor** (`Session::from_hybrid_root`, `artifact/src/vodozemac_seam.rs`)
that reproduces the exact state the internal `Session::new` / `new_remote` build
*after their own `expand()`* — i.e. our `derive()` stands in for Olm's internal
`OLM_ROOT` HKDF, and nothing else about the ratchet changes. **The audited
ratchet, message keys, encrypt/decrypt, and pickling are untouched.** The seam
file is currently a written specification + pseudocode (the fork is not vendored
in this crate); verifying it faithfully mirrors upstream is a review item, and
we verified it against vodozemac 0.10 source line-by-line in the pre-review.

### 4.5 Rekeying, ratchet, and PQ posture

- After the handshake, **all rekeying is the stock vodozemac Double Ratchet** on
  the hybrid root key. No per-message PQ re-keying in v1 (no SPQR/PQ3-style KEM
  injection per step).
- **Consequence, stated:** against harvest-now-decrypt-later, safe — every
  root-key update is `KDF(prev_root, DH)` chained from an initial root that
  includes the ML-KEM secret the adversary cannot recover, so the chain stays
  secret even if every X25519 ratchet step is later broken. Against a quantum
  adversary who *also* steals live ratchet state, the session is permanently
  compromised (classical healing DH is breakable) — this is the acknowledged
  residual, and the motivation for a future SPQR-style suite bump.
- **Symmetric layer** (AES-256 / HMAC-SHA-256 from Olm; AES-256-GCM for future
  attachments) needs no PQ change (Grover only square-roots symmetric search).

### 4.6 Deniability

`IK.sig` signs only prekeys, never transcripts or messages — same offline
deniability class as X3DH. Identity uses **separate** X25519 + Ed25519 keys
(not XEdDSA); see §6.

### 4.7 Constants (frozen for suite 1)

```
HKDF_SALT        = "gerany.secret-space.v1.hkdf-salt"
HKDF_INFO        = "gerany.secret-space.v1.root-chain"
TRANSCRIPT_LABEL = "gerany.secret-space.v1.transcript"
SPK_CONTEXT      = "gerany.secret-space.v1.signed-prekey"
KEM_CONTEXT      = "gerany.secret-space.v1.kem-prekey"
F                = 0xFF × 32
```

Suite versioning (`suite smallint`, negotiated) exists so a PQ-signature or
PQ-ratchet upgrade is a suite bump, not a migration crisis.

---

## 5. What we need you to confirm (the sign-off checklist)

Ranked. Items 1–4 are the crux; the crate's `README.md` "open questions" section
lists these with our current position on each.

1. **Handshake soundness.** Is `master`'s leg composition + the transcript
   binding + the single HKDF a sound key-agreement that authenticates both
   parties and requires breaking **both** X25519 and ML-KEM-768? Any
   unknown-key-share, re-encapsulation, or transcript-ambiguity gap?
2. **The vodozemac seam.** Does `from_hybrid_root` reproduce upstream session
   state exactly (both arms), so seeding with our external root does not weaken
   the audited ratchet? Does our `derive()` cleanly stand in for Olm's `expand()`
   with correct domain separation (our labels vs. Olm's `OLM_ROOT`)?
3. **Malicious-server containment (§3.3).** Are the two server powers (withhold /
   substitute) fully contained by the verify-before-use gate + transcript
   binding + safety number? Is leaving the one-time EC prekey unsigned safe here?
4. **KEM integration.** Is depending on `x-wing`/`ml-kem` (pre-1.0, **unaudited
   implementations** of a sound construction) an acceptable, clearly-bounded
   risk? Note: this is an *implementation-assurance* question distinct from the
   construction's soundness — flag if you consider it blocking.
5. **Signatures & rotation.** Prekey signatures now bind `key_id + created_at`
   (F3). Sufficient? Is our rotation/last-resort policy sound?
6. **Zeroization & side channels** at this layer (constant-time checks present;
   secrets boxed/zeroized — see F2 and the pre-review's second pass).
7. **The `F = 0xFF×32` prefix** — vestigial without XEdDSA (§6). Keep or drop?
   It is wire-critical once frozen.
8. **Carried obligation for the session layer** (not in this crate): the
   InitialMessage replay property in the no-OPK + last-resort path — a replay
   re-derives identical keys, so the transport must dedupe on
   `InitialMessage::dedupe_tag()`. Confirm this is the right boundary.

---

## 6. Open design questions (our position stated, your call requested)

- **Separate X25519 + Ed25519 identity keys vs. XEdDSA** — we chose separate
  (avoids DH/signing key-reuse coupling, uses stock dalek). Requires: safety
  number commits to both (it does); neither key reused elsewhere. Acceptable?
- **The `F` prefix** — X3DH used it to domain-separate the KDF input from XEdDSA
  signatures over the same key. With separate signing keys that rationale is
  void; we kept it as harmless convention. Keep/drop?
- **Safety number** commits to classical identity keys only (KEM keys rotate and
  ML-KEM can't sign; PQ prekeys are Ed25519-signed by the committed identity, so
  verification is transitive). Residual: an active-quantum MITM forging Ed25519
  in *new* handshakes — out of the stated model, motivates an ML-DSA suite bump.
  Is the transitive argument acceptable for v1?

---

## 7. Prior internal review (not a substitute for yours)

`prior-review/REVIEW-2026-07-21-claude.md` documents an internal pre-review that
found seven issues (F1 seam-state bug, F2 zeroization incl. a non-default crate
feature that was off, F3–F6 binding/authentication hardening, F7 hygiene +
pinned vectors), **all fixed and covered by tests**. It exists to save you time
by showing where we already looked and what we changed — treat its conclusions
as claims to check, not as findings you can rely on. It is explicitly **not** the
independent review this engagement is for.

---

## 8. Deliverables we are asking for

1. A written assessment of items 1–8 in §5, each marked
   **sound / sound-with-conditions / unsound**, with rationale.
2. Any additional findings, severity-ranked, with concrete failure scenarios.
3. A clear **ship / do-not-ship-until-fixed** verdict. Per our own rule there is
   no library fallback — findings are fixed **in this design** before ship, and
   nothing ships (no client build reaches a real device) until this passes.
4. Optional: which of the §6 open questions you would decide differently.

Non-goals for the engagement: reviewing the (bought, audited) vodozemac ratchet
internals, the (out-of-scope) call media path, the Go server's non-crypto
storage code, or platform Keychain/Keystore glue (Phase 2/3, not yet written) —
except where the seam or key handling touches them.
