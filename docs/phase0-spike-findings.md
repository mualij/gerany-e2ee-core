# Secret space — Phase 0 crypto spike findings

> **Note (public repo):** references to `docs/secret-chat-plan.md` and
> `crypto/gerany-e2ee-core/` are to Gerany's internal repository. In this
> standalone repo, that crate *is* the repository root, and the review brief is
> `docs/PROTOCOL-SPEC-AND-REVIEW-BRIEF.md`.

Date: 2026-07-21. Companion to `docs/secret-chat-plan.md` (§1, §13 Phase 0).
Purpose: answer the go/no-go questions for **Strategy 1 (vodozemac + X-Wing)**
*before* any protocol code is written, and hand the result to the external
reviewer. The spike code is throwaway (a Rust binary run locally, not committed);
its essentials and exact output are reproduced here so the findings are
reproducible without carrying a Rust toolchain in this repo.

## Verdict: Strategy 1 is feasible. Proceed to reviewer engagement, then Phase 2.

One caveat surfaced, and it's the one the plan predicted: **vodozemac needs a
small, surgical fork** to accept an externally-derived root secret. Everything
else is green.

## Q1 — Is the RustCrypto `x-wing` crate solid? → YES.

`x-wing 0.1.0` (Apache-2.0/MIT), which wraps `ml-kem` + `x25519-dalek` and
implements the published X-Wing combiner. A real encapsulate/decapsulate
roundtrip succeeds and the sizes match the plan's §3.1 table **exactly**:

```
encapsulation key (prekey pub): 1216 B   (crate const ENCAPSULATION_KEY_SIZE)
ciphertext (in first message):  1120 B   (crate const CIPHERTEXT_SIZE)
shared key:                       32 B
roundtrip shared secret MATCHES
```

So the "kem" prekey rows carry 1,216 B and sit inside the migration's 2,048 B
`octet_length` CHECK with headroom — **no schema change**, confirming the Phase 1
sizing. The `getrandom` feature gives the no-RNG `generate_keypair()` /
`encapsulate()` convenience; the crate re-exports the `kem` traits
(`Kem`, `Encapsulate`, `Decapsulate`, `KeyExport`). **No fallback to
swift-crypto's X-Wing is needed on the KEM front** — the Rust core can own the
KEM, which is what keeps a single cross-platform implementation.

## Q2 — Can vodozemac be seeded from an external root secret? → NO (fork needed), but the fork is tiny.

Source inspection of `vodozemac 0.10.0`:

- Sessions are created only via `Account::create_outbound_session` /
  `create_inbound_session`, which compute the classical Olm **3DH internally**
  (`olm/account/mod.rs`) and then call `Session::new(config, shared_secret, …)`.
- `Session::new` / `Session::new_remote` are **`pub(crate)`**.
- `Shared3DHSecret::new` / `RemoteShared3DHSecret::new` are **`pub(crate)`**.
  (The structs and their `expand()` are `pub`, but you cannot *construct* one.)

So there is **no public API path** to hand vodozemac our hybrid root secret.
Strategy 1 therefore requires a fork — exactly as `docs/secret-chat-plan.md`
§1.3 step 4 flagged as the top open risk.

**Why the fork is acceptable (small + surgical).** The seam is clean. Internally
the 3DH is just a byte blob run through one HKDF-SHA256 (`salt=[0]`,
`info="OLM_ROOT"`) into `(root_key[32], chain_key[32])`, after which the audited
Double Ratchet takes over untouched:

```
olm/shared_secret.rs:  expand(&[u8;96]) -> (root_key, chain_key)   // HKDF-SHA256
olm/session/ratchet.rs: DoubleRatchet::inactive_from_prekey_data(root_key, remote_ratchet_key)
```

The fork adds **one public constructor** — e.g.
`Session::from_hybrid_root(config, root_key, chain_key, session_keys)` (or an
`Account::create_outbound_session_from_secret`) that takes a caller-supplied
`(root_key, chain_key)` and builds the same `DoubleRatchet` the internal path
builds. It touches only session *construction*; the ratchet, message keys,
encrypt/decrypt, and pickling are unchanged and stay within the Least-Authority
audited surface. This is a ~10–30 line patch, and it (plus the §1.3 wiring)
is precisely the reviewer's sign-off target.

**Design note for the fork.** Do NOT reuse `Shared3DHSecret` (it hardcodes a
96-byte = 3×32 input and its own `OLM_ROOT` HKDF). Instead do our own HKDF over
`classical_3dh_outputs || xwing_shared_secret` → 64 bytes → split into
`(root_key, chain_key)`, and have the fork accept those 32+32 bytes directly.
That keeps our domain separation (`salt="gerany-secret-space-v1"`) distinct from
Olm's and avoids double-KDF confusion.

## Q3 — One Rust core, bound cross-platform via UniFFI? → Established pattern, not re-proven here.

Not built in this throwaway (it's blocked behind the Q2 fork and adds no new
risk signal). It's low-risk: the `matrix-rust-sdk` ships vodozemac to iOS and
Android in production via UniFFI today, so `gerany-e2ee-core`
(forked-vodozemac + x-wing + the §1.3 wiring) binding to Swift and Kotlin is a
trodden path. Vendor the built artifacts per checkout (WebRTC pattern).

## The bespoke surface, demonstrated

The §1.3 hybrid root derivation is one stateless HKDF — the entire hand-rolled
crypto surface, shown end-to-end in the spike:

```rust
// classical_3dh = identity/signed/one-time X25519 DH outputs (X3DH auth);
// xwing_ss       = X-Wing encapsulated shared secret (the PQ hybrid leg).
let hk = Hkdf::<Sha256>::new(Some(b"gerany-secret-space-v1"), &[classical_3dh, xwing_ss].concat());
let mut okm = [0u8; 64];
hk.expand(b"root||chain", &mut okm)?;           // -> (root_key[0..32], chain_key[32..64])
// then: forked vodozemac Session::from_hybrid_root(config, root_key, chain_key, session_keys)
```

Everything stateful (the ratchet) is bought; everything novel (the combiner) is
bought (X-Wing); what remains ours is the X3DH auth DHs + this HKDF + the seeding
constructor. That is the bounded, KAT-testable review scope the plan promised.

## Reproduce

`x-wing = { version = "0.1", features = ["getrandom"] }`, `vodozemac = "0.10"`,
`hkdf = "0.12"`, `sha2 = "0.10"`; ~40-line `main.rs` doing the roundtrip + HKDF
above. Rust stable 1.97.

## Next actions (unchanged gating)

1. **Engage the external cryptographic reviewer** (§12) — hand them this doc +
   the **written, compiling review artifact `crypto/gerany-e2ee-core/`** (the
   §1.3 handshake wiring + the exact vodozemac fork + an agreement/tamper KAT).
   This is the gate.
2. Only then start Phase 2 (iOS): build `gerany-e2ee-core` (forked vodozemac +
   x-wing + wiring), UniFFI-bind, KAT the handshake, then the space UI.
3. There is no library fallback (§1.6): the review's findings are fixed in
   this design before ship. We are committed to the vodozemac + X-Wing stack.
