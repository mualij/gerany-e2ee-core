# gerany-e2ee-core — Secret space handshake wiring

## 🅿️ PARKED (2026-07-21) — not the current shipping path

Gerany's Private space **v1 now ships on stock vodozemac** — classical, audited
E2EE with **no bespoke cryptography** and no fork (see `docs/secret-chat-plan.md`).
This crate — the post-quantum **X3DH + X-Wing hybrid** handshake — is **kept,
not deleted, and deliberately set aside** as the **future post-quantum suite**.
It is revived only when there is (a) a concrete PQ implementation plan and (b)
the independent cryptographic review it still requires. The fork
(`vodozemac-0.10-hybrid-root.patch`) is parked alongside it. Nothing here is on
the near-term shipping path; the `REVIEW_PASSED` gate stays `false`.

## ⚠️ UNREVIEWED CRYPTOGRAPHIC CODE — DO NOT SHIP

This crate is the **exact code that needs external cryptographic review** before
the Secret space feature (`docs/secret-chat-plan.md`) ships. It is **not wired
into any client or the server**, not built into the iOS/Android apps, and not
called by the Go API (which only ever stores opaque bytes). It exists solely as
the concrete artifact to hand a protocol cryptographer.

Its correctness is the reviewer's job, not a claim this code makes. It compiles
and its self-KAT passes (both parties derive identical keys), but "passes a
functional test" and "is cryptographically sound" are different things — that
gap is exactly why the review is a hard gate (see the plan's §12 and Appendix A).

## What this is (and isn't)

This is **only the bespoke surface** the plan (§1.3) says we own: the hybrid
handshake that produces the `(root_key, chain_key)` seed. Everything else is
bought and is NOT in this crate:

- the **Double Ratchet** is vodozemac (**audited** — Least Authority) — see
  `src/vodozemac_seam.rs` for the small fork that lets it accept our seed;
- the **hybrid KEM combiner** is X-Wing (`x-wing` crate) — we never hand-roll
  the X25519+ML-KEM combination. Note the audit asymmetry: the X-Wing
  *construction* has a security proof, but the `x-wing`/`ml-kem` Rust
  **implementations are pre-1.0 and unaudited** (RustCrypto's `ml-kem` says so
  itself). Implementation-level assurance of the KEM stack is an open item —
  distinct from this crate's review, but the reviewer should not assume it's
  covered.

## The review targets, in priority order

1. **`src/handshake.rs`** — THE artifact. The X3DH-style authentication DHs, the
   X-Wing encapsulation, the transcript binding, and the single HKDF that yields
   `(root_key, chain_key)`.
2. **`src/vodozemac_seam.rs`** — the ~1 function seam + the exact vodozemac fork
   (a public constructor at the `(root_key, chain_key)` level; the audited
   ratchet is untouched). **Built and functionally verified (2026-07-21)**: the
   fork was applied to real vodozemac 0.10.0 — the exact diff is
   `vodozemac-0.10-hybrid-root.patch` (two methods, ~30 lines) — and a two-party
   encrypt/decrypt roundtrip passes through vodozemac's public API
   (`vodozemac-fork-roundtrip.rs`), confirming the F1-corrected inbound arm
   produces a working interoperable ratchet. This is FUNCTIONAL verification,
   NOT the §12 soundness review; the KAT in this crate still exercises
   `handshake.rs` only (the crate itself has no vodozemac dependency).
3. **`src/keys.rs`** — key types, prekey signing, bundle verification.
4. **`tests/kat.rs`** — initiator and responder derive identical keys (with and
   without a one-time prekey); forged signed-prekey and KEM-prekey signatures
   are rejected (the load-bearing verify gate), as are id/created_at
   substitutions (F3) and non-contributory ephemerals (F4); an unsigned-OPK
   swap and a last-resort-flag lie diverge the keys (F6); a flipped
   KEM-ciphertext byte diverges the derived keys — note X-Wing uses implicit
   rejection, so tampering is **not detected**: both sides complete and
   silently derive different keys (fail-closed at first decrypt, not an
   explicit error). Deterministic pinned vectors for `transcript_hash` +
   `derive` live in `src/handshake.rs` (`mod vectors`, F7) — they define the
   wire encoding for future ports and MUST never change.

## Open questions flagged for the reviewer (non-exhaustive)

- Identity uses **separate** X25519 (agreement) + Ed25519 (signing) keys rather
  than XEdDSA. Acceptable? (Simpler + uses stock dalek; costs one extra 32-byte
  key in the bundle.)
- Transcript/AD construction (`transcript_hash`): are all handshake inputs bound,
  with unambiguous (length-prefixed) encoding? Unknown-key-share resistance?
  **Tightened (review F6, 2026-07-21)**: prekey ids and the last-resort flag
  are now bound too (each side binds its own local values, so server lies fail
  closed); the reviewer confirms the field order and encoding, now pinned by
  deterministic vectors (`handshake::vectors`).
- Domain-separation labels and the `F = 0xFF*32` prefix — correct and distinct
  from Olm's own `OLM_ROOT` derivation inside the forked constructor?
  (Review note: `F` serves no purpose without XEdDSA but is harmless — kept
  for X3DH convention, frozen as wire-critical.)
- ~~Signature scope: prekey signatures cover the pubkey bytes with a context
  tag — sufficient? Should they also bind the key id / expiry?~~ **Resolved
  (review F3, 2026-07-21)**: signatures now cover
  `context || key_id || created_at || pubkey`; staleness rejection against the
  rotation window is the caller's policy (this crate takes no clock). The
  reviewer confirms the blob encoding.
- Zeroization coverage of secret intermediates. **Resolved (review F2 +
  follow-up, 2026-07-21)**: `master` is preallocated (no realloc copies), the
  X-Wing shared secrets are wiped / returned as `Zeroizing`, `RootKeyMaterial`
  keys are private + heap-boxed (no copies out of the Drop guard, moves move
  pointers not bytes; `into_parts()` hands the boxes to the seam), and the
  **`x-wing/zeroize` feature is explicitly enabled** (NOT default — without it
  `DecapsulationKey`'s drop-zeroize and ml-kem's internal zeroization compile
  out). Residual for the reviewer: transient stack copies of DH intermediates
  inside the dalek/x-wing call frames are inherent to Rust.
- Downgrade/negotiation: suite is fixed to 1 here; is the KEM-vs-EC prekey
  selection and last-resort fallback path safe against a malicious server that
  withholds one-time prekeys? (Review answer: the undowngradable floor is
  DH1+DH2+DH3+SS(last-resort) — withholding costs forward secrecy, never
  authentication; the flag is now transcript-bound (F6) so clients can record
  which path a session used; the replay caveat in the fully-degraded path is
  the session layer's to handle via `InitialMessage::dedupe_tag` (F5).)
- Non-contributory X25519 inputs (zero/small-order keys) are now rejected on
  every DH leg (`dh_checked`, review F4) — the reviewer confirms this plus
  transcript binding closes the exotic-input class.
- The safety number must commit to BOTH identity keys (X25519 dh + Ed25519 sig)
  — constrains the future client fingerprint format (`keys.rs`).
- HKDF details: order of the concatenated legs, salt vs info separation, and the
  64-byte output split (`derive` in `handshake.rs`).
- One-time-prekey presence mismatch between initiator and responder fails closed
  (keys diverge) — correctness/DoS concern, not a break; confirm (`respond`).
- `encapsulation_key_from_bytes` must reject malformed KEM keys rather than
  panic (`keys.rs`).

The full list is every `// REVIEW:` marker across `src/` (all three files, not
just `handshake.rs`) — grep for them; each marks a decision the reviewer must
confirm.

## Run

```
cargo test    # builds + runs the KAT
```

(The two `vodozemac_seam.rs` doc-blocks report as `ignored` doc-tests — expected;
they illustrate the fork, which ships as `vodozemac-0.10-hybrid-root.patch`
rather than being vendored into this crate, so this crate has no vodozemac dep.)

Rust stable. Never add this crate to a shipping build target until the review
passes and its findings are addressed **in this design** (there is no library
fallback — plan §1.6).
