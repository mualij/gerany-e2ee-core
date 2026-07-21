# gerany-e2ee-core

Hybrid post-quantum key-agreement handshake for **Gerany**'s Private space — the
opt-in 1:1 encrypted messaging feature of a neighbors' social app. This crate is
the *entire* piece of cryptography Gerany wrote itself; everything stateful and
everything novel is a bought, published, or audited component.

## ⚠️ UNREVIEWED — DO NOT SHIP

**This code has not passed independent cryptographic review.** It compiles and
its known-answer tests pass (both parties derive identical keys, tampering
diverges them), but *"passes a functional test"* and *"is cryptographically
sound"* are different things — closing that gap is the reviewer's job, not a
claim this code makes.

We publish it in the open **because** it is unreviewed, not despite it: this is
the concrete artifact we hand a protocol cryptographer, and open scrutiny is
welcome. Publishing is a transparency and review-enabling move — it is **not** a
claim of assurance, and Gerany makes no end-to-end-encryption promise to its
users on the strength of this code until an independent review passes. A
compile-time gate (`src/gate.rs`) enforces that: the `shipping` feature refuses
to build until `REVIEW_PASSED` is deliberately flipped in the commit that
records a passing review.

## What this is (and isn't)

The handshake is **PQXDH-style**: a classical X3DH authentication chain
concatenated with one **X-Wing** (X25519 + ML-KEM-768) encapsulation, bound to a
transcript hash and run through a single HKDF-SHA256 to produce the
`(root_key, chain_key)` that seeds a Double Ratchet. Breaking a session requires
breaking **both** X25519 and ML-KEM-768.

Bought, not written (NOT in this crate):

- **Double Ratchet** — [vodozemac](https://github.com/matrix-org/vodozemac)
  (Apache-2.0, independently audited by Least Authority; the Olm implementation
  behind Matrix). Seeding it with an external root needs one added public
  constructor — **specified** (not yet vendored) in `src/vodozemac_seam.rs`.
- **Hybrid KEM combiner** — [X-Wing](https://crates.io/crates/x-wing)
  (`draft-connolly-cfrg-xwing-kem`); the delicate X25519+ML-KEM combination is
  never hand-rolled here. Note: the X-Wing *construction* has a security proof,
  but the `x-wing`/`ml-kem` Rust *implementations* are pre-1.0 and themselves
  unaudited — implementation assurance of the KEM stack is a separate open item.
- **Signatures / DH primitives** — stock `ed25519-dalek` / `x25519-dalek`.

What's ours, and what a review targets: the X3DH authentication DHs, the
transcript binding, the single HKDF, prekey signing/verification, and the
one-constructor vodozemac seam. ~250 lines, no persistent state.

## Layout

| Path | What |
|---|---|
| `src/handshake.rs` | **The core.** Auth DHs, X-Wing encapsulation, transcript binding, the HKDF, and pinned deterministic wire vectors (`mod vectors`). |
| `src/keys.rs` | Identity/prekey/bundle types, prekey signing + verification. |
| `src/vodozemac_seam.rs` | Spec + pseudocode for the vodozemac fork (the seam that accepts our root). Not compiled — no vodozemac dependency here. |
| `src/gate.rs` | The compile-time ship gate. |
| `tests/kat.rs` | Agreement + negative known-answer tests. |
| `docs/PROTOCOL-SPEC-AND-REVIEW-BRIEF.md` | Self-contained protocol spec (threat model, trust model, key hierarchy, handshake, rekeying) + the reviewer sign-off checklist. **Start here to review.** |
| `docs/internal-pre-review.md` | Our own pre-review (findings F1–F7, all fixed). A map of where we already looked — explicitly *not* a substitute for independent review. |
| `docs/phase0-spike-findings.md` | Feasibility spike (crate validation, why vodozemac needs a small fork). |

## Build

```
cargo test          # builds + runs the known-answer tests (Rust stable)
```

The two `vodozemac_seam.rs` doc-blocks report as `ignored` doc-tests — expected;
they are pseudocode against the not-yet-vendored fork.

## Reviewing this

Read `docs/PROTOCOL-SPEC-AND-REVIEW-BRIEF.md` first (spec + the 8-item sign-off
checklist), then `src/handshake.rs`. Every `// REVIEW:` marker across `src/`
flags a decision to confirm. Findings and questions: please see
[SECURITY.md](SECURITY.md).

## Security reporting

This is cryptographic code under active review. Please report vulnerabilities
privately — see [SECURITY.md](SECURITY.md). Public design questions and
non-sensitive issues are welcome as normal issues.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE) at your option. The specified vodozemac fork
derives from vodozemac (Apache-2.0) and carries its attribution — see
[NOTICE](NOTICE).
