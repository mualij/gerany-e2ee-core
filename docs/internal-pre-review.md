# Cryptographic review — gerany-e2ee-core (2026-07-21)

**Reviewer**: Claude (AI, session-embedded). **Independence caveat, read first**:
this review was produced inside the same project context that produced the code.
It is a rigorous pre-review — every claim below was verified against the actual
dependency sources in the local cargo registry (vodozemac 0.10.0, x-wing 0.1.0,
ml-kem 0.3.2, x25519-dalek 2.0.1) — but it does **not** satisfy the plan's §12
gate, which requires an independent human protocol cryptographer. Use it to fix
what it found and to make the eventual §12 review cheaper.

**Scope**: `src/handshake.rs`, `src/keys.rs`, `src/vodozemac_seam.rs`,
`tests/kat.rs`, `Cargo.toml`. Method: line-by-line against the X3DH and PQXDH
specifications, the published PQXDH formal analysis (ProVerif/CryptoVerif,
Bhargavan–Jacomme–Kiefer–Schmidt), the final X-Wing combiner definition, and
the real vodozemac 0.10 session internals.

**Verdict**: the protocol design is structurally sound — a faithful PQXDH
variant whose transcript binding is *stronger* than Signal's baseline. No break
was found in the handshake itself. One HIGH finding exists in the vodozemac
seam specification (it does not reproduce upstream state and would leave the
responder unable to decrypt), plus zeroization gaps and several design
decisions to tighten before vendoring.

---

## Findings

### F1 — HIGH (spec correctness): the seam's inbound arm loses the chain key and builds no receiving chain

`vodozemac_seam.rs` claims its constructor "must exactly reproduce the state
the internal `Session::new` / `new_remote` build." It does not. Verified
against vodozemac 0.10.0 `src/olm/session/mod.rs`:

```rust
// upstream Session::new_remote (0.10.0), abridged:
let (root_key, remote_chain_key) = shared_secret.expand();
let local_ratchet = DoubleRatchet::inactive_from_prekey_data(root_key, remote_ratchet_key);
let remote_ratchet = ReceiverChain::new(remote_ratchet_key, remote_chain_key, RatchetCount::new());
let mut ratchet_store = ChainStore::new();
ratchet_store.push(remote_ratchet);
Self { session_keys, sending_ratchet: local_ratchet, receiving_chains: ratchet_store, config }
```

The seam's inbound arm (`Some(rk)` branch) discards `chain_key` entirely and
sets `receiving_chains: Default::default()` (empty). Upstream turns the chain
key into a `ReceiverChain` keyed by the remote ratchet key — that chain is what
decrypts the initiator's pre-key messages. As specified, the responder can
never decrypt anything; the session is stillborn. Fail-closed, so not a
security break, but this file is the review artifact — the spec must be right.

**Fix**: inbound arm must be
`ReceiverChain::new(remote_ratchet_key, RemoteChainKey::new(chain_key), RatchetCount::new())`
pushed into the chain store, alongside `inactive_from_prekey_data(RemoteRootKey::new(root_key), rk)`.

Also note (naming, acknowledged by the file): upstream
`DoubleRatchet::active(shared_secret)` takes a `Shared3DHSecret` and expands
internally — the fork needs to add a `(RootKey, ChainKey)`-level constructor to
`DoubleRatchet` too (or construct `ActiveDoubleRatchet` fields directly);
`ChainKey::from_bytes_and_index` does exist as pseudocoded.

**Integration question to pin when vendoring**: `SessionKeys` feeds the olm
pre-key message header and the session id. Decide explicitly which of our keys
map to olm's `identity_key`/`base_key`/`one_time_key` slots and confirm nothing
in vodozemac's `PreKeyMessage` handling re-derives trust from them (our trust
comes from the transcript-bound handshake, not olm's 3DH keys).

### F2 — MEDIUM (implementation): zeroization gaps

Verified type-by-type against the dependency sources:

1. **`master` reallocation leaks DH secrets in freed heap.** Both `initiate`
   and `respond` build `master` with `Vec::new()` + five `extend_from_slice`
   calls. The Vec reallocates as it grows (32→64→128→…); each realloc copies
   the buffer and frees the old one *unzeroized*, leaving DH1..DH3 copies in
   heap memory the final `master.zeroize()` never touches. Fix:
   `Vec::with_capacity(5 * 32)` (the pattern `derive()` already uses for
   `ikm`), or a fixed `[u8; 160]`/`[u8; 192]`.
2. **The X-Wing shared secret is never zeroized.** x-wing 0.1.0's
   `SharedKey = Array<u8, U32>` is a plain array with **no** zeroize-on-drop
   (unlike x25519-dalek's `SharedSecret`, which is `#[zeroize(drop)]` —
   verified). So `ss` in `initiate`, the `ss`/`out` pair in
   `KemPreKey::decapsulate`, and the returned `[u8; 32]` in `respond` all drop
   with secrets intact. Fix: wrap in `zeroize::Zeroizing` at each site.
3. `RootKeyMaterial` zeroizes on Drop ✓, but its fields are `pub` and `Copy`able
   — callers can duplicate key bytes outside the Drop guard. Consider
   accessors, or at least document that the seam must consume it by move.
4. (Inherent Rust limitation, note only: struct moves can leave stack copies;
   full coverage needs `Box`ed secrets. Not required to pass review — but
   state the residual explicitly.)

### F3 — MEDIUM (design, answers an open question): prekey signatures should bind id + issuance time

The signature covers `context_tag || pubkey_bytes` only. Consequences:

- The server can serve an old-but-validly-signed SPK/KEM prekey forever
  (stale-prekey attack): if that key's secret is ever compromised, the exposure
  window is unbounded by anything cryptographic — only by client rotation *and
  deletion* discipline.
- Ids are server-assigned claims; nothing signed ties id→key. (Agreement-safety
  is unaffected — the transcript binds bytes, so id lies fail closed — but
  audit/debugging and deletion policy would rely on honest ids.)

**Recommendation**: sign `context || key_id (4B BE) || created_at (8B BE) || pubkey`,
and have initiators reject prekeys older than the rotation window. Signal ships
without this (their mitigation is operational rotation); binding it is cheap
and removes the class. Either way, write down the SPK/KEM rotation + deletion
schedule as a normative part of the design.

### F4 — LOW/MEDIUM: no contributory-behavior check on the DH legs

None of the four DH outputs are checked for the identity point (all-zero
shared secret from a small-order/zero public key). x25519-dalek exposes
`SharedSecret::was_contributory()` for exactly this. The design has real
mitigations — the transcript binds the actual public keys (blocking the
classic substitute-both-keys-with-zero MITM described in the dalek docs), and
`master` always contains legs an attacker can't zero without controlling the
corresponding secret — and Signal's X3DH also omits the check. But it is a
one-line, constant-time check per leg; rejecting non-contributory exchanges
removes an entire class of exotic-input analysis from the reviewer's burden.
**Recommendation**: check `was_contributory()` on DH1–DH4 and error out;
otherwise document the omission and its argument explicitly.

### F5 — LOW (inherent, must be documented): InitialMessage replay in the no-OPK path

When the one-time prekey pool is exhausted (no DH4) and the KEM prekey is the
last-resort key, every input on the responder side is long-lived: a replayed
`InitialMessage` re-derives the *identical* `(root, chain)`. This is X3DH's
known replay property, inherited by PQXDH and by this design. The session
layer above this crate MUST deduplicate (e.g., cache a hash of recent initial
messages, or treat an identical re-derived session id as a resume). Add this
as a stated requirement in the crate docs — it is invisible at this layer and
easy to lose.

### F6 — LOW (hygiene): tighten what is bound and how contexts concatenate

- The transcript binds all key/ciphertext *bytes* (sufficient for agreement
  security) but not the prekey **ids** or the **`kem_last_resort` flag**. Id
  lies fail closed; the flag is genuinely unauthenticated — a malicious server
  can claim a last-resort key is one-time (affects nothing cryptographic
  today, but clients may later hang deletion or telemetry policy off it).
  Binding ids + flag into the transcript costs a few bytes and removes the
  asymmetry.
- `sign`/`verify` concatenate `context || msg` with no length separator. The
  current two contexts are prefix-free of each other, so no ambiguity exists —
  but that invariant is implicit. Length-prefix the context (or document that
  all future context tags must remain prefix-free).

### F7 — INFO: minor code items

- `HandshakeError::Encapsulation` is dead — x-wing 0.1.0 encapsulation is
  infallible (`(Ciphertext, SharedKey)`, no `Result`). Remove or repurpose.
- The KAT file's own header is right that these are agreement tests, not KATs:
  there are no fixed test vectors. Before vendoring, add deterministic vectors
  (fixed RNG via the x-wing `encapsulate_deterministic` hazmat path + fixed DH
  keys) so cross-implementation drift (future Swift/Kotlin ports, crate
  upgrades) is caught. Also worth adding: a test that a substituted OPK
  (server swap) diverges keys, mirroring the ciphertext-tamper test.

---

## The README's open questions, answered

1. **Separate X25519 + Ed25519 identity keys instead of XEdDSA — acceptable?**
   Yes, and arguably preferable: it avoids the DH/signing key-reuse coupling
   XEdDSA exists to make safe, and uses stock, widely-reviewed dalek code. Two
   requirements, both already flagged in-code: the safety number must commit to
   BOTH public keys (the transcript already binds both halves of both
   identities ✓), and neither key may be reused in any other protocol context.

2. **Transcript construction — all inputs bound, unambiguous encoding, UKS?**
   Bound: both identity halves of both parties, EK, SPK, OPK-or-absent (the
   zero-length field is unambiguous under length-prefixing ✓), KEM public key
   bytes, KEM ciphertext. Encoding: 4-byte BE length prefixes throughout —
   unambiguous ✓ (lengths can't overflow u32 for these inputs). Binding the
   KEM public key AND ciphertext into the KDF addresses precisely the
   re-encapsulation issue the PQXDH formal analysis surfaced — this design is
   *stronger* here than deployed PQXDH, which relies on the prekey signature +
   AD. Unknown-key-share: binding both full identities into the key derivation
   is the standard UKS defense; combined with DH1/DH2 implicit authentication
   this is in good shape. Gaps: ids and the last-resort flag (F6). Protocol
   version: bound via the `v1` in all three labels ✓.

3. **Domain separation + `F = 0xFF*32`?** The three labels are distinct,
   protocol- and version-scoped, and cannot collide with Olm's `"OLM_ROOT"`
   expansion — which the forked constructor bypasses entirely anyway ✓. The
   `F` prefix exists in X3DH to domain-separate the KDF input from XEdDSA
   signature inputs over the same identity key; **with separate Ed25519
   signing keys that rationale is void**. Keeping it is harmless (a fixed
   prefix under HKDF-Extract) — keep or drop, but freeze the choice now; it is
   wire-compatibility-critical forever. HKDF shape (constant salt as label,
   transcript in `info`, 64-byte expand, root/chain split) is sound; the
   variable leg count (4 vs 5 × 32B) is disambiguated by the transcript's OPK
   field, so no IKM ambiguity.

4. **Signature scope?** Bind key id + created_at, and adopt a rotation window —
   see F3.

5. **Zeroization?** Gaps found — see F2.

6. **Downgrade / malicious server withholding prekeys?** The two live
   downgrades are: withhold OPKs (lose DH4) and serve the last-resort KEM
   prekey instead of a one-time one (weaker PQ-leg forward secrecy). Both are
   inherent to the PQXDH shape and present in Signal; neither enables MITM
   because the SPK and KEM prekey signatures are verified **before use** ✓
   (`initiate` checks both, and the forged-signature KATs cover it — this
   matches the PQXDH analysis' load-bearing requirement). The un-downgradable
   floor is DH1+DH2+DH3+SS(last-resort). Residuals: document the floor; have
   clients record which path a session used (needs the flag authenticated —
   F6); replay in the fully-degraded path (F5).

## Verified sound (checked, no action)

- **DH structure** exactly matches X3DH/PQXDH: DH1=(IK_A,SPK_B),
  DH2=(EK_A,IK_B), DH3=(EK_A,SPK_B), DH4=(EK_A,OPK_B), SS last; responder
  mirror is correct leg-by-leg.
- **x-wing 0.1.0 implements the FINAL X-Wing combiner** — verified in source:
  `SHA3-256(ss_ML-KEM || ss_X25519 || ct_X25519 || pk_X25519 || "\.//^\")`,
  the 1216/1120-byte sizes in the code comments are correct.
- **ml-kem 0.3.2 validates encapsulation keys during decode** (returns
  `InvalidKey`, no panic path) — `encapsulation_key_from_bytes`' reject-not-
  panic REVIEW requirement holds.
- **Implicit rejection** on tampered KEM ciphertexts behaves as the (corrected)
  README describes: `respond` completes, keys diverge, fail closed.
- **Deniability** is preserved: the Ed25519 identity key signs only prekeys,
  never transcripts or messages — same offline-deniability class as X3DH.
- x25519-dalek `StaticSecret`/`SharedSecret` zeroize on drop ✓ (the gaps are
  ours, not dalek's — F2).
- KCI note (inherited, not a finding): compromise of a responder's SPK secret
  allows impersonating *anyone to that responder* until rotation — standard
  X3DH property; the F3 rotation policy is the mitigation.

## Fix status (updated 2026-07-21, same day)

- **F1 — FIXED**: `vodozemac_seam.rs` inbound arm now mirrors
  `Session::new_remote` (ReceiverChain from the chain key, pushed into the
  chain store) and the outbound arm documents the extra
  `DoubleRatchet` root/chain-level fork constructor. Spec-only file; no
  compiled-code change.
- **F2 — FIXED (with documented residual)**: `master` preallocated via
  `MASTER_MAX` in both `initiate` and `respond`; the X-Wing shared secret is
  zeroized after use in `initiate`; `KemPreKey::decapsulate` returns
  `Zeroizing<[u8; 32]>` and wipes its intermediate. Residual (accepted, for
  the §12 reviewer): `RootKeyMaterial` fields remain `pub`, and struct moves
  can leave stack copies.
- **F3 — FIXED**: prekey signatures now cover
  `context || key_id (4B BE) || created_at (8B BE) || pubkey bytes`
  (`prekey_sig_blob` in keys.rs); `SignedPreKey`/`KemPreKey`/`PreKeyBundle`
  carry `created_at`; new KAT `prekey_signature_binds_key_id_and_created_at`
  proves id- and time-substitution are rejected. Staleness policy remains the
  caller's (documented — no clock dependency in this crate).
- **F4 — FIXED**: every DH leg (both sides) runs through `dh_checked`, which
  rejects identity-point outputs with the new `NonContributoryDh` error
  (constant-time `was_contributory()`); KAT
  `non_contributory_ephemeral_is_rejected` covers it.
- **F5 — FIXED (crate side; obligation transferred)**: the replay property is
  now documented on `respond()` as a hard REQUIREMENT, and
  `InitialMessage::dedupe_tag()` (labeled, length-prefixed SHA-256 over all
  fields) gives the future session layer the key to dedupe on; KAT covers tag
  stability/distinctness. The dedupe set itself CANNOT live in this crate —
  carry the requirement into the session-layer design (plan §12 reviewer
  should see it there too).
- **F6 — FIXED**: the transcript now binds the signed-prekey id, the OPK id
  (or absence), the KEM prekey id, and the last-resort flag — the responder
  binds its own stored values, so server lies fail closed
  (`flipped_last_resort_flag_diverges_the_keys` KAT); prekey signature
  contexts are length-prefixed in `prekey_sig_blob`, dropping the implicit
  prefix-free requirement.
- **F7 — FIXED**: dead `Encapsulation` variant removed; pinned deterministic
  vectors for `transcript_hash` + `derive` added (`handshake::vectors` unit
  test — these hex values now define the v1 wire encoding and must never
  change); OPK-substitution divergence KAT added. Note: F1/F3/F6 changed the
  transcript, signature blob, and seam relative to the originally reviewed
  code — all pre-wire, nothing shipped, and the vectors pin the result.

## Second pass (2026-07-21, pre-handoff hardening)

A final skeptical sweep after F1–F7 landed found and fixed:

- **x-wing's `zeroize` feature was OFF** (its `default = []`; we only enabled
  `getrandom`) — so `DecapsulationKey`'s drop-zeroize and ml-kem's internal
  zeroization were compiling out, partially undermining the F2 fix. Now
  explicitly enabled (with `ml-kem/zeroize` pulled in transitively); noted in
  Cargo.toml. Lesson recorded for the reviewer: zeroize claims must be checked
  against *resolved features*, not source.
- **`RootKeyMaterial` encapsulated**: keys are now private, heap-boxed
  `Box<[u8; 32]>` with borrow accessors and `into_parts()` (which yields the
  exact boxed halves `from_hybrid_root` takes). Closes the F2 residuals of
  pub-field copies and stack copies on struct move. Pinned vectors unchanged —
  derivation semantics untouched.
- **Explicit consistency errors instead of silent divergence**: `initiate`
  rejects a bundle whose OPK key/id disagree about presence
  (`MalformedBundle`); `respond` rejects prekeys that don't match the ids the
  message names (`MismatchedPrekeys`) — resolving the old in-code REVIEW note
  about OPK-presence mismatch by enforcement rather than fail-closed
  divergence. Both KAT-covered.
- **API hygiene**: `Display` + `std::error::Error` for `HandshakeError`; a
  `debug_assert` pins the master-secret length in `derive`; clippy (now
  installed) runs clean over all targets.

State after this pass: 12 integration tests + 1 pinned-vector test pass,
build and clippy warning-free. Remaining known residuals are all inherent or
deferred-by-design: stack copies inside dependency call frames (Rust
limitation), the unaudited x-wing/ml-kem implementations (tracked in the
README), the session-layer replay-dedupe obligation (F5), and the §12
independent review itself.

## Bottom line

No cryptographic break in the bespoke surface. Fix F1 (seam spec), F2
(zeroization), decide F3/F4/F6 explicitly, and document F5 — then this is a
clean, well-scoped artifact to put in front of the independent §12 reviewer,
whose sign-off is still required before anything ships.
