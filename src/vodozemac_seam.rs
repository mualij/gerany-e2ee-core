//! The vodozemac seam: how the handshake's `(root_key, chain_key)` becomes a
//! live Double Ratchet session. UNREVIEWED — see README.
//!
//! The Phase 0 spike (docs/secret-space-spike-findings.md) established that
//! vodozemac 0.10 has NO public API to inject an external root secret:
//! `Session::new` and `Shared3DHSecret::new` are `pub(crate)`. Strategy 1
//! therefore forks vodozemac to add ONE public constructor at the
//! `(root_key, chain_key)` level. The audited ratchet, message keys,
//! encrypt/decrypt, and pickling are untouched.
//!
//! This file documents the exact fork and the adapter that calls it.
//!
//! ── VERIFIED (2026-07-21, functional) ───────────────────────────────────────
//! The fork below was BUILT against real vodozemac 0.10.0 and works end to end.
//! The exact diff is captured in `vodozemac-0.10-hybrid-root.patch` (two methods,
//! ~30 lines, no ratchet changes). A two-party test — Alice seeded outbound
//! (`None`), Bob seeded inbound (`Some`, the F1 fix path), both from the SAME
//! externally-derived `(root_key, chain_key)` — encrypts/decrypts in BOTH
//! directions through vodozemac's PUBLIC API (the responder gets the initiator's
//! ratchet key via the already-public `PreKeyMessage::message().ratchet_key()`,
//! so NO extra accessor is needed). This confirms the F1-corrected inbound arm
//! not only compiles but produces a working, interoperable ratchet.
//! This is FUNCTIONAL verification only — it is NOT the §12 cryptographic
//! soundness review, and `gate.rs::REVIEW_PASSED` stays `false`.
//!
//! ── The fork (patch to vodozemac) ──────────────────────────────────────────
//!
//! In `src/olm/session/mod.rs`, add a public constructor next to `Session::new`
//! that skips the internal 3DH+OLM_ROOT expansion and instead takes an
//! externally derived root/chain key:
//!
//! ```ignore
//! // FORK: gerany secret space — seed a session from an externally derived
//! // hybrid (X3DH + X-Wing) root secret instead of vodozemac's internal 3DH.
//! // The (root_key, chain_key) come from gerany-e2ee-core::handshake::derive.
//! //
//! // Each arm mirrors the corresponding upstream constructor with our
//! // derive() standing in for shared_secret.expand():
//! //   None      → Session::new        (outbound / initiator)
//! //   Some(rk)  → Session::new_remote (inbound / responder)
//! impl Session {
//!     pub fn from_hybrid_root(
//!         session_config: SessionConfig,
//!         root_key: Box<[u8; 32]>,
//!         chain_key: Box<[u8; 32]>,
//!         session_keys: SessionKeys,
//!         // outbound: None; inbound: the initiator's ratchet key. Takes the
//!         // PUBLIC Curve25519PublicKey and converts to RemoteRatchetKey inside
//!         // (RemoteRatchetKey is pub(crate), so the public API uses the pubkey).
//!         remote_ratchet_key: Option<Curve25519PublicKey>,
//!     ) -> Self {
//!         match remote_ratchet_key {
//!             // Inbound (responder), mirroring Session::new_remote: the root
//!             // key becomes the REMOTE root, and the chain key MUST become a
//!             // ReceiverChain keyed by the initiator's ratchet key — that
//!             // chain is what decrypts the initiator's pre-key messages.
//!             // (Review F1: an earlier draft dropped chain_key and left
//!             // receiving_chains empty — the responder could never decrypt.)
//!             Some(rk) => {
//!                 let local_ratchet = DoubleRatchet::inactive_from_prekey_data(
//!                     RemoteRootKey::new(root_key),
//!                     rk,
//!                 );
//!                 let remote_ratchet = ReceiverChain::new(
//!                     rk,
//!                     RemoteChainKey::new(chain_key),
//!                     RatchetCount::new(),
//!                 );
//!                 let mut receiving_chains = ChainStore::new();
//!                 receiving_chains.push(remote_ratchet);
//!                 Session {
//!                     session_keys,
//!                     sending_ratchet: local_ratchet,
//!                     receiving_chains,
//!                     config: session_config,
//!                 }
//!             }
//!             // Outbound (initiator), mirroring Session::new: an active
//!             // sending ratchet seeded with our root+chain, no receiving
//!             // chains yet. NOTE: upstream `DoubleRatchet::active(secret)`
//!             // takes a Shared3DHSecret and expands internally, so the fork
//!             // must ALSO add a root/chain-level constructor on DoubleRatchet
//!             // (mirroring active()'s body after its expand()):
//!             //   ActiveDoubleRatchet {
//!             //       parent_ratchet_key: None,
//!             //       ratchet_count: RatchetCount::new(),
//!             //       active_ratchet: Ratchet::new(RootKey::new(root_key)),
//!             //       symmetric_key_ratchet: ChainKey::from_bytes_and_index(chain_key, 0),
//!             //   }
//!             None => Session {
//!                 session_keys,
//!                 sending_ratchet: DoubleRatchet::active_from_root_and_chain(
//!                     RootKey::new(root_key),
//!                     ChainKey::from_bytes_and_index(chain_key, 0),
//!                 ),
//!                 receiving_chains: Default::default(),
//!                 config: session_config,
//!             },
//!         }
//!     }
//! }
//! ```
//!
//! REVIEW: the two arms above must exactly reproduce the state the internal
//! `Session::new` / `new_remote` build after their own `expand()` — i.e. our
//! `derive()` (handshake.rs) stands in for Olm's `expand()`, and nothing else
//! about the ratchet changes. Verified against vodozemac 0.10.0 source
//! (2026-07-21, review F1): `new_remote` builds a `ReceiverChain` from
//! `(remote_ratchet_key, remote_chain_key)` and pushes it into the chain
//! store — the inbound arm now reproduces that; `new`'s outbound path expands
//! inside `DoubleRatchet::active`, hence the extra fork constructor. The
//! reviewer confirms the arm selection and the index-0 chain key. The precise
//! upstream field names are pinned when we vendor the fork.
//!
//! Integration question to pin when vendoring (review F1 note): `SessionKeys`
//! feeds the olm pre-key message header and the session id. Decide explicitly
//! which of our keys map to olm's identity/base/one-time slots and confirm
//! nothing in vodozemac's `PreKeyMessage` handling re-derives trust from them
//! — our trust comes from the transcript-bound handshake, not olm's 3DH keys.
//!
//! ── The adapter (what gerany-e2ee-core exports) ────────────────────────────
//! With the fork in place, the whole seam is one thin function per side. Shown
//! as pseudocode against the forked API:
//!
//! ```ignore
//! pub fn outbound_session(material: RootKeyMaterial, keys: SessionKeys) -> vodozemac::olm::Session {
//!     let (root_key, chain_key) = material.into_parts();
//!     Session::from_hybrid_root(SessionConfig::version_2(), root_key, chain_key, keys, None)
//! }
//! pub fn inbound_session(material: RootKeyMaterial, keys: SessionKeys,
//!     remote_ratchet_key: RemoteRatchetKey) -> vodozemac::olm::Session {
//!     let (root_key, chain_key) = material.into_parts();
//!     Session::from_hybrid_root(SessionConfig::version_2(), root_key, chain_key, keys,
//!         Some(remote_ratchet_key))
//! }
//! ```
//!
//! After this, encrypt/decrypt/pickle are stock vodozemac. The bespoke surface
//! ends at `RootKeyMaterial`; everything past it is audited upstream code.
