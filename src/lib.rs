//! gerany-e2ee-core — Secret space hybrid handshake wiring.
//!
//! ⚠️ UNREVIEWED CRYPTOGRAPHIC CODE — DO NOT SHIP. See README.md.
//!
//! This crate is the concrete artifact for external cryptographic review. It is
//! not wired into any client or the server. It implements ONLY the bespoke
//! surface (plan §1.3): a PQXDH-style hybrid handshake (classical X3DH + X-Wing
//! over X25519+ML-KEM-768) that yields the `(root_key, chain_key)` seeding an
//! audited vodozemac Double Ratchet (see `vodozemac_seam`).

pub mod gate;
pub mod handshake;
pub mod keys;
pub mod vodozemac_seam;

pub use gate::REVIEW_PASSED;

pub use handshake::{initiate, respond, HandshakeError, InitialMessage, RootKeyMaterial};
pub use keys::{
    IdentityKeyPair, IdentityPublic, KemPreKey, OneTimePreKey, PreKeyBundle, SignedPreKey,
};
