//! Key material: device identities, prekeys, and the published bundle.
//!
//! UNREVIEWED — see README. A device has a long-term identity (an X25519
//! agreement key + an Ed25519 signing key), a signed prekey, a pool of
//! one-time EC prekeys, and X-Wing KEM prekeys (one-time + a signed
//! last-resort). Only public halves and signatures go on the wire; the server
//! stores them as opaque bytes.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use x_wing::{Decapsulate, DecapsulationKey, EncapsulationKey, Kem, KeyExport, XWingKem};
use zeroize::{Zeroize, Zeroizing};

// EncapsulationKey / DecapsulationKey / Ciphertext are concrete (non-generic)
// aliases in x-wing 0.1; keys convert via TryFrom<&[u8]>.

/// Context tags so a signature over one kind of key can never be replayed as a
/// signature over another. Per review F3, the signed blob binds the key id and
/// issuance time too, so a signature also cannot be replayed under a different
/// id or refreshed time — a server cannot re-serve an old prekey as new.
/// Staleness policy (rejecting prekeys older than the rotation window by
/// comparing `created_at` to the local clock) is deliberately the CALLER's job
/// — this crate takes no clock dependency.
pub const SPK_CONTEXT: &[u8] = b"gerany.secret-space.v1.signed-prekey";
pub const KEM_CONTEXT: &[u8] = b"gerany.secret-space.v1.kem-prekey";

/// The exact byte blob a prekey signature covers (review F3):
/// `len(context) (4B BE) || context || key_id (4B BE) || created_at (8B BE) || pubkey bytes`.
/// The context is length-prefixed (review F6) so no prefix-free requirement is
/// imposed on future context tags.
fn prekey_sig_blob(context: &[u8], key_id: u32, created_at: u64, key: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + context.len() + 4 + 8 + key.len());
    buf.extend_from_slice(&(context.len() as u32).to_be_bytes());
    buf.extend_from_slice(context);
    buf.extend_from_slice(&key_id.to_be_bytes());
    buf.extend_from_slice(&created_at.to_be_bytes());
    buf.extend_from_slice(key);
    buf
}

/// A device's long-term identity. Private halves never leave the device.
pub struct IdentityKeyPair {
    pub dh: XSecret,       // X25519, used in the handshake DHs
    pub sig: SigningKey,   // Ed25519, signs this device's prekeys
}

/// Public identity, as published in a bundle and committed to by the safety
/// number. REVIEW: the safety number must commit to BOTH of these.
#[derive(Clone)]
pub struct IdentityPublic {
    pub dh: XPublicKey,
    pub sig: VerifyingKey,
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        Self { dh: XSecret::random_from_rng(OsRng), sig: SigningKey::generate(&mut OsRng) }
    }
    pub fn public(&self) -> IdentityPublic {
        IdentityPublic { dh: XPublicKey::from(&self.dh), sig: self.sig.verifying_key() }
    }
    fn sign_prekey(&self, context: &[u8], key_id: u32, created_at: u64, key: &[u8]) -> Signature {
        self.sig.sign(&prekey_sig_blob(context, key_id, created_at, key))
    }
}

/// Verify a prekey signature by an identity's signing key. The signature is
/// only valid for this exact (context, key_id, created_at, key) tuple.
pub fn verify_prekey(
    id: &IdentityPublic,
    context: &[u8],
    key_id: u32,
    created_at: u64,
    key: &[u8],
    sig: &Signature,
) -> bool {
    id.sig.verify(&prekey_sig_blob(context, key_id, created_at, key), sig).is_ok()
}

/// A signed X25519 prekey (the medium-term "signed prekey").
pub struct SignedPreKey {
    pub id: u32,
    pub created_at: u64, // unix seconds; bound by the signature (review F3)
    pub secret: XSecret,
    pub public: XPublicKey,
    pub signature: Signature,
}

impl SignedPreKey {
    pub fn generate(identity: &IdentityKeyPair, id: u32, created_at: u64) -> Self {
        let secret = XSecret::random_from_rng(OsRng);
        let public = XPublicKey::from(&secret);
        let signature = identity.sign_prekey(SPK_CONTEXT, id, created_at, public.as_bytes());
        Self { id, created_at, secret, public, signature }
    }
}

/// A one-time X25519 prekey (popped once, then discarded).
pub struct OneTimePreKey {
    pub id: u32,
    pub secret: XSecret,
    pub public: XPublicKey,
}

impl OneTimePreKey {
    pub fn generate(id: u32) -> Self {
        let secret = XSecret::random_from_rng(OsRng);
        let public = XPublicKey::from(&secret);
        Self { id, secret, public }
    }
}

/// An X-Wing KEM prekey (one-time or last-resort). Signed like the signed
/// prekey. The public half is the 1216-byte encapsulation key.
pub struct KemPreKey {
    pub id: u32,
    pub created_at: u64, // unix seconds; bound by the signature (review F3)
    pub secret: DecapsulationKey,
    pub public_bytes: Vec<u8>, // 1216 B encapsulation key
    pub signature: Signature,
    pub last_resort: bool,
}

impl KemPreKey {
    pub fn generate(identity: &IdentityKeyPair, id: u32, created_at: u64, last_resort: bool) -> Self {
        let (secret, public) = XWingKem::generate_keypair();
        let public_bytes = public.to_bytes().to_vec();
        let signature = identity.sign_prekey(KEM_CONTEXT, id, created_at, &public_bytes);
        Self { id, created_at, secret, public_bytes, signature, last_resort }
    }
    /// Decapsulate to the 32-byte shared secret. Zeroize-on-drop (review F2):
    /// both the returned secret and the x-wing intermediate are wiped.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let ct = x_wing::Ciphertext::try_from(ciphertext).ok()?;
        let mut ss = self.secret.decapsulate(&ct);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        ss.as_mut_slice().zeroize(); // x-wing's SharedKey has no drop-zeroize
        Some(out)
    }
}

/// The public prekey bundle an initiator fetches for a recipient. In production
/// the server pops the one-time entries; here it's a plain value object. All
/// signatures MUST be verified against `identity` before use (see handshake).
#[derive(Clone)]
pub struct PreKeyBundle {
    pub identity: IdentityPublic,
    pub signed_prekey_id: u32,
    pub signed_prekey_created_at: u64,
    pub signed_prekey: XPublicKey,
    pub signed_prekey_sig: Signature,
    pub one_time_prekey_id: Option<u32>,
    pub one_time_prekey: Option<XPublicKey>,
    pub kem_prekey_id: u32,
    pub kem_prekey_created_at: u64,
    pub kem_prekey_bytes: Vec<u8>,
    pub kem_prekey_sig: Signature,
    pub kem_last_resort: bool,
}

/// Rebuild an X-Wing encapsulation key from bundle bytes. Returns None if the
/// length/format is wrong. REVIEW: the `from` path here must reject malformed
/// keys rather than panic.
pub fn encapsulation_key_from_bytes(bytes: &[u8]) -> Option<EncapsulationKey> {
    EncapsulationKey::try_from(bytes).ok()
}
