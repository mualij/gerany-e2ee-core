//! THE review target: the hybrid post-quantum handshake wiring.
//!
//! UNREVIEWED — see README. This is the entire bespoke cryptographic surface of
//! the Secret space feature. It produces a `(root_key, chain_key)` that seeds
//! the (bought, audited) vodozemac Double Ratchet. It is PQXDH-style: a classical
//! X3DH authentication chain concatenated with an X-Wing (X25519 + ML-KEM-768)
//! encapsulation, bound to a transcript hash, and run through one HKDF-SHA256.
//!
//! Breaking the session requires breaking BOTH X25519 and ML-KEM: the classical
//! legs give authentication + forward secrecy and hedge lattice cryptanalysis;
//! the KEM leg hedges quantum (harvest-now-decrypt-later).
//!
//! Every `// REVIEW:` marks a decision the external cryptographer must confirm.

use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, SharedSecret, StaticSecret as XSecret};
use x_wing::Encapsulate;
use zeroize::Zeroize;

use crate::keys::{
    encapsulation_key_from_bytes, verify_prekey, IdentityKeyPair, IdentityPublic, KemPreKey,
    OneTimePreKey, PreKeyBundle, SignedPreKey, KEM_CONTEXT, SPK_CONTEXT,
};

/// Worst-case master secret: DH1..DH4 + the KEM shared secret, 32 B each.
/// Preallocated exactly (review F2) — a reallocating Vec would copy earlier DH
/// legs into freed heap memory that the final zeroize() never touches.
const MASTER_MAX: usize = 5 * 32;

// Domain separation. REVIEW: labels must be unique to this protocol+version and
// distinct from Olm's internal "OLM_ROOT" derivation (which the forked vodozemac
// constructor bypasses — see vodozemac_seam.rs).
const HKDF_SALT: &[u8] = b"gerany.secret-space.v1.hkdf-salt";
const HKDF_INFO: &[u8] = b"gerany.secret-space.v1.root-chain";
const TRANSCRIPT_LABEL: &[u8] = b"gerany.secret-space.v1.transcript";
const DEDUPE_LABEL: &[u8] = b"gerany.secret-space.v1.initial-msg-tag";
// F prefix — legacy X3DH domain-separation prefix. In X3DH it separated the KDF
// input from XEdDSA signatures over the same key; with our SEPARATE Ed25519
// signing key that purpose is void, so it is NOT required for signature
// separation here. Retained only for wire compatibility (frozen). REVIEW: keep 32×0xFF?
const F_PREFIX: [u8; 32] = [0xFF; 32];

/// The seed handed to the forked vodozemac session. Zeroized on drop.
///
/// The keys are private and heap-boxed (review follow-up): callers can borrow
/// but not copy them out from under the Drop guard, and moving the struct
/// moves pointers, not key bytes — no stale stack copies. `into_parts` yields
/// the exact `Box<[u8; 32]>` halves the forked vodozemac constructor takes.
pub struct RootKeyMaterial {
    root_key: Box<[u8; 32]>,
    chain_key: Box<[u8; 32]>,
}

impl RootKeyMaterial {
    pub fn root_key(&self) -> &[u8; 32] {
        &self.root_key
    }
    pub fn chain_key(&self) -> &[u8; 32] {
        &self.chain_key
    }
    /// Consume into `(root_key, chain_key)` for `Session::from_hybrid_root`.
    /// Ownership of the boxes (and the duty to wipe them) passes to the caller.
    pub fn into_parts(mut self) -> (Box<[u8; 32]>, Box<[u8; 32]>) {
        let root = core::mem::replace(&mut self.root_key, Box::new([0u8; 32]));
        let chain = core::mem::replace(&mut self.chain_key, Box::new([0u8; 32]));
        (root, chain) // Drop then zeroizes the dummy boxes — harmless
    }
}

impl Drop for RootKeyMaterial {
    fn drop(&mut self) {
        self.root_key.zeroize();
        self.chain_key.zeroize();
    }
}

/// The prekey ("initial") message header the initiator sends. Carries what the
/// responder needs to recompute the same secret. The ratchet's first ciphertext
/// travels alongside it (not modeled here).
#[derive(Clone)]
pub struct InitialMessage {
    pub identity: IdentityPublic,     // initiator's identity (dh + sig pub)
    pub ephemeral: XPublicKey,        // initiator's one-time ephemeral EK
    pub signed_prekey_id: u32,        // which of the responder's prekeys were used
    pub one_time_prekey_id: Option<u32>,
    pub kem_prekey_id: u32,
    pub kem_ciphertext: Vec<u8>,      // 1120 B X-Wing ciphertext
}

impl InitialMessage {
    /// Stable dedupe tag for replay rejection (review F5).
    ///
    /// In the fully-degraded path — one-time prekey pool exhausted (no DH4)
    /// AND the last-resort KEM prekey — every responder-side input is
    /// long-lived, so a REPLAYED InitialMessage re-derives the identical
    /// `(root, chain)`. This is X3DH's known replay property, inherited by
    /// PQXDH and by this design. The session layer above this crate MUST
    /// reject duplicates; this tag (a labeled, length-prefixed SHA-256 over
    /// every field) is the key to dedupe on. Honest re-sends hash identically;
    /// any actually-different handshake differs.
    pub fn dedupe_tag(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DEDUPE_LABEL);
        let mut field = |data: &[u8]| {
            h.update((data.len() as u32).to_be_bytes());
            h.update(data);
        };
        field(self.identity.dh.as_bytes());
        field(self.identity.sig.as_bytes());
        field(self.ephemeral.as_bytes());
        field(&self.signed_prekey_id.to_be_bytes());
        match self.one_time_prekey_id {
            Some(id) => field(&id.to_be_bytes()),
            None => field(&[]),
        }
        field(&self.kem_prekey_id.to_be_bytes());
        field(&self.kem_ciphertext);
        h.finalize().into()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    BadSignedPrekeySig,
    BadKemPrekeySig,
    BadKemKey,
    Decapsulation,
    /// A DH leg produced the identity point (a zero/small-order public key was
    /// supplied). Review F4: rejected outright rather than relying solely on
    /// transcript binding.
    NonContributoryDh,
    /// The bundle's one-time prekey and its id disagree about presence.
    MalformedBundle,
    /// The prekeys handed to `respond` don't match the ids the InitialMessage
    /// names — the caller's lookup is inconsistent (or the ids were tampered
    /// in transit). Rejected with a clear error instead of silently deriving
    /// diverged keys.
    MismatchedPrekeys,
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::BadSignedPrekeySig => "signed-prekey signature verification failed",
            Self::BadKemPrekeySig => "KEM-prekey signature verification failed",
            Self::BadKemKey => "malformed X-Wing encapsulation key",
            Self::Decapsulation => "malformed X-Wing ciphertext",
            Self::NonContributoryDh => "non-contributory X25519 public key",
            Self::MalformedBundle => "prekey bundle is internally inconsistent",
            Self::MismatchedPrekeys => "prekeys don't match the ids in the initial message",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for HandshakeError {}

/// Run one X25519 leg and reject non-contributory results (review F4): a
/// zero/small-order public key would force that leg's shared secret to a
/// publicly known value. Transcript binding already prevents the classic
/// substitute-both-keys MITM, but rejecting outright removes the entire
/// exotic-input class. Constant-time check; the moved-in secret zeroizes on
/// drop either way.
fn dh_checked(out: SharedSecret) -> Result<SharedSecret, HandshakeError> {
    if out.was_contributory() {
        Ok(out)
    } else {
        Err(HandshakeError::NonContributoryDh)
    }
}

/// Length-prefixed transcript hash binding every handshake input, so a MITM
/// cannot substitute any key/prekey/ciphertext (unknown-key-share / re-encaps).
/// Per review F6 it also binds the prekey IDS, the last-resort flag, and (by
/// each side using its own local values) any server lie about them fails
/// closed instead of passing silently. Field order (each 4B-BE
/// length-prefixed): initiator dh, initiator sig, responder dh, responder sig,
/// ephemeral, spk id (4B BE), spk, opk id (4B BE or empty), opk (or empty),
/// kem id (4B BE), last-resort flag (1B), kem prekey bytes, kem ciphertext.
/// REVIEW: are all inputs present, and is the encoding unambiguous?
#[allow(clippy::too_many_arguments)]
fn transcript_hash(
    initiator: &IdentityPublic,
    responder: &IdentityPublic,
    ephemeral: &XPublicKey,
    signed_prekey_id: u32,
    signed_prekey: &XPublicKey,
    one_time_prekey_id: Option<u32>,
    one_time_prekey: Option<&XPublicKey>,
    kem_prekey_id: u32,
    kem_last_resort: bool,
    kem_prekey_bytes: &[u8],
    kem_ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_LABEL);
    let mut field = |data: &[u8]| {
        // 4-byte big-endian length prefix → no field-boundary ambiguity.
        h.update((data.len() as u32).to_be_bytes());
        h.update(data);
    };
    field(initiator.dh.as_bytes());
    field(initiator.sig.as_bytes());
    field(responder.dh.as_bytes());
    field(responder.sig.as_bytes());
    field(ephemeral.as_bytes());
    field(&signed_prekey_id.to_be_bytes());
    field(signed_prekey.as_bytes());
    match one_time_prekey_id {
        Some(id) => field(&id.to_be_bytes()),
        None => field(&[]), // distinct from any real id by the length prefix
    }
    match one_time_prekey {
        Some(pk) => field(pk.as_bytes()),
        None => field(&[]), // distinct from any real key by the length prefix
    }
    field(&kem_prekey_id.to_be_bytes());
    field(&[kem_last_resort as u8]);
    field(kem_prekey_bytes);
    field(kem_ciphertext);
    h.finalize().into()
}

/// HKDF-SHA256 the concatenated secrets + transcript into (root, chain).
/// REVIEW: order of legs, the F prefix, salt/info separation, output split.
fn derive(master_secret: &[u8], transcript: &[u8; 32]) -> RootKeyMaterial {
    // 3 or 4 DH legs plus the KEM secret, 32 B each — anything else is a bug.
    debug_assert!(master_secret.len() == 4 * 32 || master_secret.len() == MASTER_MAX);
    let mut ikm = Vec::with_capacity(F_PREFIX.len() + master_secret.len());
    ikm.extend_from_slice(&F_PREFIX);
    ikm.extend_from_slice(master_secret);

    let mut info = Vec::with_capacity(HKDF_INFO.len() + transcript.len());
    info.extend_from_slice(HKDF_INFO);
    info.extend_from_slice(transcript);

    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm);
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm).expect("HKDF expand of 64 bytes never fails");

    let mut root_key = Box::new([0u8; 32]);
    let mut chain_key = Box::new([0u8; 32]);
    root_key.copy_from_slice(&okm[0..32]);
    chain_key.copy_from_slice(&okm[32..64]);

    ikm.zeroize();
    okm.zeroize();
    RootKeyMaterial { root_key, chain_key }
}

/// INITIATOR side. Verifies the bundle's signatures, runs the X3DH DHs plus one
/// X-Wing encapsulation, and derives (root, chain). Returns the seed and the
/// InitialMessage to send.
///
/// DH legs (PQXDH-style), initiator = A, responder = B:
///   DH1 = DH(IK_A , SPK_B)   authenticate A to B
///   DH2 = DH(EK_A , IK_B )   authenticate B, FS from A's ephemeral
///   DH3 = DH(EK_A , SPK_B)   forward secrecy
///   DH4 = DH(EK_A , OPK_B)   optional one-time, extra FS
///   SS  = XWing.Encaps(KEMPK_B)      post-quantum leg
///   master = DH1||DH2||DH3||DH4||SS
pub fn initiate(
    me: &IdentityKeyPair,
    bundle: &PreKeyBundle,
) -> Result<(RootKeyMaterial, InitialMessage), HandshakeError> {
    // 0. Structural sanity: the OPK and its id must agree about presence —
    // a half-present pair would silently derive keys the responder can never
    // match (the transcript binds both fields).
    if bundle.one_time_prekey.is_some() != bundle.one_time_prekey_id.is_some() {
        return Err(HandshakeError::MalformedBundle);
    }

    // 1. Authenticate the responder's prekeys BEFORE using them. REVIEW: this
    // gate is load-bearing — an unverified signed/KEM prekey lets a malicious
    // server MITM the PQ leg. The signature binds (context, id, created_at,
    // key bytes) — review F3. Staleness (created_at vs rotation window) is the
    // caller's policy check, made possible by this binding.
    if !verify_prekey(
        &bundle.identity, SPK_CONTEXT,
        bundle.signed_prekey_id, bundle.signed_prekey_created_at,
        bundle.signed_prekey.as_bytes(), &bundle.signed_prekey_sig,
    ) {
        return Err(HandshakeError::BadSignedPrekeySig);
    }
    if !verify_prekey(
        &bundle.identity, KEM_CONTEXT,
        bundle.kem_prekey_id, bundle.kem_prekey_created_at,
        &bundle.kem_prekey_bytes, &bundle.kem_prekey_sig,
    ) {
        return Err(HandshakeError::BadKemPrekeySig);
    }

    // 2. Fresh ephemeral.
    let ek = XSecret::random_from_rng(OsRng);
    let ek_pub = XPublicKey::from(&ek);

    // 3. Classical X3DH DHs, each rejected if non-contributory (review F4).
    let dh1 = dh_checked(me.dh.diffie_hellman(&bundle.signed_prekey))?;
    let dh2 = dh_checked(ek.diffie_hellman(&bundle.identity.dh))?;
    let dh3 = dh_checked(ek.diffie_hellman(&bundle.signed_prekey))?;

    let mut master = Vec::with_capacity(MASTER_MAX);
    master.extend_from_slice(dh1.as_bytes());
    master.extend_from_slice(dh2.as_bytes());
    master.extend_from_slice(dh3.as_bytes());
    if let Some(opk) = &bundle.one_time_prekey {
        let dh4 = dh_checked(ek.diffie_hellman(opk))?;
        master.extend_from_slice(dh4.as_bytes());
    }

    // 4. Post-quantum leg: X-Wing encapsulation to the (verified) KEM prekey.
    let ek_kem = encapsulation_key_from_bytes(&bundle.kem_prekey_bytes)
        .ok_or(HandshakeError::BadKemKey)?;
    let (ct, mut ss) = ek_kem.encapsulate();
    master.extend_from_slice(&ss);
    ss.as_mut_slice().zeroize(); // x-wing's SharedKey has no drop-zeroize (review F2)

    // 5. Bind everything, derive.
    let ct_bytes: Vec<u8> = ct.to_vec();
    let transcript = transcript_hash(
        &me.public(), &bundle.identity, &ek_pub,
        bundle.signed_prekey_id, &bundle.signed_prekey,
        bundle.one_time_prekey_id, bundle.one_time_prekey.as_ref(),
        bundle.kem_prekey_id, bundle.kem_last_resort,
        &bundle.kem_prekey_bytes, &ct_bytes,
    );
    let material = derive(&master, &transcript);
    master.zeroize();

    let msg = InitialMessage {
        identity: me.public(),
        ephemeral: ek_pub,
        signed_prekey_id: bundle.signed_prekey_id,
        one_time_prekey_id: bundle.one_time_prekey_id,
        kem_prekey_id: bundle.kem_prekey_id,
        kem_ciphertext: ct_bytes,
    };
    Ok((material, msg))
}

/// RESPONDER side. Given the InitialMessage and the responder's own private
/// prekeys (looked up by the ids the message names), recompute the identical
/// (root, chain). Roles/keys are swapped so each DH matches the initiator's.
///
/// REQUIREMENT (review F5): the caller MUST reject replayed InitialMessages
/// (see [`InitialMessage::dedupe_tag`]) — in the no-OPK + last-resort-KEM path
/// a replay re-derives the identical keys. This crate cannot enforce that; the
/// session layer owns the seen-tag set.
pub fn respond(
    me: &IdentityKeyPair,
    signed_prekey: &SignedPreKey,
    one_time_prekey: Option<&OneTimePreKey>,
    kem_prekey: &KemPreKey,
    msg: &InitialMessage,
) -> Result<RootKeyMaterial, HandshakeError> {
    // 0. The passed prekeys must be the ones the message names — this turns
    // an inconsistent caller lookup (or ids tampered in transit) into a clear
    // error instead of silently deriving diverged keys. (Resolves the earlier
    // REVIEW note on OPK presence mismatch: now enforced, not just fail-closed.)
    if msg.signed_prekey_id != signed_prekey.id
        || msg.kem_prekey_id != kem_prekey.id
        || msg.one_time_prekey_id != one_time_prekey.map(|o| o.id)
    {
        return Err(HandshakeError::MismatchedPrekeys);
    }

    // Mirror of the initiator's DHs, each rejected if non-contributory
    // (review F4 — a zero/small-order identity or ephemeral is refused here):
    //   DH1 = DH(SPK_B , IK_A)   DH2 = DH(IK_B , EK_A)
    //   DH3 = DH(SPK_B , EK_A)   DH4 = DH(OPK_B , EK_A)
    let dh1 = dh_checked(signed_prekey.secret.diffie_hellman(&msg.identity.dh))?;
    let dh2 = dh_checked(me.dh.diffie_hellman(&msg.ephemeral))?;
    let dh3 = dh_checked(signed_prekey.secret.diffie_hellman(&msg.ephemeral))?;

    let mut master = Vec::with_capacity(MASTER_MAX);
    master.extend_from_slice(dh1.as_bytes());
    master.extend_from_slice(dh2.as_bytes());
    master.extend_from_slice(dh3.as_bytes());
    if let Some(opk) = one_time_prekey {
        let dh4 = dh_checked(opk.secret.diffie_hellman(&msg.ephemeral))?;
        master.extend_from_slice(dh4.as_bytes());
    }

    // Post-quantum leg: decapsulate with our KEM prekey secret. The returned
    // secret is Zeroizing (review F2).
    let ss = kem_prekey
        .decapsulate(&msg.kem_ciphertext)
        .ok_or(HandshakeError::Decapsulation)?;
    master.extend_from_slice(&*ss);

    // The ids/flag bound here are OUR OWN stored values, not the message's
    // claims — if the server (or msg) lied about any of them, the transcripts
    // diverge and the handshake fails closed (review F6).
    let transcript = transcript_hash(
        &msg.identity, &me.public(), &msg.ephemeral,
        signed_prekey.id, &signed_prekey.public,
        one_time_prekey.map(|o| o.id), one_time_prekey.map(|o| &o.public),
        kem_prekey.id, kem_prekey.last_resort,
        &kem_prekey.public_bytes, &msg.kem_ciphertext,
    );
    let material = derive(&master, &transcript);
    master.zeroize();
    Ok(material)
}

#[cfg(test)]
mod vectors {
    //! Pinned deterministic vectors (review F7): `transcript_hash` and
    //! `derive` are the pure core where silent drift is most dangerous —
    //! a changed label, field order, or encoding would fork every future port
    //! (Swift/Kotlin) and dependency upgrade. These vectors were generated by
    //! this implementation on 2026-07-21 and MUST NEVER change; a mismatch
    //! means the wire format changed.

    use super::*;
    use crate::keys::IdentityPublic;
    use ed25519_dalek::SigningKey;

    fn fixed_identity(seed: u8) -> IdentityPublic {
        IdentityPublic {
            dh: XPublicKey::from(&XSecret::from([seed; 32])),
            sig: SigningKey::from_bytes(&[seed.wrapping_add(1); 32]).verifying_key(),
        }
    }

    #[test]
    fn transcript_and_derive_are_pinned() {
        let alice = fixed_identity(0x01);
        let bob = fixed_identity(0x03);
        let ephemeral = XPublicKey::from(&XSecret::from([0x05; 32]));
        let spk = XPublicKey::from(&XSecret::from([0x06; 32]));
        let opk = XPublicKey::from(&XSecret::from([0x07; 32]));
        let kem_pk = [0x08u8; 64]; // stand-in bytes; only the encoding is under test
        let ct = [0x09u8; 96];

        let with_opk = transcript_hash(
            &alice, &bob, &ephemeral, 7, &spk, Some(42), Some(&opk), 9, false, &kem_pk, &ct,
        );
        let without_opk = transcript_hash(
            &alice, &bob, &ephemeral, 7, &spk, None, None, 9, true, &kem_pk, &ct,
        );
        assert_eq!(
            hex::encode(with_opk),
            "9e01881a1ad8e0ce3474383a50b28c9293623a93050aa527a0c93f7aaecb6d1c"
        );
        assert_eq!(
            hex::encode(without_opk),
            "ec027e24b00311115d94c7d8cadd2b2baec37ddb9cfedcaa89f46b2fd1021062"
        );

        let material = derive(&[0x42; 160], &with_opk);
        assert_eq!(
            hex::encode(material.root_key()),
            "2d99072ab3ca0b8935da8a0a107608d31235c8e6c25c65d207016fc17c3d7e79"
        );
        assert_eq!(
            hex::encode(material.chain_key()),
            "b0a230a33d2f7be50251c8c9a7e87bde44fa9495a2976623d61a69c7206bc711"
        );
    }
}
