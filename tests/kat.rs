//! Known-answer / agreement tests for the hybrid handshake. UNREVIEWED.
//!
//! These prove the wiring is internally consistent (both parties derive the
//! same keys, tampering diverges them). They do NOT prove the design is secure
//! — that is the external reviewer's job. A passing KAT is necessary, not
//! sufficient.

use gerany_e2ee_core::keys::*;
use gerany_e2ee_core::*;
use x25519_dalek::PublicKey as XPublicKey;

/// Build a responder (Bob) with a full prekey set and publish his bundle.
struct Responder {
    identity: IdentityKeyPair,
    signed: SignedPreKey,
    one_time: OneTimePreKey,
    kem: KemPreKey,
}

/// Fixed issuance time for the test prekeys (unix seconds; arbitrary).
const CREATED_AT: u64 = 1_770_000_000;

impl Responder {
    fn new() -> Self {
        let identity = IdentityKeyPair::generate();
        let signed = SignedPreKey::generate(&identity, 1, CREATED_AT);
        let one_time = OneTimePreKey::generate(100);
        let kem = KemPreKey::generate(&identity, 10, CREATED_AT, false);
        Responder { identity, signed, one_time, kem }
    }
    fn bundle(&self, include_one_time: bool) -> PreKeyBundle {
        PreKeyBundle {
            identity: self.identity.public(),
            signed_prekey_id: self.signed.id,
            signed_prekey_created_at: self.signed.created_at,
            signed_prekey: self.signed.public,
            signed_prekey_sig: self.signed.signature,
            one_time_prekey_id: if include_one_time { Some(self.one_time.id) } else { None },
            one_time_prekey: if include_one_time { Some(self.one_time.public) } else { None },
            kem_prekey_id: self.kem.id,
            kem_prekey_created_at: self.kem.created_at,
            kem_prekey_bytes: self.kem.public_bytes.clone(),
            kem_prekey_sig: self.kem.signature,
            kem_last_resort: self.kem.last_resort,
        }
    }
}

#[test]
fn both_sides_derive_identical_keys_with_one_time_prekey() {
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let (a_material, msg) = initiate(&alice, &bob.bundle(true)).expect("initiate");
    let b_material = respond(&bob.identity, &bob.signed, Some(&bob.one_time), &bob.kem, &msg)
        .expect("respond");

    assert_eq!(a_material.root_key(), b_material.root_key(), "root keys must agree");
    assert_eq!(a_material.chain_key(), b_material.chain_key(), "chain keys must agree");
}

#[test]
fn both_sides_derive_identical_keys_without_one_time_prekey() {
    // Exhausted one-time pool → last-resort path: no OPK on either side.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let (a_material, msg) = initiate(&alice, &bob.bundle(false)).expect("initiate");
    let b_material =
        respond(&bob.identity, &bob.signed, None, &bob.kem, &msg).expect("respond");

    assert_eq!(a_material.root_key(), b_material.root_key());
    assert_eq!(a_material.chain_key(), b_material.chain_key());
}

#[test]
fn tampered_kem_ciphertext_diverges_the_secret() {
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let (a_material, mut msg) = initiate(&alice, &bob.bundle(true)).expect("initiate");
    // Flip one byte of the X-Wing ciphertext — decapsulation yields a different
    // secret, so the responder derives a different (non-matching) key.
    msg.kem_ciphertext[0] ^= 0x01;
    let b_material = respond(&bob.identity, &bob.signed, Some(&bob.one_time), &bob.kem, &msg)
        .expect("respond still completes");

    assert_ne!(a_material.root_key(), b_material.root_key(), "tamper must diverge the key");
}

#[test]
fn forged_signed_prekey_signature_is_rejected() {
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();
    let attacker = IdentityKeyPair::generate();

    // Attacker swaps in their own signed prekey but can't forge Bob's signature.
    let mut bundle = bob.bundle(true);
    let evil = SignedPreKey::generate(&attacker, 1, CREATED_AT);
    bundle.signed_prekey = evil.public;
    bundle.signed_prekey_sig = evil.signature; // signed by the attacker, not Bob

    match initiate(&alice, &bundle) {
        Err(HandshakeError::BadSignedPrekeySig) => {}
        _ => panic!("must reject a forged signed-prekey signature"),
    }
}

#[test]
fn forged_kem_prekey_signature_is_rejected() {
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();
    let attacker = IdentityKeyPair::generate();

    let mut bundle = bob.bundle(true);
    let evil = KemPreKey::generate(&attacker, 10, CREATED_AT, false);
    bundle.kem_prekey_bytes = evil.public_bytes.clone();
    bundle.kem_prekey_sig = evil.signature;

    match initiate(&alice, &bundle) {
        Err(HandshakeError::BadKemPrekeySig) => {}
        _ => panic!("must reject a forged KEM-prekey signature"),
    }
}

#[test]
fn prekey_signature_binds_key_id_and_created_at() {
    // Review F3: a validly signed prekey re-served under a different id or a
    // different issuance time must be rejected — the server cannot refresh or
    // reassign old prekeys.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let mut bundle = bob.bundle(true);
    bundle.signed_prekey_id += 1; // server lies about the id
    match initiate(&alice, &bundle) {
        Err(HandshakeError::BadSignedPrekeySig) => {}
        _ => panic!("signed-prekey signature must bind the key id"),
    }

    let mut bundle = bob.bundle(true);
    bundle.kem_prekey_created_at += 1; // server backdates/refreshes the key
    match initiate(&alice, &bundle) {
        Err(HandshakeError::BadKemPrekeySig) => {}
        _ => panic!("KEM-prekey signature must bind created_at"),
    }
}

#[test]
fn substituted_one_time_prekey_diverges_the_keys() {
    // The OPK is unsigned (as in Signal), so a malicious server CAN swap it —
    // the transcript binding must make that fail closed, never silently agree.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let mut bundle = bob.bundle(true);
    let evil = OneTimePreKey::generate(bob.one_time.id); // same id, different key
    bundle.one_time_prekey = Some(evil.public);

    let (a_material, msg) = initiate(&alice, &bundle).expect("initiate accepts (OPK is unsigned)");
    let b_material = respond(&bob.identity, &bob.signed, Some(&bob.one_time), &bob.kem, &msg)
        .expect("respond completes");
    assert_ne!(a_material.root_key(), b_material.root_key(), "OPK swap must diverge the keys");
}

#[test]
fn flipped_last_resort_flag_diverges_the_keys() {
    // Review F6: the last-resort flag is bound in the transcript, so a server
    // lying about it (e.g. passing off the long-lived key as one-time) fails
    // closed instead of passing silently.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let mut bundle = bob.bundle(true);
    bundle.kem_last_resort = true; // bob's key was generated with false

    let (a_material, msg) = initiate(&alice, &bundle).expect("initiate");
    let b_material = respond(&bob.identity, &bob.signed, Some(&bob.one_time), &bob.kem, &msg)
        .expect("respond completes");
    assert_ne!(a_material.root_key(), b_material.root_key(), "flag lie must diverge the keys");
}

#[test]
fn non_contributory_ephemeral_is_rejected() {
    // Review F4: a zero/small-order public key forces DH legs to the identity
    // point; the responder must refuse it outright.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let (_a, mut msg) = initiate(&alice, &bob.bundle(true)).expect("initiate");
    msg.ephemeral = XPublicKey::from([0u8; 32]);
    match respond(&bob.identity, &bob.signed, Some(&bob.one_time), &bob.kem, &msg) {
        Err(HandshakeError::NonContributoryDh) => {}
        Err(other) => panic!("zero ephemeral must be NonContributoryDh, got {other:?}"),
        Ok(_) => panic!("zero ephemeral must be rejected"),
    }
}

#[test]
fn inconsistent_bundle_is_rejected() {
    // OPK key present but its id missing (or vice versa) is a malformed
    // bundle — refused up front instead of deriving keys the responder can
    // never match.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let mut bundle = bob.bundle(true);
    bundle.one_time_prekey_id = None; // key still Some
    match initiate(&alice, &bundle) {
        Err(HandshakeError::MalformedBundle) => {}
        _ => panic!("half-present OPK pair must be rejected"),
    }
}

#[test]
fn mismatched_responder_prekeys_are_rejected() {
    // The responder must be handed exactly the prekeys the message names —
    // a wrong lookup (or ids tampered in transit) errors out clearly instead
    // of silently deriving diverged keys.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let (_a, msg) = initiate(&alice, &bob.bundle(true)).expect("initiate");

    // OPK presence mismatch: message names an OPK, caller passes none.
    match respond(&bob.identity, &bob.signed, None, &bob.kem, &msg) {
        Err(HandshakeError::MismatchedPrekeys) => {}
        Err(other) => panic!("expected MismatchedPrekeys, got {other:?}"),
        Ok(_) => panic!("OPK presence mismatch must be rejected"),
    }

    // Signed-prekey id tampered in transit.
    let mut tampered = msg.clone();
    tampered.signed_prekey_id = 999;
    match respond(&bob.identity, &bob.signed, Some(&bob.one_time), &bob.kem, &tampered) {
        Err(HandshakeError::MismatchedPrekeys) => {}
        Err(other) => panic!("expected MismatchedPrekeys, got {other:?}"),
        Ok(_) => panic!("tampered prekey id must be rejected"),
    }
}

#[test]
fn dedupe_tag_is_stable_and_distinguishing() {
    // Review F5: the session layer dedupes replays on this tag — identical
    // messages must collide, different handshakes must not.
    let bob = Responder::new();
    let alice = IdentityKeyPair::generate();

    let (_a1, msg1) = initiate(&alice, &bob.bundle(true)).expect("initiate");
    let (_a2, msg2) = initiate(&alice, &bob.bundle(true)).expect("initiate again");

    assert_eq!(msg1.dedupe_tag(), msg1.clone().dedupe_tag(), "same message, same tag");
    assert_ne!(msg1.dedupe_tag(), msg2.dedupe_tag(), "fresh handshake, fresh tag");
}
