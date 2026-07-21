// Reviewer reference — the end-to-end verification of the vodozemac fork.
// Runs against a vodozemac 0.10.0 tree with vodozemac-0.10-hybrid-root.patch
// applied (as a path dependency). Verified passing 2026-07-21. This proves
// from_hybrid_root yields a working interoperable ratchet; it is FUNCTIONAL
// verification, not the §12 soundness review.

// Proves gerany's vodozemac fork works END-TO-END through the PUBLIC API only —
// exactly how gerany-e2ee-core would use it. Two sessions seeded with the SAME
// externally-derived (root, chain) (as the handshake produces identically on
// both sides) encrypt/decrypt to each other.
use vodozemac::olm::{Session, SessionConfig, SessionKeys, OlmMessage};
use vodozemac::Curve25519PublicKey;

#[test]
fn hybrid_root_roundtrip_public_api() {
    let root = Box::new([7u8; 32]);
    let chain = Box::new([9u8; 32]);
    let k = Curve25519PublicKey::from([1u8; 32]);
    let keys = SessionKeys { identity_key: k, base_key: k, one_time_key: k };

    // Alice: outbound (None arm ~ Session::new).
    let mut alice = Session::from_hybrid_root(
        SessionConfig::version_1(), root.clone(), chain.clone(), keys, None);
    let msg = alice.encrypt("hello bob").unwrap();

    // Alice's ratchet key rides in her first (prekey) message — via the new
    // public accessor the fork adds.
    let alice_rk = match &msg {
        OlmMessage::PreKey(m) => m.message().ratchet_key(),
        _ => panic!("first message must be a prekey message"),
    };

    // Bob: inbound (Some arm ~ Session::new_remote — the F1 fix path).
    let mut bob = Session::from_hybrid_root(
        SessionConfig::version_1(), root, chain, keys, Some(alice_rk));

    assert_eq!(bob.decrypt(&msg).unwrap(), b"hello bob");
    let reply = bob.encrypt("hi alice").unwrap();
    assert_eq!(alice.decrypt(&reply).unwrap(), b"hi alice");
}
