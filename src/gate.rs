//! Release gate — makes "do not ship unreviewed crypto" a COMPILE ERROR, not a
//! policy someone must remember (see EXTERNAL-REVIEW-BRIEF.md, plan §12).
//!
//! The app-facing build (the UniFFI binding that iOS/Android link) must enable
//! the `shipping` feature. That feature does not compile while the crate is
//! still unreviewed — so no shipping client can be built from this crate until
//! the review has genuinely passed and someone deliberately flips the constant
//! below. It cannot be turned on by configuration, an env var, or a runtime
//! flag; it is a source change that lands in the same reviewed commit that
//! records the review's completion.

/// `true` ONLY when the plan's §12 independent external cryptographic review
/// has passed AND its findings are fixed in this design. Flipping this is a
/// deliberate, reviewed act. Until then it stays `false` and the `shipping`
/// feature will not build.
pub const REVIEW_PASSED: bool = false;

// The hard gate: enabling `shipping` while unreviewed fails the build.
#[cfg(feature = "shipping")]
const _: () = assert!(
    REVIEW_PASSED,
    "gerany-e2ee-core: the §12 external cryptographic review has NOT passed. \
     This crate must not be compiled into a shipping client. Engage the reviewer \
     (see EXTERNAL-REVIEW-BRIEF.md), fix any findings in this design, then flip \
     REVIEW_PASSED in src/gate.rs in the commit that records it."
);

#[cfg(test)]
mod tests {
    use super::REVIEW_PASSED;

    // A visible tripwire: this asserts the crate is still in its pre-ship state.
    // When the review passes and REVIEW_PASSED is flipped, this test is updated
    // in the SAME commit — forcing the flip to be an explicit, reviewed change
    // rather than something that slips in unnoticed.
    #[test]
    fn crate_is_not_yet_cleared_to_ship() {
        assert!(
            !REVIEW_PASSED,
            "REVIEW_PASSED was flipped to true — this is only correct if the §12 \
             external review has genuinely passed and its findings are fixed. If so, \
             update this test in the same commit. If not, revert immediately."
        );
    }
}
