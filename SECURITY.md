# Security Policy

## Status: unreviewed, pre-release

This crate has **not** passed independent cryptographic review and is not shipped
in any product. It is published as the concrete artifact for that review. Please
read the ⚠️ notice in [README.md](README.md) before drawing conclusions from it.

## Reporting a vulnerability

If you believe you've found a cryptographic weakness, a wiring bug, or any
security-relevant issue, please report it **privately**:

- Email **info@gerany.com** with `gerany-e2ee-core` in the subject.
- Please include: the file/line, the property you believe is violated, and a
  concrete failure scenario (inputs → wrong outcome) if you have one.
- We aim to acknowledge within a few working days. As a small team, please allow
  reasonable time to respond before any public disclosure — coordinated
  disclosure is appreciated.

There is no bug bounty at this time.

## What is in and out of scope

**In scope** — the bespoke surface this crate owns:
- The handshake construction and its transcript binding (`src/handshake.rs`).
- Key/prekey/bundle handling and prekey signature scope (`src/keys.rs`).
- The vodozemac-seam specification (`src/vodozemac_seam.rs`) — spec-level review.

**Out of scope here** (report upstream):
- vodozemac (the Double Ratchet) — report to the vodozemac project.
- `x-wing` / `ml-kem` / dalek crates — report to RustCrypto / the crate authors.

## Non-sensitive issues

Design questions, doc fixes, and non-exploitable observations are welcome as
ordinary public issues or pull requests.
