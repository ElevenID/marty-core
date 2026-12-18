# Upstream certificate validation

Status: certificate-policy source implementation merged; release and deployment
qualification remain pending.

Recorded: 2026-12-15

## Decision

Use unmodified `carl-wallace/rust-pki` at an immutable revision with default
features disabled and only `std` selected. Marty supplies its existing crypto
provider. The accepted optional-provider and trust-anchor path-length changes
remove the original integration blockers. No further upstream contribution is
required for this integration.

Adopt upstream's requirement that every intermediate CA certificate carry
KeyUsage permitting certificate signing. Generic callers that previously accepted
an intermediate without KeyUsage will now receive a validation failure. Target
usage and trust-anchor policy remain separate; this option's removal does not
itself change a direct target-to-anchor path or an exact direct pin.

RFC 5280 separates issuance-profile requirements from path validation:
section 4.2.1.3 requires conforming issuers to include CA KeyUsage, while
section 6.1.4(n) checks keyCertSign when the extension is present. Section 6.1
permits applications to restrict the valid paths further. This decision adopts
a stricter application policy; it does not claim the former generic behavior
violated the baseline path-validation algorithm.

Reject duplicate extension OIDs locally, separately within every certificate in
the completed candidate path, before any extension interpretation or certval
construction. Include the supplied target and intermediates, selected configured
intermediates, selected anchor, and exact pins. Continue trying valid alternatives
when a candidate fails. Do not inspect unrelated low-level store entries.
The governed resolver retains its existing admission check for every enabled,
applicable authority source and never silently discards malformed configured trust.

## Governed policy contract

The current certificate consumer supports only `require_key_usage: true`.
Its existing shared `CertificateValidationPolicy::validate` boundary rejects
`false` explicitly for both JSON-resolved and typed certificate callers, before
successful policy provenance is emitted. Stored documents retain the owner's
value and remain readable and editable. JWK-based consumers retain their existing
usage-metadata behavior, including `false`.

The portable protocol boolean remains meaningful for other implementations.
Marty documents its supported subset and rejects unsupported certificate choices
instead of rewriting a profile, using different trust material, or introducing
another process-wide override. Mandatory document-signer usage remains enforced.

## Release boundary

First publication must be **0.3.0 or a later minor release**, never a 0.2.x patch.
The generic missing-intermediate-KeyUsage behavior shipped in v0.2.2 and earlier;
this is an intentional acceptance change, not a behavior-preserving dependency
replacement.

The release-preparation candidate establishes workspace version 0.3.0 and
updates internal crate requirements and local-package lockfile entries. Python
wheel metadata derives from Cargo. The release-contract check rejects legacy
patch versions; coordinated consumer updates, final changelog, wheel metadata
and exact-candidate qualification remain required before publication.
Track completion in [Core #496](https://github.com/ElevenID/marty-core/issues/496).

Document the affected intermediate case in the release notes and migration
examples. Do not change imported conformance fixtures or expectations to hide
the acceptance change. No tag, published release, or deployment is authorized
by this implementation step.

## Deployment gate

Verify the actual serving version and configuration-store binding. Inspect active
issuer attestation policies through the existing authenticated signing-keys
profile API. If every active profile disables attestation, close this check for
that issuance path. Otherwise examine the actually supported attester and,
where enabled, status-list signer chains for intermediates without KeyUsage.
The intermediates arrive in JWT `x5c`; configured roots alone are insufficient.

If a named supported provider requires the old behavior, migrate its chain or
retain a separately reviewed, temporary compatibility requirement. Such a
requirement could justify a future upstream setting. Synthetic fixtures and
unknown external callers alone do not justify a permanent fork. A versioned
migration notice addresses the uncertainty around external generic API users.

The connected Supabase profile inventory did not contain an explicit KeyUsage
opt-out, but its binding to the serving deployment was unverified. The beta
release endpoint returned HTTP 502 during the investigation. The live
attestation check remains open; focused CI does not establish production
qualification.

## References

- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html)
- [Current-profile and compatibility policy](https://github.com/ElevenID/marty-core/issues/26)
- [Original CA validation contract](https://github.com/ElevenID/marty-core/issues/143)
- [Certificate Trust Profile integration](../certificate-trust-policy.md)
- [Previous next-minor migration](private-key-api-removal.md)
