# Certificate verification governed by Marty Trust Profiles

The selected Trust Profile owns certificate policy and trust material. A
Presentation Policy selects that profile, a Flow binds its resolved revision,
and the verifier executes it. Process defaults and presented certificates are
not alternative sources of authority.

## Boundaries

`marty-verification::certificate_policy::resolve_certificate_policy_json` accepts
the exact document obtained from its authorized owner plus an independently
selected organization, purpose, and `ProfileReference`. It validates the document
identity and canonical content digest, then produces an opaque
`ResolvedCertificatePolicy`. Digest consistency does not authenticate the caller
or profile owner; the server and kiosk must establish those boundaries first.

The resolved value carries the named algorithm allowlist, RSA/EC minimum sizes,
CA KeyUsage presence rule, complete path-depth limit, self-issued-target rule,
certificate-role choices, time rules, and revocation requirements. It preserves
the distinction between CA roots and exact DER signer pins. A pin does not confer
authority on other certificates sharing its key.

The effective policy and actual material each receive a canonical digest. The
provenance includes those digests, the organization and purpose, and the selected
profile's content-addressed revision. When an owning service has no independent
revision identifier, `version` is the bare 64-character hexadecimal SHA-256 value;
`content_digest` retains the `sha256:` prefix.

`marty-x509-verification` executes the concrete certificate policy and delegates
generic path validation to an immutable upstream certval revision. No certval fork
patches are selected. Marty rejects duplicate extension OIDs within each
certificate in a completed candidate path before interpreting extensions or
constructing certval objects. This includes selected configured intermediates,
omitted anchors, and exact pins; an unused low-level store entry does not
invalidate a valid alternative. The governed resolver separately rejects
malformed material in an enabled, applicable trust source.

Marty still owns format admission, crypto backend selection, authenticated
CRL/OCSP interpretation, and the surrounding credential and Flow decisions.

## Explicit choices

Every governed certificate profile must save `certificate_policy` with all three
choices: `trust_anchor_validity`, `trust_anchor_constraints`, and
`direct_pin_self_signature`. Anchor treatment is `SUPPLIED_ONLY` or `ALWAYS`.
Direct-pin self-signature is `REQUIRE` or `NOT_REQUIRED`. These are independent
from accepting a self-issued target and from trusting a configured certificate.
Missing or unsupported configuration is an error, not a request to use legacy
defaults. Existing DID-only profiles need no certificate-policy object.

`max_chain_depth` counts the target and selected anchor, including an omitted
anchor; an identical target/anchor counts once. Key-size limits cover every
selected key. This certificate consumer supports `require_key_usage: true`.
`false` is a valid stored protocol value but is unsupported for certificate
verification and fails before successful policy provenance is produced. The
owner must explicitly select a supported profile; the verifier does not rewrite
the value or fall back to a different policy. Existing JWK-based consumers retain
their own meaning of this field. Present malformed usage and usage forbidding
certificate signing always fail. Mandatory document-signer usage remains a
format requirement.

Credential validity claims and certificate validity are separate. The profile
may require authenticated credential start/expiry claims and issuance freshness.
A format that cannot establish a required claim fails explicitly. Present bounds
remain validated even when their presence is optional.

## Consumers

| Consumer | Governed entry point and behavior |
|---|---|
| mdoc | `verify_mdoc_presentation_with_policy_at` uses the resolved profile and explicit verifier clock. Prepared status requests retain the same policy and revalidate the original presentation after awaited work. |
| eMRTD | `verify_emrtd_with_policy_at` reparses the raw SOD, validates its actual DSC using governed material, checks the allowed CMS signature, and verifies committed data-group hashes. |
| ICAO DTC | The canonical protocol format requires ASN.1 DER DTCContentInfo. The existing JSON DTC reader cannot establish that encoding, so its new governed entry points return an explicit unsupported-format error. Existing legacy JSON compatibility APIs remain separate. |

The current passport passive-authentication adapter does not extract authenticated
credential validity or issuance claims. Its profile must explicitly set
`time_policy.require_not_before` and `require_expiration` to false and leave
credential freshness disabled. It also cannot satisfy required passport lifecycle
status. Those limitations must not be disguised by the DSC certificate's dates
or certificate revocation result.

The resolver currently accepts concrete inline `ROOT_CA` and certificate
`PINNED_ISSUER` material. Unresolved registry sources, linked revocation profiles,
or transport configuration it cannot enforce fail explicitly. Verifier-supplied
CRLs and OCSP responses may be attached with `with_revocation_evidence`; successful
parsing alone does not establish their authenticity or freshness. Confirmed
revocation fails even when unavailable status is allowed to fail softly.

## Server and kiosk companions

The app companion stores and edits these choices in its existing Trust Profile
service and console. It freezes profile/policy/material bindings in private Flow
state, checks them against the owner's profile during verification, and carries
evaluated bindings into the result. A changed profile requires a new session.

The kiosk companion resolves the profile selected by the deployment's active
Presentation Policy. It requires an independently synchronized organization and
binds cached documents to owner endpoint, organization, profile ID, digest, and
the Deployment Profile's offline cache lifetime. Successful verification must
return the exact expected provenance before the kiosk reports profile-backed
trust. The former global CSCA fallback is not used by this governed path.

The public protocol companion is
[`ElevenID/marty-protocol-certificates`](https://github.com/ElevenID/marty-protocol-certificates/tree/feat/certificate-trust-policy).
App and kiosk companions use `feat/certval-trust-profile-policy`; Core remains on
`feat/certval-chain-validator`. These are review branches. A published branch or
successful focused test does not establish production qualification. Upstream has
accepted the optional-provider and trust-anchor path-length changes. This
integration uses upstream directly and does not require additional upstream PRs.
The intentional generic KeyUsage acceptance change belongs in the next minor
release; see [the migration decision](architecture/upstream-certificate-validation.md)
for the release and deployment gates.
