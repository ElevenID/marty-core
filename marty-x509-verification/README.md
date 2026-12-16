# Upstream certificate validation integration

The shared certificate validator delegates generic path validation to `certval`,
using the existing `marty-crypto` verification backend. The public
`ChainValidator` API remains the low-level integration boundary. Governed
credential callers resolve the selected Marty Trust Profile through
`marty-verification::certificate_policy`; see
[`docs/certificate-trust-policy.md`](../docs/certificate-trust-policy.md).

The dependency is pinned directly to `carl-wallace/rust-pki` commit
`ae732ca87f481374eb31e780e5fae80559273ca8`. Default features are disabled;
only `std` is selected. This upstream revision includes the accepted
optional-provider change ([#323](https://github.com/carl-wallace/rust-pki/pull/323))
and trust-anchor path-length correction
([#324](https://github.com/carl-wallace/rust-pki/pull/324)). No ElevenID certval
patches are selected. Marty registers its hashing and signature-verification
callbacks through the existing DER bridge between the ASN.1 crate versions.
No system/WebPKI trust roots, remote artifact retrieval, or bundled signature
provider is selected by this integration.

## Scope and compatibility

Configured anchors and intermediates, ordered supplied chains, exact supplied
certificate timestamps, target key-usage policy, and authenticated CRL/OCSP
handling remain owned by Marty. Generic path-validation sequencing, CA constraints,
and ordinary critical-extension processing belong to upstream certval.

Generic validation now requires intermediate CA certificates to carry KeyUsage
permitting certificate signing. Removing the fork's optional-presence setting
intentionally tightens the released generic API. A direct target-to-anchor path,
an exact direct pin, and a root's own missing KeyUsage are not changed by this
particular setting removal; their existing target/anchor rules still apply.

Governed certificate verification supports `require_key_usage: true` and rejects
`false` as unsupported before successful policy provenance. The owner must
explicitly select a supported profile. Stored values are preserved, and the
existing JWK interpretation of this field is unchanged. Mandatory document-signer
usage remains a format requirement.

Marty checks extension OID uniqueness separately within each certificate in a
completed candidate, before reading role extensions or constructing certval
objects. This includes the selected configured intermediate, omitted anchor, and
exact pin. An invalid candidate does not prevent a valid alternative from being
tried. Unused entries in the low-level store are not scanned. The governed
resolver separately rejects malformed material in enabled, applicable trust
sources, preserving the declared authority set.

Marty retains its specific rejection of unsupported critical CMS-content
constraints in supplied certificates, the existing unsupported name/policy
constraint profiles, exact supplied-name matching, and exact-name path-length
counting. The accepted upstream anchor correction preserves the caller's initial
path-length bound when the anchor has no constraint. Marty selects 255; the
standalone example separately limits supplied chains to eight certificates.

The mdoc and eMRTD adapters retain their credential-format checks. Certval does
not replace SOD integrity, holder binding, or credential lifecycle status.
Diagnostics may differ in wording and aggregation. Configured intermediate
completion receives generic path validation. The generic API checks a lone
configured self-issued root's self-signature; the governed API uses the profile's
explicit direct-pin self-signature choice.

## Release and deployment

This acceptance change must first publish at the next minor boundary, **0.3.0 or
later**, and must not ship in a 0.2.x patch. The review branch retains the current
development version; the coordinated release version bump is a pending review
gate, not an automated restriction. See the
[migration decision](../docs/architecture/upstream-certificate-validation.md).

Deployment additionally requires checking the actual serving version and active
issuer attestation configuration, then any supported attester/status-list chains
for intermediates without KeyUsage. Stored roots and focused CI alone do not
establish that compatibility. The live inventory remains unverified while the
beta release endpoint returns HTTP 502.

## Maintenance ownership

| Responsibility | Maintained by |
|---|---|
| Generic path-validation sequence, signatures, CA and intermediate KeyUsage rules | Upstream certval |
| Ordinary processed-critical-extension rules | Upstream certval |
| Per-certificate duplicate-extension admission on a completed candidate | Marty |
| Configured trust, candidate selection, supplied ordering, and document-profile admission | Marty |
| Exact supplied-certificate time and the selected crypto backend | Marty |
| Authenticated CRL/OCSP evidence and hard/soft policy | Marty |
| DER bridge, public results, governed-policy capabilities, and migration qualification | Marty |

The integration removes ownership of the upstream validation sequence and the
remaining certval fork patches. It deliberately retains a small local input check
instead of changing upstream constructor policy. This is a maintenance boundary,
not a claim that the combined adapter and protocol-policy source is smaller than
the original kernel.

## Validation

The prior [focused integration run](https://github.com/ElevenID/marty-core/actions/runs/49659193498)
validated the reduced fork, not this stricter upstream integration. Its results
are historical and do not qualify the new acceptance behavior.

Focused verification of this revision must cover the X.509 kernel, independent
examples, governed certificate policy, the shared key-attestation certificate
helper, and the existing crypto/feature boundary. Tests requiring disposable
OpenBao signers remain a separate qualification requirement; compiling them is
not a claim that they ran. Imported conformance fixtures and expectations remain
unchanged. A mutated certificate used to assert an admission error is not a
re-signed conformance vector.

```sh
cargo test --locked -p marty-x509-verification
cargo test --locked --manifest-path examples/offline-chain-headless/Cargo.toml
cargo test --locked --manifest-path examples/offline-chain-consumer/Cargo.toml
cargo test --locked -p marty-verification --lib certificate_policy
cargo test --locked -p marty-verification --lib key_attestation
cargo test --locked -p marty-verification --test key_attestation_behavior
python scripts/check_verification_feature_boundary.py
python -m unittest discover -s scripts -p test_check_verification_feature_boundary.py
```
