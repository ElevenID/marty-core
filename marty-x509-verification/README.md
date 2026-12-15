# certval adoption trial

This branch evaluates delegating the shared certificate validator's generic path
checks to `certval`, using the existing `marty-crypto` verification backend.
The public `ChainValidator` API remains the low-level integration boundary.
Governed credential callers resolve the selected Marty Trust Profile through
`marty-verification::certificate_policy`; see
[`docs/certificate-trust-policy.md`](../docs/certificate-trust-policy.md).

The dependency is pinned to ElevenID/rust-pki commit
`81756f6a2fb1e13ce44406d075e4e0f9392f9faf`. Default features are disabled;
only `std` is selected. The fork now includes upstream commit
`fa3761ab88104e4316edaafba760a1d50de67d39`, which merged the optional-provider
change ([#323](https://github.com/carl-wallace/rust-pki/pull/323)) and trust-anchor
path-length correction ([#324](https://github.com/carl-wallace/rust-pki/pull/324)).
Marty registers its own hashing and signature-verification callbacks, preserving
algorithm parameters through a DER bridge between the two ASN.1 crate versions.
No system/WebPKI trust roots, remote artifact retrieval, or bundled signature
provider is selected by this integration.

## Scope and compatibility

Configured anchors and intermediates, ordered supplied chains, exact supplied
certificate timestamps, target key-usage policy, and existing CRL/OCSP switches
and hard/soft failure handling remain owned by Marty. Existing authenticated
revocation helpers are retained.

The refinement delegates ordinary critical-extension processing and duplicate
extension rejection to certval. Marty retains a specific rejection of critical
CMS-content constraints in supplied certificates, whose application semantics
this verifier does not implement. The prior four unsupported name/policy
constraint profiles, exact supplied-name matching, and exact-name path-length
counting remain explicit admission rules; this change does not enable additional
document profiles.

Two compatibility gaps from the first trial are addressed:

- The retained `require_ca_key_usage` fork setting defaults to true, preserving
  upstream's requirement that intermediate CAs carry KeyUsage. Marty's compatibility
  API disables the presence requirement; the governed API uses the selected Trust
  Profile's explicit choice. A present extension must still decode and permit
  certificate signing.
- The accepted upstream correction makes an anchor with no path-length constraint
  leave the caller's configured initial bound in effect. Explicit anchor limits still restrict that bound.
  Certval's default initial bound remains 15; Marty selects 255, and the
  standalone example separately limits supplied chains to eight certificates.

This is a qualification trial, with these known behavior differences:

- Configured intermediate completion receives full generic path validation.
- The compatibility API checks a lone configured self-issued root's self-signature.
  The governed API uses the profile's explicit direct-pin self-signature choice.
- Path diagnostics can differ in wording and aggregation, and upstream can reject
  additional malformed certificate profiles.
- Duplicate extensions are rejected when certval parses certificate-form trust
  anchors, including configured anchors omitted from the supplied chain. The
  original kernel did not inspect those omitted anchors for duplicates.

The governed mdoc and eMRTD adapters now consume the resolved
profile. Their credential-format checks remain owned by those adapters; certval
does not replace SOD integrity, holder binding, or credential lifecycle status.

## Maintenance ownership

| Responsibility | Maintained by |
|---|---|
| Generic path-validation sequence and signature orchestration | certval |
| Generic CA, KeyUsage, and processed-critical-extension rules | certval |
| Configurable CA KeyUsage presence and constructor-level duplicate-extension rejection | Two remaining ElevenID certval patches |
| Configured trust, candidate selection, supplied ordering, and document-profile admission | Marty |
| Exact supplied-certificate time and the selected crypto backend | Marty |
| Authenticated CRL/OCSP evidence and hard/soft policy | Marty |
| DER-version bridge, public results, and compatibility qualification | Marty |

Before the protocol-policy integration, the first published trial added 92
physical production Rust lines: 863 original
chain-module lines became 867 chain-module lines plus an 88-line provider. These
counts include comments and blank lines, and exclude tests, manifests, policy
checks, and this document. Line count alone does not measure the maintenance
benefit of delegating generic validation rules.

That earlier refinement had 844 physical chain-module lines. Including its 88-line
provider, the total is 932: 23 fewer than the first trial and 69 more than the
original kernel. The substantive change is the removal of two duplicated
general-validation rules from the adapter. The combined source remains larger
than the original kernel.

This refinement removes duplicated critical-extension policy and extension
uniqueness machinery from Marty. The optional-provider and trust-anchor path-length
changes have been accepted upstream. The fork is based on that merged upstream
revision and retains only two validation refinements: rejecting duplicate extension
OIDs during certificate/trust-anchor construction and making intermediate-CA
KeyUsage presence configurable. Both are still required by the Marty integration;
a direct upstream dependency would currently lose the first behavior and lack the
second setting. Production adoption remains a separate decision after resolving
the remaining compatibility and operational qualification work.

## Upstream baseline verification

The [focused integration run](https://github.com/ElevenID/marty-core/actions/runs/49659193498)
passed the reduced fork's 168 provider-only tests on Rust 1.89.0. Core's Rust
1.97.1 checks passed 21 shared X.509 tests, 12 headless-example tests, four
consumer-example tests, 11 certificate-policy tests, and 14 feature-boundary
guard tests. The normal X.509 dependency graph retained the provider-only
feature boundary.

Cargo regenerated both independent example lockfiles and validated them with
`--locked --offline` before testing. The root lockfile required only the certval
source revision change. Fourteen shared X.509 tests requiring disposable
OpenBao signers remain ignored. The separate 11-case external-signer chain
target was compiled with `--no-run`; those cases were not executed. These
focused results do not replace the normal merge and production qualification
checks.

## Earlier trial verification

The pre-policy trial passed 20 tests against the pinned fork. Fourteen existing
tests require disposable OpenBao Transit and scoped certificate signers and
remain ignored; no result is claimed for them. New tests reuse signed public
fixtures and cover valid paths, explicit trust, input ordering, selected policy
boundaries, missing revocation evidence, and the crypto-provider bridge. The
missing-CA-KeyUsage case is a policy-level check using an unchanged public CA;
it does not claim a complete signed chain. The constructed CMS-content-constraint
case checks a specific admission failure and is explicitly not a re-signed
certificate fixture.

The standalone offline-chain-headless example also passes its 12 tests against
the same pinned fork. Its independent lockfile changes only for the new dependency
graph and the required DER version update. Clippy with warnings denied, formatting,
and the verification-only feature-boundary checks pass.

The fork's combined provider-only `std,revocation` library and integration test
run passes 167 tests. Its focused checks cover duplicate constructor inputs,
original byte preservation, absent/zero/tighter/wide anchor limits, and genuinely
absent versus malformed or forbidden CA KeyUsage.

```sh
cargo test --locked -p marty-x509-verification
cargo test --locked --manifest-path examples/offline-chain-headless/Cargo.toml
python scripts/check_verification_feature_boundary.py
python -m unittest discover -s scripts -p test_check_verification_feature_boundary.py
```
