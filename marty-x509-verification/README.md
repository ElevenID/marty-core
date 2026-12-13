# certval adoption trial

This branch evaluates delegating the shared certificate validator's generic path
checks to `certval`, using the existing `marty-crypto` verification backend.
The public `ChainValidator` API remains the integration boundary.

The dependency is pinned to ElevenID/rust-pki commit
`c0913a20b45d4ef81570e91ee8aa831e71fc7745`. Default features are disabled;
only `std` is selected. The fork makes the bundled RustCrypto callbacks optional.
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

Two compatibility gaps from the first trial are addressed in the fork:

- `require_ca_key_usage` defaults to true upstream. Marty explicitly disables the
  presence requirement, preserving its original treatment of an absent CA
  KeyUsage extension. A present extension must still decode and permit
  certificate signing.
- An anchor with no path-length constraint leaves the caller's configured
  initial bound in effect. Explicit anchor limits still restrict that bound.
  Certval's default initial bound remains 15; Marty selects 255, and the
  standalone example separately limits supplied chains to eight certificates.

This is a qualification trial, with these known behavior differences:

- Configured intermediate completion receives full generic path validation.
- A lone, exactly configured self-issued root also has its self-signature checked.
- Path diagnostics can differ in wording and aggregation, and upstream can reject
  additional malformed certificate profiles.
- Duplicate extensions are rejected when certval parses certificate-form trust
  anchors, including configured anchors omitted from the supplied chain. The
  original kernel did not inspect those omitted anchors for duplicates.

The separate eMRTD and CMS paths are outside this trial.

## Maintenance ownership

| Responsibility | Maintained by |
|---|---|
| Generic path-validation sequence and signature orchestration | certval |
| Generic CA, KeyUsage, processed-critical-extension, and duplicate-extension rules | certval |
| Configured trust, candidate selection, supplied ordering, and document-profile admission | Marty |
| Exact supplied-certificate time and the selected crypto backend | Marty |
| Authenticated CRL/OCSP evidence and hard/soft policy | Marty |
| DER-version bridge, public results, and compatibility qualification | Marty |

The first published trial added 92 physical production Rust lines: 863 original
chain-module lines became 867 chain-module lines plus an 88-line provider. These
counts include comments and blank lines, and exclude tests, manifests, policy
checks, and this document. Line count alone does not measure the maintenance
benefit of delegating generic validation rules.

The refined chain module has 844 physical lines. Including the same 88-line
provider, the total is 932: 23 fewer than the first trial and 69 more than the
original kernel. The substantive change is the removal of two duplicated
general-validation rules from the adapter. The combined source remains larger
than the original kernel.

This refinement removes duplicated critical-extension policy and extension
uniqueness machinery from Marty. It still reuses a fork: the proposed changes
have not been accepted by the upstream maintainer. The optional-provider change
remains on its own branch; general validation refinements are separate commits
on a followup branch. Production adoption remains a separate decision after
resolving the remaining compatibility and operational qualification work.

## Governed Trust Profile verification

The explicit `ChainValidator::with_policy` path consumes a resolved certificate
policy. `marty-verification::certificate_policy::resolve_certificate_policy_json`
compiles it from an already authorized organization Trust Profile; it does not
fetch or authorize a profile merely because its digest matches. Existing Flow
and Presentation Policy references remain the policy selectors.

The compiler accepts the canonical protocol time and revocation fields and a
bounded translation of the known service representation. Conflicting aliases,
missing certificate choices, unsupported controls, and unresolved remote trust
or policy references fail before verification. Source purposes may narrow the
profile authority. Clock, freshness, and cache values preserve their exact
second units. The snapshot binds the actual profile, effective policy, and
resolved certificate/revocation material independently.

Governed mdoc, passport, and DTC entry points carry that snapshot through native
verification. Exact issuer pins remain distinct from CA roots; a pin never skips
target validity, algorithm/key-size policy, or requested revocation. Certificate
revocation uses the operation's observed clock and selected skew. Authenticated
revoked evidence fails even when unavailable evidence has a soft-fail policy.
Positive result provenance is attached only after that consumer succeeds.
CRL/OCSP evidence without `nextUpdate` retains the existing 24-hour maximum
age; that evidence-authentication limit is separate from the profile's cache
TTL. The status-signer profile retains its required authenticated CRL links,
while its governed path uses the selected certificate policy once.

This compiler currently supports credential-issuer purpose and inline ROOT_CA
or certificate PINNED_ISSUER sources. Remote registry/endpoint resolution,
nonempty issuer identity/Cedar restrictions, and referenced revocation policies
require an owning adapter and are rejected here. Passport freshness requests
without an authenticated issuance timestamp and passport status-list requests
are rejected instead of being silently ignored. Standalone legacy APIs remain
available but do not claim governed-profile verification.

## Verification

The current governed-policy changes pass the locked, offline library check for
`marty-verification` with the `csca,mdoc-status-verification` features and default
features disabled. Focused regressions were added for canonical policy lowering,
legacy-alias conflicts, source-purpose narrowing, signed mdoc provenance, and
direct-pin revocation. Their execution did not complete because test compilation
exhausted the workspace disk; no passing result is claimed for those new tests.

The following results describe the prior certval baseline, before the governed
TrustProfile changes. Its full crate suite passed 20 tests against the pinned
fork. Fourteen existing tests require disposable OpenBao Transit and scoped
certificate signers and remained ignored; no result was claimed for them. Those
baseline tests reuse signed public fixtures and cover valid paths, explicit
trust, input ordering, selected policy boundaries, missing revocation evidence,
and the crypto-provider bridge. The
missing-CA-KeyUsage case is a policy-level check using an unchanged public CA;
it does not claim a complete signed chain. The constructed CMS-content-constraint
case checks a specific admission failure and is explicitly not a re-signed
certificate fixture.

The baseline standalone offline-chain-headless example also passed its 12 tests
against the same pinned fork. Its independent lockfile changed only for the new
dependency graph and the required DER version update. Clippy with warnings
denied, formatting, and the verification-only feature-boundary checks passed.

The baseline fork's combined provider-only `std,revocation` library and integration
test run passed 167 tests. Its focused checks cover duplicate constructor inputs,
original byte preservation, absent/zero/tighter/wide anchor limits, and genuinely
absent versus malformed or forbidden CA KeyUsage.

```sh
cargo test --locked -p marty-x509-verification
cargo test --locked --manifest-path examples/offline-chain-headless/Cargo.toml
python scripts/check_verification_feature_boundary.py
python -m unittest discover -s scripts -p test_check_verification_feature_boundary.py
```
