# certval adoption trial

This branch evaluates delegating the shared certificate validator's generic path
checks to `certval`, using the existing `marty-crypto` verification backend.
The public `ChainValidator` API remains the integration boundary.

The dependency is pinned to ElevenID/rust-pki commit
`ceb5e687dde9e0464f0e881f39b9bda562030390`. Default features are disabled;
only `std` is selected. The fork makes the bundled RustCrypto callbacks optional.
Marty registers its own hashing and signature-verification callbacks, preserving
algorithm parameters through a DER bridge between the two ASN.1 crate versions.
No system/WebPKI trust roots, remote artifact retrieval, or bundled signature
provider is selected by this integration.

## Scope and compatibility

Configured anchors and intermediates, ordered supplied chains, exact supplied
certificate timestamps, target key usage, and existing CRL/OCSP switches and
hard/soft failure handling remain owned by Marty. Existing authenticated
revocation helpers are retained. Existing certificate-admission restrictions
remain explicit guards around the generic validator.

This is a qualification trial, with these known behavior differences:

- Intermediates must contain KeyUsage with `keyCertSign`; the old generic kernel
  permitted an absent KeyUsage extension.
- Configured intermediate completion receives full generic path validation.
- A lone, exactly configured self-issued root also has its self-signature checked.
- Path diagnostics can differ in wording and aggregation, and upstream can reject
  additional malformed certificate profiles.
- An explicitly supplied anchor with no path-length limit can retain certval's
  default ceiling of 15, even with a larger initial path-length setting.

The separate eMRTD and CMS paths are outside this trial.

## Maintenance result

The initial replacement does **not** reduce custom production Rust code. Before
tests, the original chain module had 863 physical lines. The candidate has 867
chain-module lines plus an 88-line crypto provider: a net increase of 92 lines.
These counts include comments and blank lines, and exclude tests, manifests,
policy checks, and this document. They are not a measure of correctness.

The trial proves that the provider boundary can work, but does not establish the
code-removal benefit that motivated adoption. Production adoption should remain
a separate decision after resolving the compatibility differences and the
maintenance tradeoff.

## Verification

The full crate suite passes 19 tests against the pinned fork. Fourteen existing
tests require disposable OpenBao Transit and scoped certificate signers and
remain ignored; no result is claimed for them. New tests reuse signed public
fixtures and cover valid paths, explicit trust, input ordering, selected policy
boundaries, missing revocation evidence, and the crypto-provider bridge.

The standalone offline-chain-headless example also passes its 12 tests against
the same pinned fork. Its independent lockfile changes only for the new dependency
graph and the required DER version update. Clippy with warnings denied, formatting,
and the verification-only feature-boundary checks pass.

```sh
cargo test --locked -p marty-x509-verification
cargo test --locked --manifest-path examples/offline-chain-headless/Cargo.toml
python scripts/check_verification_feature_boundary.py
python -m unittest discover -s scripts -p test_check_verification_feature_boundary.py
```
