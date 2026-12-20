# OID4VCgo interoperability checks

These checks use the released Go module independently of the fork.
The Rust discovery test and the Go round-trip test share one public
issuer fixture. Rust emits the document and OID4VCgo must preserve
the complete JSON value. Existing signed fixtures cover presentations.
Go is only needed for these checks. No shipping dependency changes.

With Go 1.27.5, run from this directory.

```sh
go mod download
go mod verify
GOPROXY=off go vet -mod=readonly ./...
GOPROXY=off go test -mod=readonly -race -count=1 -v ./...
```

Only the module download needs network access. The tests use a fixed
clock inside the fixtures' validity windows. No OpenBao service or
private keys are needed.

| Fixture | What the check establishes |
| --- | --- |
| issuer_discovery_public.json | SD-JWT members, mDL and DTC namespace paths, JOSE and COSE algorithms and optional versus mandatory attestation survive a round trip |
| sd_jwt_multi_digest_public.json | ES256 issuer signature and claims with SHA-256, SHA-384 and SHA-512 disclosures |
| remote_sd_jwt_wallet_public.json | Legacy `vc+sd-jwt` needs explicit opt-in. The signed confirmation key matches the expected holder. |
| mdoc_presentation_signed_public.json | Document signer signature, disclosed elements, device key authorizations and device signature bound to the original transcript |
| openid4vp_mdoc_handover.json | Byte agreement for the two valid handovers, with an explicit choice of response key binding or an unencrypted response |

Marty records raw SessionTranscript CBOR. The Go API consumes
SessionTranscriptBytes, which wraps those bytes in CBOR tag 24. The
handover fixture uses synthetic coordinates, so its precomputed
thumbprint exercises transcript construction only.

## Limits before rollout

The release omits W3C credential definitions when re-encoding mixed
documents. The fixture covers standard SD-JWT and mdoc configurations
only. The application must retain W3C and wallet-specific extensions.
Marty maps the mDL and DTC families to their issuance namespaces.
Other document types need an explicit mapping before adoption.

The SD-JWT fixtures contain issued credentials without holder proofs.
A presentation still needs a fresh key binding with the expected
audience and nonce. The mdoc test pins a fixture signer certificate.
Live trust chains, revocation, tenant isolation, replay protection,
delegation and disclosure policy remain Marty responsibilities.
Neither the legacy type nor the unencrypted fixture sets a service
default. Keep production decisions on the existing path until a
side-by-side run covers these checks.

## Dependency review

The isolated test module pins OID4VCgo v0.104.0 and fxamacker/cbor
v2.10.0. FAPIgo v0.93.0 and x448/float16 v0.8.4 are indirect. All four
carry MIT licenses. Keep the checksums in go.sum and review the
signed fixture results on upgrades. No fork replacements are required.
