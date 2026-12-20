// Package interop_test runs offline parity checks on Marty's public fixtures.
// No live keys, trust decisions, network handlers or production configuration.
package interop_test

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
)

func fixture(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

// Replay the original signed bytes during their recorded validity windows.
func fixtureTime() time.Time { return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) }

const walletFixtures = "../../marty-oid4vci/tests/fixtures/"

// These are credentials before presentation. A verifier must still require
// the holder proof, expected audience, nonce and a fresh binding time.
func TestSDJWTDisclosures(t *testing.T) {
	var f struct {
		Issuer  string
		Public  json.RawMessage `json:"issuer_public_jwk"`
		Vectors []struct {
			Digest     string `json:"digest_algorithm"`
			Credential string
		}
	}
	fixture(t, walletFixtures+"sd_jwt_multi_digest_public.json", &f)
	pub, err := oid4vci.ParsePublicJWK(f.Public)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"sha-256": true, "sha-384": true, "sha-512": true}
	for _, v := range f.Vectors {
		if !want[v.Digest] {
			t.Fatalf("unexpected or repeated digest %q", v.Digest)
		}
		delete(want, v.Digest)
		t.Run(v.Digest, func(t *testing.T) {
			opts := sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired, Now: fixtureTime}
			verified, err := sdjwtvc.VerifyPresentation(v.Credential, pub, oid4vci.ES256, opts)
			if err != nil {
				t.Fatal(err)
			}
			// ResolveDisclosures removes _sd_alg. Check the fixture label
			// against the already verified issuer JWT to detect duplicate coverage.
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(verified.Presentation.IssuerJWT, ".")[1])
			if err != nil {
				t.Fatal(err)
			}
			var signed struct {
				Digest string `json:"_sd_alg"`
			}
			if err := json.Unmarshal(payload, &signed); err != nil || signed.Digest != v.Digest {
				t.Fatalf("signed digest %q differs from fixture label %q", signed.Digest, v.Digest)
			}
			claims, header := verified.Payload, verified.Header
			if header["typ"] != "dc+sd-jwt" || claims["iss"] != f.Issuer || claims["vct"] != "EmployeeCredential" ||
				claims["given_name"] != "Alice" || claims["family_name"] != "Smith" {
				t.Fatal("issuer, type, disclosed or clear claim differs from the Marty fixture")
			}
		})
	}
	if len(want) > 0 {
		t.Fatalf("missing fixtures for %v", want)
	}
}

func TestSDJWTLegacyProfile(t *testing.T) {
	var f struct {
		Issuer, Credential string
		Public             json.RawMessage `json:"issuer_public_jwk"`
		Holder             json.RawMessage `json:"holder_public_jwk"`
	}
	fixture(t, walletFixtures+"remote_sd_jwt_wallet_public.json", &f)
	pub, err := oid4vci.ParsePublicJWK(f.Public)
	if err != nil {
		t.Fatal(err)
	}
	opts := sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired, Now: fixtureTime}
	if _, _, err := sdjwtvc.Verify(f.Credential, pub, oid4vci.ES256, opts); err == nil {
		t.Fatal("legacy typ accepted by default")
	}
	opts.AcceptLegacyTyp = true
	claims, header, err := sdjwtvc.Verify(f.Credential, pub, oid4vci.ES256, opts)
	if err != nil {
		t.Fatal(err)
	}
	if header["typ"] != "vc+sd-jwt" || claims["iss"] != f.Issuer || claims["vct"] != "VerifiedWalletCredential" ||
		claims["email"] != "member@example.com" || claims["role"] != "member" {
		t.Fatal("legacy credential mismatch")
	}
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok {
		t.Fatal("missing confirmation")
	}
	var expected any
	if err := json.Unmarshal(f.Holder, &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cnf["jwk"], expected) {
		t.Fatal("confirmation key mismatch")
	}
	// A matching cnf key alone does not authenticate a presenter.
	opts.RequireKeyBinding = sdjwtvc.KeyBindingRequired
	opts.HolderPublicKey, err = oid4vci.ParsePublicJWK(f.Holder)
	if err != nil {
		t.Fatal(err)
	}
	opts.KeyBindingAlg, opts.MaxKeyBindingAge = oid4vci.ES256, time.Minute
	opts.ExpectedAudience, opts.ExpectedNonce = "https://verifier.example", "fixture-nonce"
	if _, _, err := sdjwtvc.Verify(f.Credential, pub, oid4vci.ES256, opts); err == nil {
		t.Fatal("credential without a holder proof accepted as a bound presentation")
	}
}

func TestMdocDeviceResponse(t *testing.T) {
	var f struct {
		Response    []byte `json:"response_b64"`
		Transcript  []byte `json:"transcript_b64"`
		Certificate string `json:"certificate_pem"`
	}
	fixture(t, "../vectors/mdoc_presentation_signed_public.json", &f)
	block, _ := pem.Decode([]byte(f.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("missing document signer certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := oid4vpmdoc.UnmarshalDeviceResponse(f.Response)
	if err != nil {
		t.Fatal(err)
	}
	if doc.DocType != "org.iso.18013.5.1.mDL" {
		t.Fatal("unexpected document type")
	}
	result, err := mdoc.Verify(doc.IssuerSigned, doc.DocType, cert.PublicKey, oid4vci.COSEES256, mdoc.VerifyOptions{Now: fixtureTime})
	if err != nil {
		t.Fatal(err)
	}
	attrs := result.NameSpaces["org.iso.18013.5.1"]
	if attrs["given_name"] != "Ada" || attrs["family_name"] != "Lovelace" {
		t.Fatal("unexpected issuer-signed elements")
	}
	if err := mdoc.CheckKeyAuthorizations(doc.DeviceSigned.NameSpaces, result.KeyAuthorizations); err != nil {
		t.Fatal(err)
	}
	// Marty stores the raw SessionTranscript. OID4VCgo takes
	// SessionTranscriptBytes (tag 24 over the original encoded bytes).
	check := func(transcript []byte) error {
		wrapped := transcriptBytes(t, transcript)
		return mdoc.VerifyDeviceSignature(doc.DeviceSigned, result.DeviceKey, oid4vci.COSEES256, wrapped, doc.DocType)
	}
	if err := check(f.Transcript); err != nil {
		t.Fatal(err)
	}
	other := bytes.Clone(f.Transcript)
	other[len(other)-1] ^= 1
	if check(other) == nil {
		t.Fatal("accepted a different session transcript")
	}
}

func transcriptBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	wrapped, err := cbor.Marshal(cbor.Tag{Number: 24, Content: raw})
	if err != nil {
		t.Fatal(err)
	}
	return wrapped
}

func TestOpenID4VPHandover(t *testing.T) {
	var f struct {
		Valid []struct {
			Name, Nonce string
			ClientID    string `json:"client_id"`
			URI         string `json:"response_uri"`
			Transcript  string `json:"session_transcript_hex"`
		}
	}
	fixture(t, "../vectors/openid4vp_mdoc_handover.json", &f)
	if len(f.Valid) != 2 || f.Valid[0].Name == f.Valid[1].Name {
		t.Fatal("expected both handover fixtures")
	}
	for _, v := range f.Valid {
		t.Run(v.Name, func(t *testing.T) {
			params := oid4vpmdoc.HandoverParams{ClientID: v.ClientID, Nonce: v.Nonce, ResponseURI: v.URI}
			if _, err := oid4vpmdoc.BuildSessionTranscriptBytes(params); err == nil {
				t.Fatal("missing response key binding accepted without an explicit unencrypted profile")
			}
			switch v.Name {
			case "response-encryption-key":
				// Precomputed RFC 7638 thumbprint of the fixture's synthetic
				// EC members. Its one-byte coordinates are test data only.
				thumbprint, err := hex.DecodeString("0a6cdeb9a4b1c5f1bc80829153f0200733dad7a9d3b741fae090fbab5b195146")
				if err != nil {
					t.Fatal(err)
				}
				params.ResponseEncryptionJWKThumbprint = thumbprint
			case "no-response-encryption-key":
				params.ResponseIsUnencrypted = true
			default:
				t.Fatal("unrecognized handover")
			}
			got, err := oid4vpmdoc.BuildSessionTranscriptBytes(params)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := hex.DecodeString(v.Transcript)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, transcriptBytes(t, raw)) {
				t.Fatal("handover differs from the Marty transcript")
			}
		})
	}
}

// The Rust discovery test requires the actual tenant builder to emit this
// document. Require the released SDK to retain every field, including empty
// attestation requirements, integer COSE algorithms and the mdoc namespaces.
func TestIssuerDiscovery(t *testing.T) {
	var raw json.RawMessage
	fixture(t, walletFixtures+"issuer_discovery_public.json", &raw)
	metadata, err := oid4vci.DecodeMetadata(raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("issuer metadata changed during round trip: %s", encoded)
	}
}
