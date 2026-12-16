//! Concrete certificate policy. Protocol resolution and authorization belong to callers.

use rsa::{pkcs1::DecodeRsaPublicKey, traits::PublicKeyParts};
use serde::{Deserialize, Serialize};
use x509_cert::Certificate;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustAnchorTreatment {
    SuppliedOnly,
    Always,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DirectPinSelfSignature {
    Require,
    NotRequired,
}

/// Named trust-role semantics, deliberately without implicit defaults.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateRolePolicy {
    pub trust_anchor_validity: TrustAnchorTreatment,
    pub trust_anchor_constraints: TrustAnchorTreatment,
    pub direct_pin_self_signature: DirectPinSelfSignature,
}

/// An already resolved policy; constructing it does not authorize trust material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateValidationPolicy {
    pub allowed_algorithms: Vec<String>,
    pub min_key_size_rsa: u16,
    pub min_key_size_ec: u16,
    /// Require CA KeyUsage to be present. This consumer supports only `true`.
    pub require_key_usage: bool,
    /// Complete path size, including target and selected anchor (counted once).
    pub max_chain_depth: u8,
    /// Admission of a self-issued target, never authorization of an unknown root.
    pub allow_self_signed: bool,
    pub certificate_policy: CertificateRolePolicy,
    /// Lowered from the protocol time_policy, never independently resolved.
    #[serde(default)]
    pub max_clock_skew_seconds: u32,
}

impl CertificateValidationPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !self.require_key_usage {
            return Err(
                "Unsupported certificate policy: require_key_usage must be true for this certificate consumer"
                    .into(),
            );
        }
        if self.min_key_size_rsa == 0 || self.min_key_size_ec == 0 || self.max_chain_depth == 0 {
            return Err("Certificate key sizes and chain depth must be positive".into());
        }
        if self.allowed_algorithms.is_empty() || self.allowed_algorithms.len() > 128 {
            return Err("Certificate policy requires an algorithm allowlist".into());
        }
        for algorithm in &self.allowed_algorithms {
            if !matches!(
                algorithm.as_str(),
                "ES256"
                    | "ES384"
                    | "ES512"
                    | "EdDSA"
                    | "Ed25519"
                    | "Ed448"
                    | "RS256"
                    | "RS384"
                    | "RS512"
                    | "PS256"
                    | "PS384"
                    | "PS512"
            ) {
                return Err(format!(
                    "Unsupported certificate policy algorithm {algorithm}"
                ));
            }
        }
        if self.max_clock_skew_seconds > 3_600 {
            return Err("Certificate clock skew exceeds the protocol's one-hour bound".into());
        }
        Ok(())
    }

    pub fn allows_signature_algorithm(&self, algorithm: &str) -> bool {
        self.allowed_algorithms.iter().any(|allowed| {
            allowed == algorithm || (allowed == "EdDSA" && matches!(algorithm, "Ed25519" | "Ed448"))
        })
    }

    pub(crate) fn check_public_key(&self, certificate: &Certificate) -> Result<(), String> {
        let key = &certificate.tbs_certificate.subject_public_key_info;
        let bits = key
            .subject_public_key
            .as_bytes()
            .ok_or("Invalid public-key bit string")?;
        match key.algorithm.oid.to_string().as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let key = rsa::RsaPublicKey::from_pkcs1_der(bits)
                    .map_err(|_| "Invalid RSA public key")?;
                if key.n().bits() < usize::from(self.min_key_size_rsa) {
                    return Err("RSA key is smaller than the governed minimum".into());
                }
            }
            "1.2.840.10045.2.1" => {
                let curve: const_oid::ObjectIdentifier = key
                    .algorithm
                    .parameters
                    .as_ref()
                    .ok_or("EC key must identify a named curve")?
                    .decode_as()
                    .map_err(|_| "Invalid named EC curve")?;
                let size = match curve.to_string().as_str() {
                    "1.2.840.10045.3.1.7" | "1.3.132.0.10" | "1.3.36.3.3.2.8.1.1.7" => 256,
                    "1.3.132.0.34" | "1.3.36.3.3.2.8.1.1.11" => 384,
                    "1.3.132.0.35" => 521,
                    "1.3.36.3.3.2.8.1.1.13" => 512,
                    _ => return Err("Unsupported EC key curve in certificate policy".into()),
                };
                if size < self.min_key_size_ec {
                    return Err("EC key is smaller than the governed minimum".into());
                }
            }
            "1.3.101.112" if bits.len() == 32 && self.min_key_size_ec <= 256 => {}
            "1.3.101.113" if bits.len() == 57 && self.min_key_size_ec <= 448 => {}
            "1.3.101.112" | "1.3.101.113" => {
                return Err("EdDSA key does not meet the governed minimum".into())
            }
            _ => return Err("Unsupported certificate public-key algorithm".into()),
        }
        Ok(())
    }

    pub(crate) fn check_signature_algorithm(
        &self,
        certificate: &Certificate,
    ) -> Result<(), String> {
        let algorithm = signature_algorithm_name(&certificate.signature_algorithm)?;
        if !self.allows_signature_algorithm(algorithm) {
            return Err(format!(
                "Certificate signature algorithm {algorithm} is not allowed"
            ));
        }
        Ok(())
    }
}

/// Policy name for a fully identified certificate signature algorithm.
/// Signature verification still validates parameters through Marty's provider.
pub fn signature_algorithm_name(
    algorithm: &spki::AlgorithmIdentifierOwned,
) -> Result<&'static str, String> {
    Ok(match algorithm.oid.to_string().as_str() {
        "1.2.840.10045.4.3.2" => "ES256",
        "1.2.840.10045.4.3.3" => "ES384",
        "1.2.840.10045.4.3.4" => "ES512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.113549.1.1.11" => "RS256",
        "1.2.840.113549.1.1.12" => "RS384",
        "1.2.840.113549.1.1.13" => "RS512",
        "1.2.840.113549.1.1.10" => {
            let parameters = algorithm
                .parameters
                .as_ref()
                .ok_or("PSS parameters are required")?
                .decode_as::<rsa::pkcs1::RsaPssParams<'_>>()
                .map_err(|_| "Invalid PSS parameters")?;
            match parameters.hash.oid.to_string().as_str() {
                "2.16.840.1.101.3.4.2.1" => "PS256",
                "2.16.840.1.101.3.4.2.2" => "PS384",
                "2.16.840.1.101.3.4.2.3" => "PS512",
                _ => return Err("Unsupported PSS hash in certificate policy".into()),
            }
        }
        _ => return Err("Unsupported certificate signature algorithm".into()),
    })
}
