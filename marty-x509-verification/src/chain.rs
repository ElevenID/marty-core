//! Generic X.509 certificate chain validation.
//!
//! Provides certificate chain validation functionality that can be used
//! across different document types (mDL, eMRTD, etc.).
//!
//! # Features
//!
//! - Certificate parsing (PEM/DER)
//! - Chain building and validation
//! - Validity period checking
//! - Key usage verification
//! - CRL/OCSP revocation checking (optional)

use der::{Decode, DecodePem, Encode};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::Certificate;

use crate::policy::{CertificateValidationPolicy, DirectPinSelfSignature, TrustAnchorTreatment};
use crate::{VerificationError, VerificationResult};

/// Result of certificate chain validation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainValidationResult {
    /// Whether the chain is valid.
    pub valid: bool,
    /// Subject of the end-entity certificate.
    pub subject: Option<String>,
    /// Issuer of the end-entity certificate.
    pub issuer: Option<String>,
    /// Chain depth (number of certificates).
    pub chain_depth: usize,
    /// Validation errors (empty if valid).
    pub errors: Vec<String>,
    /// Warnings (non-fatal issues).
    pub warnings: Vec<String>,
}

impl ChainValidationResult {
    /// Create a successful result.
    pub fn success(subject: String, issuer: String, chain_depth: usize) -> Self {
        Self {
            valid: true,
            subject: Some(subject),
            issuer: Some(issuer),
            chain_depth,
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Create a failed result with an error.
    pub fn failure(error: String) -> Self {
        Self {
            valid: false,
            errors: vec![error],
            ..Default::default()
        }
    }

    /// Add a warning.
    pub fn with_warning(mut self, warning: String) -> Self {
        self.warnings.push(warning);
        self
    }
}

/// Key usage flags for certificate validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyUsage {
    /// Digital signature (signing documents, authentication)
    DigitalSignature,
    /// Non-repudiation (content commitment)
    NonRepudiation,
    /// Key encipherment (encrypting keys)
    KeyEncipherment,
    /// Data encipherment (encrypting data)
    DataEncipherment,
    /// Key agreement (Diffie-Hellman)
    KeyAgreement,
    /// Certificate signing (CA certificates)
    KeyCertSign,
    /// CRL signing
    CrlSign,
    /// Encipher only (with key agreement)
    EncipherOnly,
    /// Decipher only (with key agreement)
    DecipherOnly,
}

/// Certificate chain validator configuration.
#[derive(Debug, Clone)]
pub struct ChainValidatorConfig {
    /// Whether to check CRL revocation.
    pub check_crl: bool,
    /// Whether to check OCSP revocation.
    pub check_ocsp: bool,
    /// Revocation mode: "hard_fail", "soft_fail", "none"
    pub revocation_mode: String,
    /// Explicit validation moment (None uses the maintained UTC clock).
    /// Callers using a datetime library must convert to SystemTime or use
    /// with_validation_unix_nanos for checked conversion.
    pub validation_moment: Option<SystemTime>,
    /// Required key usages for end-entity certificate.
    pub required_key_usage: Vec<KeyUsage>,
}

impl ChainValidatorConfig {
    /// Set an explicit UTC instant without depending on a datetime library.
    /// Rejects instants outside the platform's SystemTime range without panicking.
    /// Retains SystemTime precision (100 ns on Windows), including pre-epoch rounding.
    pub fn with_validation_unix_nanos(mut self, timestamp: i128) -> VerificationResult<Self> {
        self.validation_moment = Some(system_time_from_unix_nanos(timestamp)?);
        Ok(self)
    }
}

fn system_time_from_unix_nanos(timestamp: i128) -> VerificationResult<SystemTime> {
    // Split at the preceding whole second, as the previous datetime conversion did.
    // This preserves platform rounding for pre-epoch subsecond instants as well.
    let seconds = timestamp.div_euclid(1_000_000_000);
    let fraction = timestamp.rem_euclid(1_000_000_000) as u32;
    let magnitude = u64::try_from(seconds.unsigned_abs())
        .map_err(|_| VerificationError::internal("Validation time is out of platform range"))?;
    let whole = Duration::from_secs(magnitude);
    let base = if seconds < 0 {
        UNIX_EPOCH.checked_sub(whole)
    } else {
        UNIX_EPOCH.checked_add(whole)
    };
    base.and_then(|moment| moment.checked_add(Duration::new(0, fraction)))
        .ok_or_else(|| VerificationError::internal("Validation time is out of platform range"))
}

impl Default for ChainValidatorConfig {
    fn default() -> Self {
        Self {
            check_crl: false,
            check_ocsp: false,
            revocation_mode: "soft_fail".to_string(),
            validation_moment: None,
            required_key_usage: vec![KeyUsage::DigitalSignature],
        }
    }
}

/// Certificate chain validator.
pub struct ChainValidator {
    /// Trust anchors (root CA certificates).
    trust_anchors: Vec<Certificate>,
    /// Intermediate certificates.
    intermediates: Vec<Certificate>,
    /// Configuration.
    config: ChainValidatorConfig,
    /// CRLs for revocation checking.
    crls: Vec<Vec<u8>>,
    /// DER OCSP responses for certificate-bound authenticated checking.
    ocsp_responses: Vec<Vec<u8>>,
    /// Governed policy is separate from the explicit legacy configuration API.
    policy: Option<CertificateValidationPolicy>,
    /// Set only after an exact configured leaf pin has matched.
    directly_pinned: bool,
}

impl ChainValidator {
    /// Create a new chain validator.
    pub fn new() -> Self {
        Self {
            trust_anchors: Vec::new(),
            intermediates: Vec::new(),
            config: ChainValidatorConfig::default(),
            crls: Vec::new(),
            ocsp_responses: Vec::new(),
            policy: None,
            directly_pinned: false,
        }
    }

    /// Create a new chain validator with configuration.
    pub fn with_config(config: ChainValidatorConfig) -> Self {
        Self {
            trust_anchors: Vec::new(),
            intermediates: Vec::new(),
            config,
            crls: Vec::new(),
            ocsp_responses: Vec::new(),
            policy: None,
            directly_pinned: false,
        }
    }

    /// Copy this validator's trust material while applying a different policy.
    pub fn configured(&self, config: ChainValidatorConfig) -> Self {
        Self {
            trust_anchors: self.trust_anchors.clone(),
            intermediates: self.intermediates.clone(),
            config,
            crls: self.crls.clone(),
            ocsp_responses: self.ocsp_responses.clone(),
            policy: self.policy.clone(),
            directly_pinned: self.directly_pinned,
        }
    }

    /// Apply concrete supported policy without resolving any protocol or trust source.
    pub fn with_policy(
        config: ChainValidatorConfig,
        policy: CertificateValidationPolicy,
    ) -> VerificationResult<Self> {
        policy.validate().map_err(VerificationError::internal)?;
        let mut validator = Self::with_config(config);
        validator.policy = Some(policy);
        Ok(validator)
    }

    /// Validate a chain whose leaf exactly matches a configured direct pin.
    /// A presented terminus is used only for this exact leaf's supplied chain;
    /// it never becomes authority for another certificate.
    pub fn validate_pinned_chain_der(
        &self,
        chain_der: &[Vec<u8>],
    ) -> VerificationResult<ChainValidationResult> {
        let chain = chain_der
            .iter()
            .map(|der| {
                Certificate::from_der(der)
                    .map_err(|error| VerificationError::der_error(error.to_string()))
            })
            .collect::<VerificationResult<Vec<_>>>()?;
        let Some(target) = chain.first() else {
            return Ok(ChainValidationResult::failure(
                "Empty certificate chain".into(),
            ));
        };
        if self.policy.is_none() || !self.trust_anchors.iter().any(|pin| pin == target) {
            return Ok(ChainValidationResult::failure(
                "No exact governed issuer pin matched".into(),
            ));
        }
        let mut pinned = self.configured(self.config.clone());
        pinned.trust_anchors = vec![chain.last().expect("nonempty above").clone()];
        pinned.directly_pinned = true;
        pinned.validate_parsed_chain(&chain)
    }

    /// Add a trust anchor from PEM.
    pub fn add_trust_anchor_pem(&mut self, pem: &str) -> VerificationResult<()> {
        let cert = Certificate::from_pem(pem).map_err(|e| {
            VerificationError::pem_error(format!("Invalid trust anchor PEM: {}", e))
        })?;
        self.trust_anchors.push(cert);
        Ok(())
    }

    /// Add a trust anchor from DER.
    pub fn add_trust_anchor_der(&mut self, der: &[u8]) -> VerificationResult<()> {
        let cert = Certificate::from_der(der).map_err(|e| {
            VerificationError::der_error(format!("Invalid trust anchor DER: {}", e))
        })?;
        self.trust_anchors.push(cert);
        Ok(())
    }

    /// Add an intermediate certificate from PEM.
    pub fn add_intermediate_pem(&mut self, pem: &str) -> VerificationResult<()> {
        let cert = Certificate::from_pem(pem).map_err(|e| {
            VerificationError::pem_error(format!("Invalid intermediate PEM: {}", e))
        })?;
        self.intermediates.push(cert);
        Ok(())
    }

    /// Add an intermediate certificate from DER.
    pub fn add_intermediate_der(&mut self, der: &[u8]) -> VerificationResult<()> {
        let cert = Certificate::from_der(der).map_err(|e| {
            VerificationError::der_error(format!("Invalid intermediate DER: {}", e))
        })?;
        self.intermediates.push(cert);
        Ok(())
    }

    /// Add a DER CRL for authenticated revocation checking.
    pub fn add_crl_der(&mut self, crl_der: &[u8]) -> VerificationResult<()> {
        x509_cert::crl::CertificateList::from_der(crl_der)
            .map_err(|e| VerificationError::der_error(format!("Invalid CRL DER: {e}")))?;
        self.crls.push(crl_der.to_vec());
        Ok(())
    }

    /// Add a DER OCSP response. Trust is established only when validating it
    /// against a specific certificate and issuer during chain validation.
    pub fn add_ocsp_response_der(&mut self, response_der: &[u8]) -> VerificationResult<()> {
        marty_crypto::ocsp::parse_ocsp_response(response_der).map_err(|error| {
            VerificationError::der_error(format!("Invalid OCSP response DER: {error}"))
        })?;
        self.ocsp_responses.push(response_der.to_vec());
        Ok(())
    }

    /// Validate a certificate chain.
    ///
    /// The chain should be ordered from end-entity to root (or closest to root).
    pub fn validate_chain(
        &self,
        chain_pem: &[String],
    ) -> VerificationResult<ChainValidationResult> {
        if chain_pem.is_empty() {
            return Ok(ChainValidationResult::failure(
                "Empty certificate chain".to_string(),
            ));
        }

        // Parse all certificates in the chain
        let mut chain: Vec<Certificate> = Vec::with_capacity(chain_pem.len());
        for (i, pem) in chain_pem.iter().enumerate() {
            let cert = Certificate::from_pem(pem).map_err(|e| {
                VerificationError::pem_error(format!(
                    "Failed to parse certificate {} in chain: {}",
                    i, e
                ))
            })?;
            chain.push(cert);
        }

        self.validate_parsed_chain(&chain)
    }

    /// Validate a certificate chain from DER bytes.
    pub fn validate_chain_der(
        &self,
        chain_der: &[Vec<u8>],
    ) -> VerificationResult<ChainValidationResult> {
        if chain_der.is_empty() {
            return Ok(ChainValidationResult::failure(
                "Empty certificate chain".to_string(),
            ));
        }

        let mut chain: Vec<Certificate> = Vec::with_capacity(chain_der.len());
        for (i, der) in chain_der.iter().enumerate() {
            let cert = Certificate::from_der(der).map_err(|e| {
                VerificationError::der_error(format!(
                    "Failed to parse certificate {} in chain: {}",
                    i, e
                ))
            })?;
            chain.push(cert);
        }

        self.validate_parsed_chain(&chain)
    }

    /// Validate a single certificate.
    pub fn validate_certificate(
        &self,
        cert_pem: &str,
    ) -> VerificationResult<ChainValidationResult> {
        self.validate_chain(&[cert_pem.to_string()])
    }

    fn validate_parsed_chain(
        &self,
        chain: &[Certificate],
    ) -> VerificationResult<ChainValidationResult> {
        let end_entity = &chain[0];
        let subject = end_entity.tbs_certificate.subject.to_string();
        let issuer = end_entity.tbs_certificate.issuer.to_string();

        let mut result = ChainValidationResult {
            valid: true,
            subject: Some(subject.clone()),
            issuer: Some(issuer.clone()),
            chain_depth: chain.len(),
            errors: Vec::new(),
            warnings: Vec::new(),
        };

        // Check validity periods
        let now = match self.config.validation_moment {
            Some(moment) => moment,
            None => {
                system_time_from_unix_nanos(time::OffsetDateTime::now_utc().unix_timestamp_nanos())?
            }
        };

        for (i, cert) in chain.iter().enumerate() {
            if let Err(e) = self.check_validity(cert, now) {
                result.valid = false;
                result.errors.push(format!("Certificate {}: {}", i, e));
            }
        }

        // certval owns generic path validation. The candidate path is built only
        // from the supplied chain and this validator's configured trust material.
        if let Err(error) = self.validate_trusted_path(chain, now) {
            result.valid = false;
            result.errors.push(error);
        }

        // Check revocation if configured
        if self.config.check_crl {
            if self.crls.is_empty() {
                let message = "CRL checking requested but no CRL evidence was supplied".to_string();
                if self.config.revocation_mode == "hard_fail" {
                    result.valid = false;
                    result.errors.push(message);
                } else {
                    result.warnings.push(message);
                }
            } else {
                for (i, cert) in chain.iter().enumerate() {
                    if self.is_configured_trust_anchor(cert) && !(self.directly_pinned && i == 0) {
                        continue;
                    }
                    match self.check_revocation(cert, chain, now) {
                        Ok(false) => {} // Not revoked
                        Ok(true) => {
                            let msg = format!("Certificate {} is revoked", i);
                            result.valid = false;
                            result.errors.push(msg);
                        }
                        Err(e) => {
                            let msg =
                                format!("Revocation check failed for certificate {}: {}", i, e);
                            if self.config.revocation_mode == "hard_fail" {
                                result.valid = false;
                                result.errors.push(msg);
                            } else {
                                result.warnings.push(msg);
                            }
                        }
                    }
                }
            }
        }
        if self.config.check_ocsp {
            if self.ocsp_responses.is_empty() {
                let message =
                    "OCSP checking requested but no certificate-bound response evidence was supplied"
                        .to_string();
                if self.config.revocation_mode == "hard_fail" {
                    result.valid = false;
                    result.errors.push(message);
                } else {
                    result.warnings.push(message);
                }
            } else {
                for (index, cert) in chain.iter().enumerate() {
                    if self.is_configured_trust_anchor(cert)
                        && !(self.directly_pinned && index == 0)
                    {
                        continue;
                    }
                    match self.check_ocsp_status(cert, chain, now) {
                        Ok(false) => {}
                        Ok(true) => {
                            let message = format!("Certificate {index} is revoked by OCSP");
                            result.valid = false;
                            result.errors.push(message);
                        }
                        Err(error) => {
                            let message =
                                format!("OCSP check failed for certificate {index}: {error}");
                            if self.config.revocation_mode == "hard_fail" {
                                result.valid = false;
                                result.errors.push(message);
                            } else {
                                result.warnings.push(message);
                            }
                        }
                    }
                }
            }
        }

        Ok(result)
    }

    fn check_validity(&self, cert: &Certificate, now: SystemTime) -> Result<(), String> {
        let not_before = cert.tbs_certificate.validity.not_before.to_system_time();
        let not_after = cert.tbs_certificate.validity.not_after.to_system_time();

        let skew = Duration::from_secs(
            self.policy
                .as_ref()
                .map_or(0, |policy| u64::from(policy.max_clock_skew_seconds)),
        );
        if now
            .checked_add(skew)
            .ok_or("Certificate clock skew is out of range")?
            < not_before
        {
            return Err("Certificate not yet valid".to_string());
        }

        if now
            .checked_sub(skew)
            .ok_or("Certificate clock skew is out of range")?
            > not_after
        {
            return Err("Certificate has expired".to_string());
        }

        Ok(())
    }

    fn validate_trusted_path(&self, chain: &[Certificate], now: SystemTime) -> Result<(), String> {
        let last = chain.last().ok_or("Empty certificate chain")?;
        if self.trust_anchors.is_empty() {
            return Err("No trust anchors configured".to_string());
        }

        let mut failures = Vec::new();
        let mut try_path = |anchor: &Certificate, intermediate: Option<&Certificate>| {
            let mut candidate: Vec<_> = chain.iter().collect();
            if let Some(intermediate) = intermediate {
                candidate.push(intermediate);
            }
            if candidate.last().is_none_or(|last| *last != anchor) {
                candidate.push(anchor);
            }
            match self.validate_certval_path(&candidate, chain.len(), now) {
                Ok(()) => true,
                Err(error) => {
                    failures.push(error);
                    false
                }
            }
        };

        // Preserve the caller's complete, ordered chain. A path builder that
        // silently discarded one of those certificates would change this API.
        for anchor in &self.trust_anchors {
            if ((last == anchor
                && (self.directly_pinned
                    || last.tbs_certificate.subject == last.tbs_certificate.issuer))
                || last.tbs_certificate.issuer == anchor.tbs_certificate.subject)
                && try_path(anchor, None)
            {
                return Ok(());
            }
        }
        // Preserve the existing optional, configured intermediate completion.
        for intermediate in &self.intermediates {
            if intermediate.tbs_certificate.subject != last.tbs_certificate.issuer {
                continue;
            }
            for anchor in &self.trust_anchors {
                if anchor.tbs_certificate.subject == intermediate.tbs_certificate.issuer
                    && try_path(anchor, Some(intermediate))
                {
                    return Ok(());
                }
            }
        }

        if failures.is_empty() {
            Err(format!(
                "No trust anchor found for issuer: {}",
                last.tbs_certificate.issuer
            ))
        } else {
            Err(format!(
                "Certificate chain did not validate against a configured trust anchor: {}",
                failures.join("; ")
            ))
        }
    }

    fn validate_certval_path(
        &self,
        chain: &[&Certificate],
        supplied_len: usize,
        now: SystemTime,
    ) -> Result<(), String> {
        use certval::{
            CertificationPath, CertificationPathSettings, KeyUsageSettings, PDVCertificate,
            PDVTrustAnchorChoice, PkiEnvironment, TimeOfInterest,
        };
        use x509_cert::ext::pkix::BasicConstraints;

        let target = chain.first().ok_or("Empty certificate chain")?;
        let anchor = chain.last().ok_or("No trust anchor configured")?;

        // Check the completed candidate, including selected configured material,
        // before interpreting extensions. Unused store entries do not affect it.
        for (index, certificate) in chain.iter().enumerate() {
            let mut oids = std::collections::BTreeSet::new();
            for extension in certificate
                .tbs_certificate
                .extensions
                .as_deref()
                .unwrap_or_default()
            {
                if !oids.insert(extension.extn_id) {
                    return Err(format!(
                        "Certificate {index} has duplicate extension {}",
                        extension.extn_id
                    ));
                }
            }
        }

        if let Some(policy) = &self.policy {
            if chain.len() > usize::from(policy.max_chain_depth) {
                return Err("Certificate chain exceeds the governed maximum depth".into());
            }
            if !policy.allow_self_signed
                && target.tbs_certificate.subject == target.tbs_certificate.issuer
            {
                return Err("Self-issued target is not allowed by the governed policy".into());
            }
            for certificate in chain {
                policy.check_public_key(certificate)?;
            }
            if self.directly_pinned
                && policy.certificate_policy.direct_pin_self_signature
                    == DirectPinSelfSignature::Require
            {
                if target.tbs_certificate.subject != target.tbs_certificate.issuer {
                    return Err(
                        "Pinned target does not have the required self-issued identity".into(),
                    );
                }
                let encoded = target.to_der().map_err(|error| error.to_string())?;
                if !marty_crypto::certificate::verify_certificate_signature(&encoded, &encoded)
                    .map_err(|error| error.to_string())?
                {
                    return Err("Pinned target self-signature is invalid".into());
                }
                policy.check_signature_algorithm(target)?;
            }
            for certificate in chain.iter().skip(1) {
                let usage = certificate
                    .tbs_certificate
                    .get::<x509_cert::ext::pkix::KeyUsage>()
                    .map_err(|_| "Invalid CA KeyUsage")?;
                match usage {
                    Some((_, usage)) if !usage.key_cert_sign() => {
                        return Err("CA KeyUsage lacks keyCertSign".into())
                    }
                    None if policy.require_key_usage => {
                        return Err("CA certificate lacks required KeyUsage".into())
                    }
                    _ => {}
                }
            }
            for certificate in chain.iter().take(chain.len().saturating_sub(1)) {
                policy.check_signature_algorithm(certificate)?;
            }
            if chain.len() == 1
                && (!self.directly_pinned
                    || policy.certificate_policy.direct_pin_self_signature
                        == DirectPinSelfSignature::Require)
            {
                policy.check_signature_algorithm(target)?;
            }
            // The document-signing target's digitalSignature usage is mandatory
            // independently of the CA certificate-signing requirement.
            let usage = target
                .tbs_certificate
                .get::<x509_cert::ext::pkix::KeyUsage>()
                .map_err(|_| "Invalid target KeyUsage")?
                .ok_or("Target certificate lacks KeyUsage")?
                .1;
            if !usage.digital_signature() {
                return Err("Target KeyUsage lacks digitalSignature".into());
            }
            if policy.certificate_policy.trust_anchor_validity == TrustAnchorTreatment::Always {
                self.check_validity(anchor, now)?;
            }
            if chain.len() > supplied_len {
                for certificate in chain
                    .iter()
                    .skip(supplied_len)
                    .take(chain.len() - supplied_len - 1)
                {
                    self.check_validity(certificate, now)?;
                }
            }
        }

        // Keep 11ID's supplied-chain and document-profile admission rules.
        for (index, certificate) in chain.iter().take(supplied_len).enumerate() {
            // Preserve exact supplied-name linkage; certval also supports
            // normalized DN comparison, which has not been qualified here.
            if index > 0
                && chain[index - 1].tbs_certificate.issuer != certificate.tbs_certificate.subject
            {
                return Err(format!(
                    "Chain broken: cert {} issuer does not match cert {index} subject",
                    index - 1
                ));
            }
            // Keep the existing exact-name definition of self-issued when
            // counting subordinate CAs. certval normalizes those names too.
            if index > 0 {
                if let Some((_, constraints)) = certificate
                    .tbs_certificate
                    .get::<BasicConstraints>()
                    .map_err(|error| format!("Invalid BasicConstraints: {error}"))?
                {
                    if let Some(limit) = constraints.path_len_constraint {
                        let subordinate_count = chain[1..index]
                            .iter()
                            .filter(|cert| {
                                cert.tbs_certificate.subject != cert.tbs_certificate.issuer
                            })
                            .count();
                        if subordinate_count > usize::from(limit) {
                            return Err(format!(
                                "CA certificate {index} pathLenConstraint {limit} was exceeded"
                            ));
                        }
                    }
                }
            }
            // certval checks path signatures, but an explicitly supplied trust
            // anchor is outside that loop. Keep its existing admission check.
            if certificate.tbs_certificate.signature.oid != certificate.signature_algorithm.oid {
                return Err(format!(
                    "Certificate {index} inner and outer signature algorithms differ"
                ));
            }
            for extension in certificate
                .tbs_certificate
                .extensions
                .as_deref()
                .unwrap_or_default()
            {
                // certval can process these constraints, but keep the previous
                // admission restriction until those document profiles are
                // qualified separately from this backend migration.
                let oid = extension.extn_id.to_string();
                // certval rejects unprocessed critical extensions. Its anchor
                // handling permits CMS content constraints for callers that
                // enforce them separately; this verifier does not support them.
                if extension.critical && oid == "1.3.6.1.5.5.7.1.18" {
                    return Err(format!(
                        "Certificate {index} has unsupported critical extension {oid}"
                    ));
                }
                if matches!(
                    oid.as_str(),
                    "2.5.29.30" | "2.5.29.33" | "2.5.29.36" | "2.5.29.54"
                ) {
                    return Err(format!(
                        "Certificate {index} contains constraint extension {oid} that cannot yet be safely enforced"
                    ));
                }
            }
        }
        if supplied_len > 1
            && target
                .tbs_certificate
                .get::<BasicConstraints>()
                .map_err(|error| format!("Invalid end-entity BasicConstraints: {error}"))?
                .is_some_and(|(_, constraints)| constraints.ca)
        {
            return Err("End-entity certificate is marked as a CA".to_string());
        }
        // An explicitly supplied issuer/root was previously required to be a
        // CA. Generic path validators treat a trust anchor as an input instead
        // of a path certificate, so retain that admission rule here.
        if supplied_len > 1 && supplied_len == chain.len() {
            let constraints = anchor
                .tbs_certificate
                .get::<BasicConstraints>()
                .map_err(|error| format!("Invalid trust anchor BasicConstraints: {error}"))?
                .ok_or("CA certificate lacks BasicConstraints")?
                .1;
            if !constraints.ca {
                return Err("Certificate is not authorized as a CA".to_string());
            }
        }

        let decode = |certificate: &Certificate| -> Result<PDVCertificate, String> {
            let encoded = certificate
                .to_der()
                .map_err(|error| format!("Failed to encode path certificate: {error}"))?;
            PDVCertificate::try_from(encoded.as_slice())
                .map_err(|error| format!("Invalid path certificate: {error}"))
        };
        let anchor_der = anchor
            .to_der()
            .map_err(|error| format!("Failed to encode trust anchor: {error}"))?;
        let trust_anchor = PDVTrustAnchorChoice::try_from(anchor_der.as_slice())
            .map_err(|error| format!("Invalid trust anchor: {error}"))?;
        let intermediates = if chain.len() > 1 {
            chain[1..chain.len() - 1]
                .iter()
                .rev()
                .map(|certificate| decode(certificate))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        let path = CertificationPath::new(trust_anchor, intermediates, decode(target)?);

        let mut settings = CertificationPathSettings::new();
        // Every anchor above was selected from self.trust_anchors. No system or
        // WebPKI trust store is consulted, and no caller-supplied root is promoted.
        settings.set_require_ta_store(false);
        settings.set_enforce_trust_anchor_constraints(
            !(self.directly_pinned && chain.len() == 1)
                && ((supplied_len > 1 && supplied_len == chain.len())
                    || self.policy.as_ref().is_some_and(|policy| {
                        policy.certificate_policy.trust_anchor_constraints
                            == TrustAnchorTreatment::Always
                    })),
        );
        // The existing policy checks exact SystemTime validity on supplied
        // certificates above, including an explicitly supplied root. A configured
        // anchor omitted by the caller is not subject to certificate expiry.
        settings.set_enforce_trust_anchor_validity(false);
        // Algorithm/key policy remains in the existing Marty crypto provider;
        // adopting certval must not silently introduce its default RSA floor.
        settings.set_min_rsa_modulus_bits(
            self.policy
                .as_ref()
                .map_or(0, |policy| policy.min_key_size_rsa),
        );
        settings.set_initial_path_length_constraint(u8::MAX);
        // CRL/OCSP policy remains in the authenticated Marty adapters below:
        // separate switches, freshness, all supplied evidence, and hard/soft fail.
        settings.set_check_revocation_status(false);
        let unix_seconds = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        settings.set_time_of_interest(
            if self
                .policy
                .as_ref()
                .is_some_and(|policy| policy.max_clock_skew_seconds != 0)
            {
                // Every selected non-anchor and each policy-covered anchor has
                // already passed the exact SystemTime check with this skew.
                TimeOfInterest::disabled()
            } else {
                TimeOfInterest::from_unix_secs(unix_seconds)
                    .map_err(|error| format!("Invalid validation time: {error}"))?
            },
        );

        let usage_bits = self
            .config
            .required_key_usage
            .iter()
            .fold(0u16, |bits, usage| {
                bits | match usage {
                    KeyUsage::DigitalSignature => 1 << 0,
                    KeyUsage::NonRepudiation => 1 << 1,
                    KeyUsage::KeyEncipherment => 1 << 2,
                    KeyUsage::DataEncipherment => 1 << 3,
                    KeyUsage::KeyAgreement => 1 << 4,
                    KeyUsage::KeyCertSign => 1 << 5,
                    KeyUsage::CrlSign => 1 << 6,
                    KeyUsage::EncipherOnly => 1 << 7,
                    KeyUsage::DecipherOnly => 1 << 8,
                }
            });
        settings.set_target_key_usage(KeyUsageSettings::new_truncated(usage_bits));

        let mut environment = PkiEnvironment::new();
        let pin_without_self_signature = self.directly_pinned
            && chain.len() == 1
            && self.policy.as_ref().is_some_and(|policy| {
                policy.certificate_policy.direct_pin_self_signature
                    == DirectPinSelfSignature::NotRequired
            });
        environment.add_validate_path_callback(if pin_without_self_signature {
            validate_exact_pin_constraints
        } else {
            certval::validate_path_rfc5280
        });
        crate::crypto_provider::populate_crypto_providers(&mut environment);
        let (_, _, outcome) = certval::validate_one_path_local(&environment, &settings, &path);
        outcome.map_err(certval_error)
    }

    fn check_revocation(
        &self,
        cert: &Certificate,
        chain: &[Certificate],
        now: SystemTime,
    ) -> Result<bool, String> {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Revocation observation precedes Unix epoch")?
            .as_secs();
        let cert_der = cert
            .to_der()
            .map_err(|e| format!("Failed to encode certificate for revocation check: {e}"))?;
        let issuer_name = &cert.tbs_certificate.issuer;
        let issuers = self
            .trust_anchors
            .iter()
            .chain(self.intermediates.iter())
            .chain(chain.iter())
            .filter(|candidate| &candidate.tbs_certificate.subject == issuer_name)
            .collect::<Vec<_>>();
        if issuers.is_empty() {
            return Err("No issuer certificate is available for CRL authentication".to_string());
        }

        let mut valid_evidence = false;
        let mut failures = Vec::new();
        for crl_der in &self.crls {
            for issuer in &issuers {
                let issuer_der = issuer
                    .to_der()
                    .map_err(|e| format!("Failed to encode CRL issuer: {e}"))?;
                match marty_crypto::crl::validate_crl_for_certificate_at_with_skew(
                    crl_der,
                    &cert_der,
                    &issuer_der,
                    now,
                    self.policy
                        .as_ref()
                        .map_or(300, |policy| u64::from(policy.max_clock_skew_seconds)),
                ) {
                    Ok(status) => {
                        valid_evidence = true;
                        if status.revoked {
                            return Ok(true);
                        }
                    }
                    Err(error) => failures.push(error.to_string()),
                }
            }
        }
        if valid_evidence {
            Ok(false)
        } else {
            Err(format!(
                "No authenticated, current CRL matched the certificate: {}",
                failures.join("; ")
            ))
        }
    }

    fn check_ocsp_status(
        &self,
        cert: &Certificate,
        chain: &[Certificate],
        now: SystemTime,
    ) -> Result<bool, String> {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Revocation observation precedes Unix epoch")?
            .as_secs();
        let cert_der = cert
            .to_der()
            .map_err(|error| format!("Failed to encode certificate for OCSP: {error}"))?;
        let issuer_name = &cert.tbs_certificate.issuer;
        let issuers = self
            .trust_anchors
            .iter()
            .chain(self.intermediates.iter())
            .chain(chain.iter())
            .filter(|candidate| &candidate.tbs_certificate.subject == issuer_name)
            .collect::<Vec<_>>();
        if issuers.is_empty() {
            return Err("No issuer certificate is available for OCSP authentication".to_string());
        }

        let mut valid_good_evidence = false;
        let mut failures = Vec::new();
        for response_der in &self.ocsp_responses {
            for issuer in &issuers {
                let issuer_der = issuer
                    .to_der()
                    .map_err(|error| format!("Failed to encode OCSP issuer: {error}"))?;
                match marty_crypto::ocsp::validate_ocsp_response_at_with_skew(
                    response_der,
                    &cert_der,
                    &issuer_der,
                    now,
                    self.policy
                        .as_ref()
                        .map_or(300, |policy| u64::from(policy.max_clock_skew_seconds)),
                ) {
                    Ok(response) => match response.cert_status {
                        marty_crypto::ocsp::OcspCertStatus::Good => valid_good_evidence = true,
                        marty_crypto::ocsp::OcspCertStatus::Revoked { .. } => return Ok(true),
                        marty_crypto::ocsp::OcspCertStatus::Unknown => failures.push(
                            "authenticated responder returned unknown certificate status"
                                .to_string(),
                        ),
                    },
                    Err(error) => failures.push(error.to_string()),
                }
            }
        }
        if valid_good_evidence {
            Ok(false)
        } else {
            Err(format!(
                "No authenticated, current OCSP response matched the certificate: {}",
                failures.join("; ")
            ))
        }
    }

    fn is_configured_trust_anchor(&self, cert: &Certificate) -> bool {
        let Ok(cert_der) = cert.to_der() else {
            return false;
        };
        self.trust_anchors.iter().any(|anchor| {
            anchor
                .to_der()
                .is_ok_and(|anchor_der| anchor_der == cert_der)
        })
    }
}

impl Default for ChainValidator {
    fn default() -> Self {
        Self::new()
    }
}

/// Exact issuer-key pinning authenticates identity independently of a certificate
/// self-signature. Still run generic structural, usage and critical-extension
/// processing; only name chaining and the unneeded self-signature are absent.
fn validate_exact_pin_constraints(
    environment: &certval::PkiEnvironment,
    settings: &certval::CertificationPathSettings,
    path: &certval::CertificationPath,
    results: &mut certval::CertificationPathResults,
) -> certval::Result<()> {
    use certval::ExtensionProcessing;
    certval::check_validity(environment, settings, path, results)?;
    certval::check_excluded_keys(environment, settings, path, results)?;
    certval::check_key_sizes(environment, settings, path, results)?;
    certval::check_basic_constraints(environment, settings, path, results)?;
    certval::validator::policy_graph::check_certificate_policies_graph(
        environment,
        settings,
        path,
        results,
    )?;
    certval::check_key_usage(environment, settings, path, results)?;
    certval::check_extended_key_usage(environment, settings, path, results)?;
    // A direct document-signer pin has no hostname/issuer-name selection step.
    // Generic critical processing below still decodes these name extensions.
    let mut processed = results.get_processed_extensions();
    for oid in [
        der_certval::asn1::ObjectIdentifier::new_unwrap("2.5.29.17"),
        der_certval::asn1::ObjectIdentifier::new_unwrap("2.5.29.18"),
    ] {
        // Decode before recording processing; exact pin identity does not use names.
        path.target.get_extension(&oid)?;
        processed.insert(oid);
    }
    results.set_processed_extensions(processed);
    certval::check_critical_extensions(environment, settings, path, results)?;
    results.set_validation_status(certval::PathValidationStatus::Valid);
    Ok(())
}

/// Keep stable, human-readable error categories at the public Marty boundary.
fn certval_error(error: certval::Error) -> String {
    use certval::{Error, PathValidationStatus as Status};

    let detail = match error {
        Error::PathValidation(Status::NameChainingFailure) => {
            "Chain broken: certificate issuer and subject do not match"
        }
        Error::PathValidation(Status::SignatureVerificationFailure) => {
            "Certificate signature verification failed"
        }
        Error::PathValidation(Status::InvalidNotBeforeDate) => "Certificate not yet valid",
        Error::PathValidation(Status::InvalidNotAfterDate) => "Certificate has expired",
        Error::PathValidation(Status::MissingBasicConstraints) => {
            "CA certificate lacks BasicConstraints"
        }
        Error::PathValidation(Status::InvalidBasicConstraints) => {
            "Certificate is not authorized as a CA"
        }
        Error::PathValidation(Status::InvalidKeyUsage) => {
            "Certificate KeyUsage lacks keyCertSign or a required end-entity usage"
        }
        Error::PathValidation(Status::InvalidPathLength) => {
            "Certificate pathLenConstraint was exceeded"
        }
        Error::PathValidation(Status::UnprocessedCriticalExtension) => {
            "Certificate has unsupported critical extension"
        }
        _ => return format!("Certificate path validation failed: {error}"),
    };
    format!("{detail} ({error:?})")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKITS_ROOT: &[u8] = include_bytes!(
        "../../tests/cert_validator/fixtures/nist_pkits/certs/TrustAnchorRootCertificate.crt"
    );
    const PKITS_CA: &[u8] =
        include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/GoodCACert.crt");
    const PKITS_LEAF: &[u8] = include_bytes!(
        "../../tests/cert_validator/fixtures/nist_pkits/certs/ValidCertificatePathTest1EE.crt"
    );

    fn pkits_validator(config: ChainValidatorConfig) -> ChainValidator {
        let mut validator = ChainValidator::with_config(ChainValidatorConfig {
            validation_moment: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            ..config
        });
        validator.add_trust_anchor_der(PKITS_ROOT).unwrap();
        validator
    }

    #[test]
    fn signed_public_chain_validates_with_supplied_or_configured_issuers() {
        let mut validator = pkits_validator(ChainValidatorConfig::default());
        for chain in [
            vec![PKITS_LEAF.to_vec(), PKITS_CA.to_vec(), PKITS_ROOT.to_vec()],
            vec![PKITS_LEAF.to_vec(), PKITS_CA.to_vec()],
        ] {
            let result = validator.validate_chain_der(&chain).unwrap();
            assert!(result.valid, "signed public chain: {:?}", result.errors);
            assert_eq!(result.chain_depth, chain.len());
            assert!(result
                .subject
                .unwrap()
                .contains("Valid EE Certificate Test1"));
        }

        validator.add_intermediate_der(PKITS_CA).unwrap();
        let result = validator
            .validate_chain_der(&[PKITS_LEAF.to_vec()])
            .unwrap();
        assert!(result.valid, "configured issuer: {:?}", result.errors);
        assert_eq!(result.chain_depth, 1);
    }

    #[test]
    fn duplicate_extensions_reject_only_the_affected_candidate() {
        let chain = [PKITS_LEAF, PKITS_CA, PKITS_ROOT]
            .map(|der| Certificate::from_der(der).unwrap());
        // Admission-only metadata changes, not new signed-chain fixtures.
        // Unknown noncritical extensions still must be unique within a certificate.
        let duplicate = |certificate: &Certificate| {
            let mut certificate = certificate.clone();
            let extension = x509_cert::ext::Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("1.2.3.4.56789"),
                critical: false,
                extn_value: der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
            };
            let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
            extensions.extend([extension.clone(), extension]);
            certificate
        };
        // Supplied target, CA and root; omitted anchor; configured intermediate.
        for (supplied_len, index) in [(3, 0), (3, 1), (3, 2), (2, 2), (1, 1)] {
            let mut candidate = chain.clone();
            candidate[index] = duplicate(&candidate[index]);
            let mut validator = pkits_validator(ChainValidatorConfig::default());
            validator.trust_anchors = vec![candidate[2].clone()];
            validator.intermediates = vec![candidate[1].clone()];
            let supplied = candidate[..supplied_len]
                .iter()
                .map(|certificate| certificate.to_der().unwrap())
                .collect::<Vec<_>>();
            let result = validator.validate_chain_der(&supplied).unwrap();
            assert!(
                !result.valid
                    && result.errors.join("; ").contains(&format!(
                        "Certificate {index} has duplicate extension 1.2.3.4.56789"
                    )),
                "supplied={supplied_len}, duplicate={index}: {result:?}"
            );
        }

        let mut validator = pkits_validator(ChainValidatorConfig::default());
        validator.trust_anchors.insert(0, duplicate(&chain[2]));
        validator.intermediates = vec![duplicate(&chain[1]), chain[1].clone()];
        let result = validator
            .validate_chain_der(&[PKITS_LEAF.to_vec()])
            .unwrap();
        assert!(result.valid, "valid alternative: {:?}", result.errors);
    }

    #[test]
    fn governed_pin_checks_authenticated_ocsp_at_the_selected_clock() {
        use crate::policy::{
            CertificateRolePolicy, CertificateValidationPolicy, DirectPinSelfSignature,
            TrustAnchorTreatment,
        };
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../marty-crypto/tests/fixtures/ocsp_authenticated_public.json"
        ))
        .unwrap();
        let decode = |field: &str| {
            let value = fixture[field].as_str().unwrap();
            (0..value.len())
                .step_by(2)
                .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let leaf = decode("leaf_der_hex");
        let root = decode("issuer_der_hex");
        let mut policy = CertificateValidationPolicy {
            allowed_algorithms: vec!["ES256".into()],
            min_key_size_rsa: 2048,
            min_key_size_ec: 256,
            require_key_usage: true,
            max_chain_depth: 2,
            allow_self_signed: false,
            max_clock_skew_seconds: 0,
            certificate_policy: CertificateRolePolicy {
                trust_anchor_validity: TrustAnchorTreatment::Always,
                trust_anchor_constraints: TrustAnchorTreatment::Always,
                direct_pin_self_signature: DirectPinSelfSignature::NotRequired,
            },
        };
        let config = ChainValidatorConfig {
            check_ocsp: true,
            revocation_mode: "soft_fail".into(),
            validation_moment: Some(
                UNIX_EPOCH + Duration::from_secs(fixture["valid_at_unix"].as_u64().unwrap()),
            ),
            ..Default::default()
        };
        let mut validator = ChainValidator::with_policy(config.clone(), policy.clone()).unwrap();
        validator.add_trust_anchor_der(&leaf).unwrap();
        validator
            .add_ocsp_response_der(&decode("good_response_der_hex"))
            .unwrap();
        let chain = [leaf.clone(), root.clone()];
        let good = validator.validate_pinned_chain_der(&chain).unwrap();
        assert!(good.valid && good.warnings.is_empty(), "{good:?}");
        validator.ocsp_responses = vec![decode("revoked_response_der_hex")];
        assert!(!validator.validate_pinned_chain_der(&chain).unwrap().valid);
        policy.certificate_policy.direct_pin_self_signature = DirectPinSelfSignature::Require;
        let mut strict = ChainValidator::with_policy(config, policy).unwrap();
        strict.add_trust_anchor_der(&leaf).unwrap();
        strict
            .add_ocsp_response_der(&decode("good_response_der_hex"))
            .unwrap();
        let rejected = strict.validate_pinned_chain_der(&chain).unwrap();
        assert!(
            !rejected.valid
                && rejected
                    .errors
                    .iter()
                    .any(|error| error.contains("self-issued")),
            "{rejected:?}"
        );
    }

    #[test]
    fn supplied_root_is_not_implicitly_trusted_and_supplied_order_is_preserved() {
        let chain = vec![PKITS_LEAF.to_vec(), PKITS_CA.to_vec(), PKITS_ROOT.to_vec()];
        let validator = ChainValidator::with_config(ChainValidatorConfig {
            validation_moment: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            ..Default::default()
        });
        let result = validator.validate_chain_der(&chain).unwrap();
        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|error| error.contains("No trust anchors")));

        let validator = pkits_validator(ChainValidatorConfig::default());
        let wrong_order = [PKITS_LEAF.to_vec(), PKITS_ROOT.to_vec(), PKITS_CA.to_vec()];
        let result = validator.validate_chain_der(&wrong_order).unwrap();
        assert!(
            !result.valid,
            "caller-supplied certificates must not be discarded"
        );

        let normalized_name_chain = [
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/ValidNameChainingWhitespaceTest3EE.crt").to_vec(),
            PKITS_CA.to_vec(),
            PKITS_ROOT.to_vec(),
        ];
        let result = validator
            .validate_chain_der(&normalized_name_chain)
            .unwrap();
        assert!(!result.valid, "exact supplied DN linkage is retained");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("Chain broken")),
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn signed_public_ca_without_key_cert_sign_is_rejected() {
        let validator = pkits_validator(ChainValidatorConfig::default());
        // Certificate-signing usage is required regardless of criticality.
        let cases: [(&[u8], &[u8]); 2] = [
            (
                include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/InvalidkeyUsageCriticalkeyCertSignFalseTest1EE.crt"),
                include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/keyUsageCriticalkeyCertSignFalseCACert.crt"),
            ),
            (
                include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/InvalidkeyUsageNotCriticalkeyCertSignFalseTest2EE.crt"),
                include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/keyUsageNotCriticalkeyCertSignFalseCACert.crt"),
            ),
        ];
        for (leaf, ca) in cases {
            let result = validator
                .validate_chain_der(&[leaf.to_vec(), ca.to_vec(), PKITS_ROOT.to_vec()])
                .unwrap();
            assert!(!result.valid);
            assert!(
                result
                    .errors
                    .iter()
                    .any(|error| error.contains("KeyUsage lacks keyCertSign")),
                "{:?}",
                result.errors
            );
        }
    }

    #[test]
    fn existing_constraint_profile_admission_restriction_is_preserved() {
        // This is a standards-valid public fixture. The backend migration does
        // not also opt existing callers into a newly supported document profile.
        let validator = pkits_validator(ChainValidatorConfig::default());
        let result = validator.validate_chain_der(&[
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/ValidDNnameConstraintsTest1EE.crt").to_vec(),
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/nameConstraintsDN1CACert.crt").to_vec(),
            PKITS_ROOT.to_vec(),
        ]).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("constraint extension 2.5.29.30")),
            "{:?}",
            result.errors
        );

        let result = validator.validate_chain_der(&[
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/InvalidUnknownCriticalCertificateExtensionTest2EE.crt").to_vec(),
            PKITS_ROOT.to_vec(),
        ]).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("unsupported critical extension")),
            "{:?}",
            result.errors
        );

        let result = validator.validate_chain_der(&[
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/ValidUnknownNotCriticalCertificateExtensionTest1EE.crt").to_vec(),
            PKITS_ROOT.to_vec(),
        ]).unwrap();
        assert!(
            result.valid,
            "unknown noncritical extension: {:?}",
            result.errors
        );
    }

    #[test]
    fn unsigned_anchor_case_rejects_critical_cms_constraint_at_admission() {
        // Admission-only case: add an extension to a parsed public anchor
        // without re-signing it. This is not a new signed-chain fixture. Assert
        // the specific content-policy rejection, not just generic invalidity.
        let mut anchor = Certificate::from_der(PKITS_ROOT).unwrap();
        anchor
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.18"),
                critical: true,
                extn_value: der::asn1::OctetString::new([0x30, 0x00]).unwrap(),
            });
        let mut validator = pkits_validator(ChainValidatorConfig::default());
        validator.trust_anchors = vec![anchor.clone()];
        let result = validator
            .validate_parsed_chain(&[
                Certificate::from_der(PKITS_LEAF).unwrap(),
                Certificate::from_der(PKITS_CA).unwrap(),
                anchor,
            ])
            .unwrap();
        assert!(!result.valid);
        assert!(
            result.errors.iter().any(|error| {
                error.contains("unsupported critical extension 1.3.6.1.5.5.7.1.18")
            }),
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn intermediate_without_key_usage_is_rejected() {
        // Admission-only removal from a parsed public CA. Assert the KeyUsage
        // failure before signature verification of the changed certificate.
        let mut certificate = Certificate::from_der(PKITS_CA).unwrap();
        certificate
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .retain(|extension| extension.extn_id.to_string() != "2.5.29.15");
        assert!(certificate
            .tbs_certificate
            .get::<x509_cert::ext::pkix::KeyUsage>()
            .unwrap()
            .is_none());
        let result = pkits_validator(ChainValidatorConfig::default())
            .validate_chain_der(&[PKITS_LEAF.to_vec(), certificate.to_der().unwrap()])
            .unwrap();
        assert!(
            !result.valid && result.errors.join("; ").contains("InvalidKeyUsage"),
            "{result:?}"
        );
    }

    #[test]
    fn supplied_path_length_limit_retains_numeric_diagnostic() {
        let validator = pkits_validator(ChainValidatorConfig::default());
        let result = validator.validate_chain_der(&[
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/InvalidpathLenConstraintTest5EE.crt").to_vec(),
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/pathLenConstraint0subCACert.crt").to_vec(),
            include_bytes!("../../tests/cert_validator/fixtures/nist_pkits/certs/pathLenConstraint0CACert.crt").to_vec(),
            PKITS_ROOT.to_vec(),
        ]).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("pathLenConstraint 0 was exceeded")),
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn public_chain_keeps_revocation_flags_and_hard_soft_failure_modes() {
        let chain = [PKITS_LEAF.to_vec(), PKITS_CA.to_vec(), PKITS_ROOT.to_vec()];
        for (check_crl, check_ocsp) in [(true, false), (false, true)] {
            for mode in ["hard_fail", "soft_fail"] {
                let validator = pkits_validator(ChainValidatorConfig {
                    check_crl,
                    check_ocsp,
                    revocation_mode: mode.to_string(),
                    ..Default::default()
                });
                let result = validator.validate_chain_der(&chain).unwrap();
                assert_eq!(result.valid, mode == "soft_fail", "{:?}", result.errors);
                let messages = if mode == "soft_fail" {
                    result.warnings
                } else {
                    result.errors
                };
                assert!(messages
                    .iter()
                    .any(|message| message.contains(if check_crl {
                        "CRL checking requested"
                    } else {
                        "OCSP checking requested"
                    })));
            }
        }
    }

    #[test]
    fn explicit_clock_preserves_epoch_and_platform_precision() {
        for (nanos, windows_nanos) in [
            (-1_000_000_001, -1_000_000_100),
            (-123_456_789, -123_456_800),
            (-1, -100),
            (0, 0),
            (1, 0),
            (123_456_789, 123_456_700),
        ] {
            let configured = ChainValidatorConfig {
                check_crl: true,
                revocation_mode: "hard_fail".into(),
                ..Default::default()
            }
            .with_validation_unix_nanos(nanos);
            if nanos < 0 && UNIX_EPOCH.checked_sub(Duration::from_secs(2)).is_none() {
                assert!(configured.is_err());
                continue;
            }
            let config = configured.unwrap();
            let moment = config.validation_moment.unwrap();
            let actual = match moment.duration_since(UNIX_EPOCH) {
                Ok(value) => i128::try_from(value.as_nanos()).unwrap(),
                Err(error) => -i128::try_from(error.duration().as_nanos()).unwrap(),
            };
            assert_eq!(actual, if cfg!(windows) { windows_nanos } else { nanos });
            assert!(config.check_crl);
            assert_eq!(config.revocation_mode, "hard_fail");
        }
        for nanos in [i128::MIN, i128::MAX] {
            assert!(ChainValidatorConfig::default()
                .with_validation_unix_nanos(nanos)
                .is_err());
        }
        // Explicit SystemTime input never passes through a narrower datetime range.
        if let Some(moment) = UNIX_EPOCH.checked_add(Duration::from_secs(400_000_000_000)) {
            let config = ChainValidatorConfig {
                validation_moment: Some(moment),
                ..Default::default()
            };
            assert_eq!(config.validation_moment, Some(moment));
        }
    }

    #[test]
    fn certificate_validity_keeps_inclusive_endpoints_at_platform_precision() {
        let cert = Certificate::from_der(include_bytes!(
            "../../tests/cert_validator/fixtures/nist_pkits/certs/ValidCertificatePathTest1EE.crt"
        ))
        .unwrap();
        let start = cert.tbs_certificate.validity.not_before.to_system_time();
        let end = cert.tbs_certificate.validity.not_after.to_system_time();
        let validator = ChainValidator::new();
        let nano = Duration::from_nanos(if cfg!(windows) { 100 } else { 1 });
        assert!(validator.check_validity(&cert, start).is_ok());
        assert!(validator.check_validity(&cert, end).is_ok());
        assert!(validator.check_validity(&cert, start + nano).is_ok());
        assert!(validator.check_validity(&cert, end - nano).is_ok());
        assert!(validator.check_validity(&cert, start - nano).is_err());
        assert!(validator.check_validity(&cert, end + nano).is_err());
    }

    use marty_crypto_test_support::remote_certificate::{
        RemoteCertificateAlgorithm, RemoteCertificateKey,
    };

    fn remote_key() -> RemoteCertificateKey {
        RemoteCertificateKey::new(RemoteCertificateAlgorithm::Es256)
    }

    fn revocation_certificate_fixture(ca_name: &str) -> (Vec<u8>, RemoteCertificateKey, Vec<u8>) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyUsagePurpose,
            SerialNumber,
        };

        let ca_key = remote_key();
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, ca_name);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let leaf_key = remote_key();
        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Revocation Test Leaf");
        leaf_params.serial_number = Some(SerialNumber::from(2u64));
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        (ca_cert.der().to_vec(), ca_key, leaf_cert.der().to_vec())
    }

    fn revoked_crl(ca_name: &str, ca_key: &RemoteCertificateKey) -> Vec<u8> {
        use rcgen::{
            date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
            DnType, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, RevocationReason,
            RevokedCertParams, SerialNumber,
        };

        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, ca_name);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let issuer = Issuer::from_params(&ca_params, ca_key);
        CertificateRevocationListParams {
            this_update: date_time_ymd(2026, 1, 1),
            next_update: date_time_ymd(2030, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: SerialNumber::from(2u64),
                revocation_time: date_time_ymd(2026, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap()
        .der()
        .to_vec()
    }

    fn ocsp_response(
        cert_der: &[u8],
        issuer_der: &[u8],
        issuer_key: &RemoteCertificateKey,
        revoked: bool,
    ) -> Vec<u8> {
        use der::asn1::{BitString, GeneralizedTime, Null, OctetString};
        use der::Encode;
        use rcgen::SigningKey as _;
        use sha2::{Digest, Sha256};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        use x509_ocsp::{
            BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse,
            OcspResponseStatus, ResponseData, RevokedInfo, SingleResponse,
        };

        let cert = Certificate::from_der(cert_der).unwrap();
        let issuer = Certificate::from_der(issuer_der).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let produced_at = GeneralizedTime::from_unix_duration(now).unwrap();
        let next_update =
            GeneralizedTime::from_unix_duration(now + Duration::from_secs(604800)).unwrap();
        let issuer_name_hash = Sha256::digest(issuer.tbs_certificate.subject.to_der().unwrap());
        let issuer_key_hash = Sha256::digest(
            issuer
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes(),
        );
        let cert_id = CertId {
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::ID_SHA_256,
                parameters: None,
            },
            issuer_name_hash: OctetString::new(issuer_name_hash.to_vec()).unwrap(),
            issuer_key_hash: OctetString::new(issuer_key_hash.to_vec()).unwrap(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        };
        let cert_status = if revoked {
            CertStatus::Revoked(RevokedInfo {
                revocation_time: OcspGeneralizedTime(produced_at),
                revocation_reason: None,
            })
        } else {
            CertStatus::Good(Null)
        };
        let response_data = ResponseData {
            version: Default::default(),
            responder_id: x509_ocsp::ResponderId::ByName(issuer.tbs_certificate.subject.clone()),
            produced_at: OcspGeneralizedTime(produced_at),
            responses: vec![SingleResponse {
                cert_id,
                cert_status,
                this_update: OcspGeneralizedTime(produced_at),
                next_update: Some(OcspGeneralizedTime(next_update)),
                single_extensions: None,
            }],
            response_extensions: None,
        };
        let signature = issuer_key.sign(&response_data.to_der().unwrap()).unwrap();
        let basic = BasicOcspResponse {
            tbs_response_data: response_data,
            signature_algorithm: spki::AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
                parameters: None,
            },
            signature: BitString::from_bytes(&signature).unwrap(),
            certs: None,
        };
        OcspResponse {
            response_status: OcspResponseStatus::Successful,
            response_bytes: Some(x509_ocsp::ResponseBytes {
                response_type: const_oid::db::rfc6960::ID_PKIX_OCSP_BASIC,
                response: OctetString::new(basic.to_der().unwrap()).unwrap(),
            }),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn test_chain_validation_result_default() {
        let result = ChainValidationResult::default();
        assert!(!result.valid);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn test_chain_validation_result_success() {
        let result =
            ChainValidationResult::success("CN=Test".to_string(), "CN=Issuer".to_string(), 2);
        assert!(result.valid);
        assert_eq!(result.chain_depth, 2);
    }

    #[test]
    fn test_chain_validation_result_failure() {
        let result = ChainValidationResult::failure("Test error".to_string());
        assert!(!result.valid);
        assert_eq!(result.errors.len(), 1);
    }

    #[test]
    fn test_chain_validator_empty_chain() {
        let validator = ChainValidator::new();
        let result = validator.validate_chain(&[]).unwrap();
        assert!(!result.valid);
        assert!(result.errors[0].contains("Empty"));
    }

    #[test]
    fn test_key_usage_variants() {
        let usages = [
            KeyUsage::DigitalSignature,
            KeyUsage::NonRepudiation,
            KeyUsage::KeyCertSign,
        ];
        assert_eq!(usages.len(), 3);
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_valid_chain_self_signed() {
        use rcgen::{CertificateParams, DnType};

        // Generate a self-signed CA certificate
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Validate the self-signed cert
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&ca_pem).unwrap();

        let result = validator.validate_chain(&[ca_pem]).unwrap();
        assert!(
            result.valid,
            "Self-signed CA should validate: {:?}",
            result.errors
        );
        assert_eq!(result.chain_depth, 1);
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_valid_two_cert_chain() {
        use rcgen::{CertificateParams, DnType};

        // Generate CA
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Generate end-entity certificate signed by CA
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "Test End Entity");
        ee_params.is_ca = rcgen::IsCa::NoCa;

        let ee_key = remote_key();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let ee_cert = ee_params.signed_by(&ee_key, &ca_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Validate the chain
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&ca_pem).unwrap();

        let result = validator.validate_chain(&[ee_pem, ca_pem]).unwrap();
        assert!(
            result.valid,
            "Two-cert chain should validate: {:?}",
            result.errors
        );
        assert_eq!(result.chain_depth, 2);
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_expired_certificate() {
        use rcgen::{CertificateParams, DnType};

        // Generate CA
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Generate expired end-entity certificate
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "Expired Certificate");
        ee_params.is_ca = rcgen::IsCa::NoCa;
        // Set validity to the past
        ee_params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(365);
        ee_params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);

        let ee_key = remote_key();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let ee_cert = ee_params.signed_by(&ee_key, &ca_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Validate - should fail
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&ca_pem).unwrap();

        let result = validator.validate_chain(&[ee_pem, ca_pem]).unwrap();
        assert!(!result.valid, "Expired certificate should fail validation");
        assert!(result.errors.iter().any(|e| e.contains("expired")));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_not_yet_valid_certificate() {
        use rcgen::{CertificateParams, DnType};

        // Generate CA
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Generate not-yet-valid end-entity certificate
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "Future Certificate");
        ee_params.is_ca = rcgen::IsCa::NoCa;
        // Set validity to the future
        ee_params.not_before = time::OffsetDateTime::now_utc() + time::Duration::days(30);
        ee_params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365);

        let ee_key = remote_key();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let ee_cert = ee_params.signed_by(&ee_key, &ca_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Validate - should fail
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&ca_pem).unwrap();

        let result = validator.validate_chain(&[ee_pem, ca_pem]).unwrap();
        assert!(
            !result.valid,
            "Not-yet-valid certificate should fail validation"
        );
        assert!(result.errors.iter().any(|e| e.contains("not yet valid")));
    }

    #[test]
    fn test_chain_validator_config_defaults() {
        let config = ChainValidatorConfig::default();
        assert!(!config.check_crl);
        assert!(!config.check_ocsp);
        assert_eq!(config.revocation_mode, "soft_fail");
        assert!(config.validation_moment.is_none());
        assert_eq!(config.required_key_usage, vec![KeyUsage::DigitalSignature]);
    }

    #[test]
    fn test_chain_validator_with_config() {
        let config = ChainValidatorConfig {
            check_crl: true,
            check_ocsp: true,
            revocation_mode: "hard_fail".to_string(),
            validation_moment: None,
            required_key_usage: vec![KeyUsage::KeyCertSign, KeyUsage::CrlSign],
        };

        let validator = ChainValidator::with_config(config);
        // Just verify it creates without panic
        let result = validator.validate_chain(&[]).unwrap();
        assert!(!result.valid);
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_validation_at_specific_moment() {
        use rcgen::{CertificateParams, DnType};

        // Generate CA with long validity
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(365);
        ca_params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365 * 10);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Generate certificate that was valid in the past but not now
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "Past Valid Certificate");
        ee_params.is_ca = rcgen::IsCa::NoCa;
        ee_params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(365);
        ee_params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(30);

        let ee_key = remote_key();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let ee_cert = ee_params.signed_by(&ee_key, &ca_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Validate at current time - should fail (expired)
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&ca_pem).unwrap();

        let result = validator
            .validate_chain(&[ee_pem.clone(), ca_pem.clone()])
            .unwrap();
        assert!(!result.valid, "Should be expired at current time");

        // Validate at past time when cert was valid
        let past_moment = time::OffsetDateTime::now_utc() - time::Duration::days(180);
        let config = ChainValidatorConfig {
            validation_moment: Some(past_moment.into()),
            ..Default::default()
        };

        let mut validator_past = ChainValidator::with_config(config);
        validator_past.add_trust_anchor_pem(&ca_pem).unwrap();

        let result_past = validator_past.validate_chain(&[ee_pem, ca_pem]).unwrap();
        assert!(
            result_past.valid,
            "Should be valid at past validation moment: {:?}",
            result_past.errors
        );
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_untrusted_chain() {
        use rcgen::{CertificateParams, DnType};

        // Generate CA
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Unknown CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Generate end-entity
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "Test End Entity");
        ee_params.is_ca = rcgen::IsCa::NoCa;

        let ee_key = remote_key();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let ee_cert = ee_params.signed_by(&ee_key, &ca_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Generate a different trusted CA
        let mut trusted_ca_params = CertificateParams::default();
        trusted_ca_params
            .distinguished_name
            .push(DnType::CommonName, "Trusted CA");
        trusted_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let trusted_ca_key = remote_key();
        let trusted_ca_cert = trusted_ca_params.self_signed(&trusted_ca_key).unwrap();
        let trusted_ca_pem = trusted_ca_cert.pem();

        // Validate chain with different trust anchor - should fail
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&trusted_ca_pem).unwrap();

        let result = validator.validate_chain(&[ee_pem, ca_pem]).unwrap();
        assert!(!result.valid, "Chain signed by untrusted CA should fail");
        assert!(result.errors.iter().any(|e| e.contains("trust anchor")));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_three_level_chain() {
        use rcgen::{CertificateParams, DnType};

        // Generate Root CA
        let mut root_params = CertificateParams::default();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let root_key = remote_key();
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_pem = root_cert.pem();

        // Generate Intermediate CA
        let mut int_params = CertificateParams::default();
        int_params
            .distinguished_name
            .push(DnType::CommonName, "Intermediate CA");
        int_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        int_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];

        let int_key = remote_key();
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let int_cert = int_params.signed_by(&int_key, &root_issuer).unwrap();
        let int_pem = int_cert.pem();

        // Generate End Entity
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "End Entity");
        ee_params.is_ca = rcgen::IsCa::NoCa;

        let ee_key = remote_key();
        let int_issuer = rcgen::Issuer::from_params(&int_params, &int_key);
        let ee_cert = ee_params.signed_by(&ee_key, &int_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Validate three-level chain
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&root_pem).unwrap();

        let result = validator
            .validate_chain(&[ee_pem, int_pem, root_pem])
            .unwrap();
        assert!(
            result.valid,
            "Three-level chain should validate: {:?}",
            result.errors
        );
        assert_eq!(result.chain_depth, 3);
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn rejects_non_ca_certificate_as_issuer() {
        use rcgen::{CertificateParams, DnType};

        let mut issuer_params = CertificateParams::default();
        issuer_params
            .distinguished_name
            .push(DnType::CommonName, "Non-CA issuer");
        issuer_params.is_ca = rcgen::IsCa::NoCa;
        let issuer_key = remote_key();
        let issuer_cert = issuer_params.self_signed(&issuer_key).unwrap();

        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Leaf signed by non-CA");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = remote_key();
        let issuer = rcgen::Issuer::from_params(&issuer_params, &issuer_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let issuer_pem = issuer_cert.pem();
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&issuer_pem).unwrap();
        let result = validator
            .validate_chain(&[leaf_cert.pem(), issuer_pem])
            .unwrap();

        assert!(!result.valid);
        assert!(result.errors.iter().any(|error| {
            error.contains("lacks BasicConstraints") || error.contains("is not authorized as a CA")
        }));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn rejects_ca_issuer_without_key_cert_sign_usage() {
        use rcgen::{CertificateParams, DnType, KeyUsagePurpose};

        let mut issuer_params = CertificateParams::default();
        issuer_params
            .distinguished_name
            .push(DnType::CommonName, "CA without certificate-signing usage");
        issuer_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let issuer_key = remote_key();
        let issuer_cert = issuer_params.self_signed(&issuer_key).unwrap();

        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Leaf");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = remote_key();
        let issuer = rcgen::Issuer::from_params(&issuer_params, &issuer_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let issuer_pem = issuer_cert.pem();
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&issuer_pem).unwrap();
        let result = validator
            .validate_chain(&[leaf_cert.pem(), issuer_pem])
            .unwrap();

        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|error| error.contains("KeyUsage lacks keyCertSign")));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn rejects_ca_certificate_in_end_entity_position() {
        use rcgen::{CertificateParams, DnType};

        let mut root_params = CertificateParams::default();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_key = remote_key();
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let mut subordinate_params = CertificateParams::default();
        subordinate_params
            .distinguished_name
            .push(DnType::CommonName, "Subordinate CA used as leaf");
        subordinate_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let subordinate_key = remote_key();
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let subordinate_cert = subordinate_params
            .signed_by(&subordinate_key, &root_issuer)
            .unwrap();

        let root_pem = root_cert.pem();
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&root_pem).unwrap();
        let result = validator
            .validate_chain(&[subordinate_cert.pem(), root_pem])
            .unwrap();

        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|error| error.contains("End-entity certificate is marked as a CA")));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn rejects_path_length_constraint_violation() {
        use rcgen::{CertificateParams, DnType};

        let mut root_params = CertificateParams::default();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Path length zero root");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let root_key = remote_key();
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let mut intermediate_params = CertificateParams::default();
        intermediate_params
            .distinguished_name
            .push(DnType::CommonName, "Prohibited intermediate");
        intermediate_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let intermediate_key = remote_key();
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let intermediate_cert = intermediate_params
            .signed_by(&intermediate_key, &root_issuer)
            .unwrap();

        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Leaf below prohibited intermediate");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf_key = remote_key();
        let intermediate_issuer =
            rcgen::Issuer::from_params(&intermediate_params, &intermediate_key);
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &intermediate_issuer)
            .unwrap();

        let root_pem = root_cert.pem();
        let mut validator = ChainValidator::new();
        validator.add_trust_anchor_pem(&root_pem).unwrap();
        let result = validator
            .validate_chain(&[leaf_cert.pem(), intermediate_cert.pem(), root_pem])
            .unwrap();

        assert!(!result.valid);
        assert!(result
            .errors
            .iter()
            .any(|error| error.contains("pathLenConstraint 0 was exceeded")));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn test_revocation_soft_fail_mode() {
        use rcgen::{CertificateParams, DnType};

        // Generate CA
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = remote_key();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        // Generate end-entity
        let mut ee_params = CertificateParams::default();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "Test EE");
        ee_params.is_ca = rcgen::IsCa::NoCa;

        let ee_key = remote_key();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let ee_cert = ee_params.signed_by(&ee_key, &ca_issuer).unwrap();
        let ee_pem = ee_cert.pem();

        // Validate with CRL checking enabled but no CRLs (soft_fail should pass)
        let config = ChainValidatorConfig {
            check_crl: true,
            revocation_mode: "soft_fail".to_string(),
            ..Default::default()
        };

        let mut validator = ChainValidator::with_config(config);
        validator.add_trust_anchor_pem(&ca_pem).unwrap();

        let result = validator.validate_chain(&[ee_pem, ca_pem]).unwrap();
        // In soft_fail mode, missing CRL info should not cause failure
        assert!(
            result.valid,
            "Soft fail mode should pass without CRLs: {:?}",
            result.errors
        );
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn hard_fail_revocation_uses_authenticated_fresh_crl_evidence() {
        let (ca_der, ca_key, leaf_der) = revocation_certificate_fixture("Chain CRL CA");
        let crl_der = revoked_crl("Chain CRL CA", &ca_key);
        let leaf_pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &leaf_der)
                .unwrap();
        let ca_pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &ca_der)
                .unwrap();
        let config = ChainValidatorConfig {
            check_crl: true,
            revocation_mode: "hard_fail".to_string(),
            ..Default::default()
        };
        let mut validator = ChainValidator::with_config(config);
        validator.add_trust_anchor_der(&ca_der).unwrap();
        validator.add_crl_der(&crl_der).unwrap();

        let result = validator.validate_chain(&[leaf_pem, ca_pem]).unwrap();
        assert!(!result.valid);
        assert!(result.errors.iter().any(|error| error.contains("revoked")));
    }

    #[test]
    #[ignore = "requires marked disposable OpenBao Transit and scoped certificate signers"]
    fn authenticated_ocsp_evidence_controls_hard_fail_validation() {
        let (ca_der, ca_key, leaf_der) = revocation_certificate_fixture("OCSP Chain CA");
        let config = ChainValidatorConfig {
            check_ocsp: true,
            revocation_mode: "hard_fail".to_string(),
            ..Default::default()
        };

        let good_response = ocsp_response(&leaf_der, &ca_der, &ca_key, false);
        let mut good_validator = ChainValidator::with_config(config.clone());
        good_validator.add_trust_anchor_der(&ca_der).unwrap();
        good_validator
            .add_ocsp_response_der(&good_response)
            .unwrap();
        let good = good_validator
            .validate_chain_der(&[leaf_der.clone(), ca_der.clone()])
            .unwrap();
        assert!(
            good.valid,
            "authenticated good OCSP should pass: {:?}",
            good.errors
        );

        let revoked_response = ocsp_response(&leaf_der, &ca_der, &ca_key, true);
        let mut revoked_validator = ChainValidator::with_config(config);
        revoked_validator.add_trust_anchor_der(&ca_der).unwrap();
        revoked_validator
            .add_ocsp_response_der(&revoked_response)
            .unwrap();
        let revoked = revoked_validator
            .validate_chain_der(&[leaf_der, ca_der])
            .unwrap();
        assert!(!revoked.valid);
        assert!(revoked
            .errors
            .iter()
            .any(|error| error.contains("revoked by OCSP")));
    }
}
