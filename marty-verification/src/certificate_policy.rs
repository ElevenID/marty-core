//! Resolve a caller-authorized Marty TrustProfile into concrete offline policy.
//!
//! The caller must obtain and authorize the profile through its protocol/flow
//! authority. Digest consistency is not authentication. This module never fetches
//! profiles, installs system roots, or promotes presented material into authority.

use der::{Decode, DecodePem, Encode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_cert::Certificate;

use crate::governance::ProfileReference;
use crate::verification::{ChainValidationResult, ChainValidator, ChainValidatorConfig};
pub use marty_x509_verification::policy::{
    CertificateRolePolicy, CertificateValidationPolicy, DirectPinSelfSignature,
    TrustAnchorTreatment,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicyContext {
    pub organization_id: String,
    pub purpose: String,
    pub profile: ProfileReference,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicyProvenance {
    pub profile: ProfileReference,
    pub organization_id: String,
    pub purpose: String,
    pub policy_digest: String,
    pub material_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CertificateTimePolicy {
    max_clock_skew_seconds: u32,
    max_credential_age_seconds: Option<u64>,
    require_not_before: bool,
    require_expiration: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CertificateRevocationPolicy {
    check_mode: RevocationMode,
    check_ocsp: bool,
    check_crl: bool,
    check_status_list: bool,
    offline_grace_period_seconds: u64,
    cache_ttl_seconds: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RevocationMode {
    HardFail,
    SoftFail,
    Skip,
}

/// Opaque resolved material. No deserialization path can manufacture this state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedCertificatePolicy {
    policy: CertificateValidationPolicy,
    time_policy: CertificateTimePolicy,
    revocation: CertificateRevocationPolicy,
    roots: Vec<String>,
    roots_der: Vec<Vec<u8>>,
    pins: Vec<String>,
    pins_der: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    ocsp_responses: Vec<Vec<u8>>,
    supported_formats: Vec<String>,
    external_authorization: Map<String, Value>,
    provenance: CertificatePolicyProvenance,
}

impl ResolvedCertificatePolicy {
    pub fn provenance(&self) -> &CertificatePolicyProvenance {
        &self.provenance
    }
    pub fn roots_pem(&self) -> &[String] {
        &self.roots
    }
    pub fn pins_pem(&self) -> &[String] {
        &self.pins
    }
    pub fn validation_policy(&self) -> &CertificateValidationPolicy {
        &self.policy
    }
    /// Standalone/offline consumers must not turn certificate success into an
    /// owner authorization they cannot evaluate. Services with the real owner
    /// evaluator retain these obligations through their normal final decision.
    pub fn require_no_external_authorization(&self) -> Result<(), String> {
        if self.external_authorization.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "TrustProfile requires owner-specific authorization: {}",
                self.external_authorization
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
    }
    pub fn requires_credential_not_before(&self) -> bool {
        self.time_policy.require_not_before
    }
    pub fn requires_credential_expiration(&self) -> bool {
        self.time_policy.require_expiration
    }
    pub fn max_clock_skew_seconds(&self) -> u32 {
        self.time_policy.max_clock_skew_seconds
    }
    /// Bounds must be authenticated credential fields, not borrowed from an
    /// unrelated certificate. Formats without such fields must report that gap.
    pub fn validate_credential_validity_at(
        &self,
        not_before: Option<OffsetDateTime>,
        not_after: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        if (self.requires_credential_not_before() && not_before.is_none())
            || (self.requires_credential_expiration() && not_after.is_none())
        {
            return Err("TrustProfile requires authenticated credential validity bounds".into());
        }
        let skew = time::Duration::seconds(i64::from(self.max_clock_skew_seconds()));
        let latest = now
            .checked_add(skew)
            .ok_or("Credential clock observation is out of range")?;
        let earliest = now
            .checked_sub(skew)
            .ok_or("Credential clock observation is out of range")?;
        if not_before.is_some_and(|start| latest < start)
            || not_after.is_some_and(|end| earliest > end)
            || not_before
                .zip(not_after)
                .is_some_and(|(start, end)| end < start)
        {
            return Err("Authenticated credential validity does not satisfy TrustProfile".into());
        }
        Ok(())
    }
    pub fn requires_credential_status(&self) -> bool {
        self.revocation.check_status_list && self.revocation.check_mode != RevocationMode::Skip
    }
    pub fn credential_status_hard_fail(&self) -> bool {
        self.requires_credential_status() && self.revocation.check_mode == RevocationMode::HardFail
    }
    pub fn credential_status_cache_ttl_seconds(&self) -> u64 {
        self.revocation.cache_ttl_seconds
    }
    pub fn credential_status_offline_grace_period_seconds(&self) -> u64 {
        self.revocation.offline_grace_period_seconds
    }
    pub fn requires_certificate_revocation_evidence(&self) -> bool {
        self.revocation.check_mode != RevocationMode::Skip
            && (self.revocation.check_crl || self.revocation.check_ocsp)
    }
    pub fn certificate_revocation_hard_fail(&self) -> bool {
        self.requires_certificate_revocation_evidence()
            && self.revocation.check_mode == RevocationMode::HardFail
    }
    /// Check a credential's authenticated issuance time when freshness is configured.
    /// Missing authenticated time cannot satisfy a configured freshness limit.
    pub fn validate_credential_issued_at(
        &self,
        issued_at: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        let Some(seconds) = self.time_policy.max_credential_age_seconds else {
            return Ok(());
        };
        let issued_at =
            issued_at.ok_or("Credential freshness requires authenticated issuance time")?;
        let skew = time::Duration::seconds(i64::from(self.time_policy.max_clock_skew_seconds));
        let age = time::Duration::seconds(
            i64::try_from(seconds).map_err(|_| "Credential freshness limit is out of range")?,
        );
        let latest = now
            .checked_add(skew)
            .ok_or("Credential clock observation is out of range")?;
        let maximum_age = age
            .checked_add(skew)
            .ok_or("Credential freshness limit is out of range")?;
        if issued_at > latest || now - issued_at > maximum_age {
            return Err("Credential issuance time does not satisfy governed freshness".into());
        }
        Ok(())
    }
    pub fn require_format(&self, format: &str) -> Result<(), String> {
        if self
            .supported_formats
            .iter()
            .any(|allowed| allowed == format)
        {
            Ok(())
        } else {
            Err(format!(
                "TrustProfile does not authorize certificate format {format}"
            ))
        }
    }
    pub fn allows_signature_algorithm(&self, algorithm: &str) -> bool {
        self.policy.allows_signature_algorithm(algorithm)
    }
    pub fn allows_asn1_signature_algorithm(
        &self,
        algorithm: &spki::AlgorithmIdentifierOwned,
    ) -> Result<bool, String> {
        Ok(self.allows_signature_algorithm(
            marty_x509_verification::policy::signature_algorithm_name(algorithm)?,
        ))
    }

    /// Add verifier-supplied offline evidence; no network or unverified clear bit.
    pub fn with_revocation_evidence(
        mut self,
        crls: Vec<Vec<u8>>,
        ocsp_responses: Vec<Vec<u8>>,
    ) -> Result<Self, String> {
        if crls.len() > 32
            || ocsp_responses.len() > 32
            || crls
                .iter()
                .chain(&ocsp_responses)
                .any(|bytes| bytes.len() > 2 * 1024 * 1024)
        {
            return Err("Revocation material exceeds supported bounds".into());
        }
        // Reject malformed supplied evidence before binding it into provenance.
        // Authentication remains certificate-bound during chain validation.
        for bytes in &crls {
            x509_cert::crl::CertificateList::from_der(bytes)
                .map_err(|error| format!("Invalid CRL evidence: {error}"))?;
        }
        for bytes in &ocsp_responses {
            marty_crypto::ocsp::parse_ocsp_response(bytes)
                .map_err(|error| format!("Invalid OCSP evidence: {error}"))?;
        }
        self.crls = crls;
        self.ocsp_responses = ocsp_responses;
        self.refresh_material_digest()?;
        Ok(self)
    }

    pub fn validator_at(&self, time: OffsetDateTime) -> Result<ChainValidator, String> {
        let mut validator = self.validator_without_anchors_at(time)?;
        for root in &self.roots_der {
            validator
                .add_trust_anchor_der(root)
                .map_err(|error| error.to_string())?;
        }
        Ok(validator)
    }

    fn validator_without_anchors_at(&self, time: OffsetDateTime) -> Result<ChainValidator, String> {
        let config = ChainValidatorConfig {
            check_crl: self.revocation.check_crl
                && self.revocation.check_mode != RevocationMode::Skip,
            check_ocsp: self.revocation.check_ocsp
                && self.revocation.check_mode != RevocationMode::Skip,
            revocation_mode: match self.revocation.check_mode {
                RevocationMode::HardFail => "hard_fail",
                RevocationMode::SoftFail => "soft_fail",
                RevocationMode::Skip => "none",
            }
            .into(),
            ..ChainValidatorConfig::default()
        }
        .with_validation_unix_nanos(time.unix_timestamp_nanos())
        .map_err(|error| error.to_string())?;
        let mut validator = ChainValidator::with_policy(config, self.policy.clone())
            .map_err(|error| error.to_string())?;
        for crl in &self.crls {
            validator
                .add_crl_der(crl)
                .map_err(|error| error.to_string())?;
        }
        for ocsp in &self.ocsp_responses {
            validator
                .add_ocsp_response_der(ocsp)
                .map_err(|error| error.to_string())?;
        }
        Ok(validator)
    }

    /// Use exactly governed root or leaf-pin authority; presented roots never authorize themselves.
    pub fn validate_chain_der_at(
        &self,
        chain: &[Vec<u8>],
        time: OffsetDateTime,
    ) -> Result<ChainValidationResult, String> {
        let mut validator = self.validator_at(time)?;
        if chain
            .first()
            .is_some_and(|target| self.pins_der.contains(target))
        {
            for pin in &self.pins_der {
                validator
                    .add_trust_anchor_der(pin)
                    .map_err(|error| error.to_string())?;
            }
            validator
                .validate_pinned_chain_der(chain)
                .map_err(|error| error.to_string())
        } else {
            validator
                .validate_chain_der(chain)
                .map_err(|error| error.to_string())
        }
    }

    /// Select one exact governed root without changing presenter-supplied
    /// material. This preserves SUPPLIED_ONLY anchor treatment.
    pub fn validate_chain_against_root_der_at(
        &self,
        chain: &[Vec<u8>],
        root: &[u8],
        time: OffsetDateTime,
    ) -> Result<ChainValidationResult, String> {
        if !self.roots_der.iter().any(|configured| configured == root) {
            return Err("Selected root is not governed by this TrustProfile".into());
        }
        let mut validator = self.validator_without_anchors_at(time)?;
        validator
            .add_trust_anchor_der(root)
            .map_err(|error| error.to_string())?;
        validator
            .validate_chain_der(chain)
            .map_err(|error| error.to_string())
    }

    /// Apply the same engine policy to a status signer whose authority was
    /// established by an authenticated MSO delegation/IACA selection.
    #[cfg(feature = "mdoc-status-verification")]
    pub(crate) fn validate_status_chain_at(
        &self,
        chain: &[Vec<u8>],
        authority: &[u8],
        time: OffsetDateTime,
    ) -> Result<(), String> {
        let mut validator = self.validator_without_anchors_at(time)?;
        validator
            .add_trust_anchor_der(authority)
            .map_err(|error| error.to_string())?;
        let result = if chain.first().is_some_and(|target| target == authority) {
            validator.validate_pinned_chain_der(chain)
        } else {
            validator.validate_chain_der(chain)
        }
        .map_err(|error| error.to_string())?;
        if result.valid {
            Ok(())
        } else {
            Err(result.errors.join("; "))
        }
    }

    fn refresh_material_digest(&mut self) -> Result<(), String> {
        let fingerprints = |values: &[Vec<u8>]| {
            let mut digests = values
                .iter()
                .map(|bytes| format!("sha256:{:x}", Sha256::digest(bytes)))
                .collect::<Vec<_>>();
            digests.sort();
            digests.dedup();
            digests
        };
        self.provenance.material_digest = marty_canonical_digest::canonical_digest(&json!({
            "contract":"marty.certificate-material/v1",
            "roots":fingerprints(&self.roots_der), "pins":fingerprints(&self.pins_der),
            "crls":fingerprints(&self.crls), "ocsp_responses":fingerprints(&self.ocsp_responses),
        }))?;
        Ok(())
    }
}

/// Resolve only a caller-authorized exact profile document. This does not prove
/// service/tenant authorization; flows and owner adapters must supply that authority.
pub fn resolve_certificate_policy_json(
    profile_json: &str,
    context: CertificatePolicyContext,
) -> Result<ResolvedCertificatePolicy, String> {
    if profile_json.len() > 2 * 1024 * 1024 {
        return Err("TrustProfile exceeds supported bounds".into());
    }
    let document = marty_crypto::strict_json::parse_unique_json(profile_json.as_bytes())
        .map_err(|error| format!("Invalid TrustProfile JSON: {error}"))?;
    let profile = document
        .as_object()
        .ok_or("TrustProfile must be an object")?;
    if context.profile.id.is_empty()
        || context.organization_id.is_empty()
        || context.profile.version.is_empty()
        || context.profile.version.len() > 64
        || !context
            .profile
            .version
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !context
            .profile
            .version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        || context.purpose.is_empty()
        || context.purpose.len() > 128
    {
        return Err("Invalid certificate policy context/reference".into());
    }
    if profile.get("id").and_then(Value::as_str) != Some(context.profile.id.as_str())
        || profile.get("organization_id").and_then(Value::as_str)
            != Some(context.organization_id.as_str())
        || marty_canonical_digest::canonical_digest(&document)? != context.profile.content_digest
    {
        return Err("TrustProfile identity, organization or content digest mismatch".into());
    }
    validate_profile_fields(profile)?;
    if !profile
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| status.eq_ignore_ascii_case("active"))
    {
        return Err("TrustProfile is not active".into());
    }
    if let Some(compliance) = profile
        .get("compliance_status")
        .filter(|value| !value.is_null())
    {
        if !compliance.as_str().is_some_and(|value| {
            value.eq_ignore_ascii_case("COMPLIANT") || value.eq_ignore_ascii_case("NEEDS_ATTENTION")
        }) {
            return Err("TrustProfile compliance is SETUP_REQUIRED or invalid".into());
        }
    }
    let external_authorization = external_authorization(profile)?;
    let purposes = match profile.get("trust_purposes") {
        None | Some(Value::Null) => vec!["CREDENTIAL_ISSUER".into()],
        value => trust_purposes(value, "trust_purposes")?,
    };
    if !purposes.contains(&context.purpose) {
        return Err("TrustProfile does not authorize this purpose".into());
    }
    let supported_formats = strings(profile.get("supported_formats"), "supported_formats")?;
    if supported_formats.iter().any(|format| {
        !matches!(
            format.as_str(),
            "MDOC"
                | "SD_JWT_VC"
                | "VC_JWT"
                | "JSON_LD"
                | "ZK_MDOC"
                | "ICAO_MRZ"
                | "ICAO_EMRTD"
                | "ICAO_DTC"
                | "VDS_NC"
        )
    }) {
        return Err("Unsupported TrustProfile credential format".into());
    }
    let fields = [
        "allowed_algorithms",
        "min_key_size_rsa",
        "min_key_size_ec",
        "require_key_usage",
        "max_chain_depth",
        "allow_self_signed",
    ];
    let nested = match profile.get("validation_rules") {
        None | Some(Value::Null) => None,
        Some(Value::Object(values)) => {
            if values.keys().any(|key| !fields.contains(&key.as_str())) {
                return Err("Unsupported legacy validation_rules field".into());
            }
            Some(values)
        }
        _ => return Err("validation_rules must be an object".into()),
    };
    let mut settings = Map::new();
    for field in fields {
        let canonical = profile.get(field);
        let legacy = nested.and_then(|values| values.get(field));
        if canonical
            .zip(legacy)
            .is_some_and(|(left, right)| left != right)
        {
            return Err(format!("Conflicting canonical and legacy {field}"));
        }
        let value = canonical
            .or(legacy)
            .cloned()
            .or_else(|| match field {
                "min_key_size_rsa" => Some(json!(2048)),
                "min_key_size_ec" => Some(json!(256)),
                "require_key_usage" => Some(json!(true)),
                "max_chain_depth" => Some(json!(5)),
                "allow_self_signed" => Some(json!(false)),
                _ => None,
            })
            .ok_or_else(|| format!("Missing governed certificate setting {field}"))?;
        settings.insert(field.into(), value);
    }
    settings.insert(
        "certificate_policy".into(),
        profile
            .get("certificate_policy")
            .cloned()
            .ok_or("Governed certificate_policy must be explicitly configured")?,
    );
    let mut policy: CertificateValidationPolicy =
        serde_json::from_value(Value::Object(settings))
            .map_err(|error| format!("Invalid certificate policy: {error}"))?;
    policy.validate()?;
    policy.allowed_algorithms.sort();
    policy.allowed_algorithms.dedup();
    let time_policy = resolve_time_policy(profile.get("time_policy"))?;
    policy.max_clock_skew_seconds = time_policy.max_clock_skew_seconds;
    policy.validate()?;
    let revocation = resolve_revocation_policy(
        profile.get("revocation_policy"),
        profile.get("revocation_services"),
    )?;
    for field in ["revocation_profile_id"] {
        if profile.get(field).is_some_and(|value| !value.is_null()) {
            return Err(format!("Unresolved certificate policy reference {field}"));
        }
    }
    let policy_digest = marty_canonical_digest::canonical_digest(&json!({
        "contract":"marty.certificate-policy/v1", "policy":policy, "time_policy":time_policy,
        "revocation_policy":revocation, "supported_formats":supported_formats, "purpose":context.purpose,
        "external_authorization":external_authorization,
    }))?;
    let (roots, roots_der, pins, pins_der) = trust_material(profile, &context.purpose, &purposes)?;
    if roots.is_empty() && pins.is_empty() {
        return Err("TrustProfile has no governed certificate authority".into());
    }
    let mut resolved = ResolvedCertificatePolicy {
        policy,
        time_policy,
        revocation,
        roots,
        roots_der,
        pins,
        pins_der,
        crls: Vec::new(),
        ocsp_responses: Vec::new(),
        supported_formats,
        external_authorization,
        provenance: CertificatePolicyProvenance {
            profile: context.profile,
            organization_id: context.organization_id,
            purpose: context.purpose,
            policy_digest,
            material_digest: String::new(),
        },
    };
    resolved.refresh_material_digest()?;
    Ok(resolved)
}

fn strings(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let values = value
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{field} must be an array"))?;
    if values.is_empty() || values.len() > 128 {
        return Err(format!("{field} must be a bounded nonempty array"));
    }
    let values = values
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|text| !text.is_empty() && text.len() <= 128)
                .map(str::to_owned)
                .ok_or_else(|| format!("Invalid {field} member"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if values
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != values.len()
    {
        return Err(format!("Duplicate {field} member"));
    }
    Ok(values)
}

fn closed_fields(
    values: &Map<String, Value>,
    supported: &[&str],
    kind: &str,
) -> Result<(), String> {
    if let Some(field) = values.keys().find(|key| !supported.contains(&key.as_str())) {
        return Err(format!("Unsupported {kind} field {field}"));
    }
    Ok(())
}

fn validate_profile_fields(profile: &Map<String, Value>) -> Result<(), String> {
    closed_fields(
        profile,
        &[
            "id",
            "organization_id",
            "name",
            "description",
            "status",
            "profile_type",
            "trust_purposes",
            "trust_sources",
            "allowed_algorithms",
            "min_key_size_rsa",
            "min_key_size_ec",
            "require_key_usage",
            "max_chain_depth",
            "allow_self_signed",
            "certificate_policy",
            "revocation_policy",
            "revocation_services",
            "time_policy",
            "supported_formats",
            "trusted_assertion_formats",
            "allowed_issuers",
            "denied_issuers",
            "system_issuer_overrides",
            "compliance_status",
            "revocation_profile_id",
            "verification_policy_set_id",
            "compatible_compliance_codes",
            "auto_generated",
            "created_at",
            "updated_at",
            // Existing owner projections and the explicit legacy policy representation.
            "validation_rules",
            "issuer_relationships",
            "verification_methods",
            "resolved_verification_methods",
        ],
        "TrustProfile",
    )?;
    if let Some(kind) = profile.get("profile_type") {
        if !kind
            .as_str()
            .is_some_and(|kind| matches!(kind, "ICAO" | "AAMVA" | "EUDI" | "CUSTOM"))
        {
            return Err("Unsupported TrustProfile profile_type".into());
        }
    }
    if let Some(value) = profile
        .get("trusted_assertion_formats")
        .filter(|value| !value.is_null())
    {
        let formats = strings(Some(value), "trusted_assertion_formats")?;
        if formats.iter().any(|format| {
            !matches!(
                format.as_str(),
                "X509_CERTIFICATE" | "EAT" | "TPM_QUOTE" | "JWT" | "CWT" | "CUSTOM"
            )
        }) {
            return Err("Unsupported TrustProfile assertion format".into());
        }
    }
    if let Some(value) = profile
        .get("system_issuer_overrides")
        .filter(|value| !value.is_null())
    {
        let overrides = value
            .as_object()
            .ok_or("system_issuer_overrides must be an object")?;
        if !overrides.is_empty() {
            return Err("Certificate consumers do not support system_issuer_overrides".into());
        }
    }
    Ok(())
}

fn trust_purposes(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let purposes = strings(value, field)?;
    if purposes.iter().any(|purpose| {
        !matches!(
            purpose.as_str(),
            "CREDENTIAL_ISSUER"
                // Existing owner-service role, retained for mixed-purpose
                // documents; source narrowing still applies independently.
                | "PRESENTATION_VERIFIER"
                | "MACHINE_IDENTITY_CA"
                | "MANUFACTURER_ENDORSER"
                | "ATTESTATION_VERIFIER"
                | "DEPLOYMENT_AUTHORITY"
                | "EVIDENCE_SIGNER"
        )
    }) {
        return Err(format!("Unsupported {field}"));
    }
    Ok(purposes)
}

fn external_authorization(profile: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut obligations = Map::new();
    for field in ["allowed_issuers", "denied_issuers", "issuer_relationships"] {
        if let Some(value) = profile.get(field).filter(|value| !value.is_null()) {
            let values = value
                .as_array()
                .ok_or_else(|| format!("{field} must be an array"))?;
            if !values.is_empty() {
                obligations.insert(field.into(), value.clone());
            }
        }
    }
    if let Some(value) = profile
        .get("verification_policy_set_id")
        .filter(|value| !value.is_null())
    {
        if !value
            .as_str()
            .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
        {
            return Err("Invalid linked verification_policy_set_id".into());
        }
        obligations.insert("verification_policy_set_id".into(), value.clone());
    }
    Ok(obligations)
}

fn policy_object(
    value: Option<&Value>,
    allowed: &[&str],
    label: &str,
) -> Result<Map<String, Value>, String> {
    let object = match value {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(object)) => object.clone(),
        _ => return Err(format!("{label} must be an object")),
    };
    if let Some(field) = object
        .keys()
        .find(|field| !allowed.contains(&field.as_str()))
    {
        return Err(format!("Unsupported {label} field {field}"));
    }
    Ok(object)
}

fn number(object: &Map<String, Value>, field: &str, default: u64) -> Result<u64, String> {
    match object.get(field) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| format!("{field} must be a nonnegative integer")),
    }
}

fn optional_positive(object: &Map<String, Value>, field: &str) -> Result<Option<u64>, String> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|value| *value > 0 && *value <= i64::MAX as u64)
            .map(Some)
            .ok_or_else(|| format!("{field} must be a bounded positive integer or null")),
    }
}

fn boolean(object: &Map<String, Value>, field: &str, default: bool) -> Result<bool, String> {
    match object.get(field) {
        None => Ok(default),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("{field} must be a boolean")),
    }
}

fn resolve_time_policy(value: Option<&Value>) -> Result<CertificateTimePolicy, String> {
    let canonical = [
        "clock_skew_seconds",
        "max_credential_age_seconds",
        "require_freshness",
        "freshness_window_seconds",
    ];
    let legacy = ["max_clock_skew_seconds", "credential_freshness_hours"];
    let shared = ["require_not_before", "require_expiration"];
    let allowed = [canonical.as_slice(), legacy.as_slice(), shared.as_slice()].concat();
    let object = policy_object(value, &allowed, "time_policy")?;
    let old = legacy.iter().any(|field| object.contains_key(*field));
    let current = canonical.iter().any(|field| object.contains_key(*field));
    if old && current {
        return Err("Mixed canonical and legacy time_policy is ambiguous".into());
    }
    let (skew, maximum_age, require_not_before, require_expiration) = if old {
        (
            number(&object, "max_clock_skew_seconds", 300)?,
            optional_positive(&object, "credential_freshness_hours")?
                .map(|hours| {
                    hours
                        .checked_mul(3600)
                        .filter(|seconds| *seconds <= i64::MAX as u64)
                        .ok_or("Credential freshness is out of range")
                })
                .transpose()?,
            boolean(&object, "require_not_before", true)?,
            boolean(&object, "require_expiration", true)?,
        )
    } else {
        let mut maximum = optional_positive(&object, "max_credential_age_seconds")?;
        let window = optional_positive(&object, "freshness_window_seconds")?;
        if boolean(&object, "require_freshness", false)? {
            let window = window.ok_or("require_freshness needs freshness_window_seconds")?;
            maximum = Some(maximum.map_or(window, |maximum| maximum.min(window)));
        }
        (
            number(&object, "clock_skew_seconds", 300)?,
            maximum,
            boolean(&object, "require_not_before", true)?,
            boolean(&object, "require_expiration", true)?,
        )
    };
    if skew > 3600 {
        return Err("Certificate clock skew exceeds the protocol limit".into());
    }
    // X.509 and the supported mdoc profile always carry validity bounds. A
    // field-presence requirement does not disable checking those signed bounds.
    Ok(CertificateTimePolicy {
        max_clock_skew_seconds: skew as u32,
        max_credential_age_seconds: maximum_age,
        require_not_before,
        require_expiration,
    })
}

fn resolve_revocation_policy(
    value: Option<&Value>,
    services: Option<&Value>,
) -> Result<CertificateRevocationPolicy, String> {
    let object = policy_object(
        value,
        &[
            "check_mode",
            "cache_ttl_seconds",
            "check_ocsp",
            "check_crl",
            "check_status_list",
            "offline_grace_period_hours",
            "cache_duration_hours",
        ],
        "revocation_policy",
    )?;
    let mode: RevocationMode = serde_json::from_value(
        object
            .get("check_mode")
            .cloned()
            .unwrap_or(json!("HARD_FAIL")),
    )
    .map_err(|_| "Unsupported revocation check_mode")?;
    let services = policy_object(
        services,
        &[
            "enabled_methods",
            "auto_discover",
            "merge_discovered",
            "crl_endpoints",
            "ocsp_urls",
            "status_list_urls",
        ],
        "revocation_services",
    )?;
    if boolean(&services, "auto_discover", false)? || boolean(&services, "merge_discovered", false)?
    {
        return Err("Certificate policy resolver does not authorize revocation discovery".into());
    }
    for field in ["crl_endpoints", "ocsp_urls", "status_list_urls"] {
        if let Some(value) = services.get(field) {
            if !value.as_array().is_some_and(Vec::is_empty) {
                return Err(format!(
                    "Configured {field} require a supported governed transport adapter"
                ));
            }
        }
    }
    let methods = services
        .get("enabled_methods")
        .map(|value| {
            let values = value.as_array().ok_or("enabled_methods must be an array")?;
            let mut methods = std::collections::BTreeSet::new();
            for value in values {
                let method = value
                    .as_str()
                    .filter(|method| matches!(*method, "CRL" | "OCSP" | "STATUS_LIST"))
                    .ok_or("Unsupported revocation method")?;
                if !methods.insert(method.to_owned()) {
                    return Err("Duplicate revocation method");
                }
            }
            Ok::<_, &str>(methods)
        })
        .transpose()?;
    let enabled = |field: &str, method: &str| -> Result<bool, String> {
        let legacy = object
            .get(field)
            .map(|value| {
                value
                    .as_bool()
                    .ok_or_else(|| format!("{field} must be boolean"))
            })
            .transpose()?;
        let canonical = methods.as_ref().map(|methods| methods.contains(method));
        if legacy
            .zip(canonical)
            .is_some_and(|(left, right)| left != right)
        {
            return Err(format!("Conflicting revocation setting {field}"));
        }
        Ok(legacy.or(canonical).unwrap_or(false))
    };
    let legacy_ttl = object
        .get("cache_duration_hours")
        .map(|_| {
            number(&object, "cache_duration_hours", 0)?
                .checked_mul(3600)
                .ok_or_else(|| "Revocation cache duration is out of range".to_string())
        })
        .transpose()?;
    let canonical_ttl = object
        .get("cache_ttl_seconds")
        .map(|_| number(&object, "cache_ttl_seconds", 300))
        .transpose()?;
    if legacy_ttl
        .zip(canonical_ttl)
        .is_some_and(|(left, right)| left != right)
    {
        return Err("Conflicting revocation cache durations".into());
    }
    let grace = number(&object, "offline_grace_period_hours", 0)?
        .checked_mul(3600)
        .ok_or("Offline grace period is out of range")?;
    Ok(CertificateRevocationPolicy {
        check_mode: mode,
        check_ocsp: enabled("check_ocsp", "OCSP")?,
        check_crl: enabled("check_crl", "CRL")?,
        check_status_list: enabled("check_status_list", "STATUS_LIST")?,
        offline_grace_period_seconds: grace,
        cache_ttl_seconds: canonical_ttl.or(legacy_ttl).unwrap_or(300),
    })
}

type TrustMaterial = (Vec<String>, Vec<Vec<u8>>, Vec<String>, Vec<Vec<u8>>);
fn trust_material(
    profile: &Map<String, Value>,
    purpose: &str,
    profile_purposes: &[String],
) -> Result<TrustMaterial, String> {
    let sources = profile
        .get("trust_sources")
        .and_then(Value::as_array)
        .ok_or("trust_sources must be an array")?;
    if sources.len() > 32 {
        return Err("Too many certificate trust sources".into());
    }
    let (mut roots, mut roots_der, mut pins, mut pins_der) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for source in sources {
        let source = source.as_object().ok_or("Invalid trust source")?;
        closed_fields(
            source,
            &[
                "source_type",
                "url",
                "certificate_pem",
                "issuer_did",
                "organization_id",
                "verification_method_ids",
                "did_resolution",
                "purposes",
                "description",
                "registry_sync",
                "id",
                "name",
                "pinned_certificates",
                "refresh_interval_hours",
                "enabled",
                "registry_sync_token",
                "registry_sequence",
                "registry_entries",
                "registry_last_synced_at",
                "managed_flow_verifier",
                "registered_verifier",
            ],
            "trust source",
        )?;
        if source.get("enabled") == Some(&Value::Bool(false)) {
            continue;
        }
        if source
            .get("enabled")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err("Invalid trust source enabled flag".into());
        }
        if let Some(purposes) = source.get("purposes").filter(|value| !value.is_null()) {
            let purposes = trust_purposes(Some(purposes), "source.purposes")?;
            if purposes
                .iter()
                .any(|purpose| !profile_purposes.contains(purpose))
            {
                return Err("Trust source purposes exceed profile authority".into());
            }
            if !purposes.iter().any(|allowed| allowed == purpose) {
                continue;
            }
        }
        let (pems, ders) = match source.get("source_type").and_then(Value::as_str) {
            Some("ROOT_CA") => (&mut roots, &mut roots_der),
            Some("PINNED_ISSUER") => (&mut pins, &mut pins_der),
            _ => return Err("Unsupported enabled certificate trust source".into()),
        };
        if ["url", "issuer_did"]
            .iter()
            .any(|field| source.get(*field).is_some_and(|value| !value.is_null()))
        {
            return Err("Certificate trust source has conflicting URL or DID authority".into());
        }
        for field in [
            "organization_id",
            "verification_method_ids",
            "did_resolution",
            "registry_sync",
            "registry_sync_token",
            "registry_entries",
            "managed_flow_verifier",
            "registered_verifier",
        ] {
            let configured = source.get(field).is_some_and(|value| match value {
                Value::Null => false,
                Value::Array(values) => !values.is_empty(),
                Value::Object(values) => !values.is_empty(),
                Value::String(value) => !value.is_empty(),
                _ => true,
            });
            if configured {
                return Err(format!("Unresolved certificate trust source field {field}"));
            }
        }
        let scalar_certificate = source
            .get("certificate_pem")
            .is_some_and(|value| !value.is_null());
        let legacy_certificates = source
            .get("pinned_certificates")
            .and_then(Value::as_array)
            .is_some_and(|values| !values.is_empty());
        if scalar_certificate && legacy_certificates {
            return Err("Certificate trust source must choose canonical certificate_pem or legacy pinned_certificates".into());
        }
        let mut candidates = Vec::new();
        if let Some(value) = source
            .get("certificate_pem")
            .filter(|value| !value.is_null())
        {
            candidates.push(value);
        }
        if let Some(value) = source.get("pinned_certificates") {
            candidates.extend(
                value
                    .as_array()
                    .ok_or("pinned_certificates must be an array")?,
            );
        }
        if candidates.is_empty() {
            return Err("Enabled certificate source has no material".into());
        }
        for candidate in candidates {
            let pem = candidate
                .as_str()
                .ok_or("Certificate material must be PEM text")?;
            if pem.len() > 128 * 1024 || ders.len() >= 32 {
                return Err("Certificate material exceeds supported bounds".into());
            }
            let certificate = Certificate::from_pem(pem)
                .map_err(|error| format!("Invalid governed certificate: {error}"))?;
            let der = certificate.to_der().map_err(|error| error.to_string())?;
            // The kernel constructor will also enforce this invariant on path inputs.
            let mut oids = std::collections::BTreeSet::new();
            if certificate
                .tbs_certificate
                .extensions
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|extension| !oids.insert(extension.extn_id))
            {
                return Err("Governed certificate has duplicate extensions".into());
            }
            if !ders.contains(&der) {
                pems.push(pem.to_owned());
                ders.push(der);
            }
        }
    }
    Ok((roots, roots_der, pins, pins_der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use der::Decode;

    const PROFILE: &str = "00000000-0000-0000-0000-000000000001";
    const ORGANIZATION: &str = "00000000-0000-0000-0000-000000000002";

    fn public_pss_chain() -> (String, Vec<u8>, OffsetDateTime) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../marty-crypto/tests/fixtures/pss_certificate_public.json"
        ))
        .unwrap();
        let root = hex::decode(fixture["issuer_der_hex"].as_str().unwrap()).unwrap();
        let leaf = hex::decode(fixture["subject_pss_der_hex"].as_str().unwrap()).unwrap();
        let certificate = Certificate::from_der(&leaf).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(
            certificate
                .tbs_certificate
                .validity
                .not_before
                .to_unix_duration()
                .as_secs() as i64
                + 60,
        )
        .unwrap();
        (
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &root).unwrap(),
            leaf,
            now,
        )
    }

    fn profile(pem: &str, source: &str) -> Value {
        json!({
            "id":PROFILE,"organization_id":ORGANIZATION,"status":"ACTIVE",
            "supported_formats":["MDOC","ICAO_EMRTD","ICAO_DTC"],
            "allowed_algorithms":["ES256","PS256","RS256"],
            "min_key_size_rsa":2048,"min_key_size_ec":256,"require_key_usage":true,
            "max_chain_depth":5,"allow_self_signed":false,
            "certificate_policy":{"trust_anchor_validity":"SUPPLIED_ONLY","trust_anchor_constraints":"SUPPLIED_ONLY","direct_pin_self_signature":"NOT_REQUIRED"},
            "time_policy":{"clock_skew_seconds":300,"max_credential_age_seconds":null,"require_freshness":false,"freshness_window_seconds":null},
            "revocation_policy":{"check_mode":"HARD_FAIL","cache_ttl_seconds":300},
            "revocation_services":{"enabled_methods":[]},
            "trust_sources":[{"source_type":source,"enabled":true,"certificate_pem":pem}]
        })
    }

    fn resolve(document: &Value) -> Result<ResolvedCertificatePolicy, String> {
        let digest = marty_canonical_digest::canonical_digest(document).unwrap();
        resolve_certificate_policy_json(
            &document.to_string(),
            CertificatePolicyContext {
                organization_id: ORGANIZATION.into(),
                purpose: "CREDENTIAL_ISSUER".into(),
                profile: ProfileReference {
                    id: PROFILE.into(),
                    version: digest[7..].into(),
                    content_digest: digest,
                },
            },
        )
    }

    #[test]
    fn legacy_json_dtc_cannot_claim_the_canonical_icao_format() {
        let (root, _, now) = public_pss_chain();
        let policy = resolve(&profile(&root, "ROOT_CA")).unwrap();
        for result in [
            crate::dtc::verify_dtc_json_with_policy_at("{}", &policy, now),
            crate::dtc::verify_dtc_json_with_policy_and_status_at("{}", None, &policy, now),
        ] {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("ASN.1 DER DTCContentInfo"));
        }
    }

    #[test]
    fn governed_public_signed_chain_enforces_algorithms_key_sizes_depth_and_clock() {
        let (root, leaf, now) = public_pss_chain();
        let document = profile(&root, "ROOT_CA");
        let resolved = resolve(&document).unwrap();
        assert!(
            resolved
                .validate_chain_der_at(std::slice::from_ref(&leaf), now)
                .unwrap()
                .valid
        );
        for (field, value, expected) in [
            ("min_key_size_rsa", json!(4096), "RSA key"),
            ("min_key_size_ec", json!(384), "EC key"),
            ("max_chain_depth", json!(1), "maximum depth"),
            ("allowed_algorithms", json!(["ES256"]), "PS256"),
        ] {
            let mut changed = document.clone();
            changed[field] = value;
            let result = resolve(&changed)
                .unwrap()
                .validate_chain_der_at(std::slice::from_ref(&leaf), now)
                .unwrap();
            assert!(!result.valid, "{field}");
            assert!(
                result.errors.join("; ").contains(expected),
                "{field}: {:?}",
                result.errors
            );
        }
        let certificate = Certificate::from_der(&leaf).unwrap();
        let before = OffsetDateTime::from_unix_timestamp(
            certificate
                .tbs_certificate
                .validity
                .not_before
                .to_unix_duration()
                .as_secs() as i64
                - 120,
        )
        .unwrap();
        assert!(
            resolved
                .validate_chain_der_at(std::slice::from_ref(&leaf), before)
                .unwrap()
                .valid
        );
        let mut strict = document.clone();
        strict["time_policy"]["clock_skew_seconds"] = json!(0);
        assert!(
            !resolve(&strict)
                .unwrap()
                .validate_chain_der_at(&[leaf], before)
                .unwrap()
                .valid
        );
    }

    #[test]
    fn exact_non_self_signed_leaf_pin_has_explicit_self_signature_semantics() {
        let (_, leaf, now) = public_pss_chain();
        let pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &leaf).unwrap();
        let mut document = profile(&pem, "PINNED_ISSUER");
        document["max_chain_depth"] = json!(1);
        let resolved = resolve(&document).unwrap();
        assert!(
            resolved
                .validate_chain_der_at(std::slice::from_ref(&leaf), now)
                .unwrap()
                .valid
        );
        document["certificate_policy"]["direct_pin_self_signature"] = json!("REQUIRE");
        assert!(
            !resolve(&document)
                .unwrap()
                .validate_chain_der_at(&[leaf], now)
                .unwrap()
                .valid
        );
    }

    #[test]
    fn direct_pin_metadata_still_rejects_critical_and_duplicate_extensions() {
        let (_, leaf, now) = public_pss_chain();
        // Admission-only metadata mutations: these are not new signed-chain
        // vectors. Exact pinning must still enforce structural constraints.
        let mut certificate = Certificate::from_der(&leaf).unwrap();
        certificate
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: const_oid::ObjectIdentifier::new_unwrap("1.2.3.4.56789"),
                critical: true,
                extn_value: der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
            });
        let changed = certificate.to_der().unwrap();
        let pem = pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &changed)
            .unwrap();
        let resolved = resolve(&profile(&pem, "PINNED_ISSUER")).unwrap();
        let result = resolved.validate_chain_der_at(&[changed], now).unwrap();
        assert!(!result.valid);
        assert!(
            result.errors.join("; ").contains("critical"),
            "{:?}",
            result.errors
        );

        let mut certificate = Certificate::from_der(&leaf).unwrap();
        let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
        extensions.push(extensions[0].clone());
        let duplicate = certificate.to_der().unwrap();
        let pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &duplicate)
                .unwrap();
        assert!(resolve(&profile(&pem, "PINNED_ISSUER"))
            .unwrap_err()
            .contains("duplicate extensions"));

        // Typed callers can load pins directly, without the profile resolver.
        let config = ChainValidatorConfig::default()
            .with_validation_unix_nanos(now.unix_timestamp_nanos())
            .unwrap();
        let mut validator =
            ChainValidator::with_policy(config, resolved.validation_policy().clone()).unwrap();
        validator.add_trust_anchor_der(&duplicate).unwrap();
        let result = validator.validate_pinned_chain_der(&[duplicate]).unwrap();
        assert!(
            !result.valid && result.errors.join("; ").contains("duplicate extension"),
            "{result:?}"
        );
    }

    #[test]
    fn certificate_key_usage_optout_is_rejected_before_policy_binding() {
        let (root, _, _) = public_pss_chain();
        let document = profile(&root, "ROOT_CA");
        for legacy in [false, true] {
            let mut changed = document.clone();
            if legacy {
                changed.as_object_mut().unwrap().remove("require_key_usage");
                changed["validation_rules"] = json!({"require_key_usage":false});
            } else {
                changed["require_key_usage"] = json!(false);
            }
            assert!(resolve(&changed)
                .unwrap_err()
                .contains("require_key_usage must be true"));
        }
        let mut policy = resolve(&document).unwrap().validation_policy().clone();
        policy.require_key_usage = false;
        let error = ChainValidator::with_policy(ChainValidatorConfig::default(), policy)
            .err()
            .unwrap();
        assert!(error.to_string().contains("require_key_usage must be true"));
    }

    #[test]
    fn resolution_rejects_conflicts_unknown_controls_scope_changes_and_missing_migration() {
        let (root, _, _) = public_pss_chain();
        let document = profile(&root, "ROOT_CA");
        let mut changed = document.clone();
        changed["validation_rules"] = json!({"max_chain_depth":3});
        assert!(resolve(&changed).unwrap_err().contains("Conflicting"));
        let mut changed = document.clone();
        changed["certificate_policy"]["skip_signature"] = json!(true);
        assert!(resolve(&changed).is_err());
        let mut changed = document.clone();
        changed
            .as_object_mut()
            .unwrap()
            .remove("certificate_policy");
        assert!(resolve(&changed)
            .unwrap_err()
            .contains("explicitly configured"));
        let mut changed = document.clone();
        changed["trust_purposes"] = json!(["CREDENTIAL_ISSUER", "ATTESTATION_VERIFIER"]);
        changed["trust_sources"][0]["purposes"] = json!(["ATTESTATION_VERIFIER"]);
        assert!(resolve(&changed)
            .unwrap_err()
            .contains("no governed certificate authority"));
        let mut changed = document.clone();
        changed["revocation_services"]["auto_discover"] = json!(true);
        assert!(resolve(&changed).unwrap_err().contains("discovery"));
        let mut changed = document.clone();
        changed["trust_sources"][0]["url"] = json!("https://issuer.example/certificate");
        assert!(resolve(&changed).unwrap_err().contains("conflicting"));
        let mut changed = document.clone();
        changed["compliance_status"] = json!("SETUP_REQUIRED");
        assert!(resolve(&changed).unwrap_err().contains("SETUP_REQUIRED"));
        changed["compliance_status"] = json!("NEEDS_ATTENTION");
        assert!(resolve(&changed).is_ok());
        let good = resolve(&document).unwrap();
        good.require_no_external_authorization().unwrap();
        let mut changed = document.clone();
        changed["denied_issuers"] = json!(["did:example:denied-issuer"]);
        let owner_controlled = resolve(&changed).unwrap();
        assert!(owner_controlled
            .require_no_external_authorization()
            .unwrap_err()
            .contains("denied_issuers"));
        assert_ne!(
            good.provenance().policy_digest,
            owner_controlled.provenance().policy_digest
        );
        let mut context = CertificatePolicyContext {
            organization_id: ORGANIZATION.into(),
            purpose: "CREDENTIAL_ISSUER".into(),
            profile: good.provenance().profile.clone(),
        };
        context.organization_id = "another-organization".into();
        assert!(
            resolve_certificate_policy_json(&document.to_string(), context)
                .unwrap_err()
                .contains("mismatch")
        );
    }

    #[test]
    fn owner_contract_rejects_unknown_fields_and_source_purpose_expansion() {
        let (root, _, _) = public_pss_chain();
        let document = profile(&root, "ROOT_CA");
        for (field, value, expected) in [
            (
                "skip_certificate_checks",
                json!(true),
                "Unsupported TrustProfile field",
            ),
            (
                "supported_formats",
                json!(["MDOC", "MDOC"]),
                "Duplicate supported_formats",
            ),
            (
                "supported_formats",
                json!(["UNKNOWN"]),
                "Unsupported TrustProfile credential format",
            ),
            (
                "trust_purposes",
                json!(["CREDENTIAL_ISSUER", "CREDENTIAL_ISSUER"]),
                "Duplicate trust_purposes",
            ),
            (
                "trust_purposes",
                json!(["CREDENTIAL_ISSUER", "UNSUPPORTED_PURPOSE"]),
                "Unsupported trust_purposes",
            ),
            (
                "system_issuer_overrides",
                json!({"issuer":{"action":"DENY"}}),
                "system_issuer_overrides",
            ),
        ] {
            let mut changed = document.clone();
            changed[field] = value;
            assert!(resolve(&changed).unwrap_err().contains(expected), "{field}");
        }
        for (field, value, expected) in [
            (
                "skip_signature",
                json!(true),
                "Unsupported trust source field",
            ),
            (
                "purposes",
                json!(["CREDENTIAL_ISSUER", "ATTESTATION_VERIFIER"]),
                "exceed profile authority",
            ),
            (
                "did_resolution",
                json!({"allow_public_fallback":true}),
                "Unresolved certificate trust source field",
            ),
        ] {
            let mut changed = document.clone();
            changed["trust_sources"][0][field] = value;
            assert!(resolve(&changed).unwrap_err().contains(expected), "{field}");
        }
        let mut compatible = document.clone();
        compatible["profile_type"] = json!("CUSTOM");
        compatible["system_issuer_overrides"] = json!({});
        compatible["trust_purposes"] = json!(["CREDENTIAL_ISSUER", "ATTESTATION_VERIFIER"]);
        compatible["trust_sources"][0]["purposes"] = json!(["CREDENTIAL_ISSUER"]);
        for field in [
            "min_key_size_rsa",
            "min_key_size_ec",
            "require_key_usage",
            "max_chain_depth",
            "allow_self_signed",
        ] {
            compatible.as_object_mut().unwrap().remove(field);
        }
        let resolved = resolve(&compatible).unwrap();
        assert_eq!(
            resolved.validation_policy(),
            resolve(&document).unwrap().validation_policy()
        );
    }

    #[test]
    fn supplied_revocation_evidence_is_parsed_before_material_binding() {
        let (root, _, _) = public_pss_chain();
        let mut document = profile(&root, "ROOT_CA");
        document["revocation_services"]["enabled_methods"] = json!(["CRL", "OCSP"]);
        let required = resolve(&document).unwrap();
        assert!(required.requires_certificate_revocation_evidence());
        assert!(required.certificate_revocation_hard_fail());
        document["revocation_policy"]["check_mode"] = json!("SOFT_FAIL");
        let soft = resolve(&document).unwrap();
        assert!(soft.requires_certificate_revocation_evidence());
        assert!(!soft.certificate_revocation_hard_fail());
        document["revocation_policy"]["check_mode"] = json!("SKIP");
        let skipped = resolve(&document).unwrap();
        assert!(!skipped.requires_certificate_revocation_evidence());
        assert!(!skipped.certificate_revocation_hard_fail());
        for policy in [required, soft, skipped] {
            assert!(policy
                .clone()
                .with_revocation_evidence(vec![vec![0x30, 0x00]], vec![])
                .unwrap_err()
                .contains("Invalid CRL evidence"));
            assert!(policy
                .with_revocation_evidence(vec![], vec![vec![0x30, 0x00]])
                .unwrap_err()
                .contains("Invalid OCSP evidence"));
        }
    }

    #[test]
    fn public_and_internal_owner_profile_metadata_is_accepted_without_granting_authorization() {
        let (root, _, _) = public_pss_chain();
        let mut document = profile(&root, "ROOT_CA");
        // Mirrors profile_response plus internal issuer_relationships and the
        // control-plane's resolved_verification_methods projection. These are
        // owner-authorized inputs, not a separate certificate trust shortcut.
        let owner_fields = json!({
            "name":"Governed mdoc issuers", "description":"Owner certificate policy",
            "status":"active", "profile_type":"CUSTOM", "compliance_status":"COMPLIANT",
            "trust_purposes":["CREDENTIAL_ISSUER", "PRESENTATION_VERIFIER"], "trusted_assertion_formats":["X509_CERTIFICATE"],
            "allowed_issuers":["did:example:issuer"], "denied_issuers":[], "system_issuer_overrides":{},
            "compatible_compliance_codes":["CUSTOM"],
            "verification_policy_set_id":"00000000-0000-0000-0000-000000000003",
            "auto_generated":false, "created_at":"2026-12-01T00:00:00Z", "updated_at":"2026-12-13T12:00:00Z",
            "issuer_relationships":[{
                "issuer_id":"did:example:issuer", "trust_level":100, "relationship_status":"TRUSTED",
                "compliance_status":"COMPLIANT", "accreditations":[],
                "valid_from":"2026-12-01T00:00:00Z", "verification_keys":[]
            }],
            "resolved_verification_methods":[]
        });
        document
            .as_object_mut()
            .unwrap()
            .extend(owner_fields.as_object().unwrap().clone());
        document["trust_sources"][0]["description"] = json!("Configured root");
        document["trust_sources"][0]["pinned_certificates"] = json!([]);
        document["trust_sources"][0]["purposes"] = json!(["CREDENTIAL_ISSUER"]);
        document["revocation_services"]["auto_discover"] = json!(false);
        document["revocation_services"]["merge_discovered"] = json!(false);
        let resolved = resolve(&document).unwrap();
        assert_eq!(resolved.roots_pem().len(), 1);
        assert_eq!(
            resolved.provenance().profile.content_digest,
            marty_canonical_digest::canonical_digest(&document).unwrap()
        );
        let error = resolved.require_no_external_authorization().unwrap_err();
        assert!(
            error.contains("issuer_relationships") && error.contains("verification_policy_set_id")
        );
    }

    #[test]
    fn canonical_and_legacy_equivalent_controls_have_same_effective_digest() {
        let (root, _, _) = public_pss_chain();
        let document = profile(&root, "ROOT_CA");
        let mut legacy = document.clone();
        legacy["time_policy"] = json!({"max_clock_skew_seconds":300,"credential_freshness_hours":null,"require_not_before":true,"require_expiration":true});
        legacy["revocation_policy"] = json!({"check_mode":"HARD_FAIL","check_crl":false,"check_ocsp":false,"check_status_list":false,"offline_grace_period_hours":0,"cache_ttl_seconds":300});
        let canonical = resolve(&document).unwrap();
        let legacy = resolve(&legacy).unwrap();
        assert_eq!(
            canonical.provenance().policy_digest,
            legacy.provenance().policy_digest
        );
        assert_eq!(
            canonical.provenance().material_digest,
            legacy.provenance().material_digest
        );
        assert_ne!(
            canonical.provenance().profile.content_digest,
            legacy.provenance().profile.content_digest
        );
    }

    #[test]
    fn named_eddsa_variants_do_not_authorize_each_other() {
        let (root, _, _) = public_pss_chain();
        let mut document = profile(&root, "ROOT_CA");
        document["allowed_algorithms"] = json!(["Ed25519"]);
        let resolved = resolve(&document).unwrap();
        assert!(resolved.allows_signature_algorithm("Ed25519"));
        assert!(!resolved.allows_signature_algorithm("Ed448"));
        assert!(!resolved.allows_signature_algorithm("EdDSA"));
        document["allowed_algorithms"] = json!(["EdDSA"]);
        let resolved = resolve(&document).unwrap();
        assert!(
            resolved.allows_signature_algorithm("Ed25519")
                && resolved.allows_signature_algorithm("Ed448")
        );
    }

    #[test]
    fn signed_mdoc_uses_governed_policy_and_returns_exact_provenance() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let bytes = STANDARD
            .decode(fixture["response_b64"].as_str().unwrap())
            .unwrap();
        let transcript = STANDARD
            .decode(fixture["transcript_b64"].as_str().unwrap())
            .unwrap();
        let response: isomdl::definitions::device_response::DeviceResponse =
            isomdl::cbor::from_slice(&bytes).unwrap();
        let document = response.documents.as_ref().unwrap().first().unwrap();
        let mso: isomdl::definitions::helpers::Tag24<isomdl::definitions::Mso> =
            isomdl::cbor::from_slice(document.issuer_signed.issuer_auth.payload.as_ref().unwrap())
                .unwrap();
        let validity = mso.into_inner().validity_info;
        let now = validity.valid_from + time::Duration::seconds(60);
        let mut document = profile(
            fixture["certificate_pem"].as_str().unwrap(),
            "PINNED_ISSUER",
        );
        document["allow_self_signed"] = json!(true);
        let resolved = resolve(&document).unwrap();
        let result = crate::mdoc::verify_mdoc_presentation_with_policy_at(
            &bytes,
            &transcript,
            &resolved,
            now,
        );
        assert!(
            result.issuer_signature_valid
                && result.issuer_trusted
                && result.device_authentication_valid,
            "{:?}",
            result.error
        );
        assert_eq!(
            result.certificate_policy.as_ref(),
            Some(resolved.provenance())
        );
        let (diagnostics, proof) = crate::mdoc::authenticate_single_mdoc_with_policy_at(
            &bytes,
            &transcript,
            &resolved,
            now,
        )
        .unwrap();
        assert_eq!(diagnostics, result);
        let proof = proof.unwrap();
        assert!(proof.issuer_leaf_der().is_some());
        assert!(!proof.declares_status());
        assert!(proof.prepare_status_requests().unwrap().is_empty());
        assert!(proof.revalidate_at(now).is_ok());
        assert!(proof
            .revalidate_at(now - time::Duration::seconds(1))
            .is_err());
        let expired = validity.valid_until + time::Duration::seconds(301);
        assert!(proof.revalidate_at(expired).is_err());

        let (wrong_transcript, rejected) =
            crate::mdoc::authenticate_single_mdoc_with_policy_at(&bytes, &[0x80], &resolved, now)
                .unwrap();
        assert!(rejected.is_none());
        assert!(wrong_transcript.issuer_signature_valid && wrong_transcript.issuer_trusted);
        assert!(!wrong_transcript.device_authentication_valid);
        assert!(wrong_transcript.certificate_policy.is_none());
        document["allowed_algorithms"] = json!(["ES384"]);
        let (denied, proof) = crate::mdoc::authenticate_single_mdoc_with_policy_at(
            &bytes,
            &transcript,
            &resolve(&document).unwrap(),
            now,
        )
        .unwrap();
        assert!(proof.is_none());
        assert!(!denied.issuer_trusted);
        assert!(denied.certificate_policy.is_none());
    }
}
