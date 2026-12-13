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
    clock_skew_seconds: u32,
    max_credential_age_seconds: Option<u64>,
    freshness_window_seconds: Option<u64>,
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
    profile_type: String,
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
    pub fn requires_credential_status(&self) -> bool {
        self.revocation.check_status_list && self.revocation.check_mode != RevocationMode::Skip
    }
    pub fn credential_status_hard_fail(&self) -> bool {
        self.requires_credential_status() && self.revocation.check_mode == RevocationMode::HardFail
    }
    /// Prefer this exact unit for canonical protocol cache policies.
    pub fn credential_status_cache_duration_seconds(&self) -> u64 {
        self.revocation.cache_ttl_seconds
    }
    /// Legacy adapter projection; rounds down so it cannot extend a cache lifetime.
    pub fn credential_status_cache_duration_hours(&self) -> u16 {
        (self.revocation.cache_ttl_seconds / 3600).min(u64::from(u16::MAX)) as u16
    }
    pub fn credential_status_offline_grace_period_hours(&self) -> u16 {
        (self.revocation.offline_grace_period_seconds / 3600).min(u64::from(u16::MAX)) as u16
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
        let maximum = self
            .time_policy
            .max_credential_age_seconds
            .into_iter()
            .chain(self.time_policy.freshness_window_seconds)
            .min();
        let Some(maximum) = maximum else {
            return Ok(());
        };
        let issued_at =
            issued_at.ok_or("Credential freshness requires authenticated issuance time")?;
        let elapsed = now.unix_timestamp_nanos() - issued_at.unix_timestamp_nanos();
        let skew = i128::from(self.time_policy.clock_skew_seconds) * 1_000_000_000;
        if elapsed < -skew || elapsed > i128::from(maximum) * 1_000_000_000 + skew {
            return Err("Credential issuance time does not satisfy governed freshness".into());
        }
        Ok(())
    }
    /// Apply the governed credential window without ambient-clock reads.
    pub fn validate_credential_window(
        &self,
        not_before: Option<OffsetDateTime>,
        expires: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        if self.time_policy.require_not_before && not_before.is_none() {
            return Err("Credential requires authenticated not-before time".into());
        }
        if self.time_policy.require_expiration && expires.is_none() {
            return Err("Credential requires authenticated expiration time".into());
        }
        if not_before
            .zip(expires)
            .is_some_and(|(start, end)| start > end)
        {
            return Err("Credential validity window is contradictory".into());
        }
        let skew = i128::from(self.time_policy.clock_skew_seconds) * 1_000_000_000;
        if not_before
            .is_some_and(|start| start.unix_timestamp_nanos() - now.unix_timestamp_nanos() > skew)
        {
            return Err("Credential is not yet valid under the governed clock policy".into());
        }
        if expires.is_some_and(|end| now.unix_timestamp_nanos() - end.unix_timestamp_nanos() > skew)
        {
            return Err("Credential has expired under the governed clock policy".into());
        }
        Ok(())
    }

    pub fn require_format(&self, format: &str) -> Result<(), String> {
        if !self
            .supported_formats
            .iter()
            .any(|allowed| allowed == format)
        {
            return Err(format!(
                "TrustProfile does not authorize certificate format {format}"
            ));
        }
        let compatible = match self.profile_type.as_str() {
            "ICAO" => matches!(format, "ICAO_EMRTD" | "ICAO_DTC" | "VDS_NC"),
            "AAMVA" => format == "MDOC",
            "EUDI" => matches!(format, "MDOC" | "SD_JWT_VC" | "VC_JWT" | "JSON_LD"),
            "CUSTOM" => true,
            _ => false,
        };
        if compatible {
            Ok(())
        } else {
            Err("Certificate format is incompatible with profile_type".into())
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
        // Parse immediately; authentication remains certificate-bound at validation.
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
        self.validator_with_roots_at(time, &self.roots_der)
    }

    fn validator_with_roots_at(
        &self,
        time: OffsetDateTime,
        roots: &[Vec<u8>],
    ) -> Result<ChainValidator, String> {
        let config = ChainValidatorConfig {
            check_crl: self.revocation.check_crl,
            check_ocsp: self.revocation.check_ocsp,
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
        for root in roots {
            validator
                .add_trust_anchor_der(root)
                .map_err(|error| error.to_string())?;
        }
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

    /// Restrict candidate selection without relabeling a configured root as presented.
    pub(crate) fn validate_chain_to_root_at(
        &self,
        chain: &[Vec<u8>],
        root: &[u8],
        time: OffsetDateTime,
    ) -> Result<ChainValidationResult, String> {
        if !self.roots_der.iter().any(|candidate| candidate == root) {
            return Err("Root is not authorized by this TrustProfile".into());
        }
        self.validator_with_roots_at(time, &[root.to_vec()])?
            .validate_chain_der(chain)
            .map_err(|error| error.to_string())
    }

    /// Apply the same engine policy to a status signer whose authority was
    /// established by an authenticated MSO delegation/IACA selection.
    pub(crate) fn validate_status_chain_at(
        &self,
        chain: &[Vec<u8>],
        authority: &[u8],
        time: OffsetDateTime,
    ) -> Result<(), String> {
        let config = ChainValidatorConfig::default()
            .with_validation_unix_nanos(time.unix_timestamp_nanos())
            .map_err(|error| error.to_string())?;
        let mut validator = ChainValidator::with_policy(config, self.policy.clone())
            .map_err(|error| error.to_string())?;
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
        || context.profile.id.len() > 128
        || !context
            .profile
            .id
            .starts_with(|character: char| character.is_ascii_alphanumeric())
        || !context
            .profile
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
        || context.organization_id.is_empty()
        || context.organization_id.len() > 128
        || context.profile.version.is_empty()
        || context.profile.version.len() > 64
        || !context
            .profile
            .version
            .starts_with(|character: char| character.is_ascii_alphanumeric())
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
    // This compiler currently serves credential verification, not machine attestation.
    if context.purpose != "CREDENTIAL_ISSUER" {
        return Err("Unsupported certificate policy purpose".into());
    }
    if profile.get("status").and_then(Value::as_str) != Some("active") {
        return Err("TrustProfile is not active".into());
    }
    let profile_type = profile
        .get("profile_type")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "ICAO" | "AAMVA" | "EUDI" | "CUSTOM"))
        .ok_or("Unsupported or missing TrustProfile profile_type")?
        .to_owned();
    if !matches!(
        profile.get("compliance_status").and_then(Value::as_str),
        Some("COMPLIANT" | "NEEDS_ATTENTION")
    ) {
        return Err("TrustProfile is not ready for governed verification".into());
    }
    let purposes = match profile.get("trust_purposes") {
        None | Some(Value::Null) => vec!["CREDENTIAL_ISSUER".into()],
        value => purposes(value, "trust_purposes")?,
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
        settings.insert(
            field.into(),
            canonical
                .or(legacy)
                .cloned()
                .ok_or_else(|| format!("Missing governed certificate setting {field}"))?,
        );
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
    policy.max_clock_skew_seconds = time_policy.clock_skew_seconds;
    policy.validate()?;
    let revocation = resolve_revocation_policy(profile)?;
    for field in ["revocation_profile_id", "verification_policy_set_id"] {
        if profile.get(field).is_some_and(|value| !value.is_null()) {
            return Err(format!("Unresolved certificate policy reference {field}"));
        }
    }
    // These require an issuer-identity/policy-set adapter, not certificate-name guesses.
    for field in [
        "allowed_issuers",
        "denied_issuers",
        "system_issuer_overrides",
    ] {
        if profile.get(field).is_some_and(nonempty) {
            return Err(format!(
                "Unsupported certificate issuer restriction {field}"
            ));
        }
    }
    let policy_digest = marty_canonical_digest::canonical_digest(&json!({
        "contract":"marty.certificate-policy/v1", "policy":policy, "time_policy":time_policy,
        "revocation_policy":revocation, "supported_formats":supported_formats, "profile_type":profile_type, "purpose":context.purpose,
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
        profile_type,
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

fn nonempty(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
        Value::String(value) => !value.is_empty(),
        _ => true,
    }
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
            // Known service-owned legacy representation and non-certificate projections.
            "validation_rules",
            "issuer_relationships",
            "verification_methods",
        ],
        "TrustProfile",
    )
}

fn purposes(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let values = strings(value, field)?;
    if values.iter().any(|value| {
        !matches!(
            value.as_str(),
            "CREDENTIAL_ISSUER"
                | "MACHINE_IDENTITY_CA"
                | "MANUFACTURER_ENDORSER"
                | "ATTESTATION_VERIFIER"
                | "DEPLOYMENT_AUTHORITY"
                | "EVIDENCE_SIGNER"
                | "PRESENTATION_VERIFIER"
        )
    }) {
        return Err(format!("Unsupported {field}"));
    }
    Ok(values)
}

fn optional_integer(values: &Map<String, Value>, field: &str) -> Result<Option<u64>, String> {
    match values.get(field) {
        None => Ok(None),
        Some(Value::Null)
            if matches!(
                field,
                "max_credential_age_seconds"
                    | "freshness_window_seconds"
                    | "credential_freshness_hours"
            ) =>
        {
            Ok(None)
        }
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{field} must be an unsigned integer")),
    }
}

fn optional_boolean(values: &Map<String, Value>, field: &str) -> Result<Option<bool>, String> {
    match values.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("{field} must be a boolean")),
    }
}

fn reconcile<T: Copy + PartialEq>(
    canonical: Option<T>,
    legacy: Option<T>,
    field: &str,
) -> Result<Option<T>, String> {
    if canonical
        .zip(legacy)
        .is_some_and(|(left, right)| left != right)
    {
        return Err(format!("Conflicting canonical and legacy {field}"));
    }
    Ok(canonical.or(legacy))
}

fn hours_as_seconds(values: &Map<String, Value>, field: &str) -> Result<Option<u64>, String> {
    optional_integer(values, field)?
        .map(|value| {
            value
                .checked_mul(3600)
                .ok_or_else(|| format!("{field} is out of range"))
        })
        .transpose()
}

fn resolve_time_policy(value: Option<&Value>) -> Result<CertificateTimePolicy, String> {
    let empty = Map::new();
    let values = match value {
        None => &empty,
        Some(value) => value.as_object().ok_or("time_policy must be an object")?,
    };
    closed_fields(
        values,
        &[
            "clock_skew_seconds",
            "max_credential_age_seconds",
            "require_freshness",
            "freshness_window_seconds",
            "max_clock_skew_seconds",
            "credential_freshness_hours",
            "require_not_before",
            "require_expiration",
        ],
        "time_policy",
    )?;
    let skew = reconcile(
        optional_integer(values, "clock_skew_seconds")?,
        optional_integer(values, "max_clock_skew_seconds")?,
        "clock skew",
    )?
    .unwrap_or(300);
    if skew > 3600 {
        return Err("Certificate clock skew exceeds the protocol's one-hour bound".into());
    }
    let canonical_age = optional_integer(values, "max_credential_age_seconds")?;
    let legacy_age = hours_as_seconds(values, "credential_freshness_hours")?;
    if values.contains_key("max_credential_age_seconds")
        && values.contains_key("credential_freshness_hours")
        && canonical_age != legacy_age
    {
        return Err("Conflicting canonical and legacy credential age".into());
    }
    let maximum = reconcile(canonical_age, legacy_age, "credential age")?;
    let freshness = optional_integer(values, "freshness_window_seconds")?;
    let requires_freshness = optional_boolean(values, "require_freshness")?.unwrap_or(false);
    if requires_freshness && freshness.is_none() {
        return Err("Freshness requires freshness_window_seconds".into());
    }
    if maximum
        .into_iter()
        .chain(freshness)
        .any(|seconds| seconds == 0 || seconds > i64::MAX as u64)
    {
        return Err("Credential age/freshness must be a positive supported duration".into());
    }
    // A dormant freshness window is retained only in the full profile digest.
    Ok(CertificateTimePolicy {
        clock_skew_seconds: skew as u32,
        max_credential_age_seconds: maximum,
        freshness_window_seconds: requires_freshness.then_some(freshness).flatten(),
        require_not_before: optional_boolean(values, "require_not_before")?.unwrap_or(true),
        require_expiration: optional_boolean(values, "require_expiration")?.unwrap_or(true),
    })
}

fn resolve_revocation_policy(
    profile: &Map<String, Value>,
) -> Result<CertificateRevocationPolicy, String> {
    let empty = Map::new();
    let values = match profile.get("revocation_policy") {
        None => &empty,
        Some(value) => value
            .as_object()
            .ok_or("revocation_policy must be an object")?,
    };
    closed_fields(
        values,
        &[
            "check_mode",
            "cache_ttl_seconds",
            "check_crl",
            "check_ocsp",
            "check_status_list",
            "offline_grace_period_hours",
            "cache_duration_hours",
        ],
        "revocation_policy",
    )?;
    let check_mode: RevocationMode = serde_json::from_value(
        values
            .get("check_mode")
            .cloned()
            .unwrap_or(json!("HARD_FAIL")),
    )
    .map_err(|error| format!("Invalid revocation check_mode: {error}"))?;
    let services = match profile.get("revocation_services") {
        None => &empty,
        Some(value) => value
            .as_object()
            .ok_or("revocation_services must be an object")?,
    };
    closed_fields(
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
    for flag in ["auto_discover", "merge_discovered"] {
        if optional_boolean(services, flag)?.unwrap_or(false) {
            return Err(format!("Unresolved revocation_services {flag}"));
        }
    }
    for field in ["crl_endpoints", "ocsp_urls", "status_list_urls"] {
        if let Some(value) = services.get(field) {
            if !value.as_array().is_some_and(Vec::is_empty) {
                return Err(format!(
                    "Configured {field} requires an authenticated source-bound evidence adapter"
                ));
            }
        }
    }
    let methods = services
        .get("enabled_methods")
        .map(|value| {
            let values = value.as_array().ok_or("enabled_methods must be an array")?;
            let mut result = std::collections::BTreeSet::new();
            for value in values {
                let method = value
                    .as_str()
                    .filter(|method| matches!(*method, "CRL" | "OCSP" | "STATUS_LIST"))
                    .ok_or("Unsupported revocation method")?;
                if !result.insert(method) {
                    return Err("Duplicate revocation method");
                }
            }
            Ok(result)
        })
        .transpose()?;
    let method = |canonical: &str, legacy: &str| {
        reconcile(
            methods.as_ref().map(|methods| methods.contains(canonical)),
            optional_boolean(values, legacy)?,
            legacy,
        )
        .map(|enabled| enabled.unwrap_or(false))
    };
    let check_crl = method("CRL", "check_crl")?;
    let check_ocsp = method("OCSP", "check_ocsp")?;
    let check_status_list = method("STATUS_LIST", "check_status_list")?;
    let enabled = check_crl || check_ocsp || check_status_list;
    if check_mode == RevocationMode::Skip && enabled {
        return Err("SKIP revocation policy conflicts with enabled revocation checks".into());
    }
    if check_mode != RevocationMode::Skip && !enabled {
        return Err("Revocation policy requires explicit enabled methods or SKIP".into());
    }
    let cache_ttl_seconds = reconcile(
        optional_integer(values, "cache_ttl_seconds")?,
        hours_as_seconds(values, "cache_duration_hours")?,
        "revocation cache duration",
    )?
    .unwrap_or(300);
    let offline_grace_period_seconds =
        hours_as_seconds(values, "offline_grace_period_hours")?.unwrap_or(0);
    if cache_ttl_seconds > i64::MAX as u64 || offline_grace_period_seconds > i64::MAX as u64 {
        return Err("Revocation duration is out of range".into());
    }
    Ok(CertificateRevocationPolicy {
        check_mode,
        check_crl,
        check_ocsp,
        check_status_list,
        offline_grace_period_seconds,
        cache_ttl_seconds,
    })
}

fn strings(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let values = value
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{field} must be an array"))?;
    if values.is_empty() || values.len() > 128 {
        return Err(format!("{field} must be a bounded nonempty array"));
    }
    let result = values
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|text| !text.is_empty() && text.len() <= 128)
                .map(str::to_owned)
                .ok_or_else(|| format!("Invalid {field} member"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if result
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != result.len()
    {
        return Err(format!("Duplicate {field} member"));
    }
    Ok(result)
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
            ],
            "trust source",
        )?;
        if let Some(value) = source.get("purposes").filter(|value| !value.is_null()) {
            let source_purposes = purposes(Some(value), "trust source purposes")?;
            if source_purposes
                .iter()
                .any(|purpose| !profile_purposes.contains(purpose))
            {
                return Err("Trust source purposes exceed profile authority".into());
            }
            if !source_purposes.iter().any(|allowed| allowed == purpose) {
                continue;
            }
        }
        if source.get("enabled") == Some(&Value::Bool(false)) {
            continue;
        }
        if source
            .get("enabled")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err("Invalid trust source enabled flag".into());
        }
        for field in [
            "issuer_did",
            "organization_id",
            "verification_method_ids",
            "did_resolution",
            "url",
            "registry_sync",
            "registry_sync_token",
            "registry_entries",
        ] {
            if source.get(field).is_some_and(nonempty) {
                return Err(format!("Unresolved certificate trust source field {field}"));
            }
        }
        let (pems, ders) = match source.get("source_type").and_then(Value::as_str) {
            Some("ROOT_CA") => (&mut roots, &mut roots_der),
            Some("PINNED_ISSUER") => (&mut pins, &mut pins_der),
            _ => return Err("Unsupported enabled certificate trust source".into()),
        };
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

    fn profile() -> Value {
        let signed: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        json!({
            "id":"00000000-0000-4000-8000-000000000001", "organization_id":"00000000-0000-4000-8000-000000000002",
            "status":"active", "name":"Certificate policy fixture", "profile_type":"CUSTOM", "compliance_status":"COMPLIANT",
            "trust_purposes":["CREDENTIAL_ISSUER"], "supported_formats":["MDOC"],
            "trust_sources":[{"source_type":"PINNED_ISSUER", "certificate_pem":signed["certificate_pem"]}],
            "allowed_algorithms":["ES256"], "min_key_size_rsa":2048, "min_key_size_ec":256,
            "require_key_usage":true, "max_chain_depth":5, "allow_self_signed":true,
            "certificate_policy":{"trust_anchor_validity":"ALWAYS", "trust_anchor_constraints":"ALWAYS", "direct_pin_self_signature":"NOT_REQUIRED"},
            "time_policy":{"clock_skew_seconds":0, "max_credential_age_seconds":null, "require_freshness":false},
            "revocation_policy":{"check_mode":"SKIP", "cache_ttl_seconds":301},
            "revocation_services":{"enabled_methods":[]}
        })
    }

    fn resolve(value: &Value) -> Result<ResolvedCertificatePolicy, String> {
        let digest = marty_canonical_digest::canonical_digest(value)?;
        resolve_certificate_policy_json(
            &value.to_string(),
            CertificatePolicyContext {
                organization_id: value["organization_id"].as_str().unwrap().into(),
                purpose: "CREDENTIAL_ISSUER".into(),
                profile: ProfileReference {
                    id: value["id"].as_str().unwrap().into(),
                    version: digest[7..].into(),
                    content_digest: digest,
                },
            },
        )
    }

    #[test]
    fn canonical_policy_preserves_exact_seconds_and_immutable_binding() {
        let mut value = profile();
        value["time_policy"]["max_credential_age_seconds"] = json!(301);
        value["time_policy"]["require_freshness"] = json!(true);
        value["time_policy"]["freshness_window_seconds"] = json!(61);
        let snapshot = resolve(&value).unwrap();
        let provenance = snapshot.provenance().clone();
        let now = OffsetDateTime::from_unix_timestamp(1_797_163_200).unwrap();
        assert_eq!(snapshot.credential_status_cache_duration_seconds(), 301);
        assert!(snapshot
            .validate_credential_issued_at(Some(now - time::Duration::seconds(61)), now)
            .is_ok());
        assert!(snapshot
            .validate_credential_issued_at(Some(now - time::Duration::seconds(62)), now)
            .is_err());
        assert!(snapshot.validate_credential_issued_at(None, now).is_err());
        value["max_chain_depth"] = json!(2);
        let changed = resolve(&value).unwrap();
        assert_ne!(
            changed.provenance().profile.content_digest,
            provenance.profile.content_digest
        );
        assert_ne!(changed.provenance().policy_digest, provenance.policy_digest);
        assert_eq!(snapshot.provenance(), &provenance);
    }

    #[test]
    fn canonical_and_known_legacy_settings_agree_or_fail_closed() {
        let canonical = profile();
        let mut legacy = canonical.clone();
        legacy["time_policy"] = json!({"max_clock_skew_seconds":0, "credential_freshness_hours":null, "require_not_before":true, "require_expiration":true});
        legacy["revocation_policy"] = json!({"check_mode":"SKIP", "check_ocsp":false,"check_crl":false,"check_status_list":false,"offline_grace_period_hours":0,"cache_ttl_seconds":301});
        assert_eq!(
            resolve(&canonical).unwrap().provenance().policy_digest,
            resolve(&legacy).unwrap().provenance().policy_digest
        );
        legacy["time_policy"]["clock_skew_seconds"] = json!(1);
        assert!(resolve(&legacy).unwrap_err().contains("Conflicting"));
        legacy["time_policy"]["clock_skew_seconds"] = json!(0);
        legacy["time_policy"]["max_credential_age_seconds"] = Value::Null;
        legacy["time_policy"]["credential_freshness_hours"] = json!(1);
        assert!(resolve(&legacy).unwrap_err().contains("Conflicting"));
        let mut changed = canonical.clone();
        changed["revocation_services"]["enabled_methods"] = json!(["OCSP"]);
        assert!(resolve(&changed).unwrap_err().contains("SKIP"));
        changed = canonical.clone();
        changed["revocation_services"]["ocsp_urls"] = json!(["https://issuer.example/status"]);
        assert!(resolve(&changed).unwrap_err().contains("source-bound"));
        changed = canonical;
        changed["certificate_policy"]["unknown_choice"] = json!(true);
        assert!(resolve(&changed).is_err());
    }

    #[test]
    fn source_purpose_narrows_profile_authority_and_required_controls_fail_closed() {
        let mut value = profile();
        value["trust_purposes"] = json!(["CREDENTIAL_ISSUER", "MACHINE_IDENTITY_CA"]);
        value["trust_sources"][0]["purposes"] = json!(["MACHINE_IDENTITY_CA"]);
        assert!(resolve(&value)
            .unwrap_err()
            .contains("no governed certificate authority"));
        value["trust_sources"][0]["purposes"] = json!(["CREDENTIAL_ISSUER"]);
        assert!(resolve(&value).is_ok());
        value.as_object_mut().unwrap().remove("require_key_usage");
        assert!(resolve(&value).unwrap_err().contains("Missing governed"));
        let mut value = profile();
        value["status"] = json!("ACTIVE");
        assert!(resolve(&value).is_err());
        value["status"] = json!("active");
        value["compliance_status"] = json!("SETUP_REQUIRED");
        assert!(resolve(&value).is_err());
    }

    #[test]
    fn governed_public_mdoc_uses_the_selected_pin_and_records_success_only() {
        let signed: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let response = STANDARD
            .decode(signed["response_b64"].as_str().unwrap())
            .unwrap();
        let transcript = STANDARD
            .decode(signed["transcript_b64"].as_str().unwrap())
            .unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_797_163_200).unwrap();
        let policy = resolve(&profile()).unwrap();
        let result = crate::mdoc::verify_mdoc_presentation_with_policy_at(
            &response,
            &transcript,
            &policy,
            now,
        );
        assert!(
            result.issuer_signature_valid
                && result.issuer_trusted
                && result.device_authentication_valid,
            "{result:?}"
        );
        assert_eq!(
            result.certificate_policy.as_ref(),
            Some(policy.provenance())
        );
        let mut other = profile();
        other["allowed_algorithms"] = json!(["ES384"]);
        let result = crate::mdoc::verify_mdoc_presentation_with_policy_at(
            &response,
            &transcript,
            &resolve(&other).unwrap(),
            now,
        );
        assert!(!result.issuer_trusted);
        assert!(result.certificate_policy.is_none());
    }
}
