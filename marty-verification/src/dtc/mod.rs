//! Digital Travel Credential helpers exposed via Python bindings.
//!
//! These helpers operate on JSON blobs that mirror the Python/proto shapes for
//! DTC creation, remote-signature preparation/assembly, and verification. They
//! normalize data groups (base64), compute canonical payloads, and verify
//! externally signed records.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::certificate_policy::ResolvedCertificatePolicy;
use crate::error::{codes as error_codes, VerificationError, VerificationResult};
use crate::verification::ChainValidator;
use base64::{engine::general_purpose, Engine as _};
use chrono::{DateTime, Utc};
use const_oid::{db::rfc5280::ID_CE_EXT_KEY_USAGE, ObjectIdentifier};
use der::Decode;
use iref::IriBuf;
use p256::ecdsa::Signature as P256Signature;
use p384::ecdsa::Signature as P384Signature;
use serde::{ser::SerializeStruct, Deserialize, Serialize, Serializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoRef;
use x509_cert::{ext::pkix::ExtendedKeyUsage, Certificate};

// These provenance types are shared by governed status integrations. Re-export
// them here so DTC callers do not need to depend on the Open Badges module path.
pub use crate::open_badges::{ArtifactProvenance, StatusAuthorityProvenance};

const DTC_SIGNER_EKU_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.136.1.1.12.1");
const MAX_STATUS_IDENTIFIER_CHARS: usize = 256;
const MAX_STATUS_SOURCE_CHARS: usize = 4096;

/// Explicit outcome of a DTC verification check.
///
/// `passed` remains in the JSON result as a compatibility projection. Callers
/// must use `outcome` to distinguish a failed check from one that was not
/// performed or could not use the supplied evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DtcVerificationCheckOutcome {
    Passed,
    Failed,
    NotPerformed,
    Error,
}

/// Current DTC lifecycle status established by verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DtcRevocationStatus {
    Good,
    Revoked,
    Unknown,
}

/// Status returned by a governed DTC lifecycle source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DtcCurrentStatus {
    Good,
    Revoked,
}

/// Current DTC/eMRTD lifecycle evidence admitted by a trusted orchestrator.
///
/// This type is intentionally not deserializable from the credential or JSON
/// verification request. The orchestrator must authenticate an appropriate
/// domestic or international issuing-authority source, apply its governed trust
/// profile, and then construct this context with immutable resolver/software
/// provenance. Core still enforces exact credential binding and freshness.
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedDtcStatus {
    dtc_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_number: Option<String>,
    status: DtcCurrentStatus,
    checked_at: DateTime<Utc>,
    fresh_until: DateTime<Utc>,
    source: String,
    authority_provenance: StatusAuthorityProvenance,
}

impl AuthenticatedDtcStatus {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dtc_id: impl Into<String>,
        document_number: Option<String>,
        status: DtcCurrentStatus,
        checked_at: DateTime<Utc>,
        fresh_until: DateTime<Utc>,
        source: impl Into<String>,
        authority_provenance: StatusAuthorityProvenance,
    ) -> Result<Self, String> {
        let evidence = Self {
            dtc_id: dtc_id.into(),
            document_number,
            status,
            checked_at,
            fresh_until,
            source: source.into(),
            authority_provenance,
        };
        validate_status_identifier("DTC ID", &evidence.dtc_id)?;
        if let Some(document_number) = evidence.document_number.as_deref() {
            validate_status_identifier("document number", document_number)?;
        }
        validate_status_source(&evidence.source)?;
        if evidence.fresh_until <= evidence.checked_at {
            return Err("DTC status fresh_until must be later than checked_at".to_string());
        }
        Ok(evidence)
    }

    pub fn dtc_id(&self) -> &str {
        &self.dtc_id
    }

    pub fn document_number(&self) -> Option<&str> {
        self.document_number.as_deref()
    }

    pub fn status(&self) -> DtcCurrentStatus {
        self.status
    }

    pub fn checked_at(&self) -> DateTime<Utc> {
        self.checked_at
    }

    pub fn fresh_until(&self) -> DateTime<Utc> {
        self.fresh_until
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn authority_provenance(&self) -> &StatusAuthorityProvenance {
        &self.authority_provenance
    }
}

fn validate_status_identifier(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.chars().count() > MAX_STATUS_IDENTIFIER_CHARS
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(format!(
            "{name} must be a bounded, non-empty value without surrounding whitespace"
        ));
    }
    Ok(())
}

fn validate_status_source(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.chars().count() > MAX_STATUS_SOURCE_CHARS
        || value.trim() != value
        || value.chars().any(char::is_control)
        || IriBuf::new(value.to_string()).is_err()
    {
        return Err(
            "DTC status source must be a bounded, non-empty absolute IRI without surrounding whitespace"
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DataGroup {
    pub dg_number: i32,
    #[serde(default)]
    pub data: String, // base64-encoded
    #[serde(default)]
    pub data_type: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Type1Profile {
    #[serde(default)]
    pub mrz_line1: String,
    #[serde(default)]
    pub mrz_line2: String,
    #[serde(default)]
    pub sod_hash: String,
    #[serde(default)]
    pub issuing_state: String,
    #[serde(default)]
    pub passive_auth_ok: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Type2Profile {
    #[serde(default)]
    pub chip_auth_public_key: String,
    #[serde(default)]
    pub device_public_key: String,
    #[serde(default)]
    pub attestation_cert_hash: String,
    #[serde(default)]
    pub passive_auth_ok: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Type3Profile {
    #[serde(default)]
    pub remote_attestation_report: String,
    #[serde(default)]
    pub device_binding_id: String,
    #[serde(default)]
    pub ephemeral_public_key: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub attestation_cert_hash: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SignatureInfo {
    #[serde(default)]
    pub signature_date: String,
    #[serde(default)]
    pub signer_id: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub is_valid: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct PersonalDetails {
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub date_of_birth: String,
    #[serde(default)]
    pub gender: String,
    #[serde(default)]
    pub nationality: String,
    #[serde(default)]
    pub place_of_birth: String,
    #[serde(default)]
    pub portrait: String, // base64
    #[serde(default)]
    pub signature: String, // base64
    #[serde(default)]
    pub other_names: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DtcRecord {
    #[serde(default)]
    pub dtc_id: String,
    #[serde(default)]
    pub passport_number: String,
    #[serde(default)]
    pub issuing_authority: String,
    #[serde(default)]
    pub issue_date: String,
    #[serde(default)]
    pub expiry_date: String,
    #[serde(default)]
    pub personal_details: PersonalDetails,
    #[serde(default)]
    pub data_groups: Vec<DataGroup>,
    #[serde(default)]
    pub dtc_type: i32,
    #[serde(default)]
    pub access_control: i32,
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub dtc_valid_from: String,
    #[serde(default)]
    pub dtc_valid_until: String,
    #[serde(default)]
    pub type1_profile: Option<Type1Profile>,
    #[serde(default)]
    pub type2_profile: Option<Type2Profile>,
    #[serde(default)]
    pub type3_profile: Option<Type3Profile>,
    #[serde(default)]
    pub is_signed: bool,
    #[serde(default)]
    pub is_revoked: bool,
    #[serde(default)]
    pub linked_passport: Option<String>,
    #[serde(default)]
    pub creation_date: String,
    #[serde(default)]
    pub signature_info: Option<SignatureInfo>,
}

fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Coarse ISO8601 without timezone (UTC assumed)
    format!("{:010}Z", secs)
}

/// Parse an ISO8601 date string into Unix timestamp (seconds).
/// Supports formats: "YYYY-MM-DD", "YYYY-MM-DDTHH:MM:SSZ", and epoch-style "SSSSSSSSSSZ"
fn parse_iso_to_epoch(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    // Try epoch-style format first (e.g., "1234567890Z")
    if s.ends_with('Z') && s.chars().take(s.len() - 1).all(|c| c.is_ascii_digit()) {
        return s[..s.len() - 1].parse().ok();
    }

    // Try ISO8601 date only: YYYY-MM-DD
    if s.len() == 10 && s.chars().nth(4) == Some('-') && s.chars().nth(7) == Some('-') {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() == 3 {
            let year: i32 = parts[0].parse().ok()?;
            let month: u32 = parts[1].parse().ok()?;
            let day: u32 = parts[2].parse().ok()?;
            // Approximate calculation: days since epoch
            let days = (year - 1970) as i64 * 365
                + ((year - 1969) / 4) as i64 // leap years
                + days_before_month(month, is_leap_year(year)) as i64
                + (day - 1) as i64;
            return Some((days * 86400) as u64);
        }
    }

    // Try ISO8601 datetime: YYYY-MM-DDTHH:MM:SSZ
    if s.len() >= 19 && s.contains('T') {
        let s = s.trim_end_matches('Z').trim_end_matches("+00:00");
        let parts: Vec<&str> = s.split('T').collect();
        if parts.len() == 2 {
            let date_parts: Vec<&str> = parts[0].split('-').collect();
            let time_parts: Vec<&str> = parts[1].split(':').collect();
            if date_parts.len() == 3 && time_parts.len() >= 2 {
                let year: i32 = date_parts[0].parse().ok()?;
                let month: u32 = date_parts[1].parse().ok()?;
                let day: u32 = date_parts[2].parse().ok()?;
                let hour: u32 = time_parts[0].parse().ok()?;
                let minute: u32 = time_parts[1].parse().ok()?;
                let second: u32 = time_parts
                    .get(2)
                    .and_then(|s| s.split('.').next()?.parse().ok())
                    .unwrap_or(0);

                let days = (year - 1970) as i64 * 365
                    + ((year - 1969) / 4) as i64
                    + days_before_month(month, is_leap_year(year)) as i64
                    + (day - 1) as i64;
                let secs = days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64;
                return Some(secs as u64);
            }
        }
    }

    None
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_before_month(month: u32, leap: bool) -> u32 {
    const DAYS: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    const DAYS_LEAP: [u32; 12] = [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335];
    let idx = (month.saturating_sub(1)) as usize;
    if leap {
        DAYS_LEAP.get(idx).copied().unwrap_or(0)
    } else {
        DAYS.get(idx).copied().unwrap_or(0)
    }
}

fn b64_encode(bytes: &[u8]) -> String {
    general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD.decode(s.as_bytes()).ok()
}

fn canonical_payload(record: &DtcRecord) -> VerificationResult<Vec<u8>> {
    // `serde_json::Map` uses insertion order when another dependency enables
    // `preserve_order` for the shared serde_json build. Sort every object
    // explicitly so signatures remain portable across Cargo feature graphs.
    let mut map = serde_json::to_value(record).map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize DTC payload: {}", e))
    })?;
    if let Value::Object(ref mut obj) = map {
        obj.remove("signature_info");
        obj.remove("is_signed");
    }
    sort_json_objects(&mut map);
    serde_json::to_vec(&map).map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize DTC payload: {}", e))
    })
}

fn legacy_canonical_payload(record: &DtcRecord) -> VerificationResult<Vec<u8>> {
    serde_json::to_vec(&LegacyUnsignedDtcRecord(record)).map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize DTC payload: {}", e))
    })
}

/// Reproduce the historical `preserve_order` payload independently of the
/// serde_json feature graph so already-issued DTCs remain verifiable.
struct LegacyUnsignedDtcRecord<'a>(&'a DtcRecord);

impl Serialize for LegacyUnsignedDtcRecord<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let record = self.0;
        let mut state = serializer.serialize_struct("DtcRecord", 18)?;
        state.serialize_field("dtc_id", &record.dtc_id)?;
        state.serialize_field("passport_number", &record.passport_number)?;
        state.serialize_field("issuing_authority", &record.issuing_authority)?;
        state.serialize_field("issue_date", &record.issue_date)?;
        state.serialize_field("expiry_date", &record.expiry_date)?;
        state.serialize_field("personal_details", &record.personal_details)?;
        state.serialize_field("data_groups", &record.data_groups)?;
        state.serialize_field("dtc_type", &record.dtc_type)?;
        state.serialize_field("access_control", &record.access_control)?;
        state.serialize_field("access_key", &record.access_key)?;
        state.serialize_field("dtc_valid_from", &record.dtc_valid_from)?;
        state.serialize_field("dtc_valid_until", &record.dtc_valid_until)?;
        state.serialize_field("type1_profile", &record.type1_profile)?;
        state.serialize_field("type2_profile", &record.type2_profile)?;
        state.serialize_field("type3_profile", &record.type3_profile)?;
        state.serialize_field("is_revoked", &record.is_revoked)?;
        state.serialize_field("linked_passport", &record.linked_passport)?;
        state.serialize_field("creation_date", &record.creation_date)?;
        state.end()
    }
}

fn sort_json_objects(value: &mut Value) {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<_> = std::mem::take(object).into_iter().collect();
            entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            for (key, mut child) in entries {
                sort_json_objects(&mut child);
                object.insert(key, child);
            }
        }
        Value::Array(values) => values.iter_mut().for_each(sort_json_objects),
        _ => {}
    }
}

fn normalize_base64(value: &mut String) {
    // If already base64, leave as-is; otherwise attempt to interpret as bytes
    if b64_decode(value).is_none() {
        // treat as UTF-8 and encode
        let enc = b64_encode(value.as_bytes());
        *value = enc;
    }
}

fn normalize_record(mut record: DtcRecord) -> DtcRecord {
    if record.dtc_id.is_empty() {
        record.dtc_id = now_iso();
    }
    if record.creation_date.is_empty() {
        record.creation_date = now_iso();
    }
    // Normalize data groups
    for dg in &mut record.data_groups {
        normalize_base64(&mut dg.data);
    }
    // Normalize portrait/signature
    normalize_base64(&mut record.personal_details.portrait);
    normalize_base64(&mut record.personal_details.signature);

    // Fill Type1 sod_hash if missing
    if let Some(ref mut t1) = record.type1_profile {
        if t1.sod_hash.is_empty() {
            let dg_bytes: Vec<u8> = record
                .data_groups
                .iter()
                .filter_map(|dg| b64_decode(&dg.data))
                .flatten()
                .collect();
            if !dg_bytes.is_empty() {
                let mut hasher = Sha256::new();
                hasher.update(&dg_bytes);
                t1.sod_hash = hex::encode(hasher.finalize());
            }
        }
        if t1.issuing_state.is_empty() {
            t1.issuing_state = record.issuing_authority.clone();
        }
    }

    record
}

fn decode_pem_body(pem: &str) -> VerificationResult<Vec<u8>> {
    let mut b64 = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----") || line.is_empty() {
            continue;
        }
        b64.push_str(line);
    }
    if b64.is_empty() {
        return Err(VerificationError::dtc_invalid(
            "PEM payload missing".to_string(),
        ));
    }
    general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| VerificationError::dtc_invalid(format!("Invalid PEM base64: {}", e)))
}

#[derive(Debug, Clone, Copy)]
enum EcCurve {
    P256,
    P384,
}

fn curve_from_oid(oid: ObjectIdentifier) -> Option<EcCurve> {
    match oid.to_string().as_str() {
        "1.2.840.10045.3.1.7" => Some(EcCurve::P256),
        "1.3.132.0.34" => Some(EcCurve::P384),
        _ => None,
    }
}

fn detect_curve_from_public_key_pem(pem: &str) -> VerificationResult<EcCurve> {
    let der = decode_pem_body(pem)?;
    if let Ok(spki) = SubjectPublicKeyInfoRef::try_from(der.as_slice()) {
        if let Some(params) = spki.algorithm.parameters {
            let oid = params
                .decode_as::<ObjectIdentifier>()
                .map_err(|e| VerificationError::dtc_invalid(e.to_string()))?;
            if let Some(curve) = curve_from_oid(oid) {
                return Ok(curve);
            }
        }
    }

    match der.len() {
        65 => Ok(EcCurve::P256),
        97 => Ok(EcCurve::P384),
        _ => Err(VerificationError::dtc_unsupported(
            "Unsupported EC public key format or curve".to_string(),
        )),
    }
}

fn verify_ecdsa(payload: &[u8], sig_b64: &str, public_key_pem: &str) -> VerificationResult<bool> {
    let sig_bytes = b64_decode(sig_b64)
        .ok_or_else(|| VerificationError::dtc_invalid("Invalid signature base64".to_string()))?;

    let public_key_der = decode_pem_body(public_key_pem)?;
    match detect_curve_from_public_key_pem(public_key_pem)? {
        EcCurve::P256 => {
            let sig = P256Signature::from_der(&sig_bytes).map_err(|e| {
                VerificationError::dtc_signature_invalid(format!("Invalid P-256 signature: {}", e))
            })?;
            marty_crypto::ecdsa::verify_p256_sha256(
                &public_key_der,
                payload,
                sig.to_bytes().as_ref(),
            )
            .map_err(|error| VerificationError::dtc_invalid(error.to_string()))
        }
        EcCurve::P384 => {
            let sig = P384Signature::from_der(&sig_bytes).map_err(|e| {
                VerificationError::dtc_signature_invalid(format!("Invalid P-384 signature: {}", e))
            })?;
            marty_crypto::ecdsa::verify_p384_sha384(
                &public_key_der,
                payload,
                sig.to_bytes().as_ref(),
            )
            .map_err(|error| VerificationError::dtc_invalid(error.to_string()))
        }
    }
}

fn public_key_bytes_from_pem(pem: &str) -> VerificationResult<Vec<u8>> {
    let der = decode_pem_body(pem)?;
    if let Ok(spki) = SubjectPublicKeyInfoRef::try_from(der.as_slice()) {
        return Ok(spki.subject_public_key.raw_bytes().to_vec());
    }
    Ok(der)
}

fn public_key_bytes_from_cert_pem(pem: &str) -> VerificationResult<Vec<u8>> {
    let der = decode_pem_body(pem)?;
    let cert =
        Certificate::from_der(&der).map_err(|e| VerificationError::dtc_invalid(e.to_string()))?;
    Ok(cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec())
}

fn validate_dtc_signer_eku(pem: &str) -> VerificationResult<()> {
    let der = decode_pem_body(pem).map_err(|error| {
        VerificationError::dtc_trust_chain_invalid(format!(
            "Invalid DTC Signer certificate PEM: {error}"
        ))
    })?;
    let cert = Certificate::from_der(&der).map_err(|error| {
        VerificationError::dtc_trust_chain_invalid(format!(
            "Invalid DTC Signer certificate: {error}"
        ))
    })?;
    let extension = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|extensions| {
            extensions
                .iter()
                .find(|extension| extension.extn_id == ID_CE_EXT_KEY_USAGE)
        })
        .ok_or_else(|| {
            VerificationError::dtc_trust_chain_invalid(
                "DTC Signer certificate is missing extended key usage",
            )
        })?;
    if !extension.critical {
        return Err(VerificationError::dtc_trust_chain_invalid(
            "DTC Signer extended key usage must be marked critical",
        ));
    }
    let usages = ExtendedKeyUsage::from_der(extension.extn_value.as_bytes()).map_err(|error| {
        VerificationError::dtc_trust_chain_invalid(format!(
            "DTC Signer certificate has invalid extended key usage: {error}"
        ))
    })?;
    if !usages.0.contains(&DTC_SIGNER_EKU_OID) {
        return Err(VerificationError::dtc_trust_chain_invalid(
            "DTC Signer certificate is not authorized for DTC signing",
        ));
    }
    Ok(())
}

fn validate_chain(trust_anchors: &[String], chain: &[String]) -> VerificationResult<bool> {
    if trust_anchors.is_empty() {
        return Err(VerificationError::dtc_trust_chain_invalid(
            "DTC verification requires at least one governed CSCA trust anchor",
        ));
    }
    let signer_certificate = chain.first().ok_or_else(|| {
        VerificationError::dtc_trust_chain_invalid(
            "DTC verification requires a DTC Signer certificate chain",
        )
    })?;
    validate_dtc_signer_eku(signer_certificate)?;
    let mut validator = ChainValidator::new();
    for ta in trust_anchors {
        validator.add_trust_anchor_pem(ta).map_err(|error| {
            VerificationError::dtc_trust_chain_invalid(format!(
                "Invalid governed CSCA trust anchor: {error}"
            ))
        })?;
    }
    let result = validator.validate_chain(chain).map_err(|error| {
        VerificationError::dtc_trust_chain_invalid(format!(
            "DTC certificate chain validation failed: {error}"
        ))
    })?;
    Ok(result.valid)
}

fn check_dtc_signature_policy(
    policy: Option<&ResolvedCertificatePolicy>,
    public_key_pem: &str,
) -> VerificationResult<()> {
    let Some(policy) = policy else {
        return Ok(());
    };
    let algorithm = match detect_curve_from_public_key_pem(public_key_pem)? {
        EcCurve::P256 => "ES256",
        EcCurve::P384 => "ES384",
    };
    if !policy.allows_signature_algorithm(algorithm) {
        return Err(VerificationError::dtc_signature_invalid(format!(
            "DTC signature algorithm {algorithm} is not allowed by the selected Trust Profile"
        )));
    }
    Ok(())
}

fn validate_governed_chain(
    policy: &ResolvedCertificatePolicy,
    chain: &[String],
    now: time::OffsetDateTime,
) -> VerificationResult<bool> {
    let signer = chain.first().ok_or_else(|| {
        VerificationError::dtc_trust_chain_invalid("DTC Signer certificate chain is missing")
    })?;
    validate_dtc_signer_eku(signer)?;
    let chain = chain
        .iter()
        .map(|pem| {
            let (label, der) = pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|error| {
                VerificationError::dtc_trust_chain_invalid(format!(
                    "Invalid DTC certificate encoding: {error}"
                ))
            })?;
            if label != "CERTIFICATE" {
                return Err(VerificationError::dtc_trust_chain_invalid(
                    "DTC chain entries must be certificates",
                ));
            }
            Ok(der)
        })
        .collect::<VerificationResult<Vec<_>>>()?;
    let result = policy.validate_chain_der_at(&chain, now).map_err(|error| {
        VerificationError::dtc_trust_chain_invalid(format!(
            "Governed DTC certificate validation failed: {error}"
        ))
    })?;
    if !result.valid {
        return Err(VerificationError::dtc_trust_chain_invalid(
            result.errors.join("; "),
        ));
    }
    Ok(true)
}

fn record_check(
    checks: &mut Vec<Value>,
    errors: &mut Vec<String>,
    error_codes: &mut Vec<String>,
    name: &str,
    passed: bool,
    details: Option<String>,
    error_code: Option<&'static str>,
) {
    let outcome = if passed {
        DtcVerificationCheckOutcome::Passed
    } else {
        DtcVerificationCheckOutcome::Failed
    };
    record_check_outcome(
        checks,
        errors,
        error_codes,
        name,
        outcome,
        details,
        error_code,
    );
}

fn record_check_outcome(
    checks: &mut Vec<Value>,
    errors: &mut Vec<String>,
    error_codes: &mut Vec<String>,
    name: &str,
    outcome: DtcVerificationCheckOutcome,
    details: Option<String>,
    error_code: Option<&'static str>,
) {
    let mut check = serde_json::Map::new();
    check.insert("check_name".to_string(), Value::String(name.to_string()));
    check.insert(
        "passed".to_string(),
        Value::Bool(outcome == DtcVerificationCheckOutcome::Passed),
    );
    check.insert(
        "outcome".to_string(),
        serde_json::to_value(outcome).expect("DTC check outcome must serialize"),
    );

    if let Some(ref details) = details {
        check.insert("details".to_string(), Value::String(details.clone()));
    }
    if let Some(code) = error_code {
        check.insert("error_code".to_string(), Value::String(code.to_string()));
    }

    checks.push(Value::Object(check));

    if outcome == DtcVerificationCheckOutcome::Failed {
        if let Some(details) = details {
            errors.push(details);
        } else {
            errors.push(format!("{} failed", name));
        }
        if let Some(code) = error_code {
            error_codes.push(code.to_string());
        }
    }
}

pub fn create_dtc_json(input: &str) -> VerificationResult<String> {
    let record: DtcRecord = serde_json::from_str(input)
        .map_err(|e| VerificationError::dtc_invalid(format!("Invalid DTC payload: {}", e)))?;
    let norm = normalize_record(record);
    serde_json::to_string(&norm).map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize DTC payload: {}", e))
    })
}

/// Prepare the canonical bytes that an external signer must sign.
///
/// The returned envelope contains the normalized DTC record and a base64
/// representation of the exact canonical payload consumed by verification.
/// Callers may transport those bytes to a KMS or document-signing provider,
/// but must return the provider signature through
/// [`assemble_dtc_signature_json`] before persisting a signed DTC.
pub fn prepare_dtc_signing_json(input: &str) -> VerificationResult<String> {
    let record: DtcRecord = serde_json::from_str(input)
        .map_err(|e| VerificationError::dtc_invalid(format!("Invalid DTC payload: {}", e)))?;
    let normalized = normalize_record(record);
    let signing_input = canonical_payload(&normalized)?;

    serde_json::to_string(&json!({
        "dtc": normalized,
        "signing_input_base64": b64_encode(&signing_input),
        "signature_encoding": "DER_BASE64",
        "supported_algorithms": ["ES256", "ES384"],
    }))
    .map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize DTC signing request: {}", e))
    })
}

/// Assemble and authenticate a signature returned by an external signer.
///
/// The input is an envelope containing `dtc`, `signature_base64`, `signer_id`,
/// and `signer_public_key_pem`, with an optional `signature_date`. The
/// signature must be a DER-encoded ES256 or ES384 signature over the exact
/// bytes returned by [`prepare_dtc_signing_json`]. Invalid provider output is
/// rejected rather than producing a record marked as signed.
pub fn assemble_dtc_signature_json(input: &str) -> VerificationResult<String> {
    let value: Value = serde_json::from_str(input).map_err(|e| {
        VerificationError::dtc_invalid(format!("Invalid DTC signature envelope: {}", e))
    })?;
    let record_value = value
        .get("dtc")
        .cloned()
        .ok_or_else(|| VerificationError::dtc_missing_field("dtc"))?;
    let mut record: DtcRecord = serde_json::from_value(record_value)
        .map_err(|e| VerificationError::dtc_invalid(format!("Invalid DTC payload: {}", e)))?;
    let signature = required_bounded_text(&value, "signature_base64", 16_384)?;
    let signer_id = required_bounded_text(&value, "signer_id", 256)?;
    let signer_public_key_pem = required_bounded_pem(&value, "signer_public_key_pem", 32_768)?;
    let signature_date = match value.get("signature_date") {
        Some(Value::String(value)) => validate_bounded_text("signature_date", value, 128)?,
        Some(_) => {
            return Err(VerificationError::dtc_invalid(
                "DTC signature_date must be a string".to_string(),
            ))
        }
        None => now_iso(),
    };

    record = normalize_record(record);
    let payload = canonical_payload(&record)?;
    if !verify_ecdsa(&payload, &signature, &signer_public_key_pem)? {
        return Err(VerificationError::dtc_signature_invalid(
            "External DTC signature does not match the canonical payload".to_string(),
        ));
    }

    record.is_signed = true;
    record.signature_info = Some(SignatureInfo {
        signature_date,
        signer_id,
        signature,
        is_valid: true,
    });

    let mut output = serde_json::to_value(record).map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize signed DTC: {}", e))
    })?;
    output["signature_info"]["signer_public_key_pem"] = Value::String(signer_public_key_pem);
    serde_json::to_string(&output).map_err(|e| {
        VerificationError::dtc_invalid(format!("Failed to serialize signed DTC: {}", e))
    })
}

fn required_bounded_text(
    value: &Value,
    field: &'static str,
    max_chars: usize,
) -> VerificationResult<String> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| VerificationError::dtc_missing_field(field))?;
    validate_bounded_text(field, text, max_chars)
}

fn required_bounded_pem(
    value: &Value,
    field: &'static str,
    max_chars: usize,
) -> VerificationResult<String> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| VerificationError::dtc_missing_field(field))?;
    let normalized = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if normalized.is_empty()
        || normalized.chars().count() > max_chars
        || normalized.trim() != normalized
        || normalized
            .chars()
            .any(|character| character.is_control() && character != '\n' && character != '\r')
        || !normalized.starts_with("-----BEGIN PUBLIC KEY-----")
        || !normalized.ends_with("-----END PUBLIC KEY-----")
    {
        return Err(VerificationError::dtc_invalid(format!(
            "DTC {} must be a bounded public-key PEM without surrounding whitespace",
            field
        )));
    }
    Ok(normalized.to_string())
}

fn validate_bounded_text(
    field: &'static str,
    text: &str,
    max_chars: usize,
) -> VerificationResult<String> {
    if text.is_empty()
        || text.chars().count() > max_chars
        || text.trim() != text
        || text.chars().any(char::is_control)
    {
        return Err(VerificationError::dtc_invalid(format!(
            "DTC {} must be a bounded, non-empty value without surrounding whitespace",
            field
        )));
    }
    Ok(text.to_string())
}

/// Verify a DTC using verifier-selected PKI trust material.
///
/// `trust_anchors_pem` is policy input and MUST come from the verifier's
/// governed CSCA store; it must never be copied from the presented credential.
/// `certificate_chain_pem` must begin with the DTC Signer certificate, whose
/// key must match `signer_public_key_pem` and whose EKU must authorize DTC
/// signing. Missing or partial trust material fails the final decision.
pub fn verify_dtc_json(input: &str) -> VerificationResult<String> {
    verify_dtc_json_with_status(input, None)
}

/// Verify a DTC with separately authenticated, verifier-selected lifecycle
/// status evidence.
///
/// Status context cannot be supplied through `input`: callers must obtain it
/// from a governed source and construct [`AuthenticatedDtcStatus`] outside the
/// credential trust boundary. Missing, stale, future-dated, or mismatched
/// evidence leaves current status unknown without changing cryptographic
/// validity. Authenticated revocation still fails closed.
pub fn verify_dtc_json_with_status(
    input: &str,
    current_status: Option<&AuthenticatedDtcStatus>,
) -> VerificationResult<String> {
    verify_dtc_at(input, current_status, None, time::OffsetDateTime::now_utc())
}

/// Verify a DTC using an already authorized Marty Trust Profile and verifier clock.
/// Certificate roots in the presented JSON are ignored on this governed path.
pub fn verify_dtc_json_with_policy_at(
    input: &str,
    policy: &ResolvedCertificatePolicy,
    now: time::OffsetDateTime,
) -> VerificationResult<String> {
    verify_dtc_at(input, None, Some(policy), now)
}

/// Governed certificate verification with separately authenticated lifecycle evidence.
pub fn verify_dtc_json_with_policy_and_status_at(
    input: &str,
    current_status: Option<&AuthenticatedDtcStatus>,
    policy: &ResolvedCertificatePolicy,
    now: time::OffsetDateTime,
) -> VerificationResult<String> {
    verify_dtc_at(input, current_status, Some(policy), now)
}

fn verify_dtc_at(
    input: &str,
    current_status: Option<&AuthenticatedDtcStatus>,
    certificate_policy: Option<&ResolvedCertificatePolicy>,
    now: time::OffsetDateTime,
) -> VerificationResult<String> {
    if let Some(policy) = certificate_policy {
        policy
            .require_format("ICAO_DTC")
            .map_err(VerificationError::dtc_unsupported)?;
    }
    let now_epoch = u64::try_from(now.unix_timestamp()).map_err(|_| {
        VerificationError::dtc_invalid("DTC evaluation time must not precede the Unix epoch")
    })?;
    let status_now = DateTime::<Utc>::from_timestamp(now.unix_timestamp(), now.nanosecond())
        .ok_or_else(|| VerificationError::dtc_invalid("DTC evaluation time is out of range"))?;
    let value: Value = marty_crypto::strict_json::parse_unique_json(input.as_bytes())
        .map_err(|e| VerificationError::dtc_invalid(format!("Invalid DTC payload: {}", e)))?;
    let record: DtcRecord = serde_json::from_value(value.clone())
        .map_err(|e| VerificationError::dtc_invalid(format!("Invalid DTC payload: {}", e)))?;
    let norm = normalize_record(record.clone());

    let mut checks: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut error_codes_out: Vec<String> = Vec::new();
    let mut is_valid = true;
    let signer_public_key_pem = value
        .get("signer_public_key_pem")
        .or_else(|| {
            value
                .get("signature_info")
                .and_then(|s| s.get("signer_public_key_pem"))
        })
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Signature check
    if let Some(sig_info) = &record.signature_info {
        match canonical_payload(&norm) {
            Ok(payload) => {
                if let Some(pub_pem) = signer_public_key_pem.as_deref() {
                    let verification = check_dtc_signature_policy(certificate_policy, pub_pem)
                        .and_then(|()| verify_ecdsa(&payload, &sig_info.signature, pub_pem))
                        .and_then(|valid| {
                            if valid {
                                return Ok(true);
                            }
                            let legacy = legacy_canonical_payload(&norm)?;
                            if legacy == payload {
                                Ok(false)
                            } else {
                                verify_ecdsa(&legacy, &sig_info.signature, pub_pem)
                            }
                        });
                    match verification {
                        Ok(ok) => {
                            is_valid &= ok;
                            if ok {
                                record_check(
                                    &mut checks,
                                    &mut errors,
                                    &mut error_codes_out,
                                    "Signature",
                                    true,
                                    None,
                                    None,
                                );
                            } else {
                                record_check(
                                    &mut checks,
                                    &mut errors,
                                    &mut error_codes_out,
                                    "Signature",
                                    false,
                                    Some("signature invalid".to_string()),
                                    Some(error_codes::DTC_SIGNATURE_INVALID),
                                );
                            }
                        }
                        Err(err) => {
                            is_valid = false;
                            record_check(
                                &mut checks,
                                &mut errors,
                                &mut error_codes_out,
                                "Signature",
                                false,
                                Some(err.to_string()),
                                Some(err.code()),
                            );
                        }
                    }
                } else {
                    is_valid = false;
                    record_check(
                        &mut checks,
                        &mut errors,
                        &mut error_codes_out,
                        "Signature",
                        false,
                        Some("missing public key".to_string()),
                        Some(error_codes::DTC_MISSING_FIELD),
                    );
                }
            }
            Err(err) => {
                is_valid = false;
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Signature",
                    false,
                    Some(err.to_string()),
                    Some(err.code()),
                );
            }
        }
    } else {
        is_valid = false;
        record_check(
            &mut checks,
            &mut errors,
            &mut error_codes_out,
            "Signature",
            false,
            Some("missing signature".to_string()),
            Some(error_codes::DTC_MISSING_FIELD),
        );
    }

    if let Some(policy) = certificate_policy {
        let temporal = validate_governed_dtc_time(&record, policy, now);
        if let Err(error) = temporal {
            is_valid = false;
            record_check(
                &mut checks,
                &mut errors,
                &mut error_codes_out,
                "GovernedTemporalValidation",
                false,
                Some(error),
                Some(error_codes::DTC_INVALID),
            );
        }
    }

    // Compatibility callers retain their existing time interpretation. The
    // governed path above uses the profile's required claims and clock skew.
    if certificate_policy.is_none() {
        // Temporal validation: check dtc_valid_from, dtc_valid_until, and expiry_date
        // Check not-yet-valid (dtc_valid_from)
        if !record.dtc_valid_from.is_empty() {
            if let Some(valid_from) = parse_iso_to_epoch(&record.dtc_valid_from) {
                if now_epoch < valid_from {
                    is_valid = false;
                    record_check(
                        &mut checks,
                        &mut errors,
                        &mut error_codes_out,
                        "TemporalValidation",
                        false,
                        Some(format!(
                            "DTC not yet valid (valid_from: {})",
                            record.dtc_valid_from
                        )),
                        Some(error_codes::DTC_NOT_YET_VALID),
                    );
                } else {
                    record_check(
                        &mut checks,
                        &mut errors,
                        &mut error_codes_out,
                        "TemporalValidation_NotBefore",
                        true,
                        None,
                        None,
                    );
                }
            }
        }

        // Check expired (dtc_valid_until or expiry_date)
        let expiry_to_check = if !record.dtc_valid_until.is_empty() {
            Some(&record.dtc_valid_until)
        } else if !record.expiry_date.is_empty() {
            Some(&record.expiry_date)
        } else {
            None
        };

        if let Some(expiry_str) = expiry_to_check {
            if let Some(expiry_epoch) = parse_iso_to_epoch(expiry_str) {
                if now_epoch > expiry_epoch {
                    is_valid = false;
                    record_check(
                        &mut checks,
                        &mut errors,
                        &mut error_codes_out,
                        "TemporalValidation",
                        false,
                        Some(format!("DTC has expired (expiry: {})", expiry_str)),
                        Some(error_codes::DTC_EXPIRED),
                    );
                } else {
                    record_check(
                        &mut checks,
                        &mut errors,
                        &mut error_codes_out,
                        "TemporalValidation_Expiry",
                        true,
                        None,
                        None,
                    );
                }
            }
        }
    }

    // A signed issuance-time claim can fail closed, but `false` is not current
    // status evidence. Only separately authenticated, fresh, exactly bound
    // lifecycle context may produce a passed current-status check.
    let mut revocation_status = DtcRevocationStatus::Unknown;
    let mut accepted_status_evidence: Option<&AuthenticatedDtcStatus> = None;
    if record.is_revoked {
        is_valid = false;
        revocation_status = DtcRevocationStatus::Revoked;
        record_check_outcome(
            &mut checks,
            &mut errors,
            &mut error_codes_out,
            "RevocationStatus",
            DtcVerificationCheckOutcome::Failed,
            Some("DTC declares a revoked status".to_string()),
            Some(error_codes::DTC_REVOKED),
        );
    } else {
        match validate_current_status(&record, current_status, status_now) {
            CurrentStatusValidation::Good(evidence) => {
                revocation_status = DtcRevocationStatus::Good;
                accepted_status_evidence = Some(evidence);
                record_check_outcome(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "RevocationStatus",
                    DtcVerificationCheckOutcome::Passed,
                    Some("Authenticated current DTC lifecycle status is good".to_string()),
                    None,
                );
            }
            CurrentStatusValidation::Revoked(evidence) => {
                is_valid = false;
                revocation_status = DtcRevocationStatus::Revoked;
                accepted_status_evidence = Some(evidence);
                record_check_outcome(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "RevocationStatus",
                    DtcVerificationCheckOutcome::Failed,
                    Some("Authenticated current DTC lifecycle status is revoked".to_string()),
                    Some(error_codes::DTC_REVOKED),
                );
            }
            CurrentStatusValidation::NotPerformed => record_check_outcome(
                &mut checks,
                &mut errors,
                &mut error_codes_out,
                "RevocationStatus",
                DtcVerificationCheckOutcome::NotPerformed,
                Some(
                    "No authenticated current DTC lifecycle status evidence was provided"
                        .to_string(),
                ),
                Some(error_codes::DTC_REVOCATION_STATUS_UNAVAILABLE),
            ),
            CurrentStatusValidation::Error(details) => record_check_outcome(
                &mut checks,
                &mut errors,
                &mut error_codes_out,
                "RevocationStatus",
                DtcVerificationCheckOutcome::Error,
                Some(details),
                Some(error_codes::DTC_REVOCATION_STATUS_INVALID),
            ),
        }
    }

    if certificate_policy.is_some_and(ResolvedCertificatePolicy::credential_status_hard_fail)
        && revocation_status != DtcRevocationStatus::Good
    {
        is_valid = false;
        record_check(
            &mut checks,
            &mut errors,
            &mut error_codes_out,
            "GovernedRevocationPolicy",
            false,
            Some("Trust Profile requires authenticated current DTC status".into()),
            Some(error_codes::DTC_REVOCATION_STATUS_UNAVAILABLE),
        );
    }

    // Type-specific checks
    match record.dtc_type {
        4 => {
            // Type1
            if let Some(t1) = &norm.type1_profile {
                let has_lines = !t1.mrz_line1.is_empty() && !t1.mrz_line2.is_empty();
                let dg_bytes: Vec<u8> = norm
                    .data_groups
                    .iter()
                    .filter_map(|dg| b64_decode(&dg.data))
                    .flatten()
                    .collect();
                let hash_ok = if !dg_bytes.is_empty() {
                    let mut hasher = Sha256::new();
                    hasher.update(&dg_bytes);
                    hex::encode(hasher.finalize()) == t1.sod_hash
                } else {
                    false
                };
                let ok = has_lines && hash_ok;
                is_valid &= ok;
                let details = if ok {
                    None
                } else {
                    let mut failures = Vec::new();
                    if !has_lines {
                        failures.push("missing MRZ lines");
                    }
                    if !hash_ok {
                        failures.push("SOD hash mismatch");
                    }
                    Some(failures.join("; "))
                };
                let error_code = if ok {
                    None
                } else if !hash_ok {
                    Some(error_codes::DTC_INVALID)
                } else {
                    Some(error_codes::DTC_MISSING_FIELD)
                };
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Type1Profile",
                    ok,
                    details,
                    error_code,
                );
            } else {
                is_valid = false;
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Type1Profile",
                    false,
                    Some("missing profile".to_string()),
                    Some(error_codes::DTC_MISSING_FIELD),
                );
            }
        }
        5 => {
            // Type2
            if let Some(t2) = &norm.type2_profile {
                let mut missing = Vec::new();
                if t2.chip_auth_public_key.is_empty() {
                    missing.push("chip_auth_public_key");
                }
                if t2.device_public_key.is_empty() {
                    missing.push("device_public_key");
                }
                let ok = missing.is_empty();
                is_valid &= ok;
                let details = if ok {
                    None
                } else {
                    Some(format!("missing fields: {}", missing.join(", ")))
                };
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Type2Profile",
                    ok,
                    details,
                    if ok {
                        None
                    } else {
                        Some(error_codes::DTC_MISSING_FIELD)
                    },
                );
            } else {
                is_valid = false;
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Type2Profile",
                    false,
                    Some("missing profile".to_string()),
                    Some(error_codes::DTC_MISSING_FIELD),
                );
            }
        }
        6 => {
            // Type3
            if let Some(t3) = &norm.type3_profile {
                let mut missing = Vec::new();
                if t3.remote_attestation_report.is_empty() {
                    missing.push("remote_attestation_report");
                }
                if t3.device_binding_id.is_empty() {
                    missing.push("device_binding_id");
                }
                let ok = missing.is_empty();
                is_valid &= ok;
                let details = if ok {
                    None
                } else {
                    Some(format!("missing fields: {}", missing.join(", ")))
                };
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Type3Profile",
                    ok,
                    details,
                    if ok {
                        None
                    } else {
                        Some(error_codes::DTC_MISSING_FIELD)
                    },
                );
            } else {
                is_valid = false;
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "Type3Profile",
                    false,
                    Some("missing profile".to_string()),
                    Some(error_codes::DTC_MISSING_FIELD),
                );
            }
        }
        _ => {}
    }

    // DTC authenticity requires a DTC Signer certificate that chains to a
    // governed CSCA trust anchor. A bare key proves only that the payload and
    // signature were produced together; it does not establish issuer trust.
    let trust_anchors: Vec<String> = value
        .get("trust_anchors_pem")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(|x| x.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let cert_chain: Vec<String> = value
        .get("certificate_chain_pem")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(|x| x.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if let (Some(pub_pem), Some(leaf_pem)) = (signer_public_key_pem.as_deref(), cert_chain.first())
    {
        match (
            public_key_bytes_from_pem(pub_pem),
            public_key_bytes_from_cert_pem(leaf_pem),
        ) {
            (Ok(signer_bytes), Ok(leaf_bytes)) => {
                let ok = signer_bytes == leaf_bytes;
                is_valid &= ok;
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "SignerKeyMatchesCertificate",
                    ok,
                    if ok {
                        None
                    } else {
                        Some("signer key does not match certificate".to_string())
                    },
                    if ok {
                        None
                    } else {
                        Some(error_codes::DTC_TRUST_CHAIN_INVALID)
                    },
                );
            }
            (Err(err), _) | (_, Err(err)) => {
                is_valid = false;
                record_check(
                    &mut checks,
                    &mut errors,
                    &mut error_codes_out,
                    "SignerKeyMatchesCertificate",
                    false,
                    Some(err.to_string()),
                    Some(err.code()),
                );
            }
        }
    }
    let chain_validation = match certificate_policy {
        Some(policy) => validate_governed_chain(policy, &cert_chain, now),
        None => validate_chain(&trust_anchors, &cert_chain),
    };
    match chain_validation {
        Ok(chain_ok) => {
            is_valid &= chain_ok;
            record_check(
                &mut checks,
                &mut errors,
                &mut error_codes_out,
                "TrustChain",
                chain_ok,
                if chain_ok {
                    None
                } else {
                    Some("trust chain validation failed".to_string())
                },
                if chain_ok {
                    None
                } else {
                    Some(error_codes::DTC_TRUST_CHAIN_INVALID)
                },
            );
        }
        Err(err) => {
            is_valid = false;
            record_check(
                &mut checks,
                &mut errors,
                &mut error_codes_out,
                "TrustChain",
                false,
                Some(err.to_string()),
                Some(err.code()),
            );
        }
    }

    let error_message = if is_valid {
        String::new()
    } else {
        errors
            .first()
            .cloned()
            .unwrap_or_else(|| "Verification failed".to_string())
    };

    let resp = json!({
        "is_valid": is_valid,
        "revocation_status": revocation_status,
        "revocation_evidence": accepted_status_evidence,
        "verification_results": checks,
        "errors": errors,
        "error_codes": error_codes_out,
        "dtc_data": record,
        "error_message": error_message,
        "certificate_policy": certificate_policy.map(ResolvedCertificatePolicy::provenance),
    });

    serde_json::to_string(&resp).map_err(|e| {
        VerificationError::dtc_invalid(format!(
            "Failed to serialize DTC verification result: {}",
            e
        ))
    })
}

fn validate_governed_dtc_time(
    record: &DtcRecord,
    policy: &ResolvedCertificatePolicy,
    now: time::OffsetDateTime,
) -> Result<(), String> {
    let parse = |value: &str, field: &str| -> Result<Option<time::OffsetDateTime>, String> {
        if value.is_empty() {
            return Ok(None);
        }
        let parsed = DateTime::parse_from_rfc3339(value)
            .map(|value| value.timestamp())
            .ok()
            .or_else(|| {
                chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
                    .ok()
                    .and_then(|date| date.and_hms_opt(0, 0, 0))
                    .map(|date| date.and_utc().timestamp())
            })
            .or_else(|| {
                value
                    .strip_suffix('Z')
                    .filter(|digits| {
                        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|digits| digits.parse::<i64>().ok())
            });
        let timestamp = parsed
            .and_then(|value| time::OffsetDateTime::from_unix_timestamp(value).ok())
            .ok_or_else(|| format!("Invalid authenticated DTC {field}"))?;
        Ok(Some(timestamp))
    };
    let not_before = parse(&record.dtc_valid_from, "dtc_valid_from")?;
    let dtc_expiry = parse(&record.dtc_valid_until, "dtc_valid_until")?;
    let document_expiry = parse(&record.expiry_date, "expiry_date")?;
    let expiry = match (dtc_expiry, document_expiry) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    };
    policy.validate_credential_validity_at(not_before, expiry, now)?;
    // creation_date is the signed DTC issuance claim. A passport's issue_date
    // cannot substitute for the issuance time of this digital credential.
    policy.validate_credential_issued_at(parse(&record.creation_date, "creation_date")?, now)
}

enum CurrentStatusValidation<'a> {
    Good(&'a AuthenticatedDtcStatus),
    Revoked(&'a AuthenticatedDtcStatus),
    NotPerformed,
    Error(String),
}

fn validate_current_status<'a>(
    record: &DtcRecord,
    evidence: Option<&'a AuthenticatedDtcStatus>,
    now: DateTime<Utc>,
) -> CurrentStatusValidation<'a> {
    let Some(evidence) = evidence else {
        return CurrentStatusValidation::NotPerformed;
    };

    if evidence.dtc_id() != record.dtc_id {
        return CurrentStatusValidation::Error(
            "Authenticated DTC status evidence does not match the credential ID".to_string(),
        );
    }
    let expected_document_number = record
        .linked_passport
        .as_deref()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            (!record.passport_number.is_empty()).then_some(record.passport_number.as_str())
        });
    if evidence.document_number() != expected_document_number {
        return CurrentStatusValidation::Error(
            "Authenticated DTC status evidence does not match the underlying document number"
                .to_string(),
        );
    }
    if evidence.checked_at() > now || evidence.fresh_until() <= now {
        return CurrentStatusValidation::Error(
            "Authenticated DTC status evidence is future-dated or stale".to_string(),
        );
    }

    match evidence.status() {
        DtcCurrentStatus::Good => CurrentStatusValidation::Good(evidence),
        DtcCurrentStatus::Revoked => CurrentStatusValidation::Revoked(evidence),
    }
}

#[cfg(test)]
mod public_signature_vectors {
    use super::*;
    use der::Encode;

    #[test]
    fn dtc_ecdsa_uses_shared_public_verifier_for_raw_and_spki_keys() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/jws_ecdsa_public.json"))
                .unwrap();
        let pem = |bytes: &[u8]| {
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                general_purpose::STANDARD.encode(bytes)
            )
        };
        for (algorithm, codec) in [("ES256", "EC_P256"), ("ES384", "EC_P384")] {
            let point = hex::decode(vectors[algorithm]["sec1"].as_str().unwrap()).unwrap();
            let signature =
                hex::decode(vectors[algorithm]["signature_der"].as_str().unwrap()).unwrap();
            let signature = general_purpose::STANDARD.encode(signature);
            let spki = marty_crypto::serialization::raw_public_key_to_spki(&point, codec).unwrap();
            for key in [&point, &spki] {
                assert!(
                    verify_ecdsa(b"public-only SPKI verification", &signature, &pem(key)).unwrap()
                );
                assert!(!verify_ecdsa(b"changed payload", &signature, &pem(key)).unwrap());
            }
            let mut wrong = spki::SubjectPublicKeyInfoOwned::from_der(&spki).unwrap();
            wrong.algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
            assert!(verify_ecdsa(
                b"public-only SPKI verification",
                &signature,
                &pem(&wrong.to_der().unwrap())
            )
            .is_err());
        }
    }
}
