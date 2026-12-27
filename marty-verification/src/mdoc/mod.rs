//! mDL (Mobile Driver License) document parsing and validation.
//!
//! This module provides a UniFFI-compatible wrapper around isomdl for
//! parsing and validating ISO 18013-5 mDL documents.

mod authentication;
mod device_response;
#[cfg(feature = "mdoc-status-verification")]
mod status_token;
#[cfg(feature = "mdoc-status-verification")]
pub use status_token::{
    verify_mdoc_external_status, MdocExternalStatus, VerifiedMdocExternalStatus,
};

pub use authentication::{
    authenticate_single_mdoc_with_policy_at, disclosed_claims, parse_valid_device_response,
    prepare_mdoc_status_requests_at, prepare_mdoc_status_requests_with_policy_at,
    verify_mdoc_issuer, verify_mdoc_issuer_at, verify_mdoc_issuer_with_policy_at,
    verify_mdoc_presentation, verify_mdoc_presentation_at, verify_mdoc_presentation_with_policy_at,
    AuthenticatedMdocPresentation, AuthenticatedMdocStatusRequest, MdocCertificateTrustFailure,
    MdocDocumentVerificationEvidence, MdocIssuerVerificationResult,
    MdocPresentationVerificationResult, MdocStatusReference,
};

pub use device_response::{
    DeviceResponse, Document, IssuerSignedItem, MdlNamespace, MobileSecurityObject, ValidityInfo,
};

use crate::VerificationResult;

/// Parse a CBOR-encoded DeviceResponse.
///
/// # Arguments
///
/// * `cbor_bytes` - The CBOR-encoded DeviceResponse
///
/// # Returns
///
/// A parsed `DeviceResponse` structure
pub fn parse_device_response(cbor_bytes: &[u8]) -> VerificationResult<DeviceResponse> {
    DeviceResponse::from_cbor(cbor_bytes)
}

/// Extract mDL namespace fields from a DeviceResponse.
///
/// # Arguments
///
/// * `response` - The parsed DeviceResponse
///
/// # Returns
///
/// A vector of (element_id, value) pairs from the org.iso.18013.5.1 namespace
pub fn extract_mdl_fields(
    response: &DeviceResponse,
) -> VerificationResult<Vec<(String, serde_json::Value)>> {
    response.get_mdl_fields()
}

/// Verify the mobile security object signature.
///
/// # Arguments
///
/// * `mso` - The MobileSecurityObject to verify
/// * `issuer_cert_der` - The DER-encoded issuer certificate
///
/// # Returns
///
/// `Ok(())` if signature is valid, error otherwise
pub fn verify_mso_signature(
    mso: &MobileSecurityObject,
    issuer_cert_der: &[u8],
) -> VerificationResult<()> {
    mso.verify_signature(issuer_cert_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mdl_namespace_constant() {
        assert_eq!(MdlNamespace::ISO_18013_5_1, "org.iso.18013.5.1");
    }
}
