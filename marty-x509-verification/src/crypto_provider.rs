//! Route certval's cryptographic callbacks through Marty's existing verification backend.
//!
//! Certval and Marty currently use different ASN.1 crate versions. DER is the
//! boundary between them; algorithm parameters must survive that boundary intact.

use certval::{Error, PathValidationStatus, PkiEnvironment, Result};
use der::Decode as _;
use der_certval::{asn1::BitString, Encode as _};
use marty_crypto::{CryptoError, HashAlgorithm};
use spki_certval::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

const RSA_PSS_OID: der_certval::asn1::ObjectIdentifier =
    der_certval::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

/// Register only the application-supplied hash and message-verification callbacks.
///
/// Path-validation callbacks and trust sources are configured by the caller. No
/// signing operations or certval software-crypto defaults are installed here.
pub(crate) fn populate_crypto_providers(environment: &mut PkiEnvironment) {
    environment.add_calculate_hash_callback(calculate_hash);
    environment.add_verify_signature_message_callback(verify_signature_message);
}

fn calculate_hash(
    _environment: &PkiEnvironment,
    algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
) -> Result<Vec<u8>> {
    let hash = HashAlgorithm::from_oid(&algorithm.oid.to_string())
        .map_err(|error| crypto_error(error, false))?;
    if algorithm
        .parameters
        .as_ref()
        .is_some_and(|parameters| !parameters.is_null())
    {
        return Err(Error::PathValidation(PathValidationStatus::EncodingError));
    }
    Ok(marty_crypto::hashing::hash(hash, message))
}

fn verify_signature_message(
    _environment: &PkiEnvironment,
    message: &[u8],
    signature: &BitString,
    algorithm: &AlgorithmIdentifierOwned,
    public_key: &SubjectPublicKeyInfoOwned,
) -> Result<()> {
    let signature = signature
        .as_bytes()
        .ok_or(Error::PathValidation(PathValidationStatus::EncodingError))?;
    let algorithm_der = algorithm.to_der()?;
    let marty_algorithm = spki::AlgorithmIdentifierOwned::from_der(&algorithm_der)
        .map_err(|_| Error::PathValidation(PathValidationStatus::EncodingError))?;
    let public_key_der = public_key.to_der()?;
    let is_pss = algorithm.oid == RSA_PSS_OID;

    let valid = marty_crypto::algorithm_identifier::verify_signature_with_algorithm_identifier(
        &marty_algorithm,
        &public_key_der,
        message,
        signature,
    )
    .map_err(|error| crypto_error(error, is_pss))?;
    if valid {
        Ok(())
    } else {
        Err(Error::PathValidation(
            PathValidationStatus::SignatureVerificationFailure,
        ))
    }
}

fn crypto_error(error: CryptoError, is_pss: bool) -> Error {
    match error {
        // PSS is recognized here. Marty also uses UnsupportedAlgorithm for
        // rejected PSS parameters; another callback must not reinterpret them.
        CryptoError::UnsupportedAlgorithm(_) if is_pss => {
            Error::PathValidation(PathValidationStatus::EncodingError)
        }
        CryptoError::UnsupportedAlgorithm(_) => Error::Unrecognized,
        CryptoError::Pem(_)
        | CryptoError::Der(_)
        | CryptoError::InvalidKey(_)
        | CryptoError::Encoding(_) => Error::PathValidation(PathValidationStatus::EncodingError),
        _ => Error::PathValidation(PathValidationStatus::SignatureVerificationFailure),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use der_certval::{asn1::Any, Decode as _};

    fn decode_hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn public_pss_vector() -> (SubjectPublicKeyInfoOwned, Vec<u8>, BitString) {
        let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../marty-crypto/tests/fixtures/pss_algorithm_identifier_public.json"
        ))
        .unwrap();
        let vector = &vectors[0];
        let key = SubjectPublicKeyInfoOwned::from_der(&decode_hex(
            vector["public_key_der_hex"].as_str().unwrap(),
        ))
        .unwrap();
        let signature =
            BitString::from_bytes(&decode_hex(vector["signature_hex"].as_str().unwrap())).unwrap();
        (
            key,
            vector["message_utf8"].as_str().unwrap().as_bytes().to_vec(),
            signature,
        )
    }

    fn pss_sha256(salt_length: u8) -> AlgorithmIdentifierOwned {
        // RFC 4055 parameters: SHA-256, MGF1/SHA-256, and an explicit salt length.
        // The public fixture uses 17 bytes, so digest-length defaults cannot pass.
        let mut parameters = decode_hex(concat!(
            "3034a00f300d06096086480165030402010500",
            "a11c301a06092a864886f70d010108300d06096086480165030402010500",
            "a203020111"
        ));
        *parameters.last_mut().unwrap() = salt_length;
        AlgorithmIdentifierOwned {
            oid: RSA_PSS_OID,
            parameters: Some(Any::from_der(&parameters).unwrap()),
        }
    }

    fn accepting_fallback(
        _environment: &PkiEnvironment,
        _message: &[u8],
        _signature: &BitString,
        _algorithm: &AlgorithmIdentifierOwned,
        _public_key: &SubjectPublicKeyInfoOwned,
    ) -> Result<()> {
        Ok(())
    }

    #[test]
    fn registered_hash_uses_existing_backend_and_rejects_invalid_parameters() {
        let mut environment = PkiEnvironment::new();
        populate_crypto_providers(&mut environment);
        let mut algorithm = AlgorithmIdentifierOwned {
            oid: der_certval::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: None,
        };
        assert_eq!(
            environment
                .calculate_hash(&environment, &algorithm, b"")
                .unwrap(),
            decode_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        algorithm.parameters = Some(Any::from_der(&[0x04, 0x00]).unwrap());
        assert!(matches!(
            environment.calculate_hash(&environment, &algorithm, b""),
            Err(Error::PathValidation(PathValidationStatus::EncodingError))
        ));
    }

    #[test]
    fn pss_der_bridge_preserves_salt_and_failed_verification_is_authoritative() {
        let mut environment = PkiEnvironment::new();
        populate_crypto_providers(&mut environment);
        let (key, message, signature) = public_pss_vector();
        environment
            .verify_signature_message(&environment, &message, &signature, &pss_sha256(17), &key)
            .unwrap();

        environment.add_verify_signature_message_callback(accepting_fallback);
        assert!(matches!(
            environment.verify_signature_message(
                &environment,
                &message,
                &signature,
                &pss_sha256(18),
                &key,
            ),
            Err(Error::PathValidation(
                PathValidationStatus::SignatureVerificationFailure
            ))
        ));
    }

    #[test]
    fn pss_rejections_are_authoritative_but_unknown_algorithms_can_fall_through() {
        let mut environment = PkiEnvironment::new();
        populate_crypto_providers(&mut environment);
        environment.add_verify_signature_message_callback(accepting_fallback);
        let (key, message, signature) = public_pss_vector();
        for parameters in [None, Some(Any::null())] {
            let algorithm = AlgorithmIdentifierOwned {
                oid: RSA_PSS_OID,
                parameters,
            };
            assert!(matches!(
                environment.verify_signature_message(
                    &environment,
                    &message,
                    &signature,
                    &algorithm,
                    &key,
                ),
                Err(Error::PathValidation(PathValidationStatus::EncodingError))
            ));
        }
        let unknown = AlgorithmIdentifierOwned {
            oid: der_certval::asn1::ObjectIdentifier::new_unwrap("1.2.3.4.5"),
            parameters: None,
        };
        environment
            .verify_signature_message(&environment, &message, &signature, &unknown, &key)
            .unwrap();
    }
}
