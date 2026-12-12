use crate::mdoc_payload::{json_value, PayloadClass, LARGE_PORTRAIT_BYTES};
use crate::remote_signature;
use marty_oid4vci::remote_credential::{RemoteMdocBatchItem, RemoteMdocRequest};
use std::collections::HashMap;

pub(super) const DOC_TYPE: &str = "org.iso.18013.5.1.mDL";
pub(super) const NAMESPACE: &str = "org.iso.18013.5.1";
pub(super) const ITEM_COUNTS: [usize; 5] = [1, 8, 32, 128, 512];
pub(super) const BATCH_SIZES: [usize; 4] = [1, 8, 32, 256];

pub(super) fn matrix_claim_name(index: usize) -> String {
    format!("benchmark_claim_{index:04}")
}

pub(super) fn matrix_credential_id(
    class: PayloadClass,
    item_count: usize,
    batch_size: usize,
    credential_ordinal: usize,
) -> String {
    assert!(ITEM_COUNTS.contains(&item_count));
    assert!(batch_size == 0 || BATCH_SIZES.contains(&batch_size));
    assert!(credential_ordinal < batch_size.max(1));
    let tail = (class.code() << 40)
        | (u64::try_from(item_count).unwrap() << 24)
        | (u64::try_from(batch_size).unwrap() << 12)
        | u64::try_from(credential_ordinal).unwrap();
    format!(
        "urn:uuid:{:08x}-{item_count:04x}-4{batch_size:03x}-8{credential_ordinal:03x}-{tail:012x}",
        class.code()
    )
}

pub(super) fn matrix_batch_id(
    class: PayloadClass,
    item_count: usize,
    batch_size: usize,
    credential_ordinal: usize,
) -> u64 {
    (class.code() << 56)
        | (u64::try_from(item_count).unwrap() << 40)
        | (u64::try_from(batch_size).unwrap() << 24)
        | u64::try_from(credential_ordinal).unwrap()
}

pub(super) fn matrix_request(
    class: PayloadClass,
    item_count: usize,
    batch_size: usize,
    credential_ordinal: usize,
) -> RemoteMdocRequest {
    assert!(ITEM_COUNTS.contains(&item_count));
    let claims = (0..item_count)
        .map(|index| (matrix_claim_name(index), json_value(class, index)))
        .collect::<HashMap<_, _>>();
    if class == PayloadClass::LargePortrait {
        assert_eq!(
            claims
                .values()
                .filter(|value| {
                    matches!(value, serde_json::Value::String(value) if value.len() == LARGE_PORTRAIT_BYTES)
                })
                .count(),
            1,
            "large portrait fixtures must contain exactly one 256-KiB value"
        );
    }

    let issuer_id = format!(
        "did:example:matrix-issuer:{}:{item_count}:{batch_size}:{credential_ordinal}",
        class.label()
    );
    RemoteMdocRequest {
        verification_method_id: format!("{issuer_id}#key-1"),
        issuer_id,
        algorithm: "ES256".into(),
        issuer_public_jwk: remote_signature::issuer_public_jwk().into(),
        credential_type: DOC_TYPE.into(),
        namespace: NAMESPACE.into(),
        claims,
        expiration_seconds: Some(365 * 86_400),
        credential_id: Some(matrix_credential_id(
            class,
            item_count,
            batch_size,
            credential_ordinal,
        )),
        holder_jwk: Some(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
            "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
        })),
    }
}

pub(super) fn matrix_requests(
    class: PayloadClass,
    item_count: usize,
    batch_size: usize,
) -> Vec<RemoteMdocRequest> {
    (0..batch_size)
        .map(|credential_ordinal| matrix_request(class, item_count, batch_size, credential_ordinal))
        .collect()
}

pub(super) fn matrix_batch(
    class: PayloadClass,
    item_count: usize,
    batch_size: usize,
) -> Vec<RemoteMdocBatchItem> {
    matrix_requests(class, item_count, batch_size)
        .into_iter()
        .enumerate()
        .map(|(credential_ordinal, request)| {
            RemoteMdocBatchItem::new(
                matrix_batch_id(class, item_count, batch_size, credential_ordinal),
                request,
            )
        })
        .collect()
}
