#!/usr/bin/env bash
set -euo pipefail

suite="${1:-all}"
case "$suite" in
  all|live-signing|live-verification) ;;
  *) echo "Unknown live KMS suite: $suite" >&2; exit 2 ;;
esac

if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
  # Windows Docker must receive container paths verbatim, not MSYS host paths.
  docker() { MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 command docker "$@"; }
fi

# This process owns a fresh, disposable OpenBao. The Rust test checks its
# marker before creating any key and receives only a scoped sign token.
image='quay.io/openbao/openbao@sha256:6150c4a6b62067db6141c8da7a6a6b5763f4f47c315343d0c848b40fecdfd452'
name="marty-core-issuer-kms-${GITHUB_RUN_ID:-local}-$$"
token='core-issuer-test-only'
python="${MARTY_TEST_PYTHON:-python3}"
nonce="$("$python" -c 'import secrets; print(secrets.token_hex(24))' | tr -d '\r')"
[[ "$nonce" =~ ^[0-9a-f]{48}$ ]] || { echo 'Invalid disposable marker nonce' >&2; exit 1; }
ca_cert="$(mktemp)"
ca_exec_error="$(mktemp)"
curl_ca="$ca_cert"
curl_options=(--noproxy '*')
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
  curl_ca="$(cygpath -w "$ca_cert")"
  # This fresh disposable CA has no CRL. Schannel must still validate its
  # chain/hostname; tolerate only unavailable revocation distribution points.
  curl_options+=(--ssl-revoke-best-effort)
fi
container_id=''
cleanup() {
  if [[ -n "$container_id" ]]; then
    docker rm -f "$container_id" >/dev/null 2>&1 || true
  fi
  rm -f "$ca_cert" "$ca_exec_error"
}
trap cleanup EXIT

local_limits=()
if [[ "${MARTY_TEST_JWT_VC_WALLET_ONLY:-0}" == '1' || "${MARTY_TEST_WALLET_REQUEST_AUTH_ONLY:-0}" == '1' || "${MARTY_TEST_MDOC_STATUS_ONLY:-0}" == '1' ]]; then
  local_limits=(--pull=never --memory 256m --memory-swap 256m --pids-limit 32)
fi
if [[ -n "${MARTY_TEST_OPENBAO_CID_FILE:-}" ]]; then
  [[ ! -e "$MARTY_TEST_OPENBAO_CID_FILE" && ! -L "$MARTY_TEST_OPENBAO_CID_FILE" ]] || exit 2
fi
container_id="$(docker run "${local_limits[@]}" --rm -d --name "$name" \
  --tmpfs /tmp/certs:mode=0777 \
  -e "BAO_DEV_ROOT_TOKEN_ID=$token" \
  -p 127.0.0.1::8200 \
  "$image" server -dev-tls -dev-tls-cert-dir=/tmp/certs '-dev-listen-address=:8200')"
[[ "$container_id" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid owned disposable container ID' >&2; exit 1; }
if [[ -n "${MARTY_TEST_OPENBAO_CID_FILE:-}" ]]; then
  (set -o noclobber; printf '%s\n' "$container_id" > "$MARTY_TEST_OPENBAO_CID_FILE")
fi

binding="$(docker port "$name" 8200/tcp | tr -d '\r')"
[[ "$binding" =~ ^127\.0\.0\.1:[0-9]+$ ]] || { echo 'Invalid disposable loopback binding' >&2; exit 1; }
base="https://127.0.0.1:${binding##*:}"
last_ca_exec_status=0
for attempt in {1..30}; do
  # Only this public-CA exec is observed: never read server logs, which may
  # contain disposable root or unseal material. Keep raw exec errors private.
  if {
    docker exec "$name" cat /tmp/certs/vault-ca.pem 2>&1 1>&3 | head -c 4096 > "$ca_exec_error"
    ca_pipe_status=("${PIPESTATUS[@]}")
    (( ca_pipe_status[0] == 0 && ca_pipe_status[1] == 0 ))
  } 3> "$ca_cert"; then
    ca_read_ok=1
  else
    ca_read_ok=0
  fi
  last_ca_exec_status="${ca_pipe_status[0]}"
  ca_bytes="$(wc -c < "$ca_cert" | tr -d '[:space:]')"
  ca_error_bytes="$(wc -c < "$ca_exec_error" | tr -d '[:space:]')"
  printf 'Disposable CA read attempt=%s execStatus=%s captureStatus=%s caBytes=%s errorBytes=%s\n' \
    "$attempt" "$last_ca_exec_status" "${ca_pipe_status[1]}" "$ca_bytes" "$ca_error_bytes" >&2
  if [[ -n "${MARTY_TEST_OPENBAO_CID_FILE:-}" && -s "$ca_exec_error" ]]; then
    (umask 077; set -o noclobber; cat "$ca_exec_error" > "${MARTY_TEST_OPENBAO_CID_FILE}.ca-exec-${attempt}.private")
  fi
  if (( last_ca_exec_status != 0 )) && [[ -n "${MARTY_TEST_OPENBAO_CID_FILE:-}" && -s "$ca_cert" ]]; then
    # Docker/OCI failures can arrive on stdout. Preserve only this exact failed
    # public-CA command's bounded output privately, never in console reports.
    (umask 077; set -o noclobber; head -c 4096 "$ca_cert" > "${MARTY_TEST_OPENBAO_CID_FILE}.ca-exec-${attempt}.stdout.private")
  fi
  if (( ca_read_ok == 1 && ca_bytes > 0 && ca_bytes <= 65536 )); then
    break
  fi
  if (( attempt == 30 )); then
    ca_bytes="$(wc -c < "$ca_cert" | tr -d '[:space:]')"
    printf 'Disposable OpenBao public CA is unavailable (exec status %s, bytes %s)\n' "$last_ca_exec_status" "$ca_bytes" >&2
    docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$name" >&2
    exit 1
  fi
  sleep 1
done
for attempt in {1..30}; do
  if curl "${curl_options[@]}" --silent --fail --cacert "$curl_ca" "$base/v1/sys/health" >/dev/null; then
    break
  fi
  if (( attempt == 30 )); then
    curl "${curl_options[@]}" --silent --show-error --fail --cacert "$curl_ca" "$base/v1/sys/health" >/dev/null || true
    echo 'Disposable OpenBao verified TLS health is unavailable' >&2
    docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$name" >&2
    exit 1
  fi
  sleep 1
done

curl "${curl_options[@]}" --silent --show-error --fail \
  --cacert "$curl_ca" \
  --header "X-Vault-Token: $token" \
  --header 'Content-Type: application/json' \
  --request POST \
  --data "{\"data\":{\"nonce\":\"$nonce\"}}" \
  "$base/v1/secret/data/marty-test-disposable-guard" >/dev/null
curl "${curl_options[@]}" --silent --show-error --fail \
  --cacert "$curl_ca" \
  --header "X-Vault-Token: $token" \
  --header 'Content-Type: application/json' \
  --request POST \
  --data '{"type":"transit"}' \
  "$base/v1/sys/mounts/transit" >/dev/null

export MARTY_TEST_OPENBAO_URL="$base"
export MARTY_TEST_OPENBAO_TOKEN="$token"
export MARTY_TEST_OPENBAO_DISPOSABLE_NONCE="$nonce"
export MARTY_TEST_OPENBAO_CA_CERT="$ca_cert"
features='kms-only,issuer,verifier,wallet,jwt_vc_json,sd_jwt,mso_mdoc,lti'
cargo="${MARTY_TEST_CARGO:-cargo}"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
  export MARTY_TEST_OPENBAO_CA_CERT="$(cygpath -w "$ca_cert")"
elif [[ "$cargo" == *.exe ]]; then
  # WSL does not forward newly created environment variables to Windows
  # executables unless they are named in WSLENV. This is local probe wiring;
  # Linux CI continues to use its native cargo and inherited environment.
  export WSLENV="${WSLENV:+$WSLENV:}MARTY_TEST_OPENBAO_URL/w:MARTY_TEST_OPENBAO_TOKEN/w:MARTY_TEST_OPENBAO_DISPOSABLE_NONCE/w:MARTY_TEST_OPENBAO_CA_CERT/p"
fi
if [[ "${MARTY_TEST_MDOC_STATUS_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked --offline -j1 -p marty-verification --no-default-features \
    --features kms-only,mdoc-status-verification --lib mdoc::status_token::tests -- --include-ignored
  exit 0
fi
if [[ "${MARTY_TEST_WALLET_REQUEST_AUTH_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked --offline -j1 -p marty-oid4vci --no-default-features \
    --features kms-only,wallet --lib wallet_request_auth::tests -- --include-ignored
  exit 0
fi
if [[ "${MARTY_TEST_JWT_VC_WALLET_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked --offline -j1 -p marty-oid4vci --no-default-features \
    --features kms-only,wallet,jwt_vc_json --lib wallet_jwt_vc::tests -- --include-ignored
  exit 0
fi
if [[ "${MARTY_TEST_DID_JWK_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked --offline -j2 -p marty-crypto --no-default-features \
    --features kms-only --lib public_jwk::tests
  proof_test() {
    "$cargo" test --locked --offline -j2 -p marty-oid4vci --no-default-features \
      --features "$features" --lib "$1" -- --include-ignored "${@:2}"
  }
  proof_test proof::tests::did_jwk_
  proof_test proof::tests::test_extract_holder_key_from_kid --exact
  proof_test proof::tests::test_non_self_resolving_kid_cannot_bypass_signature_verification --exact
  proof_test proof::tests::test_mismatched_self_certifying_client_id_is_rejected --exact
  proof_test proof::tests::test_iss_client_id_cannot_replace_cryptographic_holder_identity --exact
  exit 0
fi
if [[ "${MARTY_TEST_HOLDER_SIGNING_BINARIES_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked -p marty-test-wallet --test holder_signing_binaries -- --include-ignored
  exit 0
fi
if [[ "${MARTY_TEST_HOLDER_SIGNING_PROBE_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked -p marty-test-wallet --lib holder_probe -- --include-ignored
  "$cargo" test --locked -p marty-test-wallet --test holder_signing_binaries -- --include-ignored
  "$cargo" test --locked -p marty-oid4vci --lib jose::tests -- --include-ignored
  exit 0
fi
if [[ "${MARTY_TEST_REMOTE_STATUS_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked -p marty-verification --lib \
    open_badges::status::tests -- --ignored
  exit 0
fi
if [[ "${MARTY_TEST_REMOTE_MDL_ONLY:-0}" == '1' ]]; then
  "$cargo" test --locked -p marty-verification --lib \
    verification::mdl::tests::fresh_remote_holder_signature_binds_mdl_transcript -- --ignored
  exit 0
fi
if [[ "${MARTY_TEST_ZK_MDOC:-0}" == '1' ]]; then
  features+=',zk_mdoc'
fi
run_bench_smoke() {
  "$cargo" test --locked -p marty-oid4vci --test benchmark_support \
    --no-default-features --features "$features" -- --ignored
  for bench in mdoc_issuance sd_jwt_issuance mdoc_allocation_evidence mdoc_tail_evidence es256_signing_batch; do
    "$cargo" test --locked -p marty-oid4vci --bench "$bench" \
      --no-default-features --features "$features" -- --test
  done
  if [[ "${MARTY_TEST_BENCH_MATRIX:-0}" == '1' ]]; then
    MARTY_ES256_MATRIX=1 MARTY_ES256_MATRIX_FORMATS=all \
      MARTY_ES256_MATRIX_CLASSES=all MARTY_ES256_MATRIX_ITEM_COUNTS=1,512 \
      MARTY_ES256_MATRIX_BATCH_SIZES=1 \
      "$cargo" test --locked -p marty-oid4vci --bench es256_signing_batch \
      --no-default-features --features "$features" -- --test
    MARTY_MDOC_MATRIX=1 MARTY_MDOC_MATRIX_CLASSES=all \
      MARTY_MDOC_MATRIX_ITEM_COUNTS=1,512 MARTY_MDOC_MATRIX_BATCH_SIZES=1 \
      "$cargo" test --locked -p marty-oid4vci --bench mdoc_issuance \
      --no-default-features --features "$features" -- --test
    MARTY_MDOC_MATRIX=1 MARTY_MDOC_MATRIX_CLASSES=small_primitive \
      MARTY_MDOC_MATRIX_ITEM_COUNTS=1 MARTY_MDOC_MATRIX_BATCH_SIZES=256 \
      "$cargo" test --locked -p marty-oid4vci --bench mdoc_issuance \
      --no-default-features --features "$features" -- --test
  fi
}
if [[ "${MARTY_TEST_BENCH_SMOKE:-0}" == '1' ]]; then
  run_bench_smoke
  exit 0
fi
if [[ -n "${MARTY_TEST_BENCH_RUN:-}" ]]; then
  case "$MARTY_TEST_BENCH_RUN" in
    mdoc_issuance|sd_jwt_issuance|mdoc_allocation_evidence|mdoc_tail_evidence|es256_signing_batch) ;;
    *) echo "unsupported KMS benchmark: $MARTY_TEST_BENCH_RUN" >&2; exit 2 ;;
  esac
  "$cargo" bench --locked -p marty-oid4vci --bench "$MARTY_TEST_BENCH_RUN" \
    --no-default-features --features "$features"
  exit 0
fi
if [[ "$suite" != live-verification ]]; then
  "$cargo" test --locked -p marty-oid4vci --test benchmark_support \
    --no-default-features --features "$features" -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    signing_batch::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    formats::vds_nc::tests \
    -- --ignored
fi
if [[ "$suite" != live-signing ]]; then
  "$cargo" test --locked -p marty-verification --lib \
    verification::vds_nc::tests -- --ignored
  "$cargo" test --locked -p marty-x509-verification --lib -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    verification::mdl::tests -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    mdoc::authentication::tests::direct_pin_requires_a_valid_mdoc_document_signer_profile -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    asn1::master_list::tests::strict_master_list_round_trip_and_signature_binding -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    jwk::jws::tests -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    vcdm::tests -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    open_badges::status::tests -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    oid4vp::tests -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    trust_sync::tests -- --ignored
  "$cargo" test --locked -p marty-verification --lib \
    dtc_behavior_tests -- --ignored
  "$cargo" test --locked -p marty-verification --test mdl_conformance -- --ignored
  "$cargo" test --locked -p marty-verification --no-default-features \
    --features kms-only,mdoc-status-verification --lib mdoc::status_token::tests -- --include-ignored
  "$cargo" test --locked -p marty-verification --test chain_validation_tests -- --ignored
  if [[ "$(uname -s)" == "Linux" && "$cargo" != *.exe ]]; then
    "$cargo" test --locked -p marty-verification --test cross_validation \
      --features cross-validation -- --include-ignored
  fi
fi
if [[ "$suite" != live-verification ]]; then
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    formats::mdoc::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    jose::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    wallet_jwt_vc::tests \
    -- --include-ignored
  "$cargo" test --locked -p marty-test-wallet --lib holder_probe -- --include-ignored
  "$cargo" test --locked -p marty-test-wallet --test holder_signing_binaries -- --include-ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    oidc::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    siop::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    wallet::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    signer::remote_signature_tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    proof::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    wallet_request_auth::tests -- --include-ignored
  "$cargo" test --locked -p marty-oid4vci --lib \
    --no-default-features --features "$features" \
    lti::tests \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --test remote_issuer_live_kms \
    --no-default-features --features "$features" \
    -- --ignored
  "$cargo" test --locked -p marty-oid4vci --test oid4vp_conformance \
    --no-default-features --features "$features" \
    -- --ignored --skip siop_v2
  "$cargo" test --locked -p marty-bindings --no-default-features --features kms-only --lib \
    vds_nc_profile_binding_signs_and_verifies_in_rust -- --ignored
  "$cargo" test --locked -p marty-bindings --no-default-features --features kms-only --lib \
    remote_mdoc_batch_handle_uses_existing_single_use_sign_and_assemble_route -- --ignored
  "$cargo" test --locked -p marty-bindings --no-default-features --features kms-only --lib \
    remote_credential::tests -- --ignored
fi
if [[ "$suite" != live-signing ]]; then
  "$cargo" test --locked -p marty-emrtd-issuance --test remote_sod -- --ignored
fi
if [[ "${MARTY_TEST_BENCH_AFTER_LIVE:-0}" == '1' ]]; then
  run_bench_smoke
fi
