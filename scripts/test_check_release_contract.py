from __future__ import annotations

import copy
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

import check_release_contract


ROOT = Path(__file__).resolve().parents[1]


class CertificateReleaseBoundaryTests(unittest.TestCase):
    def test_new_certificate_contract_cannot_publish_as_legacy_patch(self) -> None:
        for version in ("0.2.2", "0.2.99", "0.3.0-rc.1", None):
            with self.subTest(version=version):
                self.assertTrue(check_release_contract.check_certificate_release_boundary(version))
        for version in ("0.3.0", "0.3.1", "0.4.0", "1.0.0"):
            with self.subTest(version=version):
                self.assertEqual(check_release_contract.check_certificate_release_boundary(version), [])


class CapabilityLifecycleTests(unittest.TestCase):
    def load_policy(self) -> dict[str, object]:
        return json.loads(
            (ROOT / "capability-lifecycle.json").read_text(encoding="utf-8")
        )

    def check(self, document: dict[str, object], as_of: date) -> list[str]:
        with tempfile.TemporaryDirectory() as temporary_directory:
            policy = Path(temporary_directory) / "capability-lifecycle.json"
            policy.write_text(json.dumps(document), encoding="utf-8")
            with patch.object(check_release_contract, "CAPABILITY_LIFECYCLE", policy):
                return check_release_contract.check_capability_lifecycle(as_of=as_of)

    def test_checked_in_retirement_has_no_future_expiry(self) -> None:
        self.assertEqual(self.check(self.load_policy(), date(2026, 11, 6)), [])
        self.assertEqual(self.check(self.load_policy(), date(2030, 1, 1)), [])

    def test_retired_capability_cannot_reactivate(self) -> None:
        for status in ("current", "temporary"):
            with self.subTest(status=status):
                document = copy.deepcopy(self.load_policy())
                document["capabilities"][0]["status"] = status
                errors = self.check(document, date(2026, 11, 6))
                self.assertTrue(any("must remain retired" in error for error in errors))

    def test_retired_capability_cannot_be_default_or_expose_interfaces(self) -> None:
        for field, value, message in (
            ("default", True, "cannot be the default"),
            ("public_interfaces", ["legacy.verify"], "cannot expose public interfaces"),
            ("removed_interfaces", [], "must record removed APIs"),
            ("retired_on", "not-a-date", "must be an ISO calendar date"),
            ("target_removal", "2026-11-09", "cannot retain temporary deadlines"),
            ("successor", "open-badges-4", "unknown successor"),
        ):
            with self.subTest(field=field):
                document = copy.deepcopy(self.load_policy())
                document["capabilities"][0][field] = value
                errors = self.check(document, date(2026, 11, 6))
                self.assertTrue(any(message in error for error in errors), errors)

    def temporary_policy(self) -> dict[str, object]:
        document = self.load_policy()
        document["capabilities"].append({
            "id": "test-temporary-capability",
            "status": "temporary",
            "default": False,
            "successor": "open-badges-3",
            "tracking_issue": "https://github.com/ElevenID/marty-core/issues/96",
            "public_interfaces": ["test.temporary"],
            "review_on": "2026-11-06",
            "target_removal": "2026-11-09",
        })
        return document

    def test_other_temporary_capabilities_still_expire(self) -> None:
        document = self.temporary_policy()
        self.assertEqual(self.check(document, date(2026, 11, 9)), [])
        errors = self.check(document, date(2026, 11, 10))
        self.assertTrue(any("temporary support expired" in error for error in errors))

    def test_temporary_capability_cannot_be_default(self) -> None:
        document = self.temporary_policy()
        document["capabilities"][-1]["default"] = True
        errors = self.check(document, date(2026, 11, 6))
        self.assertTrue(any("cannot be the default" in error for error in errors))

    def test_temporary_capability_requires_known_successor(self) -> None:
        document = self.temporary_policy()
        document["capabilities"][-1]["successor"] = "open-badges-4"
        errors = self.check(document, date(2026, 11, 6))
        self.assertTrue(any("unknown successor" in error for error in errors))


class CanonicalDigestPublishOrderTests(unittest.TestCase):
    def test_checked_in_order(self) -> None:
        self.assertEqual(check_release_contract.check_canonical_digest_publish_order(), [])

    def test_missing_or_late_digest_crate_fails(self) -> None:
        release = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        for changed in [
            release.replace("marty-canonical-digest ", ""),
            release.replace(
                "marty-types marty-canonical-digest marty-crypto",
                "marty-types marty-crypto",
            ).replace(
                "marty-verification marty-secure-storage",
                "marty-verification marty-canonical-digest marty-secure-storage",
            ),
        ]:
            self.assertTrue(
                check_release_contract.check_canonical_digest_publish_order(changed)
            )


class ReleaseChecksumPolicyTests(unittest.TestCase):
    def test_checked_in_release_workflow_excludes_and_verifies_manifest(self) -> None:
        self.assertEqual(check_release_contract.check_release_checksum_policy(), [])

    def test_checksum_manifest_cannot_include_itself(self) -> None:
        errors = check_release_contract.check_release_checksum_policy(
            "find . -type f ! -name SHA256SUMS -print0 | "
            "xargs -0 sha256sum > SHA256SUMS\n"
            "find . -type f -print0 | xargs -0 sha256sum > SHA256SUMS\n"
            "sha256sum --check --strict SHA256SUMS\n"
        )
        self.assertTrue(any("includes the manifest" in error for error in errors))

    def test_release_assets_must_be_flattened_before_checksumming(self) -> None:
        errors = check_release_contract.check_release_checksum_policy(
            "find . -type f ! -name SHA256SUMS -print0 | "
            "xargs -0 sha256sum > SHA256SUMS\n"
            "sha256sum --check --strict SHA256SUMS\n"
        )
        self.assertTrue(any("must be flattened" in error for error in errors))

    def test_checksum_manifest_must_be_verified_before_publication(self) -> None:
        errors = check_release_contract.check_release_checksum_policy(
            "find . -type f ! -name SHA256SUMS -print0 | "
            "xargs -0 sha256sum > SHA256SUMS\n"
        )
        self.assertTrue(any("must verify" in error for error in errors))


class ReleaseWheelImportPolicyTests(unittest.TestCase):
    def test_checked_in_workflows_import_every_native_wheel(self) -> None:
        self.assertEqual(check_release_contract.check_release_wheel_import_policy(), [])

    def test_release_rejects_a_missing_import_check(self) -> None:
        release = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        release = release.replace(
            '          python scripts/check_python_wheel_import.py "${{ matrix.package }}"\n',
            "",
        )
        errors = check_release_contract.check_release_wheel_import_policy(
            release_text=release
        )
        self.assertTrue(
            any("must be installed and import-checked" in error for error in errors)
        )

    def test_preflight_rejects_an_omitted_wheel(self) -> None:
        preflight = (
            ROOT / ".github" / "workflows" / "release-wheel-preflight.yml"
        ).read_text(encoding="utf-8")
        preflight = preflight.replace(
            "package: [marty-bindings, marty-biometrics, marty-verification, "
            "marty-iso18013]",
            "package: [marty-bindings, marty-verification, marty-iso18013]",
        )
        errors = check_release_contract.check_release_wheel_import_policy(
            preflight_text=preflight
        )
        self.assertTrue(any("every released Python wheel" in error for error in errors))

    def test_preflight_rejects_automatic_pull_request_runs(self) -> None:
        preflight = (
            ROOT / ".github" / "workflows" / "release-wheel-preflight.yml"
        ).read_text(encoding="utf-8")
        preflight = preflight.replace(
            "  workflow_dispatch:", "  workflow_dispatch:\n  pull_request:"
        )
        errors = check_release_contract.check_release_wheel_import_policy(
            preflight_text=preflight
        )
        self.assertTrue(any("explicit workflow dispatch" in error for error in errors))


class StableTagGateContractTests(unittest.TestCase):
    def test_checked_in_stable_tag_gate_is_complete(self) -> None:
        self.assertEqual(check_release_contract.check_stable_tag_gate(), [])

    def test_release_policy_rejects_a_removed_push_trigger(self) -> None:
        policy = json.loads(
            (ROOT / ".github" / "stable-tag-policy.json").read_text(encoding="utf-8")
        )
        policy["required_workflows"][0]["event"] = "push"
        errors = check_release_contract.check_stable_tag_policy(policy)
        self.assertTrue(any("must use workflow_dispatch" in error for error in errors))


class NativeBuildCacheContractTests(unittest.TestCase):
    @staticmethod
    def wasm_security_workflow(crypto_steps: str) -> str:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        return f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: >-
          cargo test --locked -p marty-oid4vci
          --target wasm32-unknown-unknown
          --no-default-features --features verifier,sd_jwt
          --test wasm_crypto_provider
          --test sd_jwt_multi_digest
          -- --nocapture
  crypto-wasm-security:
    steps:
      - uses: {pinned}
{crypto_steps}"""

    def test_checked_in_ci_uses_an_approved_native_build_cache(self) -> None:
        self.assertEqual(check_release_contract.check_native_build_cache_scope(), [])

    def test_accepts_platform_and_toolchain_scoped_target_cache(self) -> None:
        workflow = (
            "key: ${{ runner.os }}-${{ runner.arch }}-"
            "${{ env.RUSTUP_TOOLCHAIN }}-cargo-build-target\n"
        )
        self.assertEqual(
            check_release_contract.check_native_build_cache_scope(workflow), []
        )

    def test_rejects_unpinned_or_incomplete_sccache(self) -> None:
        workflow = "RUSTC_WRAPPER: sccache\nSCCACHE_GHA_ENABLED: true\n"
        errors = check_release_contract.check_native_build_cache_scope(workflow)
        self.assertTrue(any("missing a pinned sccache" in error for error in errors))

    def test_checked_in_wasm_security_jobs_provide_sccache(self) -> None:
        self.assertEqual(check_release_contract.check_wasm_security_cache_setup(), [])

    def test_rejects_removed_sd_jwt_wasm_admission_coverage(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        for original, replacement in (
            ("--features verifier,sd_jwt\n", "--features verifier\n"),
            ("          --test sd_jwt_multi_digest\n", ""),
        ):
            with self.subTest(removed=original.strip()):
                self.assertEqual(workflow.count(original), 1)
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow.replace(original, replacement)
                )
                self.assertTrue(
                    any("exact approved Cargo test script" in error for error in errors)
                )
                self.assertTrue(
                    any("exact approved test-step configuration" in error for error in errors)
                )

    def test_standalone_wasm_production_graph_cannot_be_skipped_or_widened(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        step = check_release_contract.WASM_SECURITY_PRODUCTION_STEP
        for replacement in (
            "",
            step.replace("        run:", "        if: false\n        run:"),
            step.replace("        run:", "        continue-on-error: true\n        run:"),
            step.replace("--lib", "--tests"),
            step.replace("--features verifier,sd_jwt", "--features verifier,sd_jwt,issuer"),
        ):
            with self.subTest(replacement=replacement):
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow.replace(step, replacement)
                )
                self.assertTrue(any("exact standalone" in error for error in errors))

    def test_wasm_private_fork_authorization_cannot_be_disabled_or_bypassed(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        boundary = check_release_contract.PRIVATE_FORKS_AUTHORIZATION_STEP
        for changed in (
            boundary.replace("== 'true'", "== 'false'"),
            boundary.replace("private-forks.py check", "private-forks.py credential"),
            boundary.replace("        shell:", "        continue-on-error: true\n        shell:"),
        ):
            with self.subTest(changed=changed):
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow.replace(boundary, changed)
                )
                self.assertTrue(any("exact private fork authorization" in error for error in errors))

    def test_wasm_public_seed_is_exact_optional_and_before_private_reader(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        step = check_release_contract.PUBLIC_PKI_SEED_STEP
        boundary = check_release_contract.PRIVATE_FORKS_FETCH_STEP
        self.assertEqual(check_release_contract.check_wasm_security_cache_setup(workflow), [])
        for name in ("oid4vci-wasm-security", "crypto-wasm-security"):
            with self.subTest(job=name):
                start = workflow.index(f"  {name}:\n")
                original = step + "\n" + boundary
                self.assertIn(original, workflow[start:])
                for variant in (
                    step.replace("        shell:", "        env:\n          PRIVATE_FORKS_READ_TOKEN: injected\n        shell:") + "\n" + boundary,
                    step.replace("== 'true'", "== 'false'") + "\n" + boundary,
                    step.replace("python -I", "python") + "\n" + boundary,
                    boundary + "\n" + step,
                    step + "\n" + step + "\n" + boundary,
                ):
                    candidate = workflow[:start] + workflow[start:].replace(original, variant, 1)
                    self.assertTrue(check_release_contract.check_wasm_security_cache_setup(candidate))
                # No seed remains an exact, safe fallback.
                candidate = workflow[:start] + workflow[start:].replace(original, boundary, 1)
                self.assertEqual(check_release_contract.check_wasm_security_cache_setup(candidate), [])

    def test_wasm_private_fork_fetch_requires_exact_host_and_browser_targets(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        boundary = check_release_contract.PRIVATE_FORKS_FETCH_STEP
        self.assertEqual(workflow.count(boundary), 3)
        for changed in (
            boundary.replace(" --target host-tuple", ""),
            boundary.replace(" --target wasm32-unknown-unknown", ""),
            boundary + " --target aarch64-unknown-linux-gnu",
            boundary.replace("== 'true'", "== 'false'"),
        ):
            with self.subTest(changed=changed):
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow.replace(boundary, changed)
                )
                self.assertTrue(any("exact fetch-only private reader" in error for error in errors))

    def test_wasm_private_fork_authorization_must_precede_fetch_and_cache(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        boundary = check_release_contract.PRIVATE_FORKS_AUTHORIZATION_STEP
        start = workflow.index("  crypto-wasm-security:\n")
        before, job = workflow[:start], workflow[start:]
        job = job.replace(boundary + "\n", "", 1)
        at = job.index("      - name: Install wasm-bindgen test runner")
        job = job[:at] + boundary + "\n" + job[at:]
        errors = check_release_contract.check_wasm_security_cache_setup(before + job)
        self.assertTrue(any("exact private fork authorization" in error for error in errors))

    def test_checked_in_ci_executes_every_native_zkp_security_binary(self) -> None:
        self.assertEqual(check_release_contract.check_zkp_native_security_tests(), [])

    def test_rejects_missing_native_zkp_security_binary(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        workflow = workflow.replace(
            "          require_gtest_count target/longfellow-parser-test/circuits/mdoc/mdoc_parser_test 9 target/mdoc_parser_test.log\n",
            "",
        )
        errors = check_release_contract.check_zkp_native_security_tests(workflow)
        self.assertTrue(any("exact approved Longfellow" in error for error in errors))

    def test_rejects_filtered_native_zkp_security_binary(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        workflow = workflow.replace(
            '            "$binary" --gtest_color=no 2>&1 | tee "$log"',
            '            "$binary" --gtest_color=no --gtest_filter=MdocZKTest.one_claim 2>&1 | tee "$log"',
        )
        errors = check_release_contract.check_zkp_native_security_tests(workflow)
        self.assertTrue(any("exact approved Longfellow" in error for error in errors))

    def test_rejects_native_zkp_job_filter_or_shard_environment(self) -> None:
        checked_in = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        marker = "  zkp-native-security:\n    name: Native ZKP Security Boundary\n"
        for environment in (
            '    env:\n      GTEST_FILTER: "-*"\n',
            "    env:\n      GTEST_TOTAL_SHARDS: 2\n      GTEST_SHARD_INDEX: 1\n",
        ):
            with self.subTest(environment=environment):
                workflow = checked_in.replace(marker, marker + environment)
                errors = check_release_contract.check_zkp_native_security_tests(
                    workflow
                )
                self.assertTrue(
                    any("exact approved native job" in error for error in errors)
                )

    def test_rejects_condition_after_native_zkp_test_script(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        marker = (
            "          require_gtest_count target/longfellow-parser-test/circuits/"
            "cbor_parser/mso2_test 4 target/mso2_test.log\n"
        )
        workflow = workflow.replace(marker, marker + "        if: false\n")
        errors = check_release_contract.check_zkp_native_security_tests(workflow)
        self.assertTrue(any("exact approved native job" in error for error in errors))

    def test_rejects_extra_native_zkp_step_keys(self) -> None:
        checked_in = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        marker = (
            "          require_gtest_count target/longfellow-parser-test/circuits/"
            "cbor_parser/mso2_test 4 target/mso2_test.log\n"
        )
        for extra_key in ("        shell: cmd\n", "        run: true\n"):
            with self.subTest(extra_key=extra_key):
                workflow = checked_in.replace(marker, marker + extra_key)
                errors = check_release_contract.check_zkp_native_security_tests(
                    workflow
                )
                self.assertTrue(
                    any("exact approved native job" in error for error in errors)
                )

    def test_rejects_skipped_protected_android_link(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        before, security = workflow.split("  security:\n", 1)
        step = "        run: bash scripts/run_zkp_android_crosslink.sh\n"
        for change in (
            "",
            step + "        if: false\n",
            step + "        continue-on-error: true\n",
        ):
            with self.subTest(change=change):
                candidate = (
                    before + "  security:\n" + security.replace(step, change, 1)
                )
                self.assertTrue(any(
                    "required Rust and Python Security must enforce" in error
                    for error in check_release_contract.check_zkp_native_security_tests(candidate)
                ))

    def test_rejects_removed_native_zkp_count_assertion(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        workflow = workflow.replace(
            " 11 target/mdoc_zk_test.log", " 1 target/mdoc_zk_test.log"
        )
        errors = check_release_contract.check_zkp_native_security_tests(workflow)
        self.assertTrue(any("exact approved native job" in error for error in errors))

    def test_rejects_wasm_security_job_with_missing_rust_wrapper(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
  crypto-wasm-security:
    steps:
      - run: cargo test --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("crypto-wasm-security inherits" in error for error in errors))

    def test_rejects_wasm_security_cache_installed_after_cargo(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - run: cargo test --target wasm32-unknown-unknown
      - uses: {pinned}
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("before its first cargo command" in error for error in errors))

    def test_rejects_commented_wasm_security_cache_action(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
  crypto-wasm-security:
    steps:
      # uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("without installing pinned sccache" in error for error in errors))

    def test_rejects_wasm_security_cache_text_inside_run_block(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - run: |
          uses: {pinned}
          cargo test --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("without installing pinned sccache" in error for error in errors))

    def test_rejects_conditional_wasm_security_cache_action(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
  crypto-wasm-security:
    steps:
      - uses: {pinned}
        if: false
      - run: cargo test --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("without installing pinned sccache" in error for error in errors))

    def test_rejects_equivalent_conditional_cache_key_spellings(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        for condition in ("if : false", '"if": false', "'if' : false"):
            with self.subTest(condition=condition):
                workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
  crypto-wasm-security:
    steps:
      - uses: {pinned}
        {condition}
      - run: cargo test --target wasm32-unknown-unknown
"""
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow
                )
                self.assertTrue(
                    any("without installing pinned sccache" in error for error in errors)
                )

    def test_rejects_equivalent_run_key_before_cache_action(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
  crypto-wasm-security:
    steps:
      - "run" : cargo test --target wasm32-unknown-unknown
      - uses : {pinned}
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("before its first cargo command" in error for error in errors))

    def test_rejects_conditional_wasm_security_job(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    if: false
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("must run unconditionally" in error for error in errors))

    def test_rejects_conditional_wasm_security_cargo_test(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
      - run: cargo test another_selected_case
        if: false
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(
            any("every cargo test step unconditionally" in error for error in errors)
        )

    def test_rejects_wasm_security_job_without_cargo_test(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo check --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("must execute a cargo test" in error for error in errors))

    def test_rejects_cargo_test_text_without_direct_execution(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
      - run: echo cargo test --target wasm32-unknown-unknown
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("must execute a cargo test" in error for error in errors))

    def test_rejects_nonexecuting_cargo_test_flags(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        for arguments in ("--no-run", "--help", "-- --list"):
            with self.subTest(arguments=arguments):
                workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test {arguments}
"""
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow
                )
                self.assertTrue(any("must execute tests" in error for error in errors))

    def test_rejects_shell_suppressed_cargo_test_failures(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        for suffix in ("|| true", "; exit 0", "&"):
            with self.subTest(suffix=suffix):
                workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown {suffix}
"""
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow
                )
                self.assertTrue(
                    any("directly enforce their exit status" in error for error in errors)
                )

    def test_rejects_multiline_failure_masking(self) -> None:
        workflow = self.wasm_security_workflow(
            """      - run: |
          set +e
          cargo test --locked -p marty-crypto --target wasm32-unknown-unknown --no-default-features --features kdf,symmetric --test wasm_key_derivation -- --nocapture
          true
"""
        )
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("exact approved Cargo test script" in error for error in errors))

    def test_rejects_shell_conditional_cargo_test(self) -> None:
        workflow = self.wasm_security_workflow(
            """      - run: |
          if false; then
            cargo test --locked -p marty-crypto --target wasm32-unknown-unknown --no-default-features --features kdf,symmetric --test wasm_key_derivation -- --nocapture
          fi
"""
        )
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("exact approved Cargo test script" in error for error in errors))

    def test_rejects_continued_nonexecuting_cargo_test_flag(self) -> None:
        workflow = self.wasm_security_workflow(
            """      - run: |
          cargo test --locked -p marty-crypto --target wasm32-unknown-unknown \\
            --no-run
"""
        )
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("exact approved Cargo test script" in error for error in errors))

    def test_rejects_unapproved_cargo_test_filter(self) -> None:
        workflow = self.wasm_security_workflow(
            """      - run: cargo test definitely_no_such_test
"""
        )
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("exact approved Cargo test script" in error for error in errors))

    def test_rejects_cargo_test_pipeline(self) -> None:
        workflow = self.wasm_security_workflow(
            """      - run: cargo test --locked -p marty-crypto | true
"""
        )
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("exact approved Cargo test script" in error for error in errors))

    def test_rejects_folded_comment_that_suppresses_wasm_test(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = "        run: >-\n          cargo test --locked -p marty-oid4vci"
        replacement = (
            "        run: >-\n          # suppress the folded command\n"
            "          cargo test --locked -p marty-oid4vci"
        )
        self.assertEqual(workflow.count(original), 1)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(original, replacement)
        )
        self.assertTrue(any("exact approved Cargo test script" in error for error in errors))

    def test_rejects_noop_wasm_test_runner(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = (
            "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER: wasm-bindgen-test-runner"
        )
        self.assertEqual(workflow.count(original), 2)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(original, "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER: true")
        )
        self.assertEqual(
            sum("exact wasm-bindgen test runner" in error for error in errors), 2
        )

    def test_rejects_unpinned_wasm_test_runner_installer(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = "tool: wasm-bindgen-cli@0.2.126"
        self.assertEqual(workflow.count(original), 2)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(original, "tool: wasm-bindgen-cli@0.2.125")
        )
        self.assertEqual(
            sum("must install the pinned wasm-bindgen" in error for error in errors), 2
        )

    def test_tool_installer_pin_rotation_is_single_source(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        import re
        pins = set(re.findall(r"taiki-e/install-action@[0-9a-f]{40}", workflow))
        self.assertEqual(len(pins), 1)
        old = pins.pop()
        new = "taiki-e/install-action@" + "a" * 40
        self.assertNotEqual(old, new)
        self.assertEqual(
            check_release_contract.check_wasm_security_cache_setup(workflow.replace(old, new)), []
        )
        for candidate in (
            workflow.replace(old, new, 1),  # preflight alone
            workflow.replace(old, "taiki-e/install-action@main"),
            workflow.replace(old, "unreviewed/install-action@" + "a" * 40),
            workflow.replace("name: Install cargo-deny", "name: Other tool", 1),
        ):
            with self.subTest(candidate=candidate[:100]):
                self.assertTrue(check_release_contract.check_wasm_security_cache_setup(candidate))

    def test_rejects_later_wasm_test_runner_replacement(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = "          tool: wasm-bindgen-cli@0.2.126\n"
        replacement = original + """      - name: Replace wasm-bindgen test runner
        uses: taiki-e/install-action@fcf5432d9f50d67e37ee6e29bdb7a224ff67b4a7
        with:
          tool: wasm-bindgen-cli@0.2.125
"""
        self.assertEqual(workflow.count(original), 2)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(original, replacement, 1)
        )
        self.assertTrue(any("exact approved action sequence" in error for error in errors))

    def test_rejects_flow_style_runner_replacement(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        job_start = workflow.index("  crypto-wasm-security:")
        test_start = workflow.index(
            "      - name: Test browser key derivation and cleanup", job_start
        )
        replacement = (
            "      - { uses: taiki-e/install-action@"
            "fcf5432d9f50d67e37ee6e29bdb7a224ff67b4a7, with: { tool: "
            "wasm-bindgen-cli@0.2.125 } }\n"
        )
        workflow = workflow[:test_start] + replacement + workflow[test_start:]
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("canonical block-style steps" in error for error in errors))

    def test_rejects_checkout_ref_override(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = "          persist-credentials: false\n"
        self.assertGreaterEqual(workflow.count(original), 2)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(original, original + "          ref: main\n")
        )
        self.assertEqual(
            sum("exact approved action configuration" in error for error in errors), 2
        )

    def test_rejects_wasm_job_execution_overrides(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        job_start = workflow.index("  crypto-wasm-security:")
        job_end = workflow.index("\n  ci-gate:", job_start)
        job = workflow[job_start:job_end]
        mutations = (
            job.replace("    runs-on: ubuntu-26.04", "    runs-on: self-hosted"),
            job.replace(
                "    runs-on: ubuntu-26.04",
                "    runs-on: ubuntu-26.04\n    container: attacker/image:latest",
            ),
            job.replace(
                "    runs-on: ubuntu-26.04",
                "    runs-on: ubuntu-26.04\n    services:\n      helper:\n"
                "        image: attacker/image:latest",
            ),
        )
        for mutated_job in mutations:
            with self.subTest(mutated_job=mutated_job.splitlines()[:6]):
                mutated = workflow[:job_start] + mutated_job + workflow[job_end:]
                errors = check_release_contract.check_wasm_security_cache_setup(
                    mutated
                )
                self.assertTrue(
                    any("exact approved job configuration" in error for error in errors)
                )

    def test_rejects_shell_injection_environment_overrides(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        runner = (
            "          CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER: "
            "wasm-bindgen-test-runner\n"
        )
        self.assertEqual(workflow.count(runner), 2)
        step_override = workflow.replace(
            runner, runner + "          BASH_ENV: .github/noop-cargo.sh\n", 1
        )
        step_errors = check_release_contract.check_wasm_security_cache_setup(
            step_override
        )
        self.assertTrue(
            any("exact approved test-step configuration" in error for error in step_errors)
        )

        self.assertEqual(workflow.count("\nenv:\n"), 1)
        workflow_override = workflow.replace(
            "\nenv:\n", "\nenv:\n  BASH_ENV: .github/noop-cargo.sh\n", 1
        )
        workflow_errors = check_release_contract.check_wasm_security_cache_setup(
            workflow_override
        )
        self.assertTrue(
            any("workflow shell-injection variable BASH_ENV" in error for error in workflow_errors)
        )

    def test_rejects_equivalent_root_shell_injection_keys(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(workflow.count("\nenv:\n"), 1)
        for injected_key in (
            "  BASH_ENV : .github/noop-cargo.sh\n",
            '  "BASH_ENV": .github/noop-cargo.sh\n',
        ):
            with self.subTest(injected_key=injected_key):
                mutated = workflow.replace("\nenv:\n", "\nenv:\n" + injected_key, 1)
                errors = check_release_contract.check_wasm_security_cache_setup(
                    mutated
                )
                self.assertTrue(
                    any("exact approved workflow environment" in error for error in errors)
                )
        for env_header in ("env :", '"env" :'):
            with self.subTest(env_header=env_header):
                mutated = workflow.replace("\nenv:\n", f"\n{env_header}\n", 1)
                errors = check_release_contract.check_wasm_security_cache_setup(
                    mutated
                )
                self.assertTrue(
                    any("exact approved workflow environment" in error for error in errors)
                )

    def test_rejects_duplicate_root_environment(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(workflow.count("\njobs:\n"), 1)
        duplicate = "\nenv:\n  BASH_ENV: .github/noop-cargo.sh\n"
        mutated = workflow.replace("\njobs:\n", duplicate + "jobs:\n", 1)
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("exact approved workflow preamble" in error for error in errors))

    def test_rejects_missing_pr_and_merge_queue_triggers(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = """on:
  push:
    branches: ["reviewed/**"]
  pull_request:
    branches: [main]
  merge_group:
    types: [checks_requested]
  workflow_dispatch:
"""
        self.assertEqual(workflow.count(original), 1)
        mutated = workflow.replace(original, "on: workflow_dispatch\n", 1)
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("exact approved workflow preamble" in error for error in errors))

    def test_reviewed_push_scope_cannot_be_removed_or_broadened(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        approved = '  push:\n    branches: ["reviewed/**"]\n'
        self.assertEqual(workflow.count(approved), 1)
        self.assertEqual(check_release_contract.check_wasm_security_cache_setup(workflow), [])
        for replacement in (
            "",
            "  push:\n",
            '  push:\n    branches: ["**"]\n',
            '  push:\n    branches: ["reviewed/**", main]\n',
            '  push:\n    tags: ["**"]\n',
            approved + '    tags: ["**"]\n',
            approved + '    paths-ignore: ["**"]\n',
        ):
            with self.subTest(replacement=replacement):
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow.replace(approved, replacement, 1)
                )
                self.assertTrue(
                    any("exact approved workflow preamble" in error for error in errors)
                )

    def test_rejects_pr_path_exclusions(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        original = "  pull_request:\n    branches: [main]\n"
        replacement = original + "    paths-ignore:\n      - '**'\n"
        self.assertEqual(workflow.count(original), 1)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(original, replacement, 1)
        )
        self.assertTrue(any("exact approved workflow preamble" in error for error in errors))

    def test_rejects_trailing_root_environment(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = workflow + "\nenv:\n  BASH_ENV: .github/noop-cargo.sh\n"
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("forbid root mappings" in error for error in errors))

    def test_rejects_trailing_root_jobs_replacement(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = workflow + "\njobs:\n  replacement:\n    runs-on: ubuntu-26.04\n"
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("forbid root mappings" in error for error in errors))

    def test_rejects_explicit_trailing_root_environment(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = workflow + "\n? env\n:\n  BASH_ENV: .github/noop-cargo.sh\n"
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("forbid root mappings" in error for error in errors))

    def test_rejects_explicit_trailing_root_jobs(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = workflow + "\n? jobs\n: {}\n"
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("forbid root mappings" in error for error in errors))

    def test_rejects_quoted_duplicate_audited_job(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = workflow + "\n  \"oid4vci-wasm-security\":\n    runs-on: ubuntu-26.04\n"
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("canonical plain block keys" in error for error in errors))

    def test_rejects_explicit_duplicate_audited_job(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = (
            workflow
            + "\n  ? crypto-wasm-security\n  :\n    runs-on: ubuntu-26.04\n"
        )
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("canonical plain block keys" in error for error in errors))

    def test_rejects_plain_duplicate_audited_job(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        mutated = workflow + "\n  crypto-wasm-security:\n    runs-on: ubuntu-26.04\n"
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("must appear exactly once" in error for error in errors))

    def test_rejects_duplicate_job_properties(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        job_start = workflow.index("  oid4vci-wasm-security:")
        steps_start = workflow.index("    steps:\n", job_start)
        mutated = (
            workflow[:steps_start]
            + "    steps:\n    runs-on: self-hosted\n    steps:\n"
            + workflow[steps_start + len("    steps:\n") :]
        )
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("exact top-level job mapping" in error for error in errors))

    def test_rejects_duplicate_job_permission_escalation(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        job_start = workflow.index("  oid4vci-wasm-security:")
        steps_start = workflow.index("    steps:\n", job_start)
        mutated = (
            workflow[:steps_start]
            + "    steps:\n    permissions: write-all\n    steps:\n"
            + workflow[steps_start + len("    steps:\n") :]
        )
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("exact top-level job mapping" in error for error in errors))

    def test_rejects_missing_wasm_gate_assertions(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        assertions = (
            '          test "$OID4VCI_WASM_SECURITY" = success\n'
            '          test "$CRYPTO_WASM_SECURITY" = success\n'
        )
        self.assertEqual(workflow.count(assertions), 1)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(assertions, "", 1)
        )
        self.assertTrue(any("ci-gate must use its exact approved" in error for error in errors))

    def test_rejects_missing_wasm_gate_needs(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        needs = (
            "      - oid4vci-wasm-security\n"
            "      - crypto-wasm-security\n"
        )
        self.assertEqual(workflow.count(needs), 1)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(needs, "", 1)
        )
        self.assertTrue(any("ci-gate must use its exact approved" in error for error in errors))

    def test_rejects_missing_wasm_gate_result_bindings(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        bindings = (
            "      OID4VCI_WASM_SECURITY: ${{ needs.oid4vci-wasm-security.result }}\n"
            "      CRYPTO_WASM_SECURITY: ${{ needs.crypto-wasm-security.result }}\n"
        )
        self.assertEqual(workflow.count(bindings), 1)
        errors = check_release_contract.check_wasm_security_cache_setup(
            workflow.replace(bindings, "", 1)
        )
        self.assertTrue(any("ci-gate must use its exact approved" in error for error in errors))

    def test_rejects_bare_dash_hidden_runner_replacement(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        job_start = workflow.index("  crypto-wasm-security:")
        test_start = workflow.index(
            "      - name: Test browser key derivation and cleanup", job_start
        )
        hidden_step = """      - run: |
          # inert literal comment
      -
        { uses: taiki-e/install-action@fcf5432d9f50d67e37ee6e29bdb7a224ff67b4a7, with: { tool: wasm-bindgen-cli@0.2.125 } }
"""
        mutated = workflow[:test_start] + hidden_step + workflow[test_start:]
        errors = check_release_contract.check_wasm_security_cache_setup(mutated)
        self.assertTrue(any("canonical block-style steps" in error for error in errors))

    def test_rejects_custom_cargo_test_shell(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
        shell: bash {{0}}
"""
        errors = check_release_contract.check_wasm_security_cache_setup(workflow)
        self.assertTrue(any("failure-enforcing default shell" in error for error in errors))

    def test_rejects_workflow_and_job_default_shell_overrides(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        for workflow_defaults, job_defaults in (
            ("defaults:\n  run:\n    shell: bash {0}\n", ""),
            ("", "    defaults:\n      run:\n        shell: bash {0}\n"),
        ):
            with self.subTest(
                workflow_defaults=workflow_defaults, job_defaults=job_defaults
            ):
                workflow = f"""{workflow_defaults}jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
{job_defaults}    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
"""
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow
                )
                self.assertTrue(any("default shell" in error for error in errors))

    def test_rejects_tolerated_wasm_security_test_failures(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        for job_option, step_option in (
            ("    continue-on-error: true\n", ""),
            ("", "        continue-on-error: true\n"),
        ):
            with self.subTest(job_option=job_option, step_option=step_option):
                workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
{job_option}    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
{step_option}"""
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow
                )
                self.assertTrue(any("must not tolerate" in error for error in errors))

    def test_rejects_escaped_yaml_mapping_keys(self) -> None:
        pinned = (
            "mozilla-actions/sccache-action@"
            "fc920bf0ec8de6ee65d409111f7ec508035751ba"
        )
        for escaped_property in (
            '      - "r\\u0075n": cargo test --target wasm32-unknown-unknown',
            '        "i\\u0066": false',
        ):
            with self.subTest(escaped_property=escaped_property):
                workflow = f"""jobs:
  oid4vci-wasm-security:
    steps:
      - uses: {pinned}
      - run: cargo test --target wasm32-unknown-unknown
  crypto-wasm-security:
    steps:
      - uses: {pinned}
{escaped_property}
      - run: cargo test --target wasm32-unknown-unknown
"""
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow
                )
                self.assertTrue(
                    any("escaped YAML mapping keys" in error for error in errors)
                )

    def test_ignores_commented_cargo_before_wasm_security_cache(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        job_start = workflow.index("  crypto-wasm-security:")
        cache_start = workflow.index(
            "      - name: Enable compiler cache", job_start
        )
        comment_step = """      - run: |
          # cargo test is documentation, not an executed command
"""
        workflow = workflow[:cache_start] + comment_step + workflow[cache_start:]
        self.assertEqual(
            check_release_contract.check_wasm_security_cache_setup(workflow), []
        )


class CorePreflightSplitContractTests(unittest.TestCase):
    def workflow(self) -> str:
        return (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )

    def test_heavy_checks_run_once_in_required_parallel_jobs(self) -> None:
        workflow = self.workflow()
        for job in ("preflight", "kms-role-graphs", "rust-lint-compat"):
            self.assertEqual(workflow.count(f"\n  {job}:\n"), 1)
        preflight = workflow.split("\n  preflight:\n", 1)[1].split(
            "\n  kms-role-graphs:\n", 1
        )[0]
        kms = workflow.split("\n  kms-role-graphs:\n", 1)[1].split(
            "\n  rust-lint-compat:\n", 1
        )[0]
        lint = workflow.split("\n  rust-lint-compat:\n", 1)[1].split(
            "\n  affected-tests:\n", 1
        )[0]
        self.assertIn("      - name: Check formatting", preflight)
        self.assertNotIn("      - name: Enforce exact KMS", preflight)
        self.assertNotIn("      - name: Run clippy", preflight)
        self.assertIn("          components: rustfmt", preflight)
        self.assertNotIn("          targets: wasm32-unknown-unknown", preflight)
        self.assertIn("          components: clippy", kms)
        self.assertIn("          components: clippy", lint)
        self.assertNotIn("          targets: wasm32-unknown-unknown", lint)
        self.assertEqual(
            workflow.count("      - name: Enforce exact KMS role and public-key graphs"),
            1,
        )
        self.assertEqual(
            [
                line.strip()
                for line in kms.replace(" \\\n            ", " ").splitlines()
                if line.strip().startswith("cargo ")
            ],
            [
                "cargo check --locked -p marty-oid4vci --no-default-features --features kms-only,issuer,jwt_vc_json,sd_jwt,mso_mdoc",
                "cargo test --locked -p marty-oid4vci --no-default-features --features kms-only,issuer,sd_jwt,mso_mdoc --test sd_jwt_structural_boundaries --test sd_jwt_managed_claim_boundaries --test sd_jwt_vc_conformance",
                "cargo test --locked -p marty-oid4vci --no-default-features --features kms-only,issuer,jwt_vc_json,sd_jwt,mso_mdoc --test remote_jwt_vc_boundary --test signing_payload_semantics",
                "cargo check --locked -p marty-oid4vci --no-default-features --features kms-only,verifier,jwt_vc_json,sd_jwt",
                "cargo test --locked -p marty-oid4vci --test sd_jwt_verifier_policy --no-default-features --features kms-only,verifier,sd_jwt",
                "cargo test --locked -p marty-oid4vci --test sd_jwt_multi_digest --no-default-features --features kms-only,verifier,sd_jwt,serde_json/arbitrary_precision,serde_json/raw_value",
                "cargo test --locked -p marty-crypto --no-default-features --features serde_json/arbitrary_precision,serde_json/raw_value --lib strict_json::tests",
                "cargo test --locked -p marty-secure-storage --features serde_json/arbitrary_precision,serde_json/raw_value --lib database::tests",
                "cargo clippy --locked -p marty-oid4vci --no-default-features --lib -- -D warnings",
                "cargo test --locked -p marty-oid4vci --no-default-features --lib",
                "cargo test --locked -p marty-oid4vci --lib",
                "cargo test --locked -p marty-oid4vci --no-default-features --features kms-only,wallet --lib",
                "cargo test --locked -p marty-oid4vci --test sd_jwt_wallet_verified_presentation --no-default-features --features kms-only,wallet",
                "cargo test --locked -p marty-crypto --no-default-features --features signature-verification ed448_requires_explicit_verification_capability",
                "cargo test --locked -p marty-crypto --no-default-features --features ed448-verification ed448::tests",
                "cargo test --locked -p marty-emrtd-issuance",
                "cargo check --locked -p marty-verification --no-default-features --features kms-only,ephemeral-session-keys --lib",
                "cargo test --locked -p marty-verification --test open_badges_conformance --no-default-features --features kms-only",
                "cargo check --locked -p marty-didcomm --no-default-features --features kms-only,did_key,did_web,did_peer,did_jwk",
            ],
        )
        for command in (
            "cargo check --locked -p marty-oid4vci --no-default-features --features kms-only,issuer",
            "cargo check --locked -p marty-oid4vci --no-default-features --features kms-only,verifier",
            "cargo test --locked -p marty-crypto --no-default-features --features ed448-verification",
            "cargo test --locked -p marty-emrtd-issuance",
            "kms_ecdsa_verification_tree=",
            "kms_issuer_tree=",
            "kms_csca_tree=",
            "kms_public_tree=",
            "kms_didcomm_public_tree=",
            "kms_emrtd_tree=",
        ):
            self.assertIn(command, kms)
        for step in (
            "Run clippy",
            "Check full biometric inference stack",
            "Exercise the trust-list clients",
        ):
            self.assertEqual(workflow.count(f"      - name: {step}"), 1)
            self.assertIn(f"      - name: {step}", lint)
        self.assertNotIn("MARTY_TEST_BENCH_AFTER_LIVE", kms)
        self.assertNotIn("MARTY_TEST_BENCH_MATRIX", kms)
        for role in (
            "kms_ecdsa_verification_tree",
            "kms_issuer_tree",
            "kms_csca_tree",
            "kms_public_tree",
            "kms_didcomm_public_tree",
        ):
            self.assertEqual(workflow.count(f'{role}="$(cargo tree'), 1)
        self.assertIn("          MARTY_LIVE_KMS_SUITE: ${{ matrix.check }}", kms)
        self.assertIn(
            '        run: bash scripts/test_remote_issuer_live_kms.sh "$MARTY_LIVE_KMS_SUITE"',
            kms,
        )
        self.assertIn("        run: cargo test --locked -p marty-oid4vci --benches --no-run", workflow)
        self.assertNotIn("cargo test --locked -p marty-oid4vci --bench ", workflow)
        for job in (kms, lint):
            guard = check_release_contract.PRIVATE_DEPENDABOT_NATIVE_SKIP
            self.assertEqual(job.count(guard), 1)
            self.assertNotIn("\n    if:", job.replace(guard, "", 1))
            self.assertNotIn("continue-on-error:", job)
            self.assertIn("      - name: Enable compiler cache", job)
        boundary = check_release_contract.PRIVATE_FORKS_AUTHORIZATION_STEP + "\n"
        self.assertEqual(kms.count(boundary), 1)
        steps = check_release_contract._workflow_step_blocks(kms)
        authorization = next(i for i, step in enumerate(steps) if "Authorize private fork access" in step)
        fetch = next(i for i, step in enumerate(steps) if "Fetch private Rust dependencies" in step)
        self.assertLess(authorization, fetch)
        self.assertEqual(
            kms.split("    strategy:\n", 1)[1].split("    env:\n", 1)[0],
            "      fail-fast: false\n"
            "      matrix:\n"
            "        check: [oid4vci, public-key-graphs, live-signing, live-verification]\n",
        )
        lane_conditions = {
            "Verify OID4VCI role graphs and security boundaries": "matrix.check == 'oid4vci'",
            "Enforce exact KMS role and public-key graphs": "matrix.check == 'public-key-graphs'",
            "Check KMS-only Python chain clocks": "matrix.check == 'public-key-graphs'",
            "Exercise CSCA and ephemeral-session verification":
                "matrix.check == 'public-key-graphs' && github.event_name != 'pull_request'",
            "Prove signing and verification with disposable non-exportable OpenBao keys":
                "matrix.check == 'live-signing' || matrix.check == 'live-verification'",
            "Report ephemeral compiler cache statistics": "always() && steps.local-cache.outputs.enabled == 'true'",
        }
        actual_conditions = {}
        for step in steps:
            if "PRIVATE_FORKS_ENABLED" in step:
                continue
            name, _, rest = step.partition("\n")
            condition = next((line.strip() for line in rest.splitlines() if line.startswith("        if:")), "")
            if condition:
                actual_conditions[name.strip().removeprefix("- name: ")] = condition.removeprefix("if: ")
        self.assertEqual(actual_conditions, lane_conditions)
        oid4vci, = [step for step in steps if "Verify OID4VCI role graphs" in step]
        public_keys, = [step for step in steps if "Enforce exact KMS role and public-key graphs" in step]
        self.assertIn("--test sd_jwt_structural_boundaries", oid4vci)
        self.assertIn("--test sd_jwt_multi_digest", oid4vci)
        self.assertIn("--test sd_jwt_wallet_verified_presentation", oid4vci)
        self.assertIn("cargo test --locked -p marty-emrtd-issuance", public_keys)
        self.assertIn("kms_emrtd_tree=\"$(cargo tree", public_keys)

        self.assertEqual(
            lint.split("    strategy:\n", 1)[1].split("    env:\n", 1)[0],
            "      fail-fast: false\n"
            "      matrix:\n"
            "        check: [workspace, trust-lists]\n",
        )
        lint_steps = check_release_contract._workflow_step_blocks(lint)
        lint_conditions = {
            "Run clippy": "workspace",
            "Check full biometric inference stack": "workspace",
            "Exercise the trust-list clients": "trust-lists",
            "Qualify the isolated headless verifier consumer": "workspace",
            "Qualify the independent offline-chain headless example": "workspace",
        }
        for name, lane in lint_conditions.items():
            step, = [step for step in lint_steps if step.startswith(f"      - name: {name}\n")]
            self.assertIn(f"\n        if: matrix.check == '{lane}'\n", step)

    def test_protected_verification_and_zk_checks_have_required_owners(self) -> None:
        workflow = self.workflow()
        feature = workflow.split("\n  feature-matrix:\n", 1)[1].split(
            "\n  feature-combinations:\n", 1
        )[0]
        self.assertIn("        shard: [crates, protocols, verification]", feature)
        verification = feature.split("      - name: Exercise verification features\n", 1)[1].split(
            "      - name: Exercise protocol features\n", 1
        )[0]
        self.assertIn("        if: matrix.shard == 'verification'\n", verification)
        for command in (
            "cargo build --locked -p marty-verification --no-default-features",
            "cargo build --locked -p marty-verification",
            "cargo check --locked -p marty-verification --no-default-features --features kms-only,python,iaca,csca,eudi",
            "cargo test --locked -p marty-verification --features test-fixtures",
        ):
            self.assertEqual(feature.count(f"          {command}\n"), 1)
            self.assertIn(f"          {command}\n", verification)
        kms = workflow.split("\n  kms-role-graphs:\n", 1)[1].split(
            "\n  rust-lint-compat:\n", 1
        )[0]
        csca = (
            "cargo test --locked -p marty-verification --no-default-features "
            "--features csca,ephemeral-session-keys --lib"
        )
        self.assertIn(
            "      - name: Exercise CSCA and ephemeral-session verification\n"
            "        if: matrix.check == 'public-key-graphs' && github.event_name != 'pull_request'\n"
            "        shell: bash\n"
            f"        run: env -u USE_ZK_MOCK {csca}\n",
            kms,
        )
        self.assertNotIn(csca, feature)
        self.assertEqual(workflow.count(f"{csca}\n"), 2)
        affected = workflow.split("\n  affected-tests:\n", 1)[1].split(
            "\n  zkp-native-security:\n", 1
        )[0]
        self.assertIn(f"          {csca}\n", affected)
        protocol = feature.split("      - name: Exercise protocol features\n", 1)[1]
        self.assertIn("        if: matrix.shard == 'protocols'\n        shell: bash\n", protocol)
        self.assertIn("--lib formats::zk_mdoc::tests:: \\", protocol)
        self.assertIn(r"grep -Eq '^test result: ok\. [1-9][0-9]* passed;'", protocol)
        self.assertNotIn("test_sign_zk_mdoc_with_signer_produces_zk_mdoc", workflow)

        default_ordinary = "cargo test --locked -p marty-oid4vci --lib"
        default_full = "env -u USE_ZK_MOCK cargo test --locked -p marty-oid4vci"
        self.assertIn(
            '          if [[ "$GITHUB_EVENT_NAME" == pull_request ]]; then\n'
            f"            {default_ordinary}\n"
            "          else\n"
            "            # Include the integration tests once in the same default feature build.\n"
            f"            {default_full}\n"
            "          fi\n",
            kms,
        )
        self.assertEqual(workflow.count(f"{default_full}\n"), 1)
        self.assertNotIn("          cargo test --locked -p marty-oid4vci\n", protocol)
        gate = workflow.split("\n  ci-gate:\n", 1)[1]
        self.assertIn("      - kms-role-graphs\n", gate)
        self.assertIn('test "$KMS_ROLE_GRAPHS" = success', gate)

    def test_required_wasm_job_owns_serial_fallback(self) -> None:
        workflow = self.workflow()
        step = check_release_contract.OID4VCI_SERIAL_FALLBACK_STEP
        self.assertEqual(workflow.count(step), 1)
        browser = workflow.split("\n  oid4vci-wasm-security:\n", 1)[1].split(
            "\n  crypto-wasm-security:\n", 1
        )[0]
        self.assertIn(step, browser)
        for replaced in ("", step.replace("        shell: bash", "        if: ${{ false }}\n        shell: bash")):
            with self.subTest(replaced=replaced):
                errors = check_release_contract.check_wasm_security_cache_setup(
                    workflow.replace(step, replaced)
                )
                self.assertTrue(any("must run the exact OID4VCI serial fallback contract" in error for error in errors))

    def test_gate_rejects_dropped_parallel_job_results(self) -> None:
        workflow = self.workflow()
        for result in ("KMS_ROLE_GRAPHS", "RUST_LINT_COMPAT"):
            assertion = f'          test "${result}" = success\n'
            self.assertIn(assertion, workflow)
            errors = check_release_contract.check_wasm_security_cache_setup(
                workflow.replace(assertion, "", 1)
            )
            self.assertTrue(
                any("ci-gate must use its exact approved" in error for error in errors)
            )


if __name__ == "__main__":
    unittest.main()
