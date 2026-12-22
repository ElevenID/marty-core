"""Guard the required Core preflight against test duplication and gate drift."""

import os
import re
import subprocess
import textwrap
import tomllib
import unittest
from pathlib import Path

from check_release_contract import PROTECTED_QUALIFICATION_GUARD


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
TRUST_LIST_TEST = "cargo test --locked -p marty-verification --features aamva-client,eudi-client --lib"


class PreflightPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.lint_compat = workflow.split("  rust-lint-compat:\n", 1)[1].split(
            "  affected-tests:\n", 1
        )[0]
        cls.affected = workflow.split("  affected-tests:\n", 1)[1].split(
            "  zkp-native-security:\n", 1
        )[0]
        cls.gate = workflow.split("  ci-gate:\n", 1)[1]
        cls.workflow = workflow

    def test_trust_list_clients_run_once_in_required_lint_job(self) -> None:
        self.assertEqual(self.workflow.count(TRUST_LIST_TEST), 1)
        self.assertIn(TRUST_LIST_TEST, self.lint_compat)
        self.assertNotIn(TRUST_LIST_TEST, self.affected)
        self.assertIn("name: Rust Lint and Compatibility", self.lint_compat)
        self.assertIn(
            "cargo clippy --locked -p marty-verification --features aamva-client,eudi-client --all-targets -- -D warnings",
            self.lint_compat,
        )
        self.assertIn("      - rust-lint-compat\n", self.gate)
        self.assertIn('test "$RUST_LINT_COMPAT" = success', self.gate)

    def test_kms_python_chain_clock_runs_once_in_required_public_key_job(self) -> None:
        kms = self.workflow.split("  kms-role-graphs:\n", 1)[1].split(
            "  rust-lint-compat:\n", 1
        )[0]
        command = (
            "cargo test --locked -p marty-verification --no-default-features "
            "--features kms-only,python --lib bindings::chain::clock_tests"
        )
        self.assertEqual(self.workflow.count(command), 1)
        self.assertIn(
            "      - name: Check KMS-only Python chain clocks\n"
            "        if: matrix.check == 'public-key-graphs'\n"
            f"        run: {command}\n",
            kms,
        )
        self.assertIn("      - kms-role-graphs\n", self.gate)
        self.assertIn('test "$KMS_ROLE_GRAPHS" = success', self.gate)

    def test_root_change_still_runs_workspace_bindings_and_zkp(self) -> None:
        root_step = self.affected.split(
            "      - name: Test the workspace after root dependency changes\n", 1
        )[1].split("      - name: Test affected packages first\n", 1)[0]
        self.assertIn("if: matrix.check == 'workspace' && steps.affected.outputs.all == 'true'", root_step)
        for command in (
            "cargo test --locked --workspace --exclude marty-zkp --exclude marty-bindings --features test-fixtures",
            "cargo test --locked -p marty-bindings --no-default-features",
            "cargo test --locked -p marty-zkp",
        ):
            with self.subTest(command=command):
                self.assertIn(command, root_step)

    def test_affected_work_is_split_between_required_ordinary_members(self) -> None:
        self.assertIn("        check: [workspace, security-and-benchmarks]\n", self.affected)
        self.assertIn("      fail-fast: false\n", self.affected)
        self.assertIn(
            "SCCACHE_GHA_RW_MODE: ${{ matrix.check == 'workspace' &&",
            self.affected,
        )
        self.assertIn(
            "if: matrix.check == 'workspace' && steps.affected.outputs.has_packages == 'true'",
            self.affected,
        )
        for name in ("Exercise private-key and session security boundaries", "Smoke marty-oid4vci benchmarks"):
            with self.subTest(step=name):
                step = self.affected.split(f"      - name: {name}\n", 1)[1]
                self.assertTrue(step.startswith(
                    "        if: >-\n"
                    "          matrix.check == 'security-and-benchmarks' &&\n"
                    "          (steps.affected.outputs.all == 'true' ||"
                ))

    def test_expensive_qualification_runs_on_protected_events(self) -> None:
        native_jobs = {
            "kms-role-graphs": "KMS_ROLE_GRAPHS",
            "rust-lint-compat": "RUST_LINT_COMPAT",
            "zkp-native-security": "ZKP_NATIVE_SECURITY",
            "oid4vci-wasm-security": "OID4VCI_WASM_SECURITY",
            "crypto-wasm-security": "CRYPTO_WASM_SECURITY",
        }
        for name, result in native_jobs.items():
            with self.subTest(job=name):
                block = re.split(
                    r"^  [a-z0-9-]+:\n",
                    self.workflow.split(f"  {name}:\n", 1)[1],
                    maxsplit=1,
                    flags=re.MULTILINE,
                )[0]
                self.assertIn(PROTECTED_QUALIFICATION_GUARD, block)
                self.assertIn("private-forks.py check", block)
                self.assertIn(f'test "${result}" = success', self.gate)
        self.assertIn(
            "    if: >-\n"
            "      github.event_name == 'pull_request' &&\n"
            "      (vars.PRIVATE_FORKS_ENABLED != 'true' ||\n"
            "       github.event.pull_request.user.login != 'dependabot[bot]')\n",
            self.affected,
        )
        self.assertIn('test "$AFFECTED_TESTS" = success', self.gate)
        preflight = self.workflow.split("  preflight:\n", 1)[1].split("  kms-role-graphs:\n", 1)[0]
        self.assertNotRegex(preflight, r"(?m)^    if:")
        self.assertIn("Verify Python versions and release-asset retention", preflight)
        self.assertIn("private-forks.py check", preflight)

    def test_ci_gate_requires_preflight_success(self) -> None:
        self.assertIn("      - preflight\n", self.gate)
        self.assertIn("      - affected-tests\n", self.gate)
        self.assertIn("PREFLIGHT: ${{ needs.preflight.result }}", self.gate)
        self.assertIn("AFFECTED_TESTS: ${{ needs.affected-tests.result }}", self.gate)
        self.assertIn('test "$PREFLIGHT" = success', self.gate)
        self.assertIn('test "$AFFECTED_TESTS" = success', self.gate)

    def test_feature_combinations_only_skip_checks_owned_by_required_jobs(self) -> None:
        matrix = self.workflow.split("  feature-matrix:\n", 1)[1].split(
            "  feature-combinations:\n", 1
        )[0]
        combinations = self.workflow.split("  feature-combinations:\n", 1)[1].split(
            "  python-tests:\n", 1
        )[0]
        event_guard = "if: github.event_name != 'pull_request'"
        for job in (matrix, combinations):
            self.assertIn(event_guard, job)
            self.assertIn("runs-on: ubuntu-26.04", job)
        self.assertIn('CI_FEATURE_CHECKS_COVERED: "1"', combinations)
        script = (WORKFLOW.parents[2] / "scripts/test-feature-combinations.sh").read_text()
        skipped = re.findall(
            r'^run_check_in_ci \\\s*\n    "[^"]+" \\\s*\n    (cargo .+)$',
            script, re.MULTILINE,
        )
        self.assertEqual(len(set(skipped)), 9)
        self.assertEqual(len(skipped), 9)
        matrix_commands = set(line.strip() for line in matrix.splitlines())
        self.assertIn('cargo test --locked -p "$crate"', matrix_commands)
        self.assertIn("for crate in marty-crypto ", matrix)
        matrix_commands.add("cargo test --locked -p marty-crypto")
        biometric = "cargo check -p marty-biometrics --no-default-features --features full"
        self.assertIn(biometric, skipped)
        lint = self.workflow.split("  rust-lint-compat:\n", 1)[1].split(
            "  affected-tests:\n", 1
        )[0]
        self.assertIn(
            "      - name: Check full biometric inference stack\n"
            "        if: matrix.check == 'workspace'\n"
            "        run: cargo check --locked -p marty-biometrics --no-default-features --features full\n",
            lint,
        )
        self.assertIn("      - rust-lint-compat\n", self.gate)
        self.assertIn('test "$RUST_LINT_COMPAT" = success', self.gate)
        for command in (command for command in skipped if command != biometric):
            with self.subTest(command=command):
                self.assertIn(re.sub(r"^(cargo \w+)", r"\1 --locked", command), matrix_commands)
        for name, shard, command in (
            ("Build the full Verification client stack", "verification",
             "cargo build --locked -p marty-verification --no-default-features --features full"),
            ("Check the secure-storage SQLCipher backend", "crates",
             "cargo check --locked -p marty-secure-storage --features sqlcipher"),
        ):
            with self.subTest(step=name):
                self.assertIn(
                    f"      - name: {name}\n"
                    f"        if: matrix.shard == '{shard}'\n"
                    '        env:\n          USE_ZK_MOCK: "1"\n'
                    f"        run: |\n          {command}\n",
                    matrix,
                )
        self.assertIn("      - feature-matrix\n", self.gate)
        self.assertIn("FEATURE_MATRIX: ${{ needs.feature-matrix.result }}", self.gate)

    def test_featureless_crates_run_once_in_required_protected_jobs(self) -> None:
        root = WORKFLOW.parents[2]
        for crate in ("marty-emrtd-issuance", "marty-status"):
            with self.subTest(crate=crate):
                manifest = tomllib.loads((root / crate / "Cargo.toml").read_text())
                self.assertNotIn("default", manifest.get("features", {}))
        crate_step = self.workflow.split("      - name: Exercise crate features\n", 1)[1].split(
            "      - name: Exercise verification features\n", 1
        )[0]
        emrtd_step = self.workflow.split("      - name: Enforce exact KMS role and public-key graphs\n", 1)[1].split(
            "      - name: Prove issuer signing", 1
        )[0]
        self.assertIn("for crate in marty-crypto marty-secure-storage; do", crate_step)
        self.assertNotIn("marty-emrtd-issuance", crate_step)
        self.assertEqual(crate_step.count("cargo test --locked -p marty-status\n"), 1)
        self.assertEqual(emrtd_step.count("cargo test --locked -p marty-emrtd-issuance\n"), 1)
        self.assertIn("      - kms-role-graphs\n", self.gate)
        self.assertIn("      - feature-matrix\n", self.gate)

    def test_push_gate_requires_every_full_matrix_result(self) -> None:
        step = self.gate.split(
            "      - name: Require every applicable quality lane\n", 1
        )[1].split("      - name: Summarize CI performance\n", 1)[0]
        command = textwrap.dedent(step.split("        run: |\n", 1)[1])
        bindings = dict(re.findall(
            r"^      ([A-Z0-9_]+): \$\{\{ needs\.([a-z0-9-]+)\.result \}\}$",
            self.gate, re.MULTILINE,
        ))
        self.assertEqual(len(bindings), 14)
        successes = {name: "success" for name in bindings}
        successes["AFFECTED_TESTS"] = "skipped"

        def run(results: dict[str, str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", command],
                env={"PATH": os.environ["PATH"], "EVENT_NAME": "push", **results},
                capture_output=True, text=True, timeout=5,
            )

        pr = {name: "skipped" for name in bindings}
        pr.update(EVENT_NAME="pull_request", PREFLIGHT="success", AFFECTED_TESTS="success")
        self.assertEqual(run(pr).returncode, 0)
        for name in bindings:
            for result in {"success", "failure", "cancelled", "skipped"} - {pr[name]}:
                with self.subTest(pr_job=name, result=result):
                    self.assertNotEqual(run(pr | {name: result}).returncode, 0)
            self.assertNotEqual(run(successes | {"EVENT_NAME": "merge_group", name: "failure"}).returncode, 0)
        self.assertEqual(run(successes).returncode, 0)
        for name in bindings:
            rejected = ("success", "failure", "cancelled") if name == "AFFECTED_TESTS" else (
                "failure", "cancelled", "skipped",
            )
            for result in rejected:
                with self.subTest(job=bindings[name], result=result):
                    self.assertNotEqual(run(successes | {name: result}).returncode, 0)


    def test_affected_scope_requires_exact_synthetic_merge_or_full_fallback(self) -> None:
        self.assertIn("fetch-depth: 2", self.affected)
        scope = self.affected.split(
            "      - name: Select affected packages and reverse dependencies\n", 1
        )[1].split("      - name: Test the workspace", 1)[0]
        self.assertIn('[[ "$(git rev-parse --verify HEAD)" == "$GITHUB_SHA" ]]', scope)
        self.assertIn('[[ "$(git rev-parse --verify HEAD^1)" == "$BASE_SHA" ]]', scope)
        self.assertIn('[[ "$(git rev-parse --verify HEAD^2)" == "$HEAD_SHA" ]]', scope)
        self.assertIn('--base "$BASE_SHA" --head "$GITHUB_SHA"', scope)
        self.assertIn("'all=true' 'packages=' 'has_packages=false'", scope)

    def test_performance_summary_not_a_required_quality_assertion(self) -> None:
        summary = self.gate.split("      - name: Summarize CI performance\n", 1)[1]
        self.assertIn("continue-on-error: true", summary)
        self.assertIn("Date.parse(job.created_at)", summary)
        self.assertIn("queue: seconds(started - created)", summary)
        self.assertIn("beforeJob: seconds(created - runCreated)", summary)
        self.assertIn("Completed job runner time:", summary)


if __name__ == "__main__":
    unittest.main()
