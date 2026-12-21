"""Check the credential boundary and the release behavior that privacy changes."""

import ast
import json
import os
from pathlib import Path
import re
import subprocess
import textwrap
import unittest

from check_release_contract import _workflow_step_blocks
import stable_tag_gate

ROOT = Path(__file__).resolve().parents[1]
FETCH_JOBS = {
    "codeql.yml": {"analyze"},
    "ci.yml": {"preflight", "kms-role-graphs", "rust-lint-compat", "affected-tests",
               "zkp-native-security", "platform-tests", "security", "feature-matrix",
               "feature-combinations", "python-tests", "python-conformance", "wasm-tests",
               "oid4vci-wasm-security", "crypto-wasm-security"},
    "license-compliance.yml": {"dependency-license-inventory", "sbom"},
    "mip-release-wallet.yml": {"release-wallet"},
    "release-wheel-preflight.yml": {"python-aarch64"},
    "release.yml": {"test", "build-crates", "build-python-wheels", "build-headless-verifier"},
}


def jobs(file: str) -> dict[str, str]:
    text = (ROOT / ".github/workflows" / file).read_text()
    text = text.split("\njobs:\n", 1)[1]
    starts = list(re.finditer(r"^  ([a-z][a-z0-9-]*):\n", text, re.M))
    return {match[1]: text[match.start(): starts[i + 1].start() if i + 1 < len(starts) else len(text)]
            for i, match in enumerate(starts)}


def release_condition(block: str, statuses: dict[str, str], private: bool, cancelled: bool = False) -> bool:
    expression = re.search(r"^    if: >-\n((?:      .+\n)+)", block, re.M)[1]
    expression = expression.replace("always()", "True").replace("!cancelled()", repr(not cancelled))
    expression = expression.replace("vars.ENABLE_PUBLIC_REGISTRY_PUBLISHING", "'true'")
    expression = expression.replace("vars.PRIVATE_FORKS_ENABLED", repr("true" if private else ""))
    expression = re.sub(r"needs\.([a-z-]+)\.result", lambda match: repr(statuses[match[1]]), expression)
    expression = " ".join(expression.split()).replace("&&", " and ").replace("||", " or ")
    tree = ast.parse(expression, mode="eval")
    allowed = (ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.Compare, ast.Eq, ast.Constant)
    if any(not isinstance(node, allowed) for node in ast.walk(tree)):
        raise AssertionError("Unexpected release condition syntax")
    return eval(compile(tree, "release-condition", "eval"), {"__builtins__": {}})


class PrivateForkWorkflowTests(unittest.TestCase):
    def test_ci_uses_linux_amd64_for_pull_requests_and_release_dispatch(self):
        ci = jobs("ci.yml")
        for name in ("platform-tests", "python-tests"):
            with self.subTest(job=name):
                job = ci[name]
                self.assertIn("if: github.event_name != 'pull_request'", job)
                self.assertIn("runs-on: ubuntu-26.04", job)
                self.assertNotIn("matrix:", job)
                self.assertIn(f"- {name}\n", ci["ci-gate"])
        policy = json.loads((ROOT / ".github/stable-tag-policy.json").read_text())
        self.assertIn(
            {"path": ".github/workflows/ci.yml", "event": "workflow_dispatch"},
            policy["required_workflows"],
        )
        self.assertNotIn(
            {"path": ".github/workflows/ci.yml", "event": "merge_group"},
            policy["required_workflows"],
        )

    def test_release_wallet_defers_only_drafts(self):
        workflow = (ROOT / ".github/workflows/mip-release-wallet.yml").read_text()
        self.assertIn(
            "  pull_request:\n    branches: [main]\n"
            "    types: [opened, synchronize, reopened, ready_for_review, converted_to_draft]\n",
            workflow,
        )
        self.assertIn('  push:\n    branches: ["release/**"]\n', workflow)
        self.assertIn("  merge_group:\n    types: [checks_requested]\n", workflow)
        self.assertIn("  workflow_dispatch:\n", workflow)
        wallet = jobs("mip-release-wallet.yml")["release-wallet"]
        self.assertIn(
            "    name: ${{ github.event_name == 'pull_request' && github.event.pull_request.draft == true "
            "&& 'Deferred draft wallet qualification' || 'Final-Spec OID4VCI And Browser Wallet' }}\n",
            wallet,
        )
        self.assertIn(
            "    if: github.event_name != 'pull_request' || github.event.pull_request.draft != true\n",
            wallet,
        )
        self.assertIn("cargo test --locked -p marty-oid4vci -p marty-test-wallet", wallet)
        self.assertIn("cargo check --locked -p marty-bindings", wallet)

    def test_cache_warming_uses_only_ubuntu(self):
        self.assertIn("os: [ubuntu-26.04]", jobs("warm-ci-caches.yml")["rust"])

    def test_all_source_readers_are_fetch_only_after_credential_free_check(self):
        for file, expected_jobs in FETCH_JOBS.items():
            observed = set()
            for name, block in jobs(file).items():
                steps = _workflow_step_blocks(block)
                reader_steps = [i for i, step in enumerate(steps) if "secrets.PRIVATE_FORKS_READ_TOKEN" in step]
                if not reader_steps:
                    continue
                observed.add(name)
                self.assertEqual(len(reader_steps), 1, (file, name))
                reader_index = reader_steps[0]
                reader = steps[reader_index]
                self.assertIn("if: vars.PRIVATE_FORKS_ENABLED == 'true'", reader)
                self.assertIn("run: python .github/scripts/private-forks.py fetch", reader)
                self.assertNotIn("continue-on-error", reader)
                self.assertEqual(block.count("secrets.PRIVATE_FORKS_READ_TOKEN"), 1)
                check = next(i for i, step in enumerate(steps) if "private-forks.py check" in step)
                self.assertLess(check, reader_index)
                self.assertNotIn("secrets.", steps[check])
                self.assertIn("'RUSTC_WRAPPER=' 'SCCACHE_GHA_ENABLED=false'", steps[check])
            self.assertEqual(observed, expected_jobs, file)

    def test_public_source_and_compiler_caches_are_disabled(self):
        for file in FETCH_JOBS:
            for name, block in jobs(file).items():
                for step in _workflow_step_blocks(block):
                    if re.search(r"uses: (actions/cache@|Swatinem/rust-cache@|mozilla-actions/sccache-action@)", step):
                        self.assertIn("if: vars.PRIVATE_FORKS_ENABLED != 'true'", step, (file, name))
        self.assertIn("    if: vars.PRIVATE_FORKS_ENABLED != 'true'", jobs("warm-ci-caches.yml")["rust"])

    def test_private_compiler_cache_is_bounded_and_ephemeral(self):
        block = jobs("ci.yml")["kms-role-graphs"]
        steps = _workflow_step_blocks(block)
        reader = next(i for i, step in enumerate(steps) if "secrets.PRIVATE_FORKS_READ_TOKEN" in step)
        setup = next(i for i, step in enumerate(steps) if "ci_local_sccache.sh install" in step)
        stats = next(i for i, step in enumerate(steps) if "ci_local_sccache.sh stats" in step)
        self.assertLess(reader, setup)
        self.assertLess(setup, stats)
        self.assertIn("vars.PRIVATE_FORKS_ENABLED == 'true'", steps[setup])
        self.assertIn("matrix.check == 'oid4vci' || matrix.check == 'public-key-graphs'", steps[setup])
        self.assertNotIn("secrets.", steps[setup] + steps[stats])
        self.assertIn("always() && steps.local-cache.outputs.enabled == 'true'", steps[stats])
        self.assertNotIn("upload-artifact@", block)
        script = (ROOT / "scripts/ci_local_sccache.sh").read_text()
        for item in ("SCCACHE_GHA_ENABLED=false", "SCCACHE_CACHE_SIZE=1G",
                     "SCCACHE_CONF=", "SCCACHE_DIR=", "sha256sum --check --status",
                     "RUNNER_ENVIRONMENT", "PRIVATE_FORKS_READ_TOKEN"):
            self.assertIn(item, script)
        subprocess.run(["bash", "-n", str(ROOT / "scripts/ci_local_sccache.sh")], check=True)

    def test_manylinux_uses_prepared_sources_without_a_reader(self):
        for file, name in (("release.yml", "build-python-wheels"), ("release-wheel-preflight.yml", "python-aarch64")):
            block = jobs(file)[name]
            action = next(step for step in _workflow_step_blocks(block) if "uses: PyO3/maturin-action@" in step)
            self.assertNotIn("secrets.", action)
            self.assertIn('--volume "{0}/git:/root/.cargo/git"', action)
            self.assertIn('--volume "{0}/registry:/root/.cargo/registry"', action)
            self.assertIn("'--locked --offline'", action)
            self.assertLess(block.index("private-forks.py fetch"), block.index("uses: PyO3/maturin-action@"))

    def test_private_mode_accepts_only_the_expected_sdist_skip(self):
        workflow = jobs("release.yml")
        self.assertIn("    if: vars.PRIVATE_FORKS_ENABLED != 'true'", workflow["build-python-sdists"])
        success = {name: "success" for name in ("build-crates", "build-headless-verifier", "build-python-wheels", "build-python-sdists")}
        for name in ("release", "publish-python"):
            self.assertTrue(release_condition(workflow[name], success, False))
            private = success | {"build-python-sdists": "skipped"}
            self.assertTrue(release_condition(workflow[name], private, True))
            self.assertFalse(release_condition(workflow[name], private, False))
            self.assertFalse(release_condition(workflow[name], private, True, cancelled=True))
            required = ("build-python-wheels",) if name == "publish-python" else ("build-crates", "build-headless-verifier", "build-python-wheels")
            for producer in required:
                for failure in ("failure", "cancelled", "skipped"):
                    self.assertFalse(release_condition(workflow[name], private | {producer: failure}, True), (name, producer, failure))
            self.assertFalse(release_condition(workflow[name], success | {"build-python-sdists": "failure"}, True))


class CodeQLBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/codeql.yml").read_text()
        self.steps = _workflow_step_blocks(jobs("codeql.yml")["analyze"])

    def test_same_language_coverage_uses_result_uploads_without_source_exports(self):
        self.assertIn("language: [actions, c-cpp, python, rust]", self.workflow)
        self.assertIn('event: ["${{ github.event_name }}"]', self.workflow)
        exclusions = self.workflow.split("        exclude:\n", 1)[1].split("    permissions:", 1)[0]
        self.assertEqual(
            [line.strip() for line in exclusions.splitlines() if not line.strip().startswith("#")],
            ["- event: merge_group", "language: rust"],
        )
        self.assertIn("name: Analyze (${{ matrix.language }})", self.workflow)
        self.assertEqual(self.workflow.count("branches: [main, maintenance/0.1.x]"), 2)
        self.assertIn('cron: "47 11 * * 4"', self.workflow)
        self.assertIn("  merge_group:\n    types: [checks_requested]", self.workflow)
        self.assertIn("  workflow_dispatch:", self.workflow)
        self.assertIn("if: vars.CODEQL_ADVANCED_ENABLED == 'true' || github.event_name == 'workflow_dispatch'", self.workflow)
        self.assertIn("CODEQL_OVERLAY_DATABASE_MODE: none", self.workflow)
        self.assertIn("CODEQL_ACTION_DEBUG_COMBINED_SARIF: 'false'", self.workflow)
        init = next(step for step in self.steps if "github/codeql-action/init@" in step)
        analyze = next(step for step in self.steps if "github/codeql-action/analyze@" in step)
        for setting in ("build-mode: none", "dependency-caching: false", "trap-caching: false", "debug: false"):
            self.assertIn(setting, init)
        self.assertNotIn("queries:", init)  # Retain the default/high-precision suite.
        self.assertIn("upload-database: false", analyze)
        self.assertIn("category: /language:${{ matrix.language }}", analyze)
        self.assertNotIn("upload: never", analyze)
        self.assertNotIn("continue-on-error", self.workflow)
        self.assertNotIn("upload-artifact@", self.workflow)
        condition = "if: vars.PRIVATE_FORKS_ENABLED == 'true' && matrix.language == 'rust'"
        check = next(step for step in self.steps if "private-forks.py check" in step)
        fetch = next(step for step in self.steps if "secrets.PRIVATE_FORKS_READ_TOKEN" in step)
        self.assertIn(condition, check)
        self.assertIn(condition, fetch)
        self.assertLess(self.steps.index(check), self.steps.index(fetch))
        self.assertLess(self.steps.index(fetch), self.steps.index(init))
        self.assertEqual(self.workflow.count("secrets.PRIVATE_FORKS_READ_TOKEN"), 1)
        self.assertNotIn("PRIVATE_FORKS_READ_TOKEN", init + analyze)

    def test_debug_rerun_stops_before_initialization_or_private_source_fetch(self):
        guard = self.steps[1]
        self.assertIn("name: Reject debug runs that would export source databases", guard)
        self.assertNotIn("if:", guard)
        command = textwrap.dedent(guard.split("        run: |\n", 1)[1])
        for value, expected in ((None, 0), ("0", 0), ("1", 1)):
            with self.subTest(runner_debug=value):
                env = {"PATH": os.environ["PATH"]}
                if value is not None:
                    env["RUNNER_DEBUG"] = value
                result = subprocess.run(["bash", "--noprofile", "--norc", "-c", command],
                                        env=env, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_every_manual_scan_fails_closed_while_cutover_is_disabled(self):
        self.assertIn("if: vars.CODEQL_ADVANCED_ENABLED == 'true' || github.event_name == 'workflow_dispatch'", self.workflow)
        guard = self.steps[0]
        self.assertIn("name: Require the completed CodeQL cutover", guard)
        self.assertNotIn("if:", guard)
        self.assertIn("CODEQL_ADVANCED_ENABLED: ${{ vars.CODEQL_ADVANCED_ENABLED }}", guard)
        command = textwrap.dedent(guard.split("        run: |\n", 1)[1])
        for enabled, expected in (("", 1), ("false", 1), ("true", 0)):
            with self.subTest(enabled=enabled):
                result = subprocess.run(["bash", "--noprofile", "--norc", "-c", command],
                                        env={"PATH": os.environ["PATH"], "CODEQL_ADVANCED_ENABLED": enabled},
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_disabled_advanced_scan_cannot_create_a_release_preparation(self):
        first = _workflow_step_blocks(jobs("prepare-stable-tag.yml")["prepare-stable-tag"])[0]
        self.assertNotIn("if:", first)
        command = textwrap.dedent(first.split("        run: |\n", 1)[1])
        sha = "a" * 40
        for enabled, actual_sha, expected in (("", sha, 1), ("false", sha, 1),
                                              ("true", sha, 0), ("true", "b" * 40, 1)):
            with self.subTest(enabled=enabled, sha=actual_sha):
                env = {"PATH": os.environ["PATH"], "EXPECTED_SHA": sha,
                       "RUN_SHA": actual_sha, "RUN_REF": "refs/heads/main",
                       "CODEQL_ADVANCED_ENABLED": enabled}
                result = subprocess.run(["bash", "--noprofile", "--norc", "-c", command],
                                        env=env, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_new_release_policy_requires_exact_advanced_scan_evidence(self):
        policy = json.loads((ROOT / ".github/stable-tag-policy.json").read_text())
        sha = "a" * 40
        runs = [{**item, "id": number, "head_sha": sha, "status": "completed",
                 "conclusion": "success"}
                for number, item in enumerate(policy["required_workflows"], 1)]
        scan = next(run for run in runs if run["path"] == ".github/workflows/codeql.yml")
        self.assertEqual(scan["event"], "workflow_dispatch")
        accepted = stable_tag_gate.validate_workflow_runs({"workflow_runs": runs}, policy, sha, 99)
        self.assertEqual(len(accepted), len(runs))
        scan.update(path="dynamic/github-code-scanning/codeql", event="dynamic")
        with self.assertRaises(stable_tag_gate.StableTagGatePending):
            stable_tag_gate.validate_workflow_runs({"workflow_runs": runs}, policy, sha, 99)


if __name__ == "__main__":
    unittest.main()
