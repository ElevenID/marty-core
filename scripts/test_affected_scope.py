"""Guard the affected-test scope/fetch boundary without running Rust builds."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AffectedScopeTests(unittest.TestCase):
    def setUp(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.block = workflow.split("\n  affected-tests:\n", 1)[1].split("\n  zkp-native-security:\n", 1)[0]
        self.steps = {
            match.group(1): match.group(2)
            for match in re.finditer(r"^      - name: ([^\n]+)\n(.*?)(?=^      - name: |\Z)",
                                     self.block, re.M | re.S)
        }

    def test_fetch_and_seed_guard_cover_every_existing_test_selection(self):
        selector = self.steps["Select affected packages and reverse dependencies"]
        seed = self.steps["Seed exact public PKI Git objects"]
        fetch = self.steps["Fetch private Rust dependencies"]
        public_cache = self.steps["Enable compiler cache"]
        self.assertLess(self.block.index(selector), self.block.index(seed))
        self.assertLess(self.block.index(seed), self.block.index(fetch))
        self.assertIn("CARGO_NET_OFFLINE: 'true'", selector)
        self.assertNotIn("secrets.", selector)
        condition = re.search(r"^        if: (.+)$", fetch, re.M)[1]
        self.assertIn("if: " + condition, seed)
        self.assertIn(condition.replace("== 'true'", "!= 'true'", 1), public_cache)
        self.assertIn("steps.affected.outputs.all != 'false'", condition)
        self.assertIn("matrix.check == 'workspace' && steps.affected.outputs.has_packages != 'false'", condition)
        self.assertIn("matrix.check == 'security-and-benchmarks'", condition)
        names = lambda text: set(re.findall(r"contains\(steps\.affected\.outputs\.packages, '([^']+)'\)", text))
        self.assertEqual(names(condition), names(self.steps["Exercise private-key and session security boundaries"] +
                                               self.steps["Smoke marty-oid4vci benchmarks"]))

    def test_unproven_or_failed_offline_classification_falls_back_to_full_workspace(self):
        selector = self.steps["Select affected packages and reverse dependencies"]
        command = textwrap.dedent(selector.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            env = {**os.environ, "BASE_SHA": "not-a-sha", "HEAD_SHA": "not-a-sha",
                   "GITHUB_SHA": "not-a-sha", "GITHUB_OUTPUT": str(output)}
            result = subprocess.run(["bash", "--noprofile", "--norc", "-c", command],
                                    env=env, text=True, capture_output=True, check=True)
            self.assertEqual(["all=true", "packages=", "has_packages=false"], output.read_text().splitlines())
            # Prove a valid merge whose offline metadata operation fails still
            # widens the test scope rather than proceeding without a fetch.
            output.unlink()
            fake = Path(tmp) / "git"
            fake.write_text('#!/bin/bash\ncase "$3" in\nHEAD) echo "$GITHUB_SHA";;\nHEAD^1) echo "$BASE_SHA";;\nHEAD^2) echo "$HEAD_SHA";;\nesac\n')
            fake.chmod(0o755)
            py = Path(tmp) / "python"
            py.write_text("#!/bin/bash\nexit 1\n")
            py.chmod(0o755)
            env.update(BASE_SHA="a" * 40, HEAD_SHA="b" * 40, GITHUB_SHA="c" * 40,
                       PATH=tmp + os.pathsep + env["PATH"])
            subprocess.run(["bash", "--noprofile", "--norc", "-c", command],
                           env=env, text=True, capture_output=True, check=True)
            self.assertEqual(["all=true", "packages=", "has_packages=false"], output.read_text().splitlines())


if __name__ == "__main__":
    unittest.main()
