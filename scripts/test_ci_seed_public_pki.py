"""Tests for the optional credential-free Git seed."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ci_seed_public_pki as seed


class SeedTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.home = Path(self.work.name) / ".cargo"
        self.db = self.home / "git" / "db"

    def fake_download(self, path, url, revision, env):
        path.mkdir()
        (path / "marker").write_text(revision)

    def test_install_exact_names_after_verification(self):
        with patch.object(seed, "shallow_database", side_effect=self.fake_download), \
             patch.object(seed, "require_gitlink") as verify:
            self.assertTrue(seed.seed(self.home, {}))
        verify.assert_called_once()
        for name, _, rev in seed.DATABASES:
            self.assertEqual((self.db / name / "marker").read_text(), rev)

    def test_existing_database_not_replaced(self):
        name = seed.DATABASES[0][0]
        (self.db / name).mkdir(parents=True)
        with patch.object(seed, "shallow_database") as fetch:
            self.assertFalse(seed.seed(self.home, {}))
        fetch.assert_not_called()

    def test_partial_network_failure_leaves_no_database(self):
        def partial(path, url, revision, env):
            self.fake_download(path, url, revision, env)
            if url == seed.LIMBO_URL:
                raise subprocess.TimeoutExpired("git", 40)
        with patch.object(seed, "shallow_database", side_effect=partial):
            with self.assertRaises(subprocess.TimeoutExpired):
                seed.seed(self.home, {})
        self.assertEqual(list(self.db.iterdir()), [])

    def test_gitlink_failure_leaves_no_database(self):
        with patch.object(seed, "shallow_database", side_effect=self.fake_download), \
             patch.object(seed, "require_gitlink", side_effect=ValueError("mismatch")):
            with self.assertRaises(ValueError):
                seed.seed(self.home, {})
        self.assertEqual(list(self.db.iterdir()), [])

    def test_symlink_database_rejected(self):
        self.home.mkdir()
        (self.home / "git").symlink_to(self.home)
        with patch.object(seed, "shallow_database") as fetch:
            self.assertFalse(seed.seed(self.home, {}))
        fetch.assert_not_called()

    def test_pin_change_rejected(self):
        lock = self.home.parent / "Cargo.lock"
        lock.write_text('[[package]]\nname = "certval"\nsource = "wrong"\n')
        with self.assertRaises(ValueError):
            seed.validate_lock(lock)

    def test_no_inherited_credentials_or_git_config(self):
        with patch.dict(os.environ, {"PRIVATE_FORKS_READ_TOKEN": "unused", "GIT_CONFIG_KEY_0": "danger", "GH_TOKEN": "unused"}):
            env = seed.public_environment(self.home)
            self.assertNotIn("PRIVATE_FORKS_READ_TOKEN", env)
            self.assertNotIn("GH_TOKEN", env)
            self.assertEqual(env["GIT_CONFIG_KEY_0"], "credential.helper")
            with self.assertRaises(SystemExit):
                seed.main()


if __name__ == "__main__":
    unittest.main()
