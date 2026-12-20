"""Exercise the seed mechanics with genuine local Git objects, no network."""

from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

import benchmark_public_pki_fetch as benchmark


class PublicPkiFetchTests(unittest.TestCase):
    def test_environment_discards_tokens_and_config_overrides(self):
        with patch.dict(os.environ, {
            "PRIVATE_FORKS_READ_TOKEN": "not-a-real-token",
            "GH_TOKEN": "not-a-real-token",
            "GIT_CONFIG_KEY_0": "url.evil.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/",
            "CARGO_HOME": "/untrusted",
        }):
            env = benchmark.public_environment(Path("/temporary/isolated"))
        self.assertNotIn("PRIVATE_FORKS_READ_TOKEN", env)
        self.assertNotIn("GH_TOKEN", env)
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "credential.helper")
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], "")
        self.assertEqual(env["CARGO_HOME"], "/temporary/isolated")

    def test_only_explicit_reviewed_toolchain_versions(self):
        with patch.dict(os.environ, {"RUSTUP_TOOLCHAIN": "nightly"}):
            for version in benchmark.TOOLCHAINS:
                self.assertEqual(benchmark.public_environment(Path("/tmp"), version)["RUSTUP_TOOLCHAIN"], version)
            self.assertEqual(benchmark.public_environment(Path("/tmp"))["RUSTUP_TOOLCHAIN"], "1.97.1")
            with self.assertRaises(ValueError):
                benchmark.public_environment(Path("/tmp"), "nightly")

    def test_lock_rejects_unreviewed_sources_and_revisions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Cargo.lock"
            good = "".join(
                f'[[package]]\nname = "{name}"\nsource = "{benchmark.SOURCE}"\n'
                for name in ("certval", "pkiprocmacros")
            )
            path.write_text(good)
            benchmark.validate_lock(path, public_only=True)
            path.write_text(good + '[[package]]\nname = "unexpected"\nsource = "git+https://example.com/other"\n')
            with self.assertRaises(ValueError):
                benchmark.validate_lock(path, public_only=True)
            path.write_text(good.replace(benchmark.PKI_REV, "0" * 40))
            with self.assertRaises(ValueError):
                benchmark.validate_lock(path, public_only=True)

    def test_shallow_seed_and_committed_gitlink(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            home = work / "candidate"
            env = benchmark.public_environment(home)

            def git(repo, *args):
                return benchmark.git(repo, env, *args)

            def init(path):
                path.mkdir()
                git(path, "init", "--quiet")
                git(path, "config", "user.name", "Test")
                git(path, "config", "user.email", "test@example.invalid")

            def commit(repo, text):
                (repo / "source").write_text(text)
                git(repo, "add", "source")
                git(repo, "commit", "--quiet", "-m", text)
                return git(repo, "rev-parse", "HEAD")

            child = work / "child"
            init(child)
            commit(child, "old vector")
            child_rev = commit(child, "current vector")
            parent = work / "parent"
            init(parent)
            commit(parent, "old source")
            (parent / ".gitmodules").write_text(
                f'[submodule "support/x509-limbo"]\n\tpath = support/x509-limbo\n\turl = {child.as_uri()}\n'
            )
            git(parent, "add", ".gitmodules")
            git(parent, "update-index", "--add", "--cacheinfo", f"160000,{child_rev},support/x509-limbo")
            git(parent, "commit", "--quiet", "-m", "pinned submodule")
            parent_rev = git(parent, "rev-parse", "HEAD")
            names = {"rust-pki": "rust-pki-0123456789abcdef", "x509-limbo": "x509-limbo-0123456789abcdef"}
            with patch.multiple(
                benchmark, PKI_URL=parent.as_uri(), PKI_REV=parent_rev,
                LIMBO_URL=child.as_uri(), LIMBO_REV=child_rev,
            ):
                benchmark.seed(home, names, env)
                self.assertEqual(benchmark.discover_databases(home, env), names)
                for name, revision in (("rust-pki", parent_rev), ("x509-limbo", child_rev)):
                    db = home / "git" / "db" / names[name]
                    self.assertEqual(git(db, "rev-list", "--count", revision), "1")
                    self.assertEqual(git(db, "rev-parse", "--is-shallow-repository"), "true")
                with patch.object(benchmark, "LIMBO_REV", "0" * 40):
                    with self.assertRaises(ValueError):
                        benchmark.require_gitlink(home / "git" / "db" / names["rust-pki"], env)
                (home / "git" / "db" / "unexpected").mkdir()
                with self.assertRaises(ValueError):
                    benchmark.discover_databases(home, env)

    def test_seed_rejects_non_full_revision(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "db"
            with self.assertRaises(ValueError):
                benchmark.shallow_database(path, "https://example.invalid", "main", {})
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
