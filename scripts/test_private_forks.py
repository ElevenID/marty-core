"""Security contracts for the fetch-only private dependency credential."""

import argparse
import ast
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HELPER = Path(__file__).resolve().parents[1] / ".github/scripts/private-forks.py"
SPEC = importlib.util.spec_from_file_location("private_forks", HELPER)
private_forks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(private_forks)


class PrivateForkAccessTests(unittest.TestCase):
    def test_generated_policy_preserves_all_canonical_function_bodies(self):
        spec = importlib.util.spec_from_file_location("sync_private_forks", Path(__file__).with_name("sync_private_forks.py"))
        sync = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sync)
        raw = HELPER.read_bytes().replace(b"\r\n", b"\n")
        policy = {"consumers": ["ElevenID/marty-authenticator", "ElevenID/Marty"], "denial": "Explicit test policy"}
        self.assertEqual(sync.render(raw, {
            "consumers": sorted(private_forks.CONSUMERS),
            "denial": "Private fork access is limited to the four ElevenID consumer workflows",
        }, "a" * 40), raw)
        generated = sync.render(raw, policy, "a" * 40)
        def functions(source):
            tree = ast.parse(source)
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and node.name == "validate_context":
                    node.body[1].value.args[1].value = "consumer-specific denial"
            return [ast.dump(node) for node in tree.body if isinstance(node, ast.FunctionDef)]
        self.assertEqual(functions(raw), functions(generated))
        namespace = {"__name__": "contract_test", "__file__": str(HELPER)}
        exec(compile(generated, str(HELPER), "exec"), namespace)
        self.assertEqual(namespace["CONSUMERS"], set(policy["consumers"]))
        with self.assertRaisesRegex(ValueError, "Explicit test policy"):
            namespace["validate_context"](*self.context())

    def test_pin_generation_ignores_dirty_source_and_detects_consumer_tampering(self):
        spec = importlib.util.spec_from_file_location("sync_private_forks", Path(__file__).with_name("sync_private_forks.py"))
        sync = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sync)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            consumer = Path(directory) / "consumer"
            (root / ".github/scripts").mkdir(parents=True)
            (consumer / ".github/scripts").mkdir(parents=True)
            def git(*args):
                return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()
            git("init")
            (root / sync.SOURCE).write_bytes(HELPER.read_bytes().replace(b"\r\n", b"\n"))
            git("add", ".")
            git("-c", "user.name=Contract test", "-c", "user.email=contract@example.invalid", "commit", "-m", "fixture")
            revision = git("rev-parse", "HEAD")
            manifest = consumer / ".github/scripts/private-forks.source.json"
            manifest.write_text(json.dumps({"repository": sync.REPOSITORY, "path": sync.SOURCE,
                "policy": {"consumers": sorted(private_forks.CONSUMERS), "denial": "Private fork access is limited to the four ElevenID consumer workflows"}}))
            sync.synchronize(root, consumer, revision, False)
            (root / sync.SOURCE).write_text("dirty unreviewed content")
            sync.synchronize(root, consumer, None, True)
            with (consumer / sync.SOURCE).open("a") as changed:
                changed.write("# unauthorized drift\n")
            with self.assertRaisesRegex(ValueError, "differs"):
                sync.synchronize(root, consumer, None, True)
            with self.assertRaisesRegex(ValueError, "immutable"):
                sync.source_bytes(root, "main")

    def context(self, name="pull_request"):
        env = {
            "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "ElevenID/marty-core",
            "GITHUB_EVENT_NAME": name, "GITHUB_ACTOR": "owner", "GITHUB_TRIGGERING_ACTOR": "owner",
            "GITHUB_REF": "refs/pull/123/merge", "GITHUB_SHA": "a" * 40,
        }
        repo = {"full_name": "ElevenID/marty-core", "default_branch": "main"}
        event = {"repository": repo, "pull_request": {
            "head": {"repo": repo}, "base": {"repo": repo}, "user": {"login": "owner"},
        }}
        return env, event

    def test_same_repository_owner_pr_is_accepted(self):
        private_forks.validate_context(*self.context())

    def test_renamed_application_requires_the_retained_repository_identity(self):
        env, event = self.context()
        repo = event["repository"]
        repo.update(full_name="ElevenID/application", id=1140864197)
        env.update(GITHUB_REPOSITORY=repo["full_name"], GITHUB_REPOSITORY_ID="1140864197")
        private_forks.validate_context(env, event)
        for wrong in ("", "1140864198"):
            with self.subTest(runner_id=wrong), self.assertRaises(ValueError):
                private_forks.validate_context(env | {"GITHUB_REPOSITORY_ID": wrong}, event)
        for wrong in (None, "1140864197", 1140864198):
            with self.subTest(event_id=wrong), self.assertRaises(ValueError):
                private_forks.validate_context(env, event | {"repository": repo | {"id": wrong}})
        event["pull_request"]["head"]["repo"] = {"full_name": "outside/application"}
        with self.assertRaises(ValueError):
            private_forks.validate_context(env, event)

    def test_external_pr_is_denied_before_fetch(self):
        env, event = self.context()
        event["pull_request"]["head"]["repo"] = {"full_name": "outside/marty-core"}
        with self.assertRaises(ValueError):
            private_forks.validate_context(env, event)

    def test_dependabot_author_is_denied_even_when_human_reruns(self):
        env, event = self.context()
        event["pull_request"]["user"]["login"] = "dependabot[bot]"
        with self.assertRaises(ValueError):
            private_forks.validate_context(env, event)

    def test_dependabot_actor_and_triggering_actor_are_denied(self):
        for key in ("GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR"):
            env, event = self.context()
            env[key] = "dependabot[bot]"
            with self.subTest(key=key), self.assertRaises(ValueError):
                private_forks.validate_context(env, event)

    def test_queue_requires_exact_generated_ref_and_sha(self):
        env, event = self.context("merge_group")
        env["GITHUB_REF"] = "refs/heads/gh-readonly-queue/main/pr-123-abc"
        event.update(action="checks_requested", merge_group={
            "base_ref": "refs/heads/main", "head_ref": env["GITHUB_REF"], "head_sha": env["GITHUB_SHA"],
        })
        private_forks.validate_context(env, event)
        for field in ("base_ref", "head_ref", "head_sha"):
            wrong = json.loads(json.dumps(event))
            wrong["merge_group"][field] = "wrong"
            with self.subTest(field=field), self.assertRaises(ValueError):
                private_forks.validate_context(env, wrong)

    def test_dispatch_schedule_and_push_event_boundaries(self):
        for name in ("push", "workflow_dispatch", "schedule", "repository_dispatch"):
            env, event = self.context(name)
            env["GITHUB_REF"] = "refs/heads/main"
            private_forks.validate_context(env, event)
        env["GITHUB_EVENT_NAME"] = "pull_request_target"
        with self.assertRaises(ValueError):
            private_forks.validate_context(env, event)
        env["GITHUB_EVENT_NAME"] = "repository_dispatch"
        env["GITHUB_REF"] = "refs/heads/unreviewed"
        with self.assertRaises(ValueError):
            private_forks.validate_context(env, event)

    def test_reviewed_branch_push_retains_actor_and_repository_boundaries(self):
        env, event = self.context("push")
        env["GITHUB_REF"] = "refs/heads/reviewed/pr-432-" + env["GITHUB_SHA"]
        event.pop("pull_request")
        private_forks.validate_context(env, event)
        for key in ("GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                private_forks.validate_context(env | {key: "dependabot[bot]"}, event)
        with self.assertRaises(ValueError):
            private_forks.validate_context(
                env, {"repository": {"full_name": "outside/marty-core"}}
            )

    def test_real_git_credential_protocol_scopes_all_three_forks(self):
        with patch.dict(os.environ, {"PRIVATE_FORKS_READ_TOKEN": "test-reader-value"}):
            env = private_forks.fetch_environment()
        for path in private_forks.PRIVATE_FORKS:
            for suffix in ("", ".git"):
                request = f"protocol=https\nhost=github.com\npath={path}{suffix}\n\n"
                run = subprocess.run(["git", "credential", "fill"], input=request,
                                     text=True, capture_output=True, env=env, check=True)
                self.assertIn("password=test-reader-value", run.stdout)
        for url in ("http://github.com/ElevenID/ssi-elevenid", "https://other.test/ElevenID/ssi-elevenid",
                    "https://github.com/ElevenID/marty-core", "https://github.com/ElevenID/ssi-elevenid-extra",
                    "https://github.com/ElevenID/ssi-elevenid/subpath"):
            run = subprocess.run(["git", "credential", "fill"], input=f"url={url}\n\n",
                                 text=True, capture_output=True, env=env)
            self.assertNotEqual(run.returncode, 0)
            self.assertNotIn("test-reader-value", run.stdout + run.stderr)

    def test_docker_token_is_read_only_for_allowed_get(self):
        env = {"PRIVATE_FORKS_TOKEN_FILE": private_forks.TOKEN_FILE}
        allowed = "protocol=https\nhost=github.com\npath=ElevenID/ssi-elevenid\n\n"
        with patch.object(Path, "read_text", return_value="docker-reader\n") as read:
            self.assertEqual(private_forks.credential_response("store", allowed, env), "")
            self.assertEqual(private_forks.credential_response("get", allowed.replace("github.com", "evil.test"), env), "")
            read.assert_not_called()
            self.assertIn("password=docker-reader", private_forks.credential_response("get", allowed, env))
            read.assert_called_once()

    def test_fetch_has_token_only_in_child_environment_and_preserves_cargo_paths(self):
        env, event = self.context()
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / "event.json"
            event_path.write_text(json.dumps(event))
            manifest = Path(directory) / "Cargo.toml"
            manifest.write_text("[workspace]\n")
            env.update(GITHUB_EVENT_PATH=str(event_path), PRIVATE_FORKS_READ_TOKEN="test-reader-value",
                       CARGO_HOME="existing-cargo", CARGO_TARGET_DIR="existing-target", CARGO_NET_OFFLINE="true")
            observed = []

            def run(command, *, env, check):
                observed.append((command, dict(env)))

            args = argparse.Namespace(command="fetch", container=False, token_file=None,
                                      manifest_path=[str(manifest)], package=None, target=None)
            with patch.dict(os.environ, env, clear=True), patch.object(subprocess, "run", side_effect=run):
                private_forks.fetch(args)
                self.assertNotIn("PRIVATE_FORKS_READ_TOKEN", os.environ)
                self.assertEqual(os.environ["CARGO_NET_OFFLINE"], "true")
            command, child = observed[0]
            self.assertEqual(command, ["cargo", "fetch", "--locked", "--manifest-path", str(manifest)])
            self.assertEqual(child["PRIVATE_FORKS_READ_TOKEN"], "test-reader-value")
            self.assertEqual(child["CARGO_HOME"], "existing-cargo")
            self.assertEqual(child["CARGO_TARGET_DIR"], "existing-target")
            self.assertEqual(child["CARGO_NET_OFFLINE"], "false")
            self.assertEqual(child["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertFalse(any("test-reader-value" in str(value) for key, value in child.items()
                                 if key.startswith("GIT_CONFIG_")))
            self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), ["Cargo.toml", "event.json"])

    def test_opt_in_target_scope_keeps_fetch_locked_and_token_local(self):
        env, event = self.context()
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / "event.json"
            event_path.write_text(json.dumps(event))
            manifest = Path(directory) / "Cargo.toml"
            manifest.write_text("[workspace]\n")
            env.update(GITHUB_EVENT_PATH=str(event_path), PRIVATE_FORKS_READ_TOKEN="test-reader-value")
            args = argparse.Namespace(command="fetch", container=False, token_file=None,
                                      manifest_path=[str(manifest)], package=None,
                                      target=["host-tuple", "x86_64-unknown-linux-musl"])
            observed = []

            def run(command, *, env, check):
                observed.append((command, dict(env), check))

            with patch.dict(os.environ, env, clear=True), patch.object(subprocess, "run", side_effect=run):
                private_forks.fetch(args)
                self.assertNotIn("PRIVATE_FORKS_READ_TOKEN", os.environ)
            self.assertEqual(len(observed), 1)
            command, child, checked = observed[0]
            self.assertEqual(command, [
                "cargo", "fetch", "--locked", "--manifest-path", str(manifest),
                "--target", "host-tuple", "--target", "x86_64-unknown-linux-musl",
            ])
            self.assertTrue(checked)
            self.assertEqual(child["PRIVATE_FORKS_READ_TOKEN"], "test-reader-value")

    def test_target_scope_rejects_custom_targets_and_update_before_fetch(self):
        env, event = self.context()
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / "event.json"
            event_path.write_text(json.dumps(event))
            env.update(GITHUB_EVENT_PATH=str(event_path), PRIVATE_FORKS_READ_TOKEN="test-reader-value")
            for command, targets in (
                    ("fetch", ["../../custom-target.json"]),
                    ("fetch", ["--config"]),
                    ("fetch", ["host-tuple", "host-tuple"]),
                    ("update-core", ["host-tuple"])):
                args = argparse.Namespace(command=command, container=False, token_file=None,
                                          manifest_path=None, package=None, target=targets)
                with self.subTest(command=command, targets=targets), patch.dict(os.environ, env, clear=True), patch.object(subprocess, "run") as run:
                    with self.assertRaises(ValueError):
                        private_forks.fetch(args)
                    run.assert_not_called()

    def test_only_reviewed_jobs_use_exact_target_scoped_fetches(self):
        workflow = (HELPER.parents[1] / "workflows/ci.yml").read_text()
        sections = re.split(r"(?m)^  ([a-z][a-z0-9-]+):\s*\n", workflow)
        scoped = {}
        for name, body in zip(sections[1::2], sections[2::2]):
            for line in body.splitlines():
                if "private-forks.py fetch " in line and " --target " in line:
                    self.assertNotIn(name, scoped)
                    scoped[name] = line.strip()
        prefix = "run: python .github/scripts/private-forks.py fetch"
        self.assertEqual(scoped, {
            **{name: prefix + " --target host-tuple"
               for name in ("kms-role-graphs", "affected-tests", "platform-tests",
                            "feature-matrix", "feature-combinations")},
            "rust-lint-compat": prefix + " --manifest-path Cargo.toml --manifest-path examples/offline-chain-headless/Cargo.toml --target host-tuple",
            **{name: prefix + " --target host-tuple --target wasm32-unknown-unknown"
               for name in ("wasm-tests", "oid4vci-wasm-security", "crypto-wasm-security")},
        })

    def test_missing_reader_fails_before_cargo(self):
        env, event = self.context()
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / "event.json"
            event_path.write_text(json.dumps(event))
            env["GITHUB_EVENT_PATH"] = str(event_path)
            args = argparse.Namespace(command="fetch", container=False, token_file=None,
                                      manifest_path=None, package=None, target=None)
            with patch.dict(os.environ, env, clear=True), patch.object(subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "Configure PRIVATE_FORKS_READ_TOKEN"):
                    private_forks.fetch(args)
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
