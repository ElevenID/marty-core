#!/usr/bin/env python3
"""One-off, credential-free comparison of Cargo's public PKI Git acquisition.

Use the pinned stable Cargo, a temporary public-only manifest and identical
lockfile for both trials. Never touch the actual workspace Cargo home or
cache/export any Git source. The baseline discovers Cargo's own DB identities;
the candidate tests whether stable Cargo can use shallow exact-object DBs.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import tomllib

PKI_URL = "https://github.com/carl-wallace/rust-pki"
PKI_REV = "ae732ca87f481374eb31e780e5fae80559273ca8"
LIMBO_URL = "https://github.com/C2SP/x509-limbo.git"
LIMBO_REV = "554528a9b0c0d95e071f55de018326f0b65a8364"
LIMBO_PATH = "support/x509-limbo"
SOURCE = f"git+{PKI_URL}?rev={PKI_REV}#{PKI_REV}"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
ROOT = Path(__file__).resolve().parents[1]
TOOLCHAINS = ("1.95.0", "1.97.1")
DEFAULT_TOOLCHAIN = "1.97.1"


def public_environment(cargo_home: Path, toolchain: str = DEFAULT_TOOLCHAIN) -> dict[str, str]:
    if toolchain not in TOOLCHAINS:
        raise ValueError("Unsupported benchmark Cargo toolchain")
    # Allow only non-secret runner settings required to resolve the pinned
    # toolchain. In particular no credentials, token helpers, URL rewriting,
    # pre-existing Cargo home, or Git object/config overrides are inherited.
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "LANG", "LC_ALL")
        if key in os.environ
    }
    env.update(
        CARGO_HOME=str(cargo_home),
        RUSTUP_TOOLCHAIN=toolchain,
        CARGO_NET_GIT_FETCH_WITH_CLI="true",
        CARGO_TERM_COLOR="never",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ASKPASS="",
        SSH_ASKPASS="",
        GIT_CONFIG_COUNT="3",
        GIT_CONFIG_KEY_0="credential.helper",
        GIT_CONFIG_VALUE_0="",
        GIT_CONFIG_KEY_1="core.hooksPath",
        GIT_CONFIG_VALUE_1="/dev/null",
        GIT_CONFIG_KEY_2="http.followRedirects",
        GIT_CONFIG_VALUE_2="false",
    )
    return env


def run(args: list[str], env: dict[str, str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(
        args, env=env, cwd=cwd, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=360, check=False,
    )
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}):\n{result.stdout[-8000:]}")
    return result.stdout


def git(repo: Path, env: dict[str, str], *args: str) -> str:
    return run(["git", "-C", str(repo), *args], env).strip()


def validate_lock(path: Path, *, public_only: bool) -> None:
    packages = tomllib.loads(path.read_text())["package"]
    for name in ("certval", "pkiprocmacros"):
        entries = [p for p in packages if p["name"] == name]
        if len(entries) != 1 or entries[0].get("source") != SOURCE:
            raise ValueError(f"{name} no longer uses the reviewed source pin")
    if public_only and any(
        p.get("source") not in (None, SOURCE, REGISTRY) for p in packages
    ):
        raise ValueError("Benchmark resolved a non-reviewed source")


def require_gitlink(repo: Path, env: dict[str, str]) -> None:
    expected = f"160000 commit {LIMBO_REV}\t{LIMBO_PATH}"
    if git(repo, env, "ls-tree", PKI_REV, "--", LIMBO_PATH) != expected:
        raise ValueError("The pinned PKI tree no longer selects the reviewed submodule")
    modules = git(repo, env, "show", f"{PKI_REV}:.gitmodules").splitlines()
    if [line.strip() for line in modules] != [
        '[submodule "support/x509-limbo"]', f"path = {LIMBO_PATH}", f"url = {LIMBO_URL}"
    ]:
        raise ValueError("Unexpected submodule configuration")


def discover_databases(home: Path, env: dict[str, str]) -> dict[str, str]:
    db = home / "git" / "db"
    names = {}
    for prefix, revision in (("rust-pki", PKI_REV), ("x509-limbo", LIMBO_REV)):
        matches = [p for p in db.iterdir() if re.fullmatch(prefix + r"-[0-9a-f]{16}", p.name)]
        if len(matches) != 1 or matches[0].is_symlink() or not matches[0].is_dir():
            raise ValueError(f"Expected one Cargo-created {prefix} database")
        if git(matches[0], env, "cat-file", "-t", revision) != "commit":
            raise ValueError(f"Missing exact {prefix} commit")
        names[prefix] = matches[0].name
    if set(names.values()) != {p.name for p in db.iterdir()}:
        raise ValueError("Unexpected extra Git database in isolated public project")
    require_gitlink(db / names["rust-pki"], env)
    return names


def shallow_database(path: Path, url: str, revision: str, env: dict[str, str]) -> None:
    # Caller supplies the two reviewed URLs and exact full commits, never a
    # branch/tag or a URL taken from the benchmark manifest/network response.
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("A full Git commit is required")
    path.mkdir(parents=True, exist_ok=False)
    git(path, env, "init", "--bare", "--quiet")
    git(path, env, "fetch", "--depth=1", "--no-tags", url, f"+{revision}:refs/commit/{revision}")
    if git(path, env, "cat-file", "-t", revision) != "commit":
        raise ValueError("Seed does not contain the exact commit")
    if git(path, env, "rev-parse", "--is-shallow-repository") != "true":
        raise ValueError("Expected shallow acquisition")
    # Validate object contents/connectivity, not a mutable checkout marker.
    git(path, env, "fsck", "--full", "--no-reflogs")


def seed(home: Path, names: dict[str, str], env: dict[str, str]) -> None:
    db = home / "git" / "db"
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [
            pool.submit(shallow_database, db / names["rust-pki"], PKI_URL, PKI_REV, env),
            pool.submit(shallow_database, db / names["x509-limbo"], LIMBO_URL, LIMBO_REV, env),
        ]
        for future in pending:
            future.result()
    require_gitlink(db / names["rust-pki"], env)


def verify_checkout(home: Path, names: dict[str, str], env: dict[str, str]) -> None:
    root = home / "git" / "checkouts" / names["rust-pki"]
    copies = list(root.iterdir())
    if len(copies) != 1 or copies[0].is_symlink():
        raise ValueError("Expected one Cargo-created checkout")
    for path, rev in ((copies[0], PKI_REV), (copies[0] / LIMBO_PATH, LIMBO_REV)):
        if git(path, env, "rev-parse", "HEAD") != rev:
            raise ValueError("Cargo checked out a different revision")
        if git(path, env, "status", "--porcelain", "--untracked-files=no"):
            raise ValueError("Tracked checkout or submodule differs from its Git tree")


def git_bytes(home: Path) -> int:
    return sum(p.stat().st_size for p in (home / "git" / "db").rglob("*") if p.is_file())


def benchmark(work: Path, toolchain: str = DEFAULT_TOOLCHAIN) -> dict:
    validate_lock(ROOT / "Cargo.lock", public_only=False)
    project = work / "probe"
    (project / "src").mkdir(parents=True)
    (project / "src" / "lib.rs").write_text("")
    (project / "Cargo.toml").write_text(
        '[package]\nname = "public-pki-fetch-probe"\nversion = "0.0.0"\nedition = "2021"\n'
        f'[dependencies]\ncertval = {{ git = "{PKI_URL}", rev = "{PKI_REV}", '
        'default-features = false, features = ["std"] }\n'
    )
    setup = work / "setup"
    setup_env = public_environment(setup, toolchain)
    version = run(["cargo", "--version"], setup_env, cwd=project).strip()
    if not version.startswith(f"cargo {toolchain} "):
        raise ValueError("Cargo version differs from selected toolchain")
    print("Generating one isolated public lockfile (not timed)", flush=True)
    run(["cargo", "generate-lockfile"], setup_env, cwd=project)
    lock = project / "Cargo.lock"
    validate_lock(lock, public_only=True)
    lock_bytes = lock.read_bytes()
    # Give both measured runs the same registry index, but neither any Git
    # database or crate archives. Setup is not part of the comparison.
    homes = {name: work / name for name in ("baseline", "candidate")}
    for home in homes.values():
        home.mkdir()
        shutil.copytree(setup / "registry" / "index", home / "registry" / "index")
    del setup_env
    shutil.rmtree(setup)

    command = ["cargo", "fetch", "--locked", "--target", "host-tuple"]
    baseline = homes["baseline"]
    base_env = public_environment(baseline, toolchain)
    print("Measuring cold locked Cargo acquisition", flush=True)
    start = time.monotonic()
    run(command, base_env, cwd=project)
    base_seconds = time.monotonic() - start
    names = discover_databases(baseline, base_env)
    verify_checkout(baseline, names, base_env)
    if lock.read_bytes() != lock_bytes:
        raise ValueError("Baseline changed the frozen lock")
    baseline_bytes = git_bytes(baseline)

    candidate = homes["candidate"]
    candidate_env = public_environment(candidate, toolchain)
    print(f"Measuring shallow acquisition in Cargo-created DB names: {names}", flush=True)
    start = time.monotonic()
    seed(candidate, names, candidate_env)
    seed_seconds = time.monotonic() - start
    output = run(command, candidate_env, cwd=project)
    candidate_seconds = time.monotonic() - start
    if "Updating git repository" in output or "Updating git submodule" in output:
        raise ValueError("Cargo did not reuse the pre-seeded Git objects")
    if discover_databases(candidate, candidate_env) != names:
        raise ValueError("Cargo database identities changed")
    verify_checkout(candidate, names, candidate_env)
    if lock.read_bytes() != lock_bytes:
        raise ValueError("Candidate changed the frozen lock")
    return {
        "cargo": run(["cargo", "--version"], candidate_env, cwd=project).strip(),
        "database_names": names,
        "baseline_seconds": round(base_seconds, 2),
        "candidate_total_seconds": round(candidate_seconds, 2),
        "candidate_seed_seconds": round(seed_seconds, 2),
        "saved_seconds": round(base_seconds - candidate_seconds, 2),
        "baseline_git_bytes": baseline_bytes,
        "candidate_git_bytes": git_bytes(candidate),
        "exact_checkout_and_lock_verified": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=TOOLCHAINS, default=DEFAULT_TOOLCHAIN)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="public-pki-benchmark-") as temp:
        result = benchmark(Path(temp), args.toolchain)
        report = json.dumps(result, indent=2)
        print(report, flush=True)
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(summary).open("a") as stream:
                stream.write("## Public PKI Git acquisition benchmark\n\n```json\n" + report + "\n```\n")
