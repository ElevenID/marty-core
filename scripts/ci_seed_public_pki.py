#!/usr/bin/env python3
"""Optional job-local shallow seed for the reviewed public PKI Git sources."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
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
ROOT = Path(__file__).resolve().parents[1]
DATABASES = (
    ("rust-pki-e115c5b8abc276da", PKI_URL, PKI_REV),
    ("x509-limbo-270c3ca16e76e9b0", LIMBO_URL, LIMBO_REV),
)


def public_environment(cargo_home: Path) -> dict[str, str]:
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
        RUSTUP_TOOLCHAIN="1.97.1",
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
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=40, check=False,
    )
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}):\n{result.stdout[-8000:]}")
    return result.stdout


def git(repo: Path, env: dict[str, str], *args: str) -> str:
    return run(["git", "-C", str(repo), *args], env).strip()


def validate_lock(path: Path) -> None:
    packages = tomllib.loads(path.read_text())["package"]
    for name in ("certval", "pkiprocmacros"):
        entries = [p for p in packages if p["name"] == name]
        if len(entries) != 1 or entries[0].get("source") != SOURCE:
            raise ValueError(f"{name} no longer uses the reviewed source pin")


def require_gitlink(repo: Path, env: dict[str, str]) -> None:
    expected = f"160000 commit {LIMBO_REV}\t{LIMBO_PATH}"
    if git(repo, env, "ls-tree", PKI_REV, "--", LIMBO_PATH) != expected:
        raise ValueError("The pinned PKI tree no longer selects the reviewed submodule")
    modules = git(repo, env, "show", f"{PKI_REV}:.gitmodules").splitlines()
    if [line.strip() for line in modules] != [
        '[submodule "support/x509-limbo"]', f"path = {LIMBO_PATH}", f"url = {LIMBO_URL}"
    ]:
        raise ValueError("Unexpected submodule configuration")


def shallow_database(path: Path, url: str, revision: str, env: dict[str, str]) -> None:
    # Caller supplies the two reviewed URLs and exact full commits, never a
    # branch/tag or a URL taken from the benchmark manifest/network response.
    path.mkdir(parents=True, exist_ok=False)
    git(path, env, "init", "--bare", "--quiet")
    git(path, env, "fetch", "--depth=1", "--no-tags", url, f"+{revision}:refs/commit/{revision}")
    if git(path, env, "cat-file", "-t", revision) != "commit":
        raise ValueError("Seed does not contain the exact commit")
    if git(path, env, "rev-parse", "--is-shallow-repository") != "true":
        raise ValueError("Expected shallow acquisition")
    # Validate object contents/connectivity, not a mutable checkout marker.
    git(path, env, "fsck", "--full", "--no-reflogs")


def seed(home: Path, env: dict[str, str]) -> bool:
    # Do not touch a prior cache or follow symlinks. Both databases are
    # installed only after the exact objects and gitlink have been verified.
    db = home / "git" / "db"
    for path in (home, home / "git", db):
        if path.is_symlink():
            return False
        path.mkdir(exist_ok=True)
    destinations = [db / name for name, _, _ in DATABASES]
    if any(path.exists() or path.is_symlink() for path in destinations):
        return False
    with tempfile.TemporaryDirectory(prefix=".public-pki-", dir=db) as temporary:
        stage = Path(temporary)
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [
                pool.submit(shallow_database, stage / name, url, rev, env)
                for name, url, rev in DATABASES
            ]
            for future in pending:
                future.result()
        require_gitlink(stage / DATABASES[0][0], env)
        installed = []
        try:
            for destination in destinations:
                if destination.exists() or destination.is_symlink():
                    raise ValueError("Cargo database appeared during seed")
                (stage / destination.name).rename(destination)
                installed.append(destination)
        except BaseException:
            for destination in installed:
                # Do not continue to the authenticated fetch if rollback fails.
                try:
                    shutil.rmtree(destination)
                except OSError as error:
                    raise SystemExit("Public PKI seed rollback failed") from error
            raise
    return True


def main() -> None:
    if "PRIVATE_FORKS_READ_TOKEN" in os.environ:
        raise SystemExit("Public PKI seed must not receive private credentials")
    if any(os.environ.get(key) != value for key, value in {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "ElevenID/marty-core",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
        "RUNNER_ENVIRONMENT": "github-hosted",
    }.items()):
        print("Public PKI seed skipped: unqualified runner")
        return
    home = Path.home() / ".cargo"
    if Path(os.environ.get("CARGO_HOME", str(home))) != home:
        print("Public PKI seed skipped: nonstandard Cargo home")
        return
    if home.parent.resolve() != home.parent:
        print("Public PKI seed skipped: nonstandard home")
        return
    start = time.monotonic()
    try:
        validate_lock(ROOT / "Cargo.lock")
        env = public_environment(home)
        if not run(["cargo", "--version"], env, cwd=ROOT).startswith("cargo 1.97.1 "):
            print("Public PKI seed skipped: unqualified Cargo")
            return
        installed = seed(home, env)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired, KeyError) as error:
        # No partially downloaded objects survive. Normal locked fetch below
        # remains authoritative when a public server is unavailable.
        print(f"Public PKI seed unavailable ({type(error).__name__}); normal fetch will run")
        return
    print(f"Public PKI seed {'installed' if installed else 'skipped'} in {time.monotonic() - start:.2f}s")


if __name__ == "__main__":
    main()
