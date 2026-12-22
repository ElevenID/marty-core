"""Shared Rust 1.97.1 compiler objects for the two Linux test profiles."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile

HERE = Path(__file__).resolve().parent
REPO = "ElevenID/marty-core"
WORKFLOW = ".github/workflows/public-rust-seed.yml"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LIMIT = 128 * 1024**2
NAME = "public-rust-1971-" + hashlib.sha256((HERE / "packages.json").read_bytes()).hexdigest()[:20]


def require(ok):
    if not ok:
        raise ValueError("incompatible compiler seed")


def output(*args):
    return subprocess.check_output(args, timeout=20, stderr=subprocess.DEVNULL).decode().strip()


def identity():
    require(output("rustc", "--version").startswith("rustc 1.97.1 "))
    require(output(os.environ["RUSTC_WRAPPER"], "--version") == "sccache 0.16.0")
    compiler = Path(output("rustup", "which", "rustc"))
    return {"recipe": NAME, "compiler": hashlib.sha256(compiler.read_bytes()).hexdigest(),
            "version": output("rustc", "-vV")}


def validate(lock, pins):
    packages = tomllib.loads(lock.read_text())["package"]
    local = [p for p in packages if "source" not in p]
    require(len(local) == 1 and local[0]["name"] == "public-fixture")
    for p in packages:
        if "source" in p:
            require(p["source"] == REGISTRY and
                    pins.get(p["name"]) == [p["version"], p.get("checksum")])
    require(len(packages) == len(pins) + 1)


def object_path(name):
    match = re.fullmatch(r"([0-9a-f])/([0-9a-f])/([0-9a-f]{64})", name)
    require(match and match[3].startswith(match[1] + match[2]))


def produce():
    pins = json.loads((HERE / "packages.json").read_text())
    objects = Path(os.environ["SCCACHE_DIR"])
    require(not any(objects.iterdir()))
    stamp = identity()
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "src/lib.rs").touch()
        manifest = '[package]\nname="public-fixture"\nversion="0.0.0"\nedition="2021"\n[dependencies]\n'
        for name, (version, _) in pins.items():
            require(re.fullmatch(r"[\w-]+", name) and re.fullmatch(r"[\d.]+", version))
            manifest += f'{name} = "={version}"\n'
        (root / "Cargo.toml").write_text(manifest)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTC_WRAPPER", "SCCACHE_DIR",
                                          "SCCACHE_CONF", "SCCACHE_CACHE_SIZE", "SCCACHE_GHA_ENABLED")}
        env.update(RUSTUP_TOOLCHAIN="1.97.1", CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="always",
                   CARGO_PROFILE_TEST_DEBUG="line-tables-only", CARGO_PROFILE_DEV_DEBUG="line-tables-only")

        def cargo(*args):
            subprocess.run(["cargo", *args], cwd=root, env=env, check=True, timeout=300)

        cargo("generate-lockfile")
        resolved = tomllib.loads((root / "Cargo.lock").read_text())["package"]
        print("Extra registry packages:", [p["name"] for p in resolved if "source" in p and p["name"] not in pins])
        validate(root / "Cargo.lock", pins)
        cargo("fetch", "--locked")
        for phase in ("cold", "warm"):
            start = time.monotonic()
            cargo("test", "--frozen", "--no-run", "--lib")
            print(f"{phase} clean target: {time.monotonic() - start:.2f}s", flush=True)
            stats = output(env["RUSTC_WRAPPER"], "--stop-server")
            print(stats, flush=True)
            if phase == "cold":
                shutil.rmtree(root / "target")
            else:
                require(re.search(r"Cache hits \(Rust\)\s+[1-9]", stats))
    files = [p for p in objects.rglob("*") if p.is_file()]
    require(0 < len(files) <= 512 and sum(p.stat().st_size for p in files) < LIMIT)
    for path in files:
        object_path(path.relative_to(objects).as_posix())
        require(not path.is_symlink())
    (objects / "identity.json").write_text(json.dumps(stamp))
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print(f"name={NAME}", file=out)


def unpack(archive, dest, stamp):
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        require(1 < len(entries) <= 513 and sum(e.file_size for e in entries) <= LIMIT)
        require(len(set(z.namelist())) == len(entries))
        require(json.loads(z.read("identity.json")) == stamp)
        for entry in entries:
            if entry.filename == "identity.json":
                continue
            object_path(entry.filename)
            path = dest / entry.filename
            path.parent.mkdir(parents=True, exist_ok=True)
            with z.open(entry) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
    return len(entries) - 1


def api(route):
    return json.loads(output("gh", "api", f"repos/{REPO}/actions/{route}"))


def restore():
    stamp = identity()
    dest = Path(os.environ["SCCACHE_DIR"])
    require(not any(dest.iterdir()))
    for item in api(f"artifacts?name={NAME}&per_page=10")["artifacts"]:
        src = item["workflow_run"]
        if item["expired"] or item["name"] != NAME or src["head_branch"] != "main":
            continue
        if src["head_repository_id"] != 1128043146 or src["repository_id"] != 1128043146:
            continue
        run = api(f"runs/{int(src['id'])}")
        if not (run["path"] == WORKFLOW and run["event"] in ("push", "workflow_dispatch", "schedule")
                and run["head_branch"] == "main" and run["head_sha"] == src["head_sha"]
                and run["conclusion"] == "success"):
            continue
        require(0 < item["size_in_bytes"] <= LIMIT)
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            archive = Path(tmp) / "seed.zip"
            with archive.open("xb") as stream:
                subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{int(item['id'])}/zip"],
                               stdout=stream, check=True, timeout=20)
            require(archive.stat().st_size <= LIMIT)
            require("sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest() == item["digest"])
            stage = Path(tmp) / "objects"
            count = unpack(archive, stage, stamp)
            stage.replace(dest)
            print(f"Restored {count} public compiler objects from Core run {run['id']}")
            return
    print("No compatible completed Core seed available")


if __name__ == "__main__":
    require("PRIVATE_FORKS_READ_TOKEN" not in os.environ and os.environ["SCCACHE_GHA_ENABLED"] == "false")
    if sys.argv[1:] == ["produce"]:
        produce()
    elif sys.argv[1:] == ["restore"]:
        try:
            restore()
        except Exception as exc:
            print(f"Optional public seed unavailable ({type(exc).__name__})")
    else:
        raise SystemExit(2)
