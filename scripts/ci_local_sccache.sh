#!/usr/bin/env bash
# Optional job-local cache for feature-switching Rust checks on ephemeral Linux.
# Never export the directory, the binary, or compiled objects to a cache/artifact.
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${RUNNER_OS:-}" != Linux || "${RUNNER_ARCH:-}" != X64 ]]; then
    echo "Local compiler cache skipped: unqualified runner"
    exit 0
fi
if [[ -v PRIVATE_FORKS_READ_TOKEN ]]; then
    echo "Local compiler cache must never receive private credentials" >&2
    exit 1
fi
case "$1" in
install)
    [[ "${SCCACHE_GHA_ENABLED:-}" == false && -z "${RUSTC_WRAPPER:-}" ]] || {
        echo "Local compiler cache skipped: shared cache not disabled"
        exit 0
    }
    umask 077
    scratch="$(mktemp -d "$RUNNER_TEMP/core-local-sccache.XXXXXX")"
    release=sccache-v0.16.0-x86_64-unknown-linux-musl
    digest=aec995a83ad3dff3d14b6314e08858b7b73d35ca85a5bcf3d3a9ec07dee35588
    if ! curl --fail --silent --show-error --location --proto '=https' \
        --max-filesize 33554432 --max-time 35 --output "$scratch/release.tar.gz" \
        "https://github.com/mozilla/sccache/releases/download/v0.16.0/$release.tar.gz" ||
       ! printf '%s  %s\n' "$digest" "$scratch/release.tar.gz" | sha256sum --check --status ||
       ! tar --extract --to-stdout --file "$scratch/release.tar.gz" -- "$release/sccache" > "$scratch/sccache" ||
       ! chmod 0700 "$scratch/sccache" ||
       ! "$scratch/sccache" --version; then
        rm -rf -- "$scratch"
        echo "Local compiler cache unavailable; compiling without it"
        exit 0
    fi
    rm -- "$scratch/release.tar.gz"
    mkdir -m 0700 "$scratch/objects"
    # Ignore user-level cache configuration and keep the disk limit explicit.
    : > "$scratch/local.toml"
    printf '%s\n' "RUSTC_WRAPPER=$scratch/sccache" "SCCACHE_DIR=$scratch/objects" \
        "SCCACHE_CONF=$scratch/local.toml" "SCCACHE_CACHE_SIZE=1G" \
        "SCCACHE_GHA_ENABLED=false" "SCCACHE_GHA_RW_MODE=" \
        "SCCACHE_IGNORE_SERVER_IO_ERROR=1" >> "$GITHUB_ENV"
    printf '%s\n' 'enabled=true' >> "$GITHUB_OUTPUT"
    ;;
stats)
    # Only aggregate statistics. The job-local cache dies with the runner.
    "$RUSTC_WRAPPER" --show-stats || true
    "$RUSTC_WRAPPER" --stop-server || true
    ;;
*)
    exit 2
    ;;
esac
