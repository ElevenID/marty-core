import unittest
from unittest.mock import patch

from check_verification_feature_boundary import ROOT, check_repository, load_toml


class VerificationFeatureBoundaryTests(unittest.TestCase):
    def test_repository_feature_boundary(self) -> None:
        check_repository()

    def test_certval_cannot_restore_bundled_crypto_or_implicit_trust(self) -> None:
        for field, value in (
            ("git", "https://github.com/ElevenID/rust-pki"),
            ("default-features", True),
            ("features", ["std", "rustcrypto"]),
            ("features", ["std", "remote"]),
            ("features", ["std", "webpki"]),
        ):
            with self.subTest(field=field, value=value):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "marty-x509-verification" / "Cargo.toml":
                        manifest["dependencies"]["certval"][field] = value
                    return manifest

                with patch("check_verification_feature_boundary.load_toml", side_effect=mutated_manifest):
                    with self.assertRaisesRegex(ValueError, "provider-only upstream revision"):
                        check_repository()

    def test_ecdsa_cannot_diverge_from_the_shared_ssi_backend(self) -> None:
        for replacement in ({"path": "third_party/ecdsa"}, {"git": "https://github.com/ElevenID/ssi-elevenid", "rev": "0" * 40}):
            with self.subTest(replacement=replacement):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "Cargo.toml":
                        manifest["patch"]["crates-io"]["ecdsa"] = replacement
                    return manifest

                with patch("check_verification_feature_boundary.load_toml", side_effect=mutated_manifest):
                    with self.assertRaisesRegex(ValueError, "one immutable low-level"):
                        check_repository()

    def test_session_entropy_cannot_enter_public_ecdsa_verification(self) -> None:
        for feature in ("dep:getrandom-modern", "dep:getrandom-legacy"):
            with self.subTest(feature=feature):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "marty-crypto" / "Cargo.toml":
                        manifest["features"]["ecdsa-verification"].append(feature)
                    return manifest
                with patch("check_verification_feature_boundary.load_toml", side_effect=mutated_manifest):
                    with self.assertRaisesRegex(ValueError, "entropy"):
                        check_repository()

    def test_isomdl_consumers_cannot_diverge_from_workspace_selection(self) -> None:
        def mutated_manifest(path):
            manifest = load_toml(path)
            if path == ROOT / "marty-iso18013" / "Cargo.toml":
                manifest["dependencies"]["isomdl"] = {"version": "0.3"}
            return manifest
        with patch("check_verification_feature_boundary.load_toml", side_effect=mutated_manifest):
            with self.assertRaisesRegex(ValueError, "one capability-neutral"):
                check_repository()

    def test_canonical_digest_boundary_rejects_verifier_or_crypto_dependencies(self) -> None:
        for dependency in ("marty-verification", "marty-crypto", "marty-oid4vci"):
            with self.subTest(dependency=dependency):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "marty-canonical-digest" / "Cargo.toml":
                        manifest["dependencies"][dependency] = {"workspace": True}
                    return manifest

                with patch(
                    "check_verification_feature_boundary.load_toml",
                    side_effect=mutated_manifest,
                ):
                    with self.assertRaisesRegex(ValueError, "canonical digest boundary"):
                        check_repository()

    def test_test_support_cannot_ship_via_member_dependency(self) -> None:
        for dependency_kind in ("dependencies", "build-dependencies"):
            with self.subTest(dependency_kind=dependency_kind):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "marty-verification" / "Cargo.toml":
                        manifest.setdefault(dependency_kind, {})[
                            "marty-crypto-test-support"
                        ] = {"workspace": True}
                    return manifest

                with patch(
                    "check_verification_feature_boundary.load_toml",
                    side_effect=mutated_manifest,
                ):
                    with self.assertRaises(ValueError):
                        check_repository()

    def test_inherited_crypto_dependencies_remain_default_free(self) -> None:
        for dependency in ("ecdsa-core", "k256", "ssi-jwk"):
            with self.subTest(dependency=dependency):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "Cargo.toml":
                        manifest["workspace"]["dependencies"][dependency][
                            "default-features"
                        ] = True
                    return manifest

                with patch(
                    "check_verification_feature_boundary.load_toml",
                    side_effect=mutated_manifest,
                ):
                    with self.assertRaises(ValueError):
                        check_repository()

    def test_ecdsa_primitive_cannot_restore_signing_or_be_required(self) -> None:
        for field, value in (("features", ["signing"]), ("optional", False)):
            with self.subTest(field=field):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "marty-crypto" / "Cargo.toml":
                        manifest["dependencies"]["ecdsa-core"][field] = value
                    return manifest

                with patch(
                    "check_verification_feature_boundary.load_toml",
                    side_effect=mutated_manifest,
                ):
                    with self.assertRaises(ValueError):
                        check_repository()

    def test_ed448_upgrade_cannot_restore_backend_private_key_modules(self) -> None:
        for feature in ("default", "signing", "kex", "pkcs8", "std"):
            with self.subTest(feature=feature):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "Cargo.toml":
                        backend = manifest["workspace"]["dependencies"][
                            "ed448-goldilocks-plus"
                        ]
                        if feature == "default":
                            backend["default-features"] = True
                        else:
                            backend["features"].append(feature)
                    return manifest

                with patch(
                    "check_verification_feature_boundary.load_toml",
                    side_effect=mutated_manifest,
                ):
                    with self.assertRaisesRegex(ValueError, "Ed448 verification"):
                        check_repository()

    def test_oid4vci_ecdsa_primitive_cannot_restore_signing(self) -> None:
        def mutated_manifest(path):
            manifest = load_toml(path)
            if path == ROOT / "marty-oid4vci" / "Cargo.toml":
                manifest["dependencies"]["ecdsa-core"] = {
                    "workspace": True, "features": ["signing"]
                }
            return manifest

        with patch(
            "check_verification_feature_boundary.load_toml",
            side_effect=mutated_manifest,
        ):
            with self.assertRaises(ValueError):
                check_repository()

    def test_oid4vci_feature_routes_cannot_restore_global_jwt_backends(self) -> None:
        for feature in ("default", "aws_lc_rs", "rust_crypto"):
            for dependency in (f"jsonwebtoken/{feature}", f"jsonwebtoken?/{feature}"):
                with self.subTest(dependency=dependency):
                    def mutated_manifest(path):
                        manifest = load_toml(path)
                        if path == ROOT / "marty-oid4vci" / "Cargo.toml":
                            manifest["features"]["extra-jwt-provider"] = [dependency]
                        return manifest

                    with patch(
                        "check_verification_feature_boundary.load_toml",
                        side_effect=mutated_manifest,
                    ):
                        with self.assertRaisesRegex(ValueError, "global JWT signing backend"):
                            check_repository()

    def test_sd_jwt_production_features_and_test_source_cannot_diverge(self) -> None:
        for section, field, value in (
            ("dependencies", "default-features", True),
            ("dependencies", "features", ["verifier"]),
            ("dev-dependencies", "rev", "0" * 40),
            ("dev-dependencies", "git", "https://example.invalid/sd-jwt-rust"),
        ):
            with self.subTest(section=section, field=field):
                def mutated_manifest(path):
                    manifest = load_toml(path)
                    if path == ROOT / "marty-oid4vci" / "Cargo.toml":
                        manifest[section]["sd-jwt-rs"][field] = value
                    return manifest

                with patch(
                    "check_verification_feature_boundary.load_toml",
                    side_effect=mutated_manifest,
                ):
                    with self.assertRaisesRegex(ValueError, "one immutable fork"):
                        check_repository()

    def test_core_and_fork_cannot_lock_different_jwt_providers(self) -> None:
        def mutated_manifest(path):
            manifest = load_toml(path)
            if path == ROOT / "Cargo.lock":
                fork = next(package for package in manifest["package"] if package["name"] == "sd-jwt-rs")
                fork["dependencies"] = [
                    "jsonwebtoken 9.3.0" if dependency.split(" ", 1)[0] == "jsonwebtoken" else dependency
                    for dependency in fork["dependencies"]
                ]
            return manifest

        with patch(
            "check_verification_feature_boundary.load_toml",
            side_effect=mutated_manifest,
        ):
            with self.assertRaisesRegex(ValueError, "one locked JWT provider"):
                check_repository()


if __name__ == "__main__":
    unittest.main()
