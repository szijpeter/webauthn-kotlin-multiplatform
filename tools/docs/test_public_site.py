#!/usr/bin/env python3
"""Focused tests for the public documentation staging boundary."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("public_site.py")
SPEC = importlib.util.spec_from_file_location("public_site", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {SCRIPT}")
public_site = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(public_site)


class PublicSiteTest(unittest.TestCase):
    def test_published_catalog_includes_every_release_artifact(self) -> None:
        modules = public_site.published_modules()
        outputs = {output.as_posix() for _, output in modules}

        self.assertEqual(23, len(modules))
        self.assertIn("reference/modules/webauthn-bom.md", outputs)
        self.assertTrue(all(source.name == "README.md" for source, _ in modules))

    def test_source_map_does_not_admit_forbidden_areas(self) -> None:
        repository_sources = {
            public_site.relative_to_root(source)
            for source in public_site.source_map()
        }

        self.assertFalse(
            any(
                source.startswith(public_site.FORBIDDEN_SOURCE_PREFIXES)
                for source in repository_sources
            ),
        )

    def test_containment_rejects_parent_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "public"
            root.mkdir()

            with self.assertRaisesRegex(ValueError, "escapes allowed root"):
                public_site.ensure_inside(root.parent / "private.md", root)

    def test_containment_rejects_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "public"
            outside = base / "private"
            root.mkdir()
            outside.mkdir()
            link = root / "linked-private"
            link.symlink_to(outside, target_is_directory=True)

            with self.assertRaisesRegex(ValueError, "escapes allowed root"):
                public_site.ensure_inside(link / "secret.md", root)

    def test_token_replacement_uses_latest_stable_artifact_version(self) -> None:
        stable_version = public_site.latest_stable_version()
        rendered = public_site.replace_tokens(
            "release=@@STABLE_VERSION@@ artifact=@@ARTIFACT_VERSION@@ coordinate=<version>",
        )

        artifact_version = stable_version.removeprefix("v")
        self.assertEqual(
            f"release={stable_version} artifact={artifact_version} coordinate={artifact_version}",
            rendered,
        )

    def swift_manifest(self) -> bytes:
        return public_site.subprocess.check_output([
            public_site.ROOT / "tools/swift/render-release-package.sh", "1.2.3", "a" * 64, "-",
        ])

    def test_only_an_exact_tagged_manifest_qualifies(self) -> None:
        manifest = self.swift_manifest()
        validate = public_site.swift_release_manifest_checksum
        self.assertEqual("a" * 64, validate("v1.2.3", manifest))
        self.assertIsNone(validate("v1.2.4", manifest))
        self.assertIsNone(validate("v1.2.3", (public_site.ROOT / "Package.swift").read_bytes()))
        self.assertIsNone(validate("v1.2.3", b"/*" + manifest + b"*/"))
        self.assertIsNone(validate("v1.2.3", manifest.replace(b".iOS(.v16)", b".iOS(.v18)")))

    def test_published_swift_assets_must_match_manifest_checksum(self) -> None:
        tag = "v1.2.3"
        checksum = "a" * 64
        archive_url = (
            f"{public_site.REPOSITORY_URL}/releases/download/{tag}/"
            f"{public_site.SWIFT_ARCHIVE_NAME}"
        )
        release = {
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": public_site.SWIFT_ARCHIVE_NAME,
                    "state": "uploaded",
                    "size": 1024,
                    "browser_download_url": archive_url,
                    "digest": f"sha256:{checksum}",
                },
                {
                    "name": public_site.SWIFT_CHECKSUM_NAME,
                    "state": "uploaded",
                    "size": 65,
                    "browser_download_url": f"{archive_url}.sha256",
                },
            ],
        }

        self.assertTrue(
            public_site.github_release_has_swift_assets(
                tag,
                checksum,
                fetch_json=lambda _: release,
                fetch_bytes=lambda _: f"{checksum}\n".encode(),
            ),
        )
        self.assertFalse(
            public_site.github_release_has_swift_assets(
                tag,
                checksum,
                fetch_json=lambda _: release,
                fetch_bytes=lambda _: f"{'b' * 64}\n".encode(),
            ),
        )

    def test_swift_release_rejects_partial_or_unexpected_asset_sets(self) -> None:
        tag = "v1.2.3"
        checksum = "a" * 64
        archive_url = (
            f"{public_site.REPOSITORY_URL}/releases/download/{tag}/"
            f"{public_site.SWIFT_ARCHIVE_NAME}"
        )
        archive = {
            "name": public_site.SWIFT_ARCHIVE_NAME,
            "state": "uploaded",
            "size": 1024,
            "browser_download_url": archive_url,
        }
        checksum_asset = {
            "name": public_site.SWIFT_CHECKSUM_NAME,
            "state": "uploaded",
            "size": 65,
            "browser_download_url": f"{archive_url}.sha256",
        }

        complete = {**archive, "digest": f"sha256:{checksum}"}
        for name, assets in (
            ("missing checksum", [archive]),
            ("missing archive digest", [archive, checksum_asset]),
            ("unexpected asset", [complete, checksum_asset, {"name": "extra.zip"}]),
            ("duplicate asset", [complete, complete, checksum_asset]),
            ("wrong checksum size", [complete, {**checksum_asset, "size": 1024}]),
        ):
            with self.subTest(name=name):
                self.assertFalse(
                    public_site.github_release_has_swift_assets(
                        tag,
                        checksum,
                        fetch_json=lambda _, value=assets: {
                            "tag_name": tag,
                            "draft": False,
                            "prerelease": False,
                            "assets": value,
                        },
                        fetch_bytes=lambda _: f"{checksum}\n".encode(),
                    ),
                )

    def test_release_candidate_requires_flow_sources_in_the_same_tag(self) -> None:
        with mock.patch.object(public_site.subprocess, "run", side_effect=[
            None, public_site.subprocess.CalledProcessError(1, "git"),
        ]) as commands:
            self.assertIsNone(public_site.tagged_swift_manifest("v1.2.3"))
            self.assertEqual(
                commands.call_args.args[0][-1],
                "refs/tags/v1.2.3:swift/Sources/WebAuthnFlow/PasskeyFlow.swift",
            )

    def test_latest_swift_release_requires_published_remote_assets(self) -> None:
        tags = "v1.3.0-rc1\nv1.3\nv1.02.3\nv1.2.4\nv1.2.3"
        manifest = self.swift_manifest()
        self.addCleanup(public_site.latest_swift_release_version.cache_clear)
        for has_assets, expected in ((False, None), (True, "v1.2.3")):
            public_site.latest_swift_release_version.cache_clear()
            with (
                mock.patch.object(public_site, "run", return_value=tags),
                mock.patch.object(public_site, "tagged_swift_manifest", side_effect=[None, manifest]) as read,
                mock.patch.object(public_site, "github_release_has_swift_assets", return_value=has_assets) as assets,
            ):
                self.assertEqual(expected, public_site.latest_swift_release_version())
                self.assertEqual([mock.call("v1.2.4"), mock.call("v1.2.3")], read.call_args_list)
                assets.assert_called_once_with("v1.2.3", "a" * 64)

    def test_offline_release_lookup_cannot_verify_an_install(self) -> None:
        self.assertFalse(public_site.github_release_has_swift_assets(
            "v1.2.3", "a" * 64, fetch_json=mock.Mock(side_effect=TimeoutError),
        ))

    def test_unreleased_swift_docs_suppress_dependency_snippet(self) -> None:
        source = (
            "before\n<!-- public-site:swift-release:start -->\n"
            "stale\n<!-- public-site:swift-release:end -->\nafter\n"
        )
        rendered = public_site.render_swift_release_section(source, tag=None)

        self.assertIn("could not verify a native Swift release", rendered)
        self.assertNotIn(".package(", rendered)

    def test_qualifying_swift_release_renders_exact_version(self) -> None:
        source = (
            "<!-- public-site:swift-release:start -->\n"
            "unreleased\n<!-- public-site:swift-release:end -->"
        )
        rendered = public_site.render_swift_release_section(source, tag="v1.2.3")

        self.assertIn('exact: "1.2.3"', rendered)
        self.assertNotIn("<version>", rendered)

    def test_platform_support_values_keep_base_and_prf_minimums_distinct(self) -> None:
        values = public_site.platform_support_values()

        self.assertEqual("26", values["androidMinSdk"])
        self.assertEqual("37", values["androidCompileSdk"])
        self.assertEqual("30", values["androidPrfMinSdk"])
        self.assertEqual("37", values["androidPrfCompileSdk"])
        self.assertEqual("30", values["sampleMinSdk"])

    def test_dokka_omitted_link_matches_different_relative_depths(self) -> None:
        suffix = (
            "core/webauthn-json-kotlinx/dev.webauthn.serialization/"
            "-null-as-empty-credential-descriptor-list-serializer/index.html"
        )
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            first = destination / "first.html"
            second = destination / "nested" / "second.html"
            second.parent.mkdir()
            first.write_text(
                f'<a href="../../{suffix}">NullAsEmptyCredentialDescriptorListSerializer::class</a>',
            )
            second.write_text(
                f'<a href="../../../../../{suffix}">NullAsEmptyCredentialDescriptorListSerializer::class</a>',
            )

            public_site.remove_omitted_internal_dokka_links(destination)

            self.assertIn('data-omitted-internal-symbol="true"', first.read_text())
            self.assertIn('data-omitted-internal-symbol="true"', second.read_text())

    def test_dokka_grouped_overload_links_use_existing_member_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            page = destination / "index.html"
            member_fragment = "1354671103%2FFunctions%2F42"
            page.write_text(
                f'<a data-name="{member_fragment}" anchor-label="createCredential" '
                f'id="{member_fragment}"></a>'
                f'<a href="index.html#958361333%2FFunctions%2F42">createCredential</a>'
                f'<span class="anchor-icon" pointing-to="{member_fragment}"></span>'
                f'<a href="index.html#-1095451370%2FFunctions%2F42">createCredential</a>'
                f'<a href="index.html#{member_fragment}">group link</a>'
                '<a href="index.html#123%2FFunctions%2F99">unrelated link</a>',
            )

            repairs = public_site.repair_dokka_grouped_overload_links(destination)

            content = page.read_text()
            self.assertEqual(2, repairs)
            self.assertEqual(3, content.count(f'href="index.html#{member_fragment}"'))
            self.assertIn('href="index.html#123%2FFunctions%2F99"', content)

    def test_responsive_sources_are_checked(self) -> None:
        parser = public_site.AssetParser()
        parser.feed('<picture><source srcset="dark.svg"><source srcset="mobile.svg 1x, large.svg 2x"><img src="fallback.svg"></picture>')
        self.assertEqual({"dark.svg", "mobile.svg", "large.svg", "fallback.svg"}, {target for _, target in parser.targets})

    def test_relocated_module_embeds_use_local_themed_assets(self) -> None:
        source = public_site.ROOT / "core/webauthn-core/README.md"
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(public_site, "STAGED_ROOT", Path(temporary)):
            output = Path("reference/modules/webauthn-core.md")
            public_site.write_page(source, output, public_site.source_map(), rewrite=True)
            staged = (Path(temporary) / output).read_text()
            self.assertIn('../../../assets/diagrams/', staged)
            self.assertIn('class="diagram-dark"', staged)
            self.assertNotIn('../../docs/diagrams/assets/', staged)

    def test_html_check_rejects_missing_mobile_asset(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "index.html").write_text('<picture><source srcset="missing.svg"><img src="present.svg"></picture>')
            (root / "present.svg").write_text('<svg/>')
            with mock.patch.object(public_site, "SITE_ROOT", root), mock.patch.object(public_site, "REPORT_ROOT", root / "reports"), self.assertRaisesRegex(ValueError, 'missing srcset target'):
                public_site.check_html()

    def test_site_asset_cannot_escape_site_root(self) -> None:
        with self.assertRaisesRegex(ValueError, 'escapes allowed root'):
            public_site.resolve_site_target(public_site.SITE_ROOT / 'index.html', '../private.svg')

    def test_html_check_rejects_unresolved_release_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            site_root = base / "site"
            report_root = base / "reports"
            site_root.mkdir()
            (site_root / "index.html").write_text("<html><body>@@STABLE_VERSION@@</body></html>")

            with (
                mock.patch.object(public_site, "SITE_ROOT", site_root),
                mock.patch.object(public_site, "REPORT_ROOT", report_root),
                self.assertRaisesRegex(ValueError, "unresolved token @@STABLE_VERSION@@"),
            ):
                public_site.check_html()


if __name__ == "__main__":
    unittest.main(verbosity=2)
