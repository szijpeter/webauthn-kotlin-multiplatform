#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from reconcile_release import (
    ARCHIVE_NAME,
    CHECKSUM_NAME,
    ExpectedRelease,
    GitHubClient,
    ReleaseConflict,
    ReleaseSnapshot,
    RepositorySnapshot,
    collect_snapshot,
    load_expected,
    reconcile,
    render_package,
    valid_version,
    verify_publication,
    plan_reconciliation,
)


SOURCE_COMMIT = "1" * 40
TAG_COMMIT = "2" * 40


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class FixtureClient(GitHubClient):
    """Model the published-only by-tag lookup and ID-addressable draft assets."""

    def __init__(self, expected: ExpectedRelease) -> None:
        super().__init__("owner/project")
        self.expected = expected
        self.tagged = False
        self.release = None
        self.uploaded = {}
        self.posts = 0

    def _run(self, arguments, **kwargs):
        if arguments == ["api", "--paginate", "--slurp", "repos/owner/project/releases?per_page=100"]:
            return json.dumps([[], [self.release] if self.release else []]).encode()
        if "--input" in arguments:
            path = Path(arguments[arguments.index("--input") + 1])
            assert arguments[-1] == f"https://uploads.github.com/repos/owner/project/releases/17/assets?name={path.name}"
            assert self.release["draft"]
            assert path.name not in self.uploaded
            self.uploaded[path.name] = path.read_bytes()
            return b"{}"
        raise AssertionError(arguments)

    def api_json(self, endpoint, *, method="GET", body=None, allow_not_found=False):
        path = endpoint.removeprefix("repos/owner/project/")
        ref = f"refs/tags/{self.expected.tag}"
        if path == f"git/ref/tags/{self.expected.tag}":
            assert allow_not_found
            return {"ref": ref, "object": {"type": "commit", "sha": TAG_COMMIT}} if self.tagged else None
        if path == f"git/commits/{SOURCE_COMMIT}":
            return {"tree": {"sha": "3" * 40}}
        if path in ("git/blobs", "git/trees", "git/commits"):
            assert method == "POST"
            return {"sha": TAG_COMMIT}
        if path == "git/refs":
            assert body == {"ref": ref, "sha": TAG_COMMIT}
            self.tagged = True
            return {}
        if path == f"git/commits/{TAG_COMMIT}":
            return {"parents": [{"sha": SOURCE_COMMIT}]}
        if path == f"compare/{SOURCE_COMMIT}...{TAG_COMMIT}":
            return {"ahead_by": 1, "total_commits": 1, "files": [{"filename": "Package.swift"}]}
        if path == f"contents/Package.swift?ref={TAG_COMMIT}":
            return {"content": base64.b64encode((self.expected.release_dir / "Package.swift").read_bytes()).decode()}
        if path == "releases" and method == "POST":
            assert self.release is None
            self.posts += 1
            self.release = {**body, "id": 17}
            return self.release
        if path == "releases/17":
            if method == "PATCH":
                assert len(self.uploaded) == 2 and body == {"draft": False}
                self.release.update(body)
            assets = [{"id": i, "name": name} for i, name in enumerate(self.uploaded, start=1)]
            return {**self.release, "assets": assets}
        raise AssertionError((method, path))

    def asset_bytes(self, asset_id):
        return list(self.uploaded.values())[asset_id - 1]


class ReconcileReleaseTests(unittest.TestCase):
    def create_expected(
        self,
        root: Path,
        *,
        physical_device_qualified: bool = True,
        qualification_evidence: str = "https://github.com/example/repository/issues/123",
    ) -> ExpectedRelease:
        archive = b"reviewed-xcframework"
        checksum = digest(archive)
        (root / ARCHIVE_NAME).write_bytes(archive)
        (root / CHECKSUM_NAME).write_text(f"{checksum}\n", encoding="utf-8")
        (root / "Package.swift").write_bytes(render_package("1.2.3", checksum))
        (root / "release-notes.md").write_text("Reviewed notes.\n", encoding="utf-8")
        (root / "release-metadata.json").write_text(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "version": "1.2.3",
                    "sourceCommit": SOURCE_COMMIT,
                    "physicalDeviceQualified": physical_device_qualified,
                    "qualificationEvidence": qualification_evidence,
                }
            ),
            encoding="utf-8",
        )
        return load_expected(root)

    def test_empty_tag_draft_upload_and_published_retry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            client = FixtureClient(expected)
            snapshot = collect_snapshot(client, expected)
            self.assertIsNone(snapshot.tag_commit)
            self.assertIsNone(snapshot.release)
            reconcile(client, expected)
            reconcile(client, expected)
            self.assertEqual(client.posts, 1)
            self.assertFalse(client.release["draft"])
            self.assertEqual(set(client.uploaded), {ARCHIVE_NAME, CHECKSUM_NAME})

    def test_recovery_finds_partial_draft_on_second_page_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            client = FixtureClient(expected)
            upload = client.upload_asset
            with patch.object(client, "upload_asset", side_effect=[None, ReleaseConflict("interrupted")]):
                with self.assertRaisesRegex(ReleaseConflict, "interrupted"):
                    reconcile(client, expected)
            self.assertTrue(client.release["draft"])
            upload(17, expected.release_dir / ARCHIVE_NAME)
            reconcile(client, expected)
            self.assertEqual(client.posts, 1)
            self.assertFalse(client.release["draft"])

    def test_only_http_404_is_an_absent_ref(self) -> None:
        client = GitHubClient("owner/project")
        for code in (404, 403, 422, 500):
            response = subprocess.CompletedProcess([], 1, b"", f"gh: Not Found (HTTP {code})".encode())
            with patch("subprocess.run", return_value=response):
                if code == 404:
                    self.assertIsNone(client.api_json("ref", allow_not_found=True))
                else:
                    with self.assertRaises(ReleaseConflict):
                        client.api_json("ref", allow_not_found=True)

    def test_invalid_ref_and_duplicate_drafts_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            client = FixtureClient(expected)
            with patch.object(client, "api_json", return_value={"object": {"type": "tag"}}):
                with self.assertRaises(ReleaseConflict):
                    collect_snapshot(client, expected)
            item = {"tag_name": expected.tag, "id": 17}
            with patch.object(client, "_run", return_value=json.dumps([[item], [item]]).encode()):
                with self.assertRaises(ReleaseConflict):
                    client.find_release_id(expected.tag)

    def test_recovery_requires_original_coordinated_central_step(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = self.create_expected(root)
            path = root / "release-metadata.json"
            metadata = json.loads(path.read_text())
            client = Mock(repository="owner/project")
            with self.assertRaises(ReleaseConflict):
                verify_publication(client, expected, "42")
            metadata.update(releaseWorkflowAttempt=2, releaseWorkflowRun="https://github.com/owner/project/actions/runs/42")
            path.write_text(json.dumps(metadata))
            run = {"path": ".github/workflows/publish.yml", "event": "workflow_dispatch", "head_branch": "main",
                   "head_sha": SOURCE_COMMIT, "run_attempt": 2, "id": 42, "status": "completed", "conclusion": "failure"}
            central = {"name": "Publish to Maven Central", "conclusion": "success"}
            job = {"name": "publish", "conclusion": "success", "steps": [
                {"name": "Prepare all Swift release inputs", "conclusion": "success"}, central,
            ]}
            client.api_json.side_effect = [run, {"jobs": [job]}]
            verify_publication(client, expected, "42")
            client.api_json.assert_called_with("repos/owner/project/actions/runs/42/attempts/2/jobs?per_page=100")
            for change in ({"head_sha": TAG_COMMIT}, {"run_attempt": 3}, {"head_branch": "other"},
                           {"event": "pull_request"}, {"path": ".github/workflows/ci.yml"}):
                client.api_json.side_effect = [{**run, **change}]
                with self.assertRaises(ReleaseConflict):
                    verify_publication(client, expected, "42")
            for conclusion in ("skipped", "failure", "cancelled"):
                central["conclusion"] = conclusion
                client.api_json.side_effect = [run, {"jobs": [job]}]
                with self.assertRaises(ReleaseConflict):
                    verify_publication(client, expected, "42")

    def test_physical_device_qualification_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ReleaseConflict, "physical-device qualification"):
                self.create_expected(
                    Path(directory),
                    physical_device_qualified=False,
                )

    def test_physical_device_qualification_evidence_is_required(self) -> None:
        for evidence in (
            "",
            "https://",
            "http://example.invalid/evidence",
            "https://example.invalid/bad evidence",
        ):
            with self.subTest(evidence=evidence), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ReleaseConflict, "qualification evidence URL"):
                    self.create_expected(
                        Path(directory),
                        qualification_evidence=evidence,
                    )

    def matching_tag(self, expected: ExpectedRelease) -> RepositorySnapshot:
        return RepositorySnapshot(
            tag_commit=TAG_COMMIT,
            tag_parent=SOURCE_COMMIT,
            tag_changed_files=("Package.swift",),
            tag_package_sha256=expected.package_sha256,
        )

    def test_manifest_must_match_exactly_even_when_required_fragments_are_present(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.create_expected(root)
            path = root / "Package.swift"
            path.write_bytes(path.read_bytes() + b"\n// different manifest\n")
            with self.assertRaisesRegex(ReleaseConflict, "Package.swift"):
                load_expected(root)

    def test_evidence_rejects_embedded_credentials_and_invalid_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for value in ["https://name:pass@example.test/", "https://:443", "https://[", "https://a.test:bad"]:
                with self.subTest(value=value), self.assertRaises(ReleaseConflict):
                    self.create_expected(Path(directory), qualification_evidence=value)

    def test_fresh_run_cannot_resume_an_existing_tag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            client = FixtureClient(expected)
            client.tagged = True
            with self.assertRaises(ReleaseConflict):
                reconcile(client, expected, fresh=True)
            self.assertEqual(client.posts, 0)
            self.assertIsNone(client.release)

    def test_release_versions_are_checked_before_workflow_output(self) -> None:
        for invalid in ["", "1.2.3.4", "1.2.3-a..b", "1.2.3\n", "01.1.1", "1.0.0-SNAPSHOT", "1.0.0-01"]:
            self.assertFalse(valid_version(invalid), invalid)
        self.assertTrue(valid_version("1.2.3-rc.1"))
        self.assertTrue(valid_version("1.2.3-SNAPSHOT", "publish-only"))
        self.assertFalse(valid_version("1.2.3", "unexpected"))

    def test_no_release_plans_full_creation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            self.assertEqual(
                plan_reconciliation(RepositorySnapshot(), expected),
                (
                    "create-release-commit-and-tag",
                    "create-draft-release",
                    f"upload:{ARCHIVE_NAME}",
                    f"upload:{CHECKSUM_NAME}",
                    "publish-release",
                ),
            )

    def test_matching_partial_release_repairs_only_missing_asset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            tag = self.matching_tag(expected)
            snapshot = RepositorySnapshot(
                **{field: getattr(tag, field) for field in (
                    "tag_commit",
                    "tag_parent",
                    "tag_changed_files",
                    "tag_package_sha256",
                )},
                release=ReleaseSnapshot(
                    release_id=7,
                    tag=expected.tag,
                    target_commit=TAG_COMMIT,
                    name=expected.name,
                    body=expected.body,
                    is_draft=True,
                    is_prerelease=False,
                    asset_sha256={ARCHIVE_NAME: expected.asset_sha256[ARCHIVE_NAME]},
                ),
            )
            self.assertEqual(
                plan_reconciliation(snapshot, expected),
                (f"upload:{CHECKSUM_NAME}", "publish-release"),
            )

    def test_conflicting_tag_is_rejected_without_actions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            snapshot = RepositorySnapshot(
                tag_commit=TAG_COMMIT,
                tag_parent="3" * 40,
                tag_changed_files=("Package.swift",),
                tag_package_sha256=expected.package_sha256,
            )
            with self.assertRaisesRegex(ReleaseConflict, "source commit"):
                plan_reconciliation(snapshot, expected)

    def test_matching_published_release_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            tag = self.matching_tag(expected)
            snapshot = RepositorySnapshot(
                **{field: getattr(tag, field) for field in (
                    "tag_commit",
                    "tag_parent",
                    "tag_changed_files",
                    "tag_package_sha256",
                )},
                release=ReleaseSnapshot(
                    release_id=7,
                    tag=expected.tag,
                    target_commit=TAG_COMMIT,
                    name=expected.name,
                    body=expected.body,
                    is_draft=False,
                    is_prerelease=False,
                    asset_sha256=expected.asset_sha256,
                ),
            )
            self.assertEqual(plan_reconciliation(snapshot, expected), ())

    def test_unexpected_asset_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            tag = self.matching_tag(expected)
            snapshot = RepositorySnapshot(
                **{field: getattr(tag, field) for field in (
                    "tag_commit",
                    "tag_parent",
                    "tag_changed_files",
                    "tag_package_sha256",
                )},
                release=ReleaseSnapshot(
                    release_id=7,
                    tag=expected.tag,
                    target_commit=TAG_COMMIT,
                    name=expected.name,
                    body=expected.body,
                    is_draft=False,
                    is_prerelease=False,
                    asset_sha256={"unexpected.txt": digest(b"unexpected")},
                ),
            )
            with self.assertRaisesRegex(ReleaseConflict, "unexpected assets"):
                plan_reconciliation(snapshot, expected)

    def test_mismatched_expected_asset_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            expected = self.create_expected(Path(directory))
            tag = self.matching_tag(expected)
            snapshot = RepositorySnapshot(
                **{field: getattr(tag, field) for field in (
                    "tag_commit",
                    "tag_parent",
                    "tag_changed_files",
                    "tag_package_sha256",
                )},
                release=ReleaseSnapshot(
                    release_id=7,
                    tag=expected.tag,
                    target_commit=TAG_COMMIT,
                    name=expected.name,
                    body=expected.body,
                    is_draft=True,
                    is_prerelease=False,
                    asset_sha256={ARCHIVE_NAME: digest(b"different")},
                ),
            )
            with self.assertRaisesRegex(ReleaseConflict, "mismatched assets"):
                plan_reconciliation(snapshot, expected)


if __name__ == "__main__":
    unittest.main()
