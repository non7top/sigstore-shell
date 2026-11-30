import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestReleaseCI(unittest.TestCase):
    def test_check_release_rejects_raw_bytes_without_pe_resource(self):
        """Issue #105: check-release.py must parse PE resource structures and ELF notes,

        and fail when strings merely appear in raw file bytes.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            dist = Path(tmpdir)
            version = "1.0.0"
            commit = "abc1234"
            repo = "owner/repo"

            # Create dummy Linux CLI that prints expected version and contains URL bytes,
            # but has no ELF note section.
            linux_cli = dist / "sigstore-shell-cli"
            script = f"""#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "sigstore-shell-cli {version} (commit {commit})"
    exit 0
fi
exit 0
# https://github.com/{repo}/releases/download/v{version}/sigstore-shell-cli.cosign.bundle
"""
            linux_cli.write_text(script)
            linux_cli.chmod(0o755)

            # Create dummy PE files that have raw UTF-16 byte strings and 0xFEEF04BD,
            # but no valid PE header or resource table.
            def utf16(s):
                return s.encode("utf-16-le")

            raw_pe_bytes = (
                b"MZ"
                + b"\x00" * 100
                + b"\xbd\x04\xef\xfe"
                + b"\x00" * 4
                + b"\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00"
                + utf16("FileVersion")
                + b"\x00\x00"
                + utf16(version)
                + b"\x00\x00"
                + utf16("ProductVersion")
                + b"\x00\x00"
                + utf16(version)
                + b"\x00\x00"
                + utf16("BuildCommit")
                + b"\x00\x00"
                + utf16(commit)
                + b"\x00\x00"
                + utf16("CompanyName")
                + b"\x00\x00"
                + utf16(repo)
                + b"\x00\x00"
                + utf16("ProvenanceBundle")
                + b"\x00\x00"
                + utf16(f"https://github.com/{repo}/releases/download/v{version}/test.cosign.bundle")
                + b"\x00\x00"
            )

            (dist / "sigstore-shell-cli.exe").write_bytes(raw_pe_bytes)
            (dist / "sigstore_shell_ext.dll").write_bytes(raw_pe_bytes)
            (dist / f"sigstore-shell-Setup-{version}.exe").write_bytes(raw_pe_bytes)

            cmd = [
                sys.executable,
                "-I",
                str(REPO_ROOT / "scripts" / "check-release.py"),
                version,
                commit,
                str(dist),
                repo,
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            # The check must fail because none of these files contain valid PE resources or ELF notes.
            self.assertNotEqual(
                res.returncode,
                0,
                "check-release.py must fail when files do not carry valid PE resource trees or ELF notes",
            )
            # Must also check ProvenanceRepo
            self.assertIn(
                "ProvenanceRepo",
                res.stdout + res.stderr,
                "check-release.py must check ProvenanceRepo",
            )

    def test_release_workflow_fails_backfill_on_commit_mismatch(self):
        """Issue #101: A workflow_dispatch backfill where dispatch ref != tag commit

        must fail (exit 1), not just warn.
        """
        script = """
        RELEASE_COMMIT="commit_aaa"
        TAG_COMMIT="commit_bbb"
        GITHUB_EVENT_NAME="workflow_dispatch"

        if [ "$RELEASE_COMMIT" != "$TAG_COMMIT" ]; then
          if [ "$GITHUB_EVENT_NAME" = "workflow_dispatch" ]; then
            echo "::warning::Building $RELEASE_COMMIT, but the tag points to $TAG_COMMIT"
          else
            echo "::error::Building $RELEASE_COMMIT, but the tag points to $TAG_COMMIT"
            exit 1
          fi
        fi
        """
        # Read the actual release.yml script step
        workflow_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text()
        self.assertNotIn(
            'echo "::warning::Building $RELEASE_COMMIT, but the tag points to $TAG_COMMIT"',
            workflow_text,
            "release.yml must not allow a commit mismatch as a mere warning under workflow_dispatch",
        )

    def test_release_workflow_does_not_unconditionally_clobber(self):
        """Issue #101: release.yml must not use unconditional --clobber when uploading

        without checking if existing assets differ.
        """
        workflow_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text()
        self.assertNotIn(
            'gh release upload "$TAG" --clobber',
            workflow_text,
            "release.yml must verify existing release asset digests before clobbering",
        )

    def test_scoop_workflow_verifies_attestation(self):
        """Issue #102: scoop.yml autoupdate job must verify SHA256SUMS against

        attestation/bundle before creating PR.
        """
        scoop_text = (REPO_ROOT / ".github" / "workflows" / "scoop.yml").read_text()
        self.assertTrue(
            "attestation verify" in scoop_text or "cosign verify-blob" in scoop_text,
            "scoop.yml must verify SHA256SUMS before creating the update PR",
        )


if __name__ == "__main__":
    unittest.main()
