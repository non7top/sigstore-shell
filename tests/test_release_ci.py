import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def create_test_pe(strings, fixed_version="1.0.0.0", extra_data_section=None, extra_tables=()):
    """Builds a minimal valid PE32+ with an RT_VERSION resource directory."""
    def pad4(b):
        while len(b) % 4 != 0:
            b.append(0)

    def utf16z(s):
        return s.encode("utf-16-le") + b"\x00\x00"

    def block(key, value, val_len, kind, children):
        b = bytearray(6)
        b[2:4] = struct.pack("<H", val_len)
        b[4:6] = struct.pack("<H", kind)
        b.extend(utf16z(key))
        pad4(b)
        b.extend(value)
        for child in children:
            pad4(b)
            b.extend(child)
        b[0:2] = struct.pack("<H", len(b))
        return bytes(b)

    f_parts = [int(x) for x in fixed_version.split(".")]
    f_ms = (f_parts[0] << 16) | f_parts[1]
    f_ls = (f_parts[2] << 16) | f_parts[3]
    fixed = bytearray(52)
    struct.pack_into("<II4I", fixed, 0, 0xFEEF04BD, 0x00010000, f_ms, f_ls, f_ms, f_ls)

    string_blocks = []
    for k, v in strings:
        val_bytes = utf16z(v)
        string_blocks.append(block(k, val_bytes, len(val_bytes) // 2, 1, []))

    tables = [block("040904b0", b"", 0, 1, string_blocks)]
    for table_name, table_strings in extra_tables:
        extra_blocks = []
        for k, v in table_strings:
            val_bytes = utf16z(v)
            extra_blocks.append(block(k, val_bytes, len(val_bytes) // 2, 1, []))
        tables.append(block(table_name, b"", 0, 1, extra_blocks))
    sfi = block("StringFileInfo", b"", 0, 1, tables)
    trans = block("Translation", b"\x09\x04\xb0\x04", 4, 0, [])
    vfi = block("VarFileInfo", b"", 0, 1, [trans])
    vinfo = block("VS_VERSION_INFO", fixed, 52, 0, [sfi, vfi])

    def dir_entry(entry_id, target):
        d = bytearray(24)
        struct.pack_into("<HHII", d, 12, 0, 1, entry_id, target)
        return bytes(d)

    DATA_OFFSET = 0x58
    rsrc = bytearray()
    rsrc.extend(dir_entry(16, 0x80000000 | 0x18))
    rsrc.extend(dir_entry(1, 0x80000000 | 0x30))
    rsrc.extend(dir_entry(0x409, 0x48))
    # We will fill SECTION_RVA dynamically
    rsrc_rva_placeholder_pos = len(rsrc)
    rsrc.extend(struct.pack("<IIII", 0, len(vinfo), 0, 0))
    assert len(rsrc) == DATA_OFFSET
    rsrc.extend(vinfo)

    num_sections = 1 if extra_data_section is None else 2
    RAW_OFFSET = 0x200
    rsrc_sec_rva = 0x1000
    rsrc_raw_offset = RAW_OFFSET
    rsrc_raw_size = ((len(rsrc) + 0x1FF) // 0x200) * 0x200
    rsrc_virt_size = len(rsrc)

    data_sec_bytes = b""
    if extra_data_section:
        data_sec_bytes = extra_data_section
        data_raw_size = ((len(data_sec_bytes) + 0x1FF) // 0x200) * 0x200
        data_virt_size = len(data_sec_bytes)
        data_sec_rva = 0x1000
        data_raw_offset = RAW_OFFSET
        rsrc_sec_rva = 0x2000
        rsrc_raw_offset = RAW_OFFSET + data_raw_size
    struct.pack_into("<I", rsrc, rsrc_rva_placeholder_pos, rsrc_sec_rva + DATA_OFFSET)

    img = bytearray(RAW_OFFSET)
    img[0:2] = b"MZ"
    img[0x3C:0x40] = struct.pack("<I", 0x40)
    img[0x40:0x44] = b"PE\x00\x00"

    coff = 0x44
    struct.pack_into("<HHIIIHH", img, coff, 0x8664, num_sections, 0, 0, 0, 240, 0x22)
    opt = coff + 20
    struct.pack_into("<H", img, opt, 0x20B)
    struct.pack_into("<Q", img, opt + 24, 0x140000000)
    struct.pack_into("<II", img, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", img, opt + 40, 6, 6)
    struct.pack_into("<II", img, opt + 56, 0x1000 + (0x1000 * num_sections), 0x200)
    struct.pack_into("<H", img, opt + 68, 3)
    struct.pack_into("<I", img, opt + 108, 16)
    struct.pack_into("<II", img, opt + 112 + 2 * 8, rsrc_sec_rva, rsrc_virt_size)

    sec_hdr_off = opt + 240
    if extra_data_section:
        img[sec_hdr_off:sec_hdr_off + 5] = b".data"
        struct.pack_into("<IIII", img, sec_hdr_off + 8, data_virt_size, data_sec_rva, data_raw_size, data_raw_offset)
        struct.pack_into("<I", img, sec_hdr_off + 36, 0xC0000040)
        sec_hdr_off += 40

    img[sec_hdr_off:sec_hdr_off + 5] = b".rsrc"
    struct.pack_into("<IIII", img, sec_hdr_off + 8, rsrc_virt_size, rsrc_sec_rva, rsrc_raw_size, rsrc_raw_offset)
    struct.pack_into("<I", img, sec_hdr_off + 36, 0x40000040)

    if extra_data_section:
        img.extend(data_sec_bytes)
        img.extend(b"\x00" * (data_raw_size - len(data_sec_bytes)))

    img.extend(rsrc)
    img.extend(b"\x00" * (rsrc_raw_size - len(rsrc)))
    return bytes(img)


def create_test_elf(msg: str, notes):
    """Builds a minimal valid x86_64 ELF executable with an SHT_NOTE section that prints msg and exits 0."""
    msg_bytes = msg.encode("utf-8") + b"\n"
    LOAD_ADDR = 0x400000
    ENTRY = LOAD_ADDR + 0x78

    code = bytearray()
    code.extend(b"\x48\xc7\xc0\x01\x00\x00\x00")  # mov $1, %rax (sys_write)
    code.extend(b"\x48\xc7\xc7\x01\x00\x00\x00")  # mov $1, %rdi (stdout)
    STR_ADDR = ENTRY + 45
    code.extend(b"\x48\xbe" + struct.pack("<Q", STR_ADDR))  # movabs $STR_ADDR, %rsi
    code.extend(b"\x48\xc7\xc2" + struct.pack("<I", len(msg_bytes)))  # mov $len, %rdx
    code.extend(b"\x0f\x05")  # syscall
    code.extend(b"\x48\xc7\xc0\x3c\x00\x00\x00")  # mov $60, %rax (sys_exit)
    code.extend(b"\x48\x31\xff")  # xor %rdi, %rdi
    code.extend(b"\x0f\x05")  # syscall

    code.extend(msg_bytes)
    while len(code) % 4 != 0:
        code.append(0)

    note_bytes = bytearray()
    for name, desc in notes:
        n_enc = name.encode("utf-8") + b"\x00"
        d_enc = desc.encode("utf-8") + b"\x00"
        hdr = struct.pack("<III", len(n_enc), len(d_enc), 1)
        note_bytes.extend(hdr)
        note_bytes.extend(n_enc)
        while len(note_bytes) % 4 != 0:
            note_bytes.append(0)
        note_bytes.extend(d_enc)
        while len(note_bytes) % 4 != 0:
            note_bytes.append(0)

    note_off = 0x78 + len(code)
    code_and_notes = code + note_bytes

    shoff = 0x78 + len(code_and_notes)
    while shoff % 8 != 0:
        shoff += 1
    shentsize = 64
    shnum = 2

    total_file_size = shoff + shnum * shentsize

    img = bytearray(total_file_size)
    img[0:4] = b"\x7fELF"
    img[4] = 2  # 64-bit
    img[5] = 1  # little-endian
    img[6] = 1  # version
    struct.pack_into("<HHI", img, 0x10, 2, 0x3E, 1)  # ET_EXEC, EM_X86_64, EV_CURRENT
    struct.pack_into("<QQQIHHHHHH", img, 0x18, ENTRY, 0x40, shoff, 0, 64, 56, 1, shentsize, shnum, 0)

    struct.pack_into("<IIQQQQQQ", img, 0x40, 1, 5, 0, LOAD_ADDR, LOAD_ADDR, shoff, shoff, 0x1000)
    img[0x78:0x78 + len(code_and_notes)] = code_and_notes

    sec1 = shoff + shentsize
    struct.pack_into("<IIQQQQIIQQ", img, sec1, 0, 7, 0, 0, note_off, len(note_bytes), 0, 0, 4, 0)
    return bytes(img)


def write_executable_script(path: Path, content: str):
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class TestReleaseCI(unittest.TestCase):
    def test_check_release_structural_checks(self):
        """Issue #105: check-release.py must parse PE resource trees and ELF notes structurally.

        It must reject raw-bytes fake strings, detect data-section fakes, and verify ProvenanceRepo.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            dist = Path(tmpdir)
            version = "1.0.0"
            commit = "abc1234"
            repo = "owner/repo"

            # 1. Negative test: files with fake raw bytes anywhere, but no valid resource tree or ELF note
            raw_fake = b"MZ" + b"\x00" * 50 + b"\xbd\x04\xef\xfe" + "FileVersion\x001.0.0\x00ProvenanceRepo\x00owner/repo".encode("utf-16-le")
            (dist / "sigstore-shell-cli.exe").write_bytes(raw_fake)
            (dist / "sigstore_shell_ext.dll").write_bytes(raw_fake)
            (dist / f"sigstore-shell-Setup-{version}.exe").write_bytes(raw_fake)

            linux_cli = dist / "sigstore-shell-cli"
            write_executable_script(
                linux_cli,
                f"""#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "sigstore-shell-cli {version} (commit {commit})"
    exit 0
fi
exit 0
# ProvenanceRepo owner/repo
""",
            )

            cmd = [sys.executable, "-I", str(REPO_ROOT / "scripts" / "check-release.py"), version, commit, str(dist), repo]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, "Must fail when files lack valid PE resource trees or ELF notes")
            self.assertIn("not a valid PE file", res.stdout + res.stderr)

            # 2. Negative test: PE with strings sitting in .data section while resource tree has mismatched values
            data_fake = "FileVersion\x001.0.0\x00ProductVersion\x001.0.0\x00BuildCommit\x00abc1234\x00ProvenanceRepo\x00owner/repo\x00CompanyName\x00owner/repo".encode("utf-16-le")
            mismatched_pe = create_test_pe(
                [("FileVersion", "0.0.1"), ("ProductVersion", "0.0.1"), ("BuildCommit", "wrong"), ("CompanyName", "wrong"), ("ProvenanceRepo", "wrong")],
                fixed_version="0.0.1.0",
                extra_data_section=data_fake,
            )
            (dist / "sigstore-shell-cli.exe").write_bytes(mismatched_pe)
            (dist / "sigstore_shell_ext.dll").write_bytes(mismatched_pe)
            (dist / f"sigstore-shell-Setup-{version}.exe").write_bytes(mismatched_pe)

            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0, "Must fail when resource tree has wrong values even if .data has desired strings")
            self.assertIn("FileVersion mismatch", res.stdout + res.stderr)

            # 3. Positive test: valid PE files and valid ELF binary
            bundle_base = f"https://github.com/{repo}/releases/download/v{version}"
            def pe_for(asset_name):
                return create_test_pe(
                    [
                        ("FileVersion", version),
                        ("ProductVersion", version),
                        ("BuildCommit", commit),
                        ("CompanyName", repo),
                        ("ProvenanceRepo", repo),
                        ("ProvenanceBundle", f"{bundle_base}/{asset_name}.cosign.bundle"),
                    ],
                    fixed_version="1.0.0.0",
                )

            (dist / "sigstore-shell-cli.exe").write_bytes(pe_for("sigstore-shell-cli.exe"))
            (dist / "sigstore_shell_ext.dll").write_bytes(pe_for("sigstore_shell_ext.dll"))
            (dist / f"sigstore-shell-Setup-{version}.exe").write_bytes(pe_for(f"sigstore-shell-Setup-{version}.exe"))

            valid_elf = create_test_elf(
                f"sigstore-shell-cli {version} (commit {commit})",
                [
                    ("ProvenanceRepo", repo),
                    ("ProvenanceBundle", f"{bundle_base}/sigstore-shell-cli.cosign.bundle"),
                ],
            )
            linux_cli.write_bytes(valid_elf)
            linux_cli.chmod(linux_cli.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"Valid release files should pass: {res.stdout}\n{res.stderr}")

            # 4. Failure test: ProvenanceRepo mismatch names file and key
            bad_repo_pe = create_test_pe(
                [
                    ("FileVersion", version),
                    ("ProductVersion", version),
                    ("BuildCommit", commit),
                    ("CompanyName", repo),
                    ("ProvenanceRepo", "attacker/repo"),
                    ("ProvenanceBundle", f"{bundle_base}/sigstore-shell-cli.exe.cosign.bundle"),
                ],
                fixed_version="1.0.0.0",
            )
            (dist / "sigstore-shell-cli.exe").write_bytes(bad_repo_pe)
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(
                "::error::sigstore-shell-cli.exe: ProvenanceRepo mismatch: expected 'owner/repo', got 'attacker/repo'",
                res.stdout,
            )

    def test_check_release_rejects_ambiguous_values_and_an_empty_repo(self):
        """Issue #105: a key set twice with different values, a wrong ELF claim and an empty repo
        argument must not pass."""
        version, commit, repo = "1.0.0", "abc1234", "owner/repo"
        bundle_base = f"https://github.com/{repo}/releases/download/v{version}"

        def pe_for(asset_name, **kwargs):
            return create_test_pe(
                [
                    ("FileVersion", version),
                    ("ProductVersion", version),
                    ("BuildCommit", commit),
                    ("CompanyName", repo),
                    ("ProvenanceRepo", repo),
                    ("ProvenanceBundle", f"{bundle_base}/{asset_name}.cosign.bundle"),
                ],
                fixed_version="1.0.0.0",
                **kwargs,
            )

        def elf(notes):
            return create_test_elf(f"sigstore-shell-cli {version} (commit {commit})", notes)

        good_notes = [("ProvenanceRepo", repo), ("ProvenanceBundle", f"{bundle_base}/sigstore-shell-cli.cosign.bundle")]

        def run(files, repo_arg=repo):
            with tempfile.TemporaryDirectory() as tmpdir:
                dist = Path(tmpdir)
                for name, data in files.items():
                    (dist / name).write_bytes(data)
                (dist / "sigstore-shell-cli").chmod(0o755)
                cmd = [sys.executable, "-I", "-B", str(REPO_ROOT / "scripts" / "check-release.py"), version, commit, str(dist)]
                if repo_arg is not None:
                    cmd.append(repo_arg)
                return subprocess.run(cmd, capture_output=True, text=True)

        def release(**overrides):
            files = {
                "sigstore-shell-cli": elf(good_notes),
                "sigstore-shell-cli.exe": pe_for("sigstore-shell-cli.exe"),
                "sigstore_shell_ext.dll": pe_for("sigstore_shell_ext.dll"),
                f"sigstore-shell-Setup-{version}.exe": pe_for(f"sigstore-shell-Setup-{version}.exe"),
            }
            files.update(overrides)
            return files

        ok = run(release())
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

        res = run(release(**{"sigstore-shell-cli": elf([("ProvenanceRepo", "attacker/repo"), good_notes[1]])}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("::error::sigstore-shell-cli: ProvenanceRepo mismatch", res.stdout)

        res = run(release(**{"sigstore-shell-cli": elf([good_notes[0], ("ProvenanceRepo", "attacker/repo"), good_notes[1]])}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ProvenanceRepo is set more than once with different values", res.stdout)

        second_language = pe_for("sigstore-shell-cli.exe", extra_tables=[("080904b0", [("ProvenanceRepo", "attacker/repo")])])
        res = run(release(**{"sigstore-shell-cli.exe": second_language}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("sigstore-shell-cli.exe: ProvenanceRepo is set more than once with different values", res.stdout)

        same_value_twice = pe_for("sigstore-shell-cli.exe", extra_tables=[("080904b0", [("ProvenanceRepo", repo)])])
        res = run(release(**{"sigstore-shell-cli.exe": same_value_twice}))
        self.assertEqual(res.returncode, 0, "the same value in two languages is not ambiguous: " + res.stdout)

        res = run(release(), repo_arg="")
        self.assertEqual(res.returncode, 2)
        self.assertIn("not owner/repo", res.stdout)

        res = run(release(**{"sigstore-shell-cli.exe": release()["sigstore-shell-cli.exe"][:300]}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("sigstore-shell-cli.exe: not a valid PE file", res.stdout)

    def test_release_workflow_commit_mismatch_fails(self):
        """Issue #101: The step 'Check the tag, the commit and every built file agree'

        must fail (exit 1) on commit mismatch for both workflow_run and workflow_dispatch,
        unless explicitly allowed via allow_commit_mismatch=true.
        """
        release_yml_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        with open(release_yml_path) as f:
            workflow = yaml.safe_load(f)

        release_job = workflow["jobs"]["release"]
        check_step = next(
            s for s in release_job["steps"] if s.get("name") == "Check the tag, the commit and every built file agree"
        )
        run_script = check_step["run"]

        with tempfile.TemporaryDirectory() as tmpdir:
            stub_dir = Path(tmpdir)
            # Create a stub python3 so check-release.py call doesn't fail on missing dist
            stub_python = stub_dir / "python3"
            args_file = stub_dir / "python-args.txt"
            write_executable_script(stub_python, f'#!/bin/sh\necho "$@" > "{args_file}"\nexit 0\n')

            env_base = os.environ.copy()
            env_base["PATH"] = f"{stub_dir}:{env_base.get('PATH', '')}"
            env_base["RELEASE_VERSION"] = "1.0.0"
            env_base["PROVENANCE_REPO"] = "owner/repo"

            # Case 1: workflow_run with mismatch -> must fail
            env1 = env_base.copy()
            env1["RELEASE_COMMIT"] = "commit_a"
            env1["TAG_COMMIT"] = "commit_b"
            env1["ALLOW_COMMIT_MISMATCH"] = "false"
            res1 = subprocess.run(["bash", "-e", "-c", run_script], env=env1, capture_output=True, text=True)
            self.assertNotEqual(res1.returncode, 0, "workflow_run mismatch must fail")

            # Case 2: workflow_dispatch without explicit allow -> must fail
            env2 = env_base.copy()
            env2["RELEASE_COMMIT"] = "commit_a"
            env2["TAG_COMMIT"] = "commit_b"
            env2["ALLOW_COMMIT_MISMATCH"] = "false"
            res2 = subprocess.run(["bash", "-e", "-c", run_script], env=env2, capture_output=True, text=True)
            self.assertNotEqual(res2.returncode, 0, "workflow_dispatch mismatch without flag must fail")

            # Case 3: workflow_dispatch with explicit allow_commit_mismatch=true -> succeeds
            env3 = env_base.copy()
            env3["RELEASE_COMMIT"] = "commit_a"
            env3["TAG_COMMIT"] = "commit_b"
            env3["ALLOW_COMMIT_MISMATCH"] = "true"
            res3 = subprocess.run(["bash", "-e", "-c", run_script], env=env3, capture_output=True, text=True)
            self.assertEqual(res3.returncode, 0, f"Explicit allow should pass: {res3.stderr}")

            # Case 4: commits match -> succeeds
            env4 = env_base.copy()
            env4["RELEASE_COMMIT"] = "commit_same"
            env4["TAG_COMMIT"] = "commit_same"
            env4["ALLOW_COMMIT_MISMATCH"] = "false"
            res4 = subprocess.run(["bash", "-e", "-c", run_script], env=env4, capture_output=True, text=True)
            self.assertEqual(res4.returncode, 0, f"Matching commits should pass: {res4.stderr}")
            self.assertEqual(
                args_file.read_text().strip(),
                "-I scripts/check-release.py 1.0.0 commit_same dist owner/repo",
                "check-release.py gets the version, the commit, dist and the repo",
            )

    def _release_step(self, job, name_prefix):
        workflow = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text())
        return next(s for s in workflow["jobs"][job]["steps"] if s.get("name", "").startswith(name_prefix))

    def _upload(self, *, existing=None, remote=None, view_fails=False, drop=None):
        """Runs the upload step with a gh stub that answers from a release described by `existing`
        ({name: digest or None}) and `remote` ({name: content}); returns (result, gh calls)."""
        run_script = self._release_step("release", "Upload to the release")["run"]
        with tempfile.TemporaryDirectory() as tmpdir:
            test_dir = Path(tmpdir)
            dist = test_dir / "dist"
            dist.mkdir()
            for name in (
                "sigstore_shell_ext.dll",
                "sigstore-shell-cli.exe",
                "sigstore-shell-Setup-1.0.0.exe",
                "sigstore-shell-cli",
                "sigstore-shell-ext-1.0.0-windows-x64.zip",
                "SHA256SUMS",
                "sigstore-shell-cli.exe.cosign.bundle",
            ):
                (dist / name).write_text(f"local {name}")
            if drop:
                (dist / drop).unlink()

            release = {"assets": [{"name": n, "digest": d} for n, d in (existing or {}).items()]}
            (test_dir / "release.json").write_text(json.dumps(release))
            remote_dir = test_dir / "remote"
            remote_dir.mkdir()
            for n, content in (remote or {}).items():
                (remote_dir / n).write_text(content)
            stub_bin = test_dir / "bin"
            stub_bin.mkdir()
            calls = test_dir / "calls.txt"
            write_executable_script(
                stub_bin / "gh",
                f"""#!/bin/sh
echo "$@" >> "{calls}"
if [ "$1" = "release" ] && [ "$2" = "view" ]; then
    {"exit 1" if view_fails else ""}
    expr=""
    while [ $# -gt 0 ]; do
        case "$1" in --jq) expr="$2";; esac
        shift
    done
    jq -r "$expr" "{test_dir}/release.json"
    exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "download" ]; then
    while [ $# -gt 0 ]; do
        case "$1" in --pattern) pattern="$2";; --dir) dir="$2";; esac
        shift
    done
    [ -d "$dir" ] || {{ echo "no such directory" >&2; exit 1; }}
    [ ! -e "$dir/$pattern" ] || {{ echo "already exists" >&2; exit 1; }}
    cp "{remote_dir}/$pattern" "$dir/$pattern"
    exit 0
fi
exit 0
""",
            )
            env = os.environ.copy()
            env.update(PATH=f"{stub_bin}:{env.get('PATH', '')}", TAG="v1.0.0", GITHUB_REPOSITORY="owner/repo")
            res = subprocess.run(["bash", "-e", "-c", run_script], cwd=str(test_dir), env=env, capture_output=True, text=True)
            lines = calls.read_text().splitlines() if calls.exists() else []
            return res, lines

    def test_release_upload_adds_only_missing_assets(self):
        """Issue #101: nothing is clobbered; only assets that do not exist are uploaded."""
        res, calls = self._upload()
        self.assertEqual(res.returncode, 0, res.stderr)
        uploads = [c for c in calls if c.startswith("release upload")]
        self.assertEqual(len(uploads), 1, calls)
        self.assertNotIn("--clobber", uploads[0])
        for name in ("sigstore_shell_ext.dll", "SHA256SUMS", "sigstore-shell-cli.exe.cosign.bundle"):
            self.assertIn(f"dist/{name}", uploads[0])

        sha = lambda n: "sha256:" + hashlib.sha256(f"local {n}".encode()).hexdigest()
        res, calls = self._upload(existing={"SHA256SUMS": sha("SHA256SUMS")})
        self.assertEqual(res.returncode, 0, res.stderr)
        upload = next(c for c in calls if c.startswith("release upload"))
        self.assertNotIn("dist/SHA256SUMS", upload)
        self.assertIn("dist/sigstore-shell-cli.exe ", upload + " ")

    def test_release_upload_never_replaces_a_published_asset(self):
        sha = lambda content: "sha256:" + hashlib.sha256(content.encode()).hexdigest()
        res, calls = self._upload(existing={"SHA256SUMS": sha("someone else's")})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("a published asset is never replaced", res.stdout)
        self.assertFalse([c for c in calls if c.startswith("release upload")], "nothing is uploaded after a mismatch")

        # No digest from the API (older assets): the asset is downloaded and compared.
        res, _ = self._upload(existing={"SHA256SUMS": None}, remote={"SHA256SUMS": "local SHA256SUMS"})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res, _ = self._upload(existing={"SHA256SUMS": None}, remote={"SHA256SUMS": "someone else's"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("different sha256", res.stdout)

    def test_release_upload_fails_when_it_cannot_list_the_release_or_a_file_is_missing(self):
        res, calls = self._upload(view_fails=True)
        self.assertNotEqual(res.returncode, 0, "an unreadable release must not read as 'no assets yet'")
        self.assertFalse([c for c in calls if c.startswith("release upload")])

        res, calls = self._upload(drop="SHA256SUMS")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("No built file matches dist/SHA256SUMS", res.stdout)
        self.assertFalse([c for c in calls if c.startswith("release upload")])

    def test_release_tag_step_validates_the_tag_and_the_tagged_commit(self):
        """Issue #101: the dispatch input is validated as a whole and an unknown tag fails."""
        run_script = self._release_step("check-release-tag", "Find a release tag")["run"]

        def run(event, input_tag="", allow="false", head_tagged=True):
            with tempfile.TemporaryDirectory() as tmpdir:
                repo = Path(tmpdir)
                env = os.environ.copy()
                env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
                git = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@t"]
                subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True, env=env)
                subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "one"], cwd=str(repo), check=True, env=env)
                if head_tagged:
                    subprocess.run(["git", "tag", "v1.0.0"], cwd=str(repo), check=True, env=env)
                head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), env=env, capture_output=True, text=True).stdout.strip()
                output = repo / "out.txt"
                env.update(EVENT_NAME=event, INPUT_TAG=input_tag, INPUT_ALLOW_COMMIT_MISMATCH=allow, GITHUB_OUTPUT=str(output))
                res = subprocess.run(["bash", "-e", "-c", run_script], cwd=str(repo), env=env, capture_output=True, text=True)
                return res, (output.read_text() if output.exists() else ""), head

        res, out, head = run("workflow_dispatch", "v1.0.0", allow="true")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("tag=v1.0.0", out)
        self.assertIn(f"tag_commit={head}", out)
        self.assertIn("allow_commit_mismatch=true", out)

        for bad in ("v1.0.0\nevil", "v1.0", "1.0.0", "v1.0.0 ", "$(id)"):
            with self.subTest(tag=bad):
                res, _, _ = run("workflow_dispatch", bad)
                self.assertNotEqual(res.returncode, 0)

        res, out, _ = run("workflow_dispatch", "v9.9.9")
        self.assertNotEqual(res.returncode, 0, "a tag that does not exist must fail here, not later")

        res, out, head = run("workflow_run")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("tag=v1.0.0", out)
        self.assertIn("allow_commit_mismatch=false", out)

        res, out, _ = run("workflow_run", head_tagged=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("tag=\n", out)

    def test_release_notes_state_a_rebuild_from_another_commit_once(self):
        """Issue #101: a release rebuilt from a commit other than the tag says so, once."""
        workflow = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text())
        step = next(s for s in workflow["jobs"]["release"]["steps"] if s.get("name", "").startswith("State the platform"))
        run_script = step["run"]

        def run(body, release_commit, tag_commit):
            with tempfile.TemporaryDirectory() as tmpdir:
                test_dir = Path(tmpdir)
                (test_dir / "docs").mkdir()
                (test_dir / "docs" / "release-files.md").write_text("<!-- release-files -->\nfiles table")
                stub_bin = test_dir / "bin"
                stub_bin.mkdir()
                (test_dir / "body.txt").write_text(body)
                write_executable_script(
                    stub_bin / "gh",
                    f"""#!/bin/sh
if [ "$1" = "release" ] && [ "$2" = "view" ]; then
    cat "{test_dir}/body.txt"
    exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "edit" ]; then
    echo edited > "{test_dir}/edited"
    exit 0
fi
exit 1
""",
                )
                env = os.environ.copy()
                env.update(
                    PATH=f"{stub_bin}:{env.get('PATH', '')}",
                    TAG="v1.0.0",
                    GITHUB_REPOSITORY="owner/repo",
                    RUNNER_TEMP=str(test_dir),
                    RELEASE_COMMIT=release_commit,
                    TAG_COMMIT=tag_commit,
                )
                res = subprocess.run(["bash", "-e", "-c", run_script], cwd=str(test_dir), env=env, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                notes = test_dir / "notes.md"
                return (notes.read_text() if notes.exists() else None), (test_dir / "edited").exists()

        notes, edited = run("Release notes", "aaa", "aaa")
        self.assertTrue(edited)
        self.assertIn("files table", notes)
        self.assertNotIn("Rebuilt from commit", notes)

        notes, edited = run("Release notes\n\n<!-- release-files -->\nfiles table", "aaa", "aaa")
        self.assertFalse(edited, "nothing to add: the release is left alone")

        notes, edited = run("Release notes\n\n<!-- release-files -->\nfiles table", "aaa", "bbb")
        self.assertTrue(edited)
        self.assertIn("Rebuilt from commit aaa, which differs from tagged commit bbb.", notes)
        self.assertEqual(notes.count("files table"), 1)

        notes, edited = run(
            "Release notes\n\n<!-- release-files -->\nfiles table\n\n> [!WARNING]\n> x\n<!-- rebuilt-from aaa -->", "aaa", "bbb"
        )
        self.assertFalse(edited, "the warning for this commit is already there")

    def _scoop_run(self, *, sums, exe, manifest_hash, attest_ok=True, url_tag="v2.0.0", url_path=None, extra_arch=False, change=True):
        """Runs the autoupdate verification step against a throwaway bucket and a stubbed gh."""
        workflow = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "scoop.yml").read_text())
        steps = workflow["jobs"]["autoupdate"]["steps"]
        verify_idx = next(i for i, s in enumerate(steps) if s.get("name", "").startswith("Verify updated manifests"))
        pr_idx = next(i for i, s in enumerate(steps) if s.get("id") == "pr")
        self.assertLess(verify_idx, pr_idx, "verification must run before the PR is opened")
        self.assertFalse(steps[verify_idx].get("continue-on-error", False))
        run_script = steps[verify_idx]["run"]

        with tempfile.TemporaryDirectory() as tmpdir:
            test_dir = Path(tmpdir)
            (test_dir / "bucket").mkdir()
            manifest = test_dir / "bucket" / "test-app.json"

            def write_manifest(version, tag):
                arch = {"64bit": {"url": f"https://github.com/owner/repo/releases/download/{url_path or tag}/test-app.exe", "hash": manifest_hash}}
                if extra_arch:
                    arch["32bit"] = {"url": "https://example.org/x.exe", "hash": manifest_hash}
                manifest.write_text(json.dumps({"version": version, "architecture": arch}))

            git = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@t"]
            env = os.environ.copy()
            env["GIT_CONFIG_GLOBAL"] = "/dev/null"
            env["GIT_CONFIG_SYSTEM"] = "/dev/null"
            subprocess.run(["git", "init", "-q"], cwd=str(test_dir), check=True, env=env)
            write_manifest("1.0.0", "v1.0.0")
            subprocess.run(["git", "add", "."], cwd=str(test_dir), check=True, env=env)
            subprocess.run([*git, "commit", "-q", "-m", "init"], cwd=str(test_dir), check=True, env=env)
            if change:
                write_manifest("2.0.0", url_tag)

            fixtures = test_dir / "fixtures"
            fixtures.mkdir()
            (fixtures / "SHA256SUMS").write_text(sums)
            (fixtures / "test-app.exe").write_bytes(exe)
            stub_bin = test_dir / "bin"
            stub_bin.mkdir()
            attest = "exit 0" if attest_ok else 'echo "verification failed" >&2; exit 1'
            # The stub accepts only the exact calls the step must make: the release of the manifest's
            # version in the verified repo, both patterns, and an attestation pinned to the signer workflow.
            write_executable_script(
                stub_bin / "gh",
                f"""#!/bin/sh
if [ "$1" = "release" ] && [ "$2" = "download" ]; then
    [ "$3" = "v2.0.0" ] || {{ echo "wrong tag $3" >&2; exit 1; }}
    out=""; repo=""; patterns=""
    while [ $# -gt 0 ]; do
        case "$1" in -D|--dir) out="$2";; --repo) repo="$2";; --pattern) patterns="$patterns $2";; esac
        shift
    done
    [ "$repo" = "owner/repo" ] || {{ echo "wrong repo $repo" >&2; exit 1; }}
    [ -d "$out" ] || {{ echo "no directory" >&2; exit 1; }}
    [ "$patterns" = " SHA256SUMS test-app.exe" ] || {{ echo "wrong patterns $patterns" >&2; exit 1; }}
    cp "{fixtures}/SHA256SUMS" "{fixtures}/test-app.exe" "$out/"
    exit 0
fi
if [ "$1" = "attestation" ] && [ "$2" = "verify" ]; then
    case "$*" in
        *"--repo owner/repo"*"--signer-workflow owner/repo/.github/workflows/release.yml"*) ;;
        *) echo "attestation not pinned to the repo and the signer workflow: $*" >&2; exit 1;;
    esac
    case "$3" in */SHA256SUMS) ;; *) echo "not SHA256SUMS: $3" >&2; exit 1;; esac
    {attest}
fi
exit 0
""",
            )
            env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
            env["BUCKET_DIR"] = "bucket"
            env["VERIFY_REPO"] = "owner/repo"
            env["VERIFY_WORKFLOW"] = ".github/workflows/release.yml"
            return subprocess.run(["bash", "-e", "-c", run_script], cwd=str(test_dir), env=env, capture_output=True, text=True)

    def test_scoop_autoupdate_verifies_the_hash_against_attested_sha256sums(self):
        """Issue #102: the autoupdate job verifies SHA256SUMS provenance, the line for the exe, the
        downloaded exe and the manifest hash before it opens a PR."""
        exe = b"the released exe"
        good = hashlib.sha256(exe).hexdigest()
        other = "1" * 64
        ok = self._scoop_run(sums=f"{good}  test-app.exe\n", exe=exe, manifest_hash=good)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

        cases = {
            "attestation does not verify": dict(sums=f"{good}  test-app.exe\n", exe=exe, manifest_hash=good, attest_ok=False),
            "SHA256SUMS lists another hash for the exe": dict(sums=f"{other}  test-app.exe\n", exe=exe, manifest_hash=good),
            "the hash is listed only under another name": dict(sums=f"{good}  other.exe\n{other}  test-app.exe\n", exe=exe, manifest_hash=good),
            "the exe is not listed": dict(sums=f"{good}  other.exe\n", exe=exe, manifest_hash=good),
            "the downloaded exe differs from SHA256SUMS": dict(sums=f"{good}  test-app.exe\n", exe=b"tampered", manifest_hash=good),
            "the manifest hash differs from SHA256SUMS": dict(sums=f"{good}  test-app.exe\n", exe=exe, manifest_hash=other),
            "the manifest url is another release": dict(sums=f"{good}  test-app.exe\n", exe=exe, manifest_hash=good, url_tag="v9.9.9"),
            "the manifest has another architecture": dict(sums=f"{good}  test-app.exe\n", exe=exe, manifest_hash=good, extra_arch=True),
            "the exe is listed twice": dict(sums=f"{good}  test-app.exe\n{good}  test-app.exe\n", exe=exe, manifest_hash=good),
            "the exe is listed twice with different hashes": dict(sums=f"{good}  test-app.exe\n{other}  test-app.exe\n", exe=exe, manifest_hash=good),
            "the url climbs out of the release": dict(sums=f"{good}  test-app.exe\n", exe=exe, manifest_hash=good, url_path="v2.0.0/../v1.0.0"),
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                res = self._scoop_run(**kwargs)
                self.assertNotEqual(res.returncode, 0, f"{name}: must fail\n{res.stdout}{res.stderr}")

    def test_scoop_autoupdate_without_changes_verifies_nothing(self):
        res = self._scoop_run(sums="", exe=b"x", manifest_hash="0" * 64, attest_ok=False, change=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
