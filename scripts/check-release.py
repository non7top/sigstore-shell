#!/usr/bin/env python3
"""Checks that every built file carries the release version and the commit it was built from.

usage: check-release.py <version> <commit> <dist-dir> [<owner/repo>]

The PE version resource and the ELF notes are parsed, not searched for byte patterns. A key that is
set more than once with different values (several languages, several notes) fails the check.
With a repo, each file must also embed the link to the cosign bundle of its own release asset, and
every file must name the repo as its ProvenanceRepo (and each Windows file as its CompanyName).
"""
import re
import struct
import subprocess
import sys
from pathlib import Path


class ParseError(Exception):
    pass


def u(fmt, data, offset):
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error as e:
        raise ParseError(f"truncated at offset {offset}") from e


def read_utf16_str(buf, offset):
    chars = []
    while True:
        if offset + 2 > len(buf):
            raise ParseError("unterminated string")
        c = buf[offset : offset + 2]
        offset += 2
        if c == b"\x00\x00":
            return "".join(chars), offset
        chars.append(c.decode("utf-16-le", "replace"))


def pad4(offset):
    return (offset + 3) & ~3


def parse_version_blob(vdata):
    """Returns ({key: [values]}, fixed_versions or None) of one VS_VERSIONINFO block."""
    v_len, v_val_len, _ = u("<HHH", vdata, 0)
    key, cur = read_utf16_str(vdata, 6)
    if key != "VS_VERSION_INFO":
        raise ParseError("not a VS_VERSION_INFO block")
    cur = pad4(cur)
    end = min(v_len, len(vdata))

    fixed = None
    if v_val_len >= 52:
        (sig,) = u("<I", vdata, cur)
        if sig != 0xFEEF04BD:
            raise ParseError("bad VS_FIXEDFILEINFO signature")
        f_ms, f_ls, p_ms, p_ls = u("<4I", vdata, cur + 8)
        fmt = lambda ms, ls: f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
        fixed = (fmt(f_ms, f_ls), fmt(p_ms, p_ls))
    cur = pad4(cur + v_val_len)

    strings = {}
    while cur + 6 <= end:
        child_len, _, _ = u("<HHH", vdata, cur)
        if child_len < 6 or cur + child_len > end:
            raise ParseError("bad child block length")
        child_key, child_cur = read_utf16_str(vdata, cur + 6)
        child_end = cur + child_len
        if child_key == "StringFileInfo":
            table = pad4(child_cur)
            while table + 6 <= child_end:
                t_len, _, _ = u("<HHH", vdata, table)
                if t_len < 6 or table + t_len > child_end:
                    raise ParseError("bad string table length")
                _, entry = read_utf16_str(vdata, table + 6)
                table_end = table + t_len
                entry = pad4(entry)
                while entry + 6 <= table_end:
                    s_len, _, _ = u("<HHH", vdata, entry)
                    if s_len < 6 or entry + s_len > table_end:
                        raise ParseError("bad string entry length")
                    s_key, val_at = read_utf16_str(vdata, entry + 6)
                    s_val, _ = read_utf16_str(vdata, pad4(val_at))
                    strings.setdefault(s_key, []).append(s_val)
                    entry = pad4(entry + s_len)
                table = pad4(table_end)
        cur = pad4(child_end)
    return strings, fixed


def parse_pe_resources(data):
    """Returns ({key: [values]}, [fixed versions]) of every RT_VERSION resource, or raises ParseError."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ParseError("not a PE file")
    (pe_offset,) = u("<I", data, 0x3C)
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ParseError("no PE signature")
    (num_sections,) = u("<H", data, pe_offset + 6)
    (opt_size,) = u("<H", data, pe_offset + 20)
    opt = pe_offset + 24
    (magic,) = u("<H", data, opt)
    if magic == 0x10B:
        rvas_at, dirs_at = opt + 92, opt + 96
    elif magic == 0x20B:
        rvas_at, dirs_at = opt + 108, opt + 112
    else:
        raise ParseError("unknown optional header")
    (num_rvas,) = u("<I", data, rvas_at)
    if num_rvas < 3:
        raise ParseError("no resource directory")
    rsrc_rva, rsrc_size = u("<II", data, dirs_at + 2 * 8)
    if rsrc_rva == 0 or rsrc_size == 0:
        raise ParseError("no resource directory")

    sections = []
    for i in range(num_sections):
        _, virt_size, virt_addr, raw_size, raw_ptr = u("<8sIIII", data, opt + opt_size + i * 40)
        sections.append((virt_addr, raw_size, raw_ptr))

    def rva_to_offset(rva):
        for va, raw_size, ptr in sections:
            if va <= rva < va + raw_size:
                return ptr + (rva - va)
        raise ParseError(f"RVA {rva:#x} is not backed by file data")

    rsrc = rva_to_offset(rsrc_rva)

    def read_dir(rel):
        base = rsrc + rel
        named, ids = u("<HH", data, base + 12)
        if named + ids > 4096:
            raise ParseError("unreasonable resource directory")
        return [u("<II", data, base + 16 + i * 8) for i in range(named + ids)]

    version_dirs = [sub for ident, sub in read_dir(0) if ident == 16 and sub & 0x80000000]
    if not version_dirs:
        raise ParseError("missing RT_VERSION resource")

    strings, fixed_list = {}, []
    for sub in version_dirs:
        for _, name_sub in read_dir(sub & 0x7FFFFFFF):
            if not name_sub & 0x80000000:
                raise ParseError("RT_VERSION entry has no language level")
            for _, leaf in read_dir(name_sub & 0x7FFFFFFF):
                if leaf & 0x80000000:
                    raise ParseError("resource tree is deeper than expected")
                data_rva, data_size = u("<II", data, rsrc + leaf)
                if not (rsrc_rva <= data_rva and data_rva + data_size <= rsrc_rva + rsrc_size):
                    raise ParseError("version data lies outside the resource directory")
                start = rva_to_offset(data_rva)
                if start + data_size > len(data):
                    raise ParseError("version data is truncated")
                found, fixed = parse_version_blob(data[start : start + data_size])
                for key, values in found.items():
                    strings.setdefault(key, []).extend(values)
                if fixed:
                    fixed_list.append(fixed)
    return strings, fixed_list


def parse_elf_notes(data):
    """Returns {name: [descriptions]} of the type 1 notes in every SHT_NOTE section, or raises ParseError."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ParseError("not an ELF file")
    is_64 = data[4] == 2
    endian = ">" if data[5] == 2 else "<"
    if is_64:
        (shoff,) = u(endian + "Q", data, 0x28)
        shentsize, shnum = u(endian + "HH", data, 0x3A)
    else:
        (shoff,) = u(endian + "I", data, 0x20)
        shentsize, shnum = u(endian + "HH", data, 0x2E)

    notes = {}
    for i in range(shnum):
        sh = shoff + i * shentsize
        (sh_type,) = u(endian + "I", data, sh + 4)
        if sh_type != 7:  # SHT_NOTE
            continue
        if is_64:
            offset, size = u(endian + "QQ", data, sh + 0x18)
        else:
            offset, size = u(endian + "II", data, sh + 0x10)
        if offset + size > len(data):
            raise ParseError("note section is truncated")
        section = data[offset : offset + size]
        at = 0
        while at + 12 <= len(section):
            namesz, descsz, ntype = u(endian + "III", section, at)
            name_at = at + 12
            desc_at = name_at + ((namesz + 3) & ~3)
            next_at = desc_at + ((descsz + 3) & ~3)
            if next_at > len(section):
                raise ParseError("note is truncated")
            if ntype == 1:
                name = section[name_at : name_at + namesz].rstrip(b"\x00").decode("utf-8", "replace")
                desc = section[desc_at : desc_at + descsz].rstrip(b"\x00").decode("utf-8", "replace")
                notes.setdefault(name, []).append(desc)
            at = next_at
    return notes


def single(values, key):
    """The one value of key, or (None, reason)."""
    found = values.get(key, [])
    if not found:
        return None, "is missing"
    if len(set(found)) > 1:
        return None, f"is set more than once with different values {sorted(set(found))!r}"
    return found[0], None


def main():
    if len(sys.argv) not in (4, 5):
        print(__doc__)
        return 2
    version, commit, dist = sys.argv[1], sys.argv[2], Path(sys.argv[3])
    repo = sys.argv[4] if len(sys.argv) == 5 else None
    if repo is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        print(f"::error::the repo argument {repo!r} is not owner/repo; refusing to skip the provenance checks")
        return 2

    def bundle_url(asset):
        return f"https://github.com/{repo}/releases/download/v{version}/{asset}.cosign.bundle"

    failures = []

    def expect(label, key, values, want):
        got, problem = single(values, key)
        ok = problem is None and got == want
        print(f"{label}: {key} = {got}: {'ok' if ok else 'MISMATCH'}")
        if problem:
            failures.append(f"{label}: {key} {problem}")
        elif not ok:
            failures.append(f"{label}: {key} mismatch: expected {want!r}, got {got!r}")

    linux = dist / "sigstore-shell-cli"
    want_version = f"sigstore-shell-cli {version} (commit {commit})"
    try:
        got = subprocess.run([str(linux), "--version"], capture_output=True, text=True, check=True).stdout.strip()
        print(f"{linux.name}: {got}")
        if got != want_version:
            failures.append(f"{linux.name}: version mismatch: printed {got!r}, expected {want_version!r}")
    except (OSError, subprocess.CalledProcessError) as e:
        failures.append(f"{linux.name}: failed to execute --version: {e}")

    if repo:
        try:
            notes = parse_elf_notes(linux.read_bytes())
            expect(linux.name, "ProvenanceRepo", notes, repo)
            expect(linux.name, "ProvenanceBundle", notes, bundle_url(linux.name))
        except (OSError, ParseError) as e:
            failures.append(f"{linux.name}: cannot read the ELF notes: {e}")

    windows = [dist / "sigstore-shell-cli.exe", dist / "sigstore_shell_ext.dll"]
    windows += sorted(dist.glob("sigstore-shell-Setup-*.exe"))
    if len(windows) != 3:
        failures.append(f"expected the CLI, the DLL and one installer, found {[p.name for p in windows]}")

    numeric = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    want_numeric = ".".join(numeric.groups()) + ".0" if numeric else None

    for path in windows:
        try:
            strings, fixed_list = parse_pe_resources(path.read_bytes())
        except (OSError, ParseError) as e:
            failures.append(f"{path.name}: not a valid PE file with a readable version resource: {e}")
            continue

        expect(path.name, "FileVersion", strings, version)
        expect(path.name, "ProductVersion", strings, version)
        expect(path.name, "BuildCommit", strings, commit)

        if want_numeric:
            if not fixed_list:
                failures.append(f"{path.name}: no fixed file version in the version resource")
            for fixed in set(fixed_list):
                for label, value in zip(("FILEVERSION", "PRODUCTVERSION"), fixed):
                    ok = value == want_numeric
                    print(f"{path.name}: numeric {label} = {value}: {'ok' if ok else 'MISMATCH'}")
                    if not ok:
                        failures.append(f"{path.name}: numeric {label} mismatch: expected {want_numeric!r}, got {value!r}")

        if repo:
            expect(path.name, "CompanyName", strings, repo)
            expect(path.name, "ProvenanceRepo", strings, repo)
            expect(path.name, "ProvenanceBundle", strings, bundle_url(path.name))

    for failure in failures:
        print(f"::error::{failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
