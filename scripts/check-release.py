#!/usr/bin/env python3
"""Checks that every built file carries the release version and the commit it was built from.

usage: check-release.py <version> <commit> <dist-dir> [<owner/repo>]

With a repo, each file must also embed the link to the cosign bundle of its own release asset,
and each Windows file must name the repo as its CompanyName and ProvenanceRepo.
"""
import re
import struct
import subprocess
import sys
from pathlib import Path


def parse_pe_resources(data: bytes):
    if len(data) < 64 or data[:2] != b"MZ":
        return None, None
    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if len(data) < pe_offset + 24 or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return None, None

    (num_sections,) = struct.unpack_from("<H", data, pe_offset + 6)
    (opt_hdr_size,) = struct.unpack_from("<H", data, pe_offset + 20)
    opt_hdr_offset = pe_offset + 24
    if len(data) < opt_hdr_offset + opt_hdr_size:
        return None, None

    (magic,) = struct.unpack_from("<H", data, opt_hdr_offset)
    if magic == 0x10B:  # PE32
        datadirs_offset = opt_hdr_offset + 96
        num_rvas_offset = opt_hdr_offset + 92
    elif magic == 0x20B:  # PE32+
        datadirs_offset = opt_hdr_offset + 112
        num_rvas_offset = opt_hdr_offset + 108
    else:
        return None, None

    (num_rvas,) = struct.unpack_from("<I", data, num_rvas_offset)
    if num_rvas < 3:
        return None, None

    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, datadirs_offset + 2 * 8)
    if rsrc_rva == 0 or rsrc_size == 0:
        return None, None

    sec_offset = opt_hdr_offset + opt_hdr_size
    sections = []
    for i in range(num_sections):
        s_off = sec_offset + i * 40
        if len(data) < s_off + 40:
            return None, None
        name, virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<8sIIII", data, s_off)
        sections.append((virt_addr, virt_size, raw_ptr, raw_size))

    def rva_to_offset(rva):
        for va, vs, ptr, sz in sections:
            span = max(vs, sz)
            if va <= rva < va + span:
                return ptr + (rva - va)
        return None

    rsrc_offset = rva_to_offset(rsrc_rva)
    if rsrc_offset is None or len(data) < rsrc_offset + 16:
        return None, None

    def read_dir(dir_offset):
        if len(data) < dir_offset + 16:
            return []
        named, id_entries = struct.unpack_from("<HH", data, dir_offset + 12)
        total = named + id_entries
        entries = []
        for idx in range(total):
            e_off = dir_offset + 16 + idx * 8
            if len(data) < e_off + 8:
                break
            name_id, sub_off = struct.unpack_from("<II", data, e_off)
            entries.append((name_id, sub_off))
        return entries

    l1_entries = read_dir(rsrc_offset)
    version_entry = None
    for name_id, sub_off in l1_entries:
        if name_id == 16:  # RT_VERSION
            version_entry = sub_off
            break
    if version_entry is None or not (version_entry & 0x80000000):
        return None, None

    l2_offset = rsrc_offset + (version_entry & 0x7FFFFFFF)
    l2_entries = read_dir(l2_offset)
    if not l2_entries:
        return None, None

    l2_sub = l2_entries[0][1]
    if not (l2_sub & 0x80000000):
        return None, None

    l3_offset = rsrc_offset + (l2_sub & 0x7FFFFFFF)
    l3_entries = read_dir(l3_offset)
    if not l3_entries:
        return None, None

    data_entry_off = rsrc_offset + (l3_entries[0][1] & 0x7FFFFFFF)
    if len(data) < data_entry_off + 16:
        return None, None

    data_rva, data_size = struct.unpack_from("<II", data, data_entry_off)
    vinfo_offset = rva_to_offset(data_rva)
    if vinfo_offset is None or len(data) < vinfo_offset + data_size:
        return None, None

    vdata = data[vinfo_offset:vinfo_offset + data_size]
    if len(vdata) < 40:
        return None, None

    def read_utf16_str(buf, offset):
        chars = []
        while offset + 2 <= len(buf):
            c = buf[offset:offset + 2]
            offset += 2
            if c == b"\x00\x00":
                break
            chars.append(c.decode("utf-16-le", "replace"))
        return "".join(chars), offset

    def pad4(offset):
        return (offset + 3) & ~3

    v_len, v_val_len, v_type = struct.unpack_from("<HHH", vdata, 0)
    key, cur = read_utf16_str(vdata, 6)
    cur = pad4(cur)

    fixed_versions = None
    if v_val_len > 0 and cur + v_val_len <= len(vdata):
        sig, = struct.unpack_from("<I", vdata, cur)
        if sig == 0xFEEF04BD and cur + 52 <= len(vdata):
            f_ms, f_ls, p_ms, p_ls = struct.unpack_from("<4I", vdata, cur + 8)
            fmt = lambda ms, ls: f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
            fixed_versions = (fmt(f_ms, f_ls), fmt(p_ms, p_ls))
        cur = pad4(cur + v_val_len)

    strings = {}
    while cur + 6 <= min(v_len, len(vdata)):
        cur = pad4(cur)
        if cur + 6 > len(vdata):
            break
        child_len, child_val_len, child_type = struct.unpack_from("<HHH", vdata, cur)
        if child_len == 0 or cur + child_len > len(vdata):
            break
        child_key, child_cur = read_utf16_str(vdata, cur + 6)
        child_cur = pad4(child_cur)
        child_end = cur + child_len

        if child_key == "StringFileInfo":
            st_cur = child_cur
            while st_cur + 6 < child_end:
                st_cur = pad4(st_cur)
                if st_cur + 6 > child_end:
                    break
                st_len, st_val_len, st_type = struct.unpack_from("<HHH", vdata, st_cur)
                if st_len == 0 or st_cur + st_len > child_end:
                    break
                st_key, str_cur = read_utf16_str(vdata, st_cur + 6)
                str_cur = pad4(str_cur)
                st_end = st_cur + st_len

                while str_cur + 6 < st_end:
                    str_cur = pad4(str_cur)
                    if str_cur + 6 > st_end:
                        break
                    s_len, s_val_len, s_type = struct.unpack_from("<HHH", vdata, str_cur)
                    if s_len == 0 or str_cur + s_len > st_end:
                        break
                    s_key, s_val_off = read_utf16_str(vdata, str_cur + 6)
                    s_val_off = pad4(s_val_off)
                    s_val, _ = read_utf16_str(vdata, s_val_off)
                    strings[s_key] = s_val
                    str_cur = str_cur + s_len
                st_cur = st_end
        cur = child_end

    return strings, fixed_versions


def parse_elf_notes(data: bytes):
    if len(data) < 16 or data[:4] != b"\x7fELF":
        return None
    is_64 = data[4] == 2
    big_endian = data[5] == 2
    endian = ">" if big_endian else "<"

    if is_64:
        if len(data) < 0x40:
            return None
        shoff, = struct.unpack_from(endian + "Q", data, 0x28)
        shentsize, shnum = struct.unpack_from(endian + "HH", data, 0x3A)
    else:
        if len(data) < 0x34:
            return None
        shoff, = struct.unpack_from(endian + "I", data, 0x20)
        shentsize, shnum = struct.unpack_from(endian + "HH", data, 0x2E)

    SHT_NOTE = 7
    notes = {}

    for i in range(shnum):
        sh = shoff + i * shentsize
        if len(data) < sh + shentsize:
            break
        sh_type, = struct.unpack_from(endian + "I", data, sh + 4)
        if sh_type != SHT_NOTE:
            continue
        if is_64:
            offset, size = struct.unpack_from(endian + "QQ", data, sh + 0x18)
        else:
            offset, size = struct.unpack_from(endian + "II", data, sh + 0x10)

        if len(data) < offset + size:
            continue
        section_data = data[offset:offset + size]
        at = 0
        while at + 12 <= len(section_data):
            namesz, descsz, ntype = struct.unpack_from(endian + "III", section_data, at)
            pad_namesz = (namesz + 3) & ~3
            pad_descsz = (descsz + 3) & ~3
            name_at = at + 12
            desc_at = name_at + pad_namesz
            next_at = desc_at + pad_descsz
            if next_at > len(section_data):
                break
            name = section_data[name_at:name_at + namesz].rstrip(b"\x00").decode("utf-8", "replace")
            desc = section_data[desc_at:desc_at + descsz].rstrip(b"\x00").decode("utf-8", "replace")
            if ntype == 1:
                notes[name] = desc
            at = next_at

    return notes


def main():
    version, commit, dist = sys.argv[1], sys.argv[2], Path(sys.argv[3])
    repo = sys.argv[4] if len(sys.argv) > 4 else None

    def bundle_url(asset):
        return f"https://github.com/{repo}/releases/download/v{version}/{asset}.cosign.bundle"

    failures = []

    linux = dist / "sigstore-shell-cli"
    want_version_str = f"sigstore-shell-cli {version} (commit {commit})"
    try:
        got = subprocess.run([str(linux), "--version"], capture_output=True, text=True, check=True).stdout.strip()
        print(f"{linux.name}: {got}")
        if got != want_version_str:
            failures.append(f"{linux.name}: version mismatch: printed {got!r}, expected {want_version_str!r}")
    except Exception as e:
        failures.append(f"{linux.name}: failed to execute --version: {e}")

    linux_data = linux.read_bytes()
    notes = parse_elf_notes(linux_data)
    if notes is None:
        failures.append(f"{linux.name}: not a valid ELF file or cannot parse section headers")
    elif repo:
        claim = notes.get("ProvenanceRepo")
        print(f"{linux.name}: ProvenanceRepo = {claim}: {'ok' if claim == repo else 'MISMATCH'}")
        if claim != repo:
            failures.append(f"{linux.name}: ProvenanceRepo mismatch: expected {repo!r}, got {claim!r}")

        url = bundle_url(linux.name)
        bundle = notes.get("ProvenanceBundle")
        print(f"{linux.name}: ProvenanceBundle = {bundle}: {'ok' if bundle == url else 'MISMATCH'}")
        if bundle != url:
            failures.append(f"{linux.name}: ProvenanceBundle mismatch: expected {url!r}, got {bundle!r}")

    windows = [dist / "sigstore-shell-cli.exe", dist / "sigstore_shell_ext.dll"]
    windows += sorted(dist.glob("sigstore-shell-Setup-*.exe"))
    if len(windows) != 3:
        failures.append(f"expected the CLI, the DLL and one installer, found {[p.name for p in windows]}")

    numeric = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    want_numeric = ".".join(numeric.groups()) + ".0" if numeric else None

    for path in windows:
        data = path.read_bytes()
        strings, fixed = parse_pe_resources(data)
        if strings is None:
            failures.append(f"{path.name}: not a valid PE file or missing RT_VERSION resource tree")
            continue

        for key, want_val in (("FileVersion", version), ("ProductVersion", version), ("BuildCommit", commit)):
            got_val = strings.get(key)
            ok = got_val == want_val
            print(f"{path.name}: {key} = {got_val}: {'ok' if ok else 'MISMATCH'}")
            if not ok:
                failures.append(f"{path.name}: {key} mismatch in version resource: expected {want_val!r}, got {got_val!r}")

        if want_numeric:
            got_fixed = fixed or (None, None)
            for label, value in zip(("FILEVERSION", "PRODUCTVERSION"), got_fixed):
                ok = value == want_numeric
                print(f"{path.name}: numeric {label} = {value}: {'ok' if ok else 'MISMATCH'}")
                if not ok:
                    failures.append(f"{path.name}: numeric {label} mismatch: expected {want_numeric!r}, got {value!r}")

        if repo:
            got_company = strings.get("CompanyName")
            ok = got_company == repo
            print(f"{path.name}: CompanyName = {got_company}: {'ok' if ok else 'MISMATCH'}")
            if not ok:
                failures.append(f"{path.name}: CompanyName mismatch in version resource: expected {repo!r}, got {got_company!r}")

            got_repo = strings.get("ProvenanceRepo")
            ok = got_repo == repo
            print(f"{path.name}: ProvenanceRepo = {got_repo}: {'ok' if ok else 'MISMATCH'}")
            if not ok:
                failures.append(f"{path.name}: ProvenanceRepo mismatch in version resource: expected {repo!r}, got {got_repo!r}")

            want_bundle = bundle_url(path.name)
            got_bundle = strings.get("ProvenanceBundle")
            ok = got_bundle == want_bundle
            print(f"{path.name}: ProvenanceBundle = {got_bundle}: {'ok' if ok else 'MISMATCH'}")
            if not ok:
                failures.append(f"{path.name}: ProvenanceBundle mismatch in version resource: expected {want_bundle!r}, got {got_bundle!r}")

    for failure in failures:
        print(f"::error::{failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
