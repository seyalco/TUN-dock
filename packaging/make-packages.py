#!/usr/bin/env python3
"""Build installable .deb and .rpm binary packages for Tundock."""

import argparse
import gzip
import hashlib
from io import BytesIO
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]

SPEC = {
    "pkg_name": "tundock",
    "module_name": "tundock",
    "app_id": "io.github.tundock.Tundock",
    "icon_src": "tundock.png",
    "summary": "Run selected applications through a private per-app TUN interface",
    "description": (
        "Tundock is a native Linux desktop app for running selected programs\n"
        "and their children inside a private network namespace routed through\n"
        "a dedicated TUN interface backed by SOCKS5, HTTP CONNECT, or HTTPS.\n"
        "Includes bundled sing-box."
    ),
    "homepage": "https://github.com/seyalco/TUN-dock",
    "maintainer": "Seyal Zavira <seyal@seyalcraft.net>",
    "license": "GPL-3.0-or-later",
    "deb_depends": (
        "python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1, "
        "bubblewrap, util-linux, iproute2"
    ),
    "rpm_requires": (
        "python3", "python3-gobject", "gtk4", "libadwaita",
        "bubblewrap", "util-linux", "iproute",
    ),
}

RPM_INT16_TYPE = 3
RPM_INT32_TYPE = 4
RPM_STRING_TYPE = 6
RPM_BIN_TYPE = 7
RPM_STRING_ARRAY_TYPE = 8
RPM_I18NSTRING_TYPE = 9
RPM_ALIGN = {3: 2, 4: 4, 6: 1, 7: 1, 8: 1, 9: 1}
RPMSENSE_LESS = 0x02
RPMSENSE_EQUAL = 0x08
RPMSENSE_RPMLIB = 1 << 24


def read_version():
    sys.path.insert(0, str(ROOT))
    pkg = __import__(SPEC["module_name"])
    version = str(getattr(pkg, "__version__", "")).strip()
    if not re.fullmatch(r"[0-9A-Za-z.+]+", version):
        raise SystemExit(f"Invalid version string: {version!r}")
    return version


def verify_engine(engine_path, license_path, source_url):
    if not engine_path.is_file() or not os.access(engine_path, os.X_OK):
        raise SystemExit("--engine must be an executable file.")
    header = engine_path.read_bytes()[:20]
    if (
        len(header) != 20
        or header[:4] != b"\x7fELF"
        or header[4] != 2
        or header[5] != 1
        or struct.unpack_from("<H", header, 18)[0] != 62
    ):
        raise SystemExit("--engine must be a Linux x86-64 ELF executable.")
    if not license_path.is_file() or license_path.stat().st_size == 0:
        raise SystemExit("--engine-license must be a non-empty file.")
    if not re.fullmatch(r"https://[^\s]+", source_url):
        raise SystemExit("--engine-source must be an HTTPS URL without whitespace.")


def desktop_entry():
    pkg = SPEC["pkg_name"]
    template = (ROOT / "packaging" / f"{SPEC['app_id']}.desktop.in").read_text(encoding="utf-8")
    return template.replace("@LAUNCHER@", f"/usr/bin/{pkg}").rstrip() + "\n"


def collect_payload(engine_path, license_path, source_url):
    pkg = SPEC["pkg_name"]
    mod = SPEC["module_name"]
    app_id = SPEC["app_id"]
    lib_root = f"/usr/lib/{pkg}"
    doc_root = f"/usr/share/doc/{pkg}"
    mod_dir = ROOT / mod

    engine_bytes = engine_path.read_bytes()
    engine_sha256 = hashlib.sha256(engine_bytes).hexdigest()
    source_notice = (
        f"Bundled sing-box source: {source_url}\n"
        f"Bundled executable SHA-256: {engine_sha256}\n"
    ).encode("utf-8")
    launcher = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"cd {lib_root}\n"
        f'exec /usr/bin/python3 -E -s -B -m {mod} "$@"\n'
    ).encode("utf-8")

    owned_dirs = (
        lib_root,
        f"{lib_root}/bin",
        f"{lib_root}/{mod}",
        doc_root,
    )
    files = [
        (f"/usr/bin/{pkg}", 0o755, launcher),
        (f"{lib_root}/bin/sing-box", 0o755, engine_bytes),
        (f"/usr/share/applications/{app_id}.desktop", 0o644, desktop_entry().encode("utf-8")),
        (f"/usr/share/icons/hicolor/256x256/apps/{app_id}.png", 0o644, (mod_dir / SPEC["icon_src"]).read_bytes()),
        (f"{doc_root}/LICENSE", 0o644, (ROOT / "LICENSE").read_bytes()),
        (f"{doc_root}/THIRD-PARTY-NOTICES", 0o644, (ROOT / "THIRD-PARTY-NOTICES").read_bytes()),
        (f"{doc_root}/README.md", 0o644, (ROOT / "README.md").read_bytes()),
        (f"{doc_root}/sing-box-LICENSE", 0o644, license_path.read_bytes()),
        (f"{doc_root}/sing-box-SOURCE", 0o644, source_notice),
    ]
    for path in sorted(mod_dir.glob("*.py")):
        files.append((f"{lib_root}/{mod}/{path.name}", 0o644, path.read_bytes()))
    for asset in ("style.css", SPEC["icon_src"]):
        files.append((f"{lib_root}/{mod}/{asset}", 0o644, (mod_dir / asset).read_bytes()))
    return owned_dirs, files


def _tar_add_dir(archive, arcname, mtime):
    entry = tarfile.TarInfo(arcname)
    entry.type = tarfile.DIRTYPE
    entry.mode = 0o755
    entry.uid = 0
    entry.gid = 0
    entry.uname = "root"
    entry.gname = "root"
    entry.mtime = mtime
    archive.addfile(entry)


def _tar_add_file(archive, arcname, mode, payload, mtime):
    entry = tarfile.TarInfo(arcname)
    entry.type = tarfile.REGTYPE
    entry.mode = mode
    entry.size = len(payload)
    entry.uid = 0
    entry.gid = 0
    entry.uname = "root"
    entry.gname = "root"
    entry.mtime = mtime
    archive.addfile(entry, BytesIO(payload))


def _ar_archive(members, mtime):
    out = bytearray(b"!<arch>\n")
    for name, payload in members:
        header = (
            f"{name:<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}`\n"
        ).encode("ascii")
        if len(header) != 60:
            raise ValueError(f"Invalid ar header length for {name}")
        out.extend(header)
        out.extend(payload)
        if len(payload) % 2:
            out.extend(b"\n")
    return bytes(out)


def build_deb(output_path, version, release, files, mtime, *, write_checksum=False):
    installed_kb = sum((len(payload) + 1023) // 1024 for _, _, payload in files)
    desc_lines = [f" {line}" if line else " ." for line in SPEC["description"].splitlines()]
    control_lines = [
        f"Package: {SPEC['pkg_name']}",
        f"Version: {version}-{release}",
        "Architecture: amd64",
        f"Maintainer: {SPEC['maintainer']}",
        f"Installed-Size: {installed_kb}",
        "Section: net",
        "Priority: optional",
        f"Homepage: {SPEC['homepage']}",
        f"Depends: {SPEC['deb_depends']}",
    ]
    if SPEC.get("deb_recommends"):
        control_lines.append(f"Recommends: {SPEC['deb_recommends']}")
    control_lines.append(f"Description: {SPEC['summary']}")
    control_lines.extend(desc_lines)
    control_bytes = ("\n".join(control_lines) + "\n").encode("utf-8")

    md5_lines = [
        f"{hashlib.md5(payload).hexdigest()}  {abspath.lstrip('/')}"
        for abspath, _, payload in sorted(files, key=lambda item: item[0])
    ]
    md5sums_bytes = ("\n".join(md5_lines) + "\n").encode("utf-8")

    hook_script = (
        "#!/bin/sh\n"
        "set -e\n"
        "if command -v update-desktop-database >/dev/null 2>&1; then\n"
        "    update-desktop-database -q /usr/share/applications || true\n"
        "fi\n"
        "if command -v gtk-update-icon-cache >/dev/null 2>&1; then\n"
        "    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true\n"
        "fi\n"
    ).encode("utf-8")

    ctrl_buf = BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=ctrl_buf, mtime=mtime) as gz:
        with tarfile.open(mode="w", fileobj=gz, format=tarfile.GNU_FORMAT) as tf:
            _tar_add_dir(tf, "./", mtime)
            _tar_add_file(tf, "./control", 0o644, control_bytes, mtime)
            _tar_add_file(tf, "./md5sums", 0o644, md5sums_bytes, mtime)
            _tar_add_file(tf, "./postinst", 0o755, hook_script, mtime)
            _tar_add_file(tf, "./postrm", 0o755, hook_script, mtime)

    all_dirs = {"."}
    for abspath, _, _ in files:
        parent = PurePosixPath(abspath).parent
        while str(parent) != "/":
            all_dirs.add("." + str(parent))
            parent = parent.parent

    data_buf = BytesIO()
    with lzma.open(data_buf, mode="wb", format=lzma.FORMAT_XZ, preset=6) as xz:
        with tarfile.open(mode="w", fileobj=xz, format=tarfile.GNU_FORMAT) as tf:
            for d in sorted(all_dirs, key=lambda s: (len(PurePosixPath(s).parts), s)):
                _tar_add_dir(tf, "./" if d == "." else d + "/", mtime)
            for abspath, mode, payload in sorted(files, key=lambda item: item[0]):
                _tar_add_file(tf, "." + abspath, mode, payload, mtime)

    deb_bytes = _ar_archive([
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", ctrl_buf.getvalue()),
        ("data.tar.xz", data_buf.getvalue()),
    ], mtime)
    write_output(output_path, deb_bytes, write_checksum=write_checksum)


def _rpm_header(entries, region_tag):
    entries = sorted(entries, key=lambda e: e[0])
    data = bytearray()
    index = []
    for tag, dtype, val in entries:
        pad = (-len(data)) % RPM_ALIGN[dtype]
        if pad:
            data.extend(b"\x00" * pad)
        offset = len(data)
        if dtype == RPM_INT16_TYPE:
            vals = val if isinstance(val, (list, tuple)) else [val]
            count = len(vals)
            for v in vals:
                data.extend(struct.pack(">H", v))
        elif dtype == RPM_INT32_TYPE:
            vals = val if isinstance(val, (list, tuple)) else [val]
            count = len(vals)
            for v in vals:
                data.extend(struct.pack(">I", v))
        elif dtype in (RPM_STRING_TYPE, RPM_I18NSTRING_TYPE):
            data.extend(val.encode("utf-8") + b"\x00")
            count = 1
        elif dtype == RPM_STRING_ARRAY_TYPE:
            count = len(val)
            for s in val:
                data.extend(s.encode("utf-8") + b"\x00")
        elif dtype == RPM_BIN_TYPE:
            count = len(val)
            data.extend(val)
        else:
            raise ValueError(f"Unsupported RPM dtype: {dtype}")
        index.append((tag, dtype, offset, count))

    nentries = len(index) + 1
    trailer_offset = len(data)
    data.extend(struct.pack(">iiii", region_tag, RPM_BIN_TYPE, -16 * nentries, 16))
    full_index = [(region_tag, RPM_BIN_TYPE, trailer_offset, 16)] + index

    hdr = bytearray(b"\x8e\xad\xe8\x01\x00\x00\x00\x00")
    hdr.extend(struct.pack(">II", len(full_index), len(data)))
    for tag, dtype, offset, count in full_index:
        hdr.extend(struct.pack(">IIII", tag, dtype, offset, count))
    hdr.extend(data)
    return bytes(hdr)


def _cpio_newc(items, mtime):
    out = bytearray()
    for ino, (abspath, mode, content) in enumerate(items, start=1):
        name = ("." + abspath).encode("utf-8") + b"\x00"
        nlink = 2 if (mode & 0o040000) else 1
        hdr = (
            "070701"
            f"{ino:08x}{mode:08x}{0:08x}{0:08x}"
            f"{nlink:08x}{mtime:08x}{len(content):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name):08x}{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name)
        out.extend(b"\x00" * ((-len(out)) % 4))
        out.extend(content)
        out.extend(b"\x00" * ((-len(out)) % 4))
    trailer_name = b"TRAILER!!!\x00"
    trailer_hdr = (
        "070701"
        f"{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{1:08x}{0:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(trailer_name):08x}{0:08x}"
    ).encode("ascii")
    out.extend(trailer_hdr)
    out.extend(trailer_name)
    out.extend(b"\x00" * ((-len(out)) % 4))
    return bytes(out)


def build_rpm(output_path, version, release, owned_dirs, files, mtime, *, write_checksum=False):
    items = [(d, 0o040755, b"") for d in sorted(owned_dirs)]
    items.extend((p, 0o100000 | mode, content) for p, mode, content in sorted(files, key=lambda item: item[0]))

    cpio_raw = _cpio_newc(items, mtime)
    payload = lzma.compress(cpio_raw, format=lzma.FORMAT_XZ, preset=6)

    dirnames = []
    dir_map = {}
    dirindexes, basenames, sizes, modes, mtimes, digests = [], [], [], [], [], []
    for p, m, c in items:
        parent = str(PurePosixPath(p).parent)
        d = "/" if parent == "/" else parent + "/"
        if d not in dir_map:
            dir_map[d] = len(dirnames)
            dirnames.append(d)
        dirindexes.append(dir_map[d])
        basenames.append(PurePosixPath(p).name)
        sizes.append(len(c))
        modes.append(m)
        mtimes.append(mtime)
        digests.append("" if (m & 0o040000) else hashlib.sha256(c).hexdigest())

    scriptlet = (
        "if command -v update-desktop-database >/dev/null 2>&1; then\n"
        "    update-desktop-database -q /usr/share/applications || :\n"
        "fi\n"
        "if command -v gtk-update-icon-cache >/dev/null 2>&1; then\n"
        "    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || :\n"
        "fi\n"
    )
    rpmlib_flags = RPMSENSE_RPMLIB | RPMSENSE_LESS | RPMSENSE_EQUAL
    req_names = [
        "rpmlib(CompressedFileNames)",
        "rpmlib(FileDigests)",
        "rpmlib(PayloadFilesHavePrefix)",
        "rpmlib(PayloadIsXz)",
        *SPEC["rpm_requires"],
    ]
    req_flags = [rpmlib_flags] * 4 + [0] * len(SPEC["rpm_requires"])
    req_vers = ["3.0.4-1", "4.6.0-1", "4.0-1", "5.2-1", *[""] * len(SPEC["rpm_requires"])]

    pkg = SPEC["pkg_name"]
    hdr_entries = [
        (1000, RPM_STRING_TYPE, pkg),
        (1001, RPM_STRING_TYPE, version),
        (1002, RPM_STRING_TYPE, release),
        (1004, RPM_I18NSTRING_TYPE, SPEC["summary"]),
        (1005, RPM_I18NSTRING_TYPE, SPEC["description"]),
        (1006, RPM_INT32_TYPE, mtime),
        (1007, RPM_STRING_TYPE, "localhost"),
        (1009, RPM_INT32_TYPE, sum(sizes)),
        (1014, RPM_STRING_TYPE, SPEC["license"]),
        (1015, RPM_STRING_TYPE, SPEC["maintainer"]),
        (1016, RPM_I18NSTRING_TYPE, "Applications/Internet"),
        (1020, RPM_STRING_TYPE, SPEC["homepage"]),
        (1021, RPM_STRING_TYPE, "linux"),
        (1022, RPM_STRING_TYPE, "x86_64"),
        (1024, RPM_STRING_TYPE, scriptlet),
        (1026, RPM_STRING_TYPE, scriptlet),
        (1028, RPM_INT32_TYPE, sizes),
        (1030, RPM_INT16_TYPE, modes),
        (1033, RPM_INT16_TYPE, [0] * len(items)),
        (1034, RPM_INT32_TYPE, mtimes),
        (1035, RPM_STRING_ARRAY_TYPE, digests),
        (1036, RPM_STRING_ARRAY_TYPE, [""] * len(items)),
        (1037, RPM_INT32_TYPE, [0] * len(items)),
        (1039, RPM_STRING_ARRAY_TYPE, ["root"] * len(items)),
        (1040, RPM_STRING_ARRAY_TYPE, ["root"] * len(items)),
        (1044, RPM_STRING_TYPE, f"{pkg}-{version}-{release}.src.rpm"),
        (1047, RPM_STRING_ARRAY_TYPE, [pkg, f"{pkg}(x86-64)"]),
        (1048, RPM_INT32_TYPE, req_flags),
        (1049, RPM_STRING_ARRAY_TYPE, req_names),
        (1050, RPM_STRING_ARRAY_TYPE, req_vers),
        (1086, RPM_STRING_TYPE, "/bin/sh"),
        (1088, RPM_STRING_TYPE, "/bin/sh"),
        (1095, RPM_INT32_TYPE, [1] * len(items)),
        (1096, RPM_INT32_TYPE, list(range(1, len(items) + 1))),
        (1097, RPM_STRING_ARRAY_TYPE, [""] * len(items)),
        (1112, RPM_INT32_TYPE, [RPMSENSE_EQUAL, RPMSENSE_EQUAL]),
        (1113, RPM_STRING_ARRAY_TYPE, [f"{version}-{release}", f"{version}-{release}"]),
        (1116, RPM_INT32_TYPE, dirindexes),
        (1117, RPM_STRING_ARRAY_TYPE, basenames),
        (1118, RPM_STRING_ARRAY_TYPE, dirnames),
        (1124, RPM_STRING_TYPE, "cpio"),
        (1125, RPM_STRING_TYPE, "xz"),
        (1126, RPM_STRING_TYPE, "6"),
        (5011, RPM_INT32_TYPE, 8),
        (5062, RPM_STRING_TYPE, "utf-8"),
        (5092, RPM_STRING_ARRAY_TYPE, [hashlib.sha256(payload).hexdigest()]),
        (5097, RPM_STRING_ARRAY_TYPE, [hashlib.sha256(cpio_raw).hexdigest()]),
    ]
    if SPEC.get("rpm_recommends"):
        recs = list(SPEC["rpm_recommends"])
        hdr_entries.extend([
            (5046, RPM_STRING_ARRAY_TYPE, recs),
            (5047, RPM_STRING_ARRAY_TYPE, [""] * len(recs)),
            (5048, RPM_INT32_TYPE, [0] * len(recs)),
        ])

    main_hdr = _rpm_header(hdr_entries, region_tag=63)
    sig_hdr = _rpm_header([
        (269, RPM_STRING_TYPE, hashlib.sha1(main_hdr).hexdigest()),
        (273, RPM_STRING_TYPE, hashlib.sha256(main_hdr).hexdigest()),
        (1000, RPM_INT32_TYPE, len(main_hdr) + len(payload)),
        (1004, RPM_BIN_TYPE, hashlib.md5(main_hdr + payload).digest()),
        (1007, RPM_INT32_TYPE, len(cpio_raw)),
    ], region_tag=62)
    sig_pad = b"\x00" * ((-len(sig_hdr)) % 8)

    nevra = f"{pkg}-{version}-{release}".encode("utf-8")[:65].ljust(66, b"\x00")
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1, nevra, 1, 5, b"\x00" * 16)
    write_output(output_path, lead + sig_hdr + sig_pad + main_hdr + payload, write_checksum=write_checksum)


def write_output(path, data, *, write_checksum=False):
    fd, tmp_name = tempfile.mkstemp(prefix=".pkg-", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        tmp.chmod(0o644)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    if not write_checksum:
        return
    digest = hashlib.sha256(data).hexdigest()
    sha_path = path.with_name(path.name + ".sha256")
    fd2, tmp2_name = tempfile.mkstemp(prefix=".sha-", dir=path.parent)
    tmp2 = Path(tmp2_name)
    try:
        with os.fdopen(fd2, "w", encoding="utf-8") as stream:
            stream.write(f"{digest}  {path.name}\n")
        tmp2.chmod(0o644)
        tmp2.replace(sha_path)
    finally:
        tmp2.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Build .deb and .rpm packages for Tundock.")
    parser.add_argument("--engine", required=True, help="Path to sing-box executable to bundle")
    parser.add_argument("--engine-license", required=True, help="Path to sing-box LICENSE file")
    parser.add_argument("--engine-source", required=True, help="HTTPS URL of corresponding sing-box source")
    parser.add_argument("--release", default="1", help="Package release number (default: 1)")
    parser.add_argument("--checksums", action="store_true", help="Also write companion .sha256 files")
    parser.add_argument("output_dir", help="Directory where packages will be written")
    args = parser.parse_args()

    engine_path = Path(args.engine).resolve()
    license_path = Path(args.engine_license).resolve()
    verify_engine(engine_path, license_path, args.engine_source)
    if not re.fullmatch(r"[0-9A-Za-z.]+", args.release):
        raise SystemExit(f"Invalid --release value: {args.release!r}")

    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    version = read_version()
    now = int(time.time())
    owned_dirs, files = collect_payload(engine_path, license_path, args.engine_source)

    pkg = SPEC["pkg_name"]
    deb_path = output_dir / f"{pkg}_{version}-{args.release}_amd64.deb"
    rpm_path = output_dir / f"{pkg}-{version}-{args.release}.x86_64.rpm"
    build_deb(deb_path, version, args.release, files, now, write_checksum=args.checksums)
    build_rpm(rpm_path, version, args.release, owned_dirs, files, now, write_checksum=args.checksums)
    print(deb_path)
    print(rpm_path)


if __name__ == "__main__":
    main()
