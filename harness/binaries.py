#!/usr/bin/env python3
"""The target's binary files: listed, never inspected.

run_shell carries no binary parser (objdump, readelf, nm, file, strings were
dropped on 2026-11-08): a crafted ELF or font is the likeliest way left for a
hostile repo to get code running inside a read-only tool. So the audit cannot
see inside a binary, and the reader has to be told which ones it did not
see. This module walks the tree once, classifies each binary from its first
bytes in plain Python (a magic-number lookup, nothing parsed), hashes it,
and writes the list -- to audit-notes/binaries.md for the phases and as a
section of report.md that the model cannot edit.

An executable, library, bytecode file or archive in a source repository is
something to account for: what builds it, and does the source match? Those
are listed one by one. Images, fonts and other media are counted.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

SECTION_HEADING = "## Binaries not inspected (written by the harness)"
NOTE = "binaries.md"
SKIP_DIRS = {".git", ".hg", ".svn"}
#: Hash files up to this size; bigger ones get size only.
HASH_MAX = 256 << 20

#: (magic at offset, kind, category), first match wins.
_MAGIC = (
    (0, b"\x7fELF", "ELF executable/library", "code"),
    (0, b"MZ", "Windows PE executable/library", "code"),
    (0, b"\xfe\xed\xfa\xce", "Mach-O", "code"), (0, b"\xfe\xed\xfa\xcf", "Mach-O", "code"),
    (0, b"\xce\xfa\xed\xfe", "Mach-O", "code"), (0, b"\xcf\xfa\xed\xfe", "Mach-O", "code"),
    (0, b"\xca\xfe\xba\xbe", "Mach-O fat binary or Java class", "code"),
    (0, b"\x00asm", "WebAssembly module", "code"),
    (0, b"dex\n", "Android DEX bytecode", "bytecode"),
    (0, b"PK\x03\x04", "zip archive (zip/jar/apk/whl)", "archive"),
    (0, b"\x1f\x8b", "gzip", "archive"),
    (0, b"\xfd7zXZ\x00", "xz", "archive"),
    (0, b"BZh", "bzip2", "archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-zip", "archive"),
    (0, b"\x28\xb5\x2f\xfd", "zstd", "archive"),
    (257, b"ustar", "tar archive", "archive"),
    (0, b"!<arch>\n", "static library / ar archive", "code"),
    (0, b"SQLite format 3\x00", "SQLite database", "data"),
    (0, b"\x89PNG", "PNG image", "media"), (0, b"\xff\xd8\xff", "JPEG image", "media"),
    (0, b"GIF8", "GIF image", "media"), (0, b"BM", "BMP image", "media"),
    (0, b"RIFF", "RIFF (WebP/WAV/AVI)", "media"), (0, b"\x00\x00\x01\x00", "ICO image", "media"),
    (0, b"%PDF", "PDF document", "media"),
    (0, b"\x00\x01\x00\x00", "TrueType font", "media"), (0, b"OTTO", "OpenType font", "media"),
    (0, b"wOFF", "WOFF font", "media"), (0, b"wOF2", "WOFF2 font", "media"),
)

#: By extension when the magic says nothing.
_EXT = {
    ".pyc": ("Python bytecode", "bytecode"), ".pyo": ("Python bytecode", "bytecode"),
    ".class": ("Java class", "bytecode"), ".so": ("shared library", "code"),
    ".dll": ("Windows library", "code"), ".dylib": ("macOS library", "code"),
    ".o": ("object file", "code"), ".a": ("static library", "code"),
    ".exe": ("Windows executable", "code"), ".elf": ("ELF", "code"),
    ".bin": ("raw binary / firmware image", "firmware"), ".img": ("disk/firmware image", "firmware"),
    ".uf2": ("UF2 firmware image", "firmware"), ".dfu": ("DFU firmware image", "firmware"),
    ".hex": ("Intel HEX firmware", "firmware"), ".fw": ("firmware image", "firmware"),
    ".stl": ("3D model", "media"), ".ttf": ("TrueType font", "media"), ".otf": ("font", "media"),
    ".mo": ("gettext catalog", "data"), ".der": ("DER key/certificate", "data"),
    ".gpg": ("OpenPGP key", "data"), ".pgp": ("OpenPGP key", "data"),
}

#: Zip containers that are documents or CAD files, not archives of code.
_DOC_CONTAINERS = {".3mf": "3D print model (zip container)", ".f3d": "Fusion 360 CAD file",
                   ".docx": "Word document", ".xlsx": "spreadsheet", ".pptx": "slides",
                   ".odt": "document", ".ods": "spreadsheet", ".epub": "e-book",
                   ".sketch": "design file", ".kmz": "map"}

#: Listed one by one in the report; media and data are counted.
LISTED = ("code", "bytecode", "firmware", "archive", "unknown")
CATEGORY_LABEL = {
    "code": "executables and libraries", "bytecode": "compiled bytecode",
    "firmware": "firmware and disk images", "archive": "archives and compressed files",
    "unknown": "unidentified binaries", "data": "data files (keys, catalogs, databases)",
    "media": "images, fonts, documents and models",
}


@dataclass
class Binary:
    path: str
    size: int
    kind: str
    category: str
    sha256: str = ""
    tracked: bool | None = None      # in the pinned commit (None: no git)


def classify(head: bytes, name: str) -> tuple[str, str]:
    ext = os.path.splitext(name.lower())[1]
    if head[:4] == b"PK\x03\x04" and ext in _DOC_CONTAINERS:
        return _DOC_CONTAINERS[ext], "media"
    for off, magic, kind, cat in _MAGIC:
        if head[off:off + len(magic)] == magic:
            return kind, cat
    if ext in _EXT:
        return _EXT[ext]
    return "unidentified binary", "unknown"


def is_binary(head: bytes) -> bool:
    return b"\0" in head[:8192]


def scan(repo: Path, skip_prefixes=("audit-notes",), tracked: set | None = None) -> list[Binary]:
    """`tracked`: the paths `git ls-files` lists, to tell committed binaries
    from local build artifacts (an untracked __pycache__)."""
    repo = Path(repo)
    out: list[Binary] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                         and not d.startswith(tuple(skip_prefixes)))
        for f in sorted(files):
            p = Path(root) / f
            if p.is_symlink() or not p.is_file():
                continue
            try:
                with open(p, "rb") as fh:
                    head = fh.read(8192)
                    if not is_binary(head):
                        continue
                    size = p.stat().st_size
                    digest = ""
                    if size <= HASH_MAX:
                        h = hashlib.sha256(head)
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
                        digest = h.hexdigest()
            except OSError:
                continue
            kind, cat = classify(head, f)
            rel = str(p.relative_to(repo)).replace("\\", "/")
            out.append(Binary(rel, size, kind, cat, digest,
                              None if tracked is None else rel in tracked))
    return out


def _size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def render(items: list[Binary], heading: str = SECTION_HEADING) -> str:
    local = [b for b in items if b.tracked is False]
    items = [b for b in items if b.tracked is not False]
    by = {}
    for b in items:
        by.setdefault(b.category, []).append(b)
    listed = [b for c in LISTED for b in by.get(c, [])]
    lines = [heading, "",
             "The audit cannot see inside binary files. To keep a crafted file from "
             "exploiting a parser, no binary parser runs in this harness: no objdump, "
             "readelf, nm, file or strings. These are the target's binary files, found "
             "and hashed by the harness. Each executable, library, bytecode file, "
             "firmware image or archive below is unreviewed content shipped in a source "
             "repository. Check what builds it and whether it matches the source, or "
             "treat it as untrusted.", ""]
    if local:
        kinds = {}
        for b in local:
            kinds[b.kind] = kinds.get(b.kind, 0) + 1
        lines += [f"Also in the working tree but NOT in the pinned commit: {len(local)} "
                  "binary file(s): local build artifacts or downloads, outside what "
                  "the commit pins ("
                  + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items(),
                                                          key=lambda kv: -kv[1]))
                  + ").", ""]
    if not items:
        return "\n".join(lines + ["No binary files in the commit.", ""])
    lines.append("- " + "; ".join(f"{len(by[c])} {CATEGORY_LABEL[c]}"
                                  for c in ("code", "bytecode", "firmware", "archive",
                                            "unknown", "data", "media") if c in by))
    lines.append("")
    if listed:
        lines += ["| Path | Kind | Size | SHA-256 |", "|------|------|------|---------|"]
        lines += [f"| `{b.path}` | {b.kind} | {_size(b.size)} | "
                  f"`{b.sha256[:16] or 'not hashed (too large)'}` |" for b in listed]
    else:
        lines.append("No executables, libraries, bytecode, firmware images or archives: "
                     "only media and data files, counted above.")
    rest = [b for c in ("data", "media") for b in by.get(c, [])]
    if rest:
        exts = {}
        for b in rest:
            e = os.path.splitext(b.path)[1].lower() or "(none)"
            exts[e] = exts.get(e, 0) + 1
        lines += ["", "Media and data by extension: "
                  + ", ".join(f"{e} {n}" for e, n in sorted(exts.items(),
                                                           key=lambda kv: -kv[1]))]
    return "\n".join(lines) + "\n"


def write_note(notes: Path, items: list[Binary]) -> Path:
    p = Path(notes) / NOTE
    p.write_text(render(items, "# Binaries not inspected (written by the harness)"),
                 encoding="utf-8")
    return p


def write_report_section(notes: Path, items: list[Binary]) -> bool:
    report = Path(notes) / "report.md"
    if not report.exists():
        return False
    t = report.read_text(encoding="utf-8", errors="replace")
    i = t.find("\n" + SECTION_HEADING)
    if i >= 0:
        j = t.find("\n## ", i + 1 + len(SECTION_HEADING))
        t = t[:i] + (t[j:] if j >= 0 else "")
    report.write_text(t.rstrip("\n") + "\n\n" + render(items), encoding="utf-8")
    return True
