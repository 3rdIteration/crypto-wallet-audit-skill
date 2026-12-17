"""Resolve a target's third-party dependencies, and bind them to local source.

Three of four wrong findings in one audit came from the same mistake: the model
grepped the target, found no sighash check / no low-S normalisation / no
TX_MODIFIABLE handling, and wrote the exploit that absence would enable. Every
one of those protections lived one layer down, in `embit` or `libsecp256k1`,
which the audit could not read. It is not a reasoning failure so much as a
missing input.

This module produces that input, and it does so WITHOUT NETWORK ACCESS. Fetching
tarballs from URLs named in a file inside the audited tree would mean the harness
downloading attacker-influenceable content — the wrong risk to take for a tool
whose whole point is auditing untrusted code. Instead the operator supplies a
directory of tarballs or unpacked source (`--libs`), and this module *verifies*
it against the sha256 the target's own build system pins. Supplied bytes become
proven bytes, which is stronger provenance than downloading ever gives you.

For a buildroot-based OS image that directory already exists: buildroot's `dl/`
cache holds every tarball under exactly the name each `.mk` declares.

Resolution order, best first:

  1. buildroot defconfig — `BR2_PACKAGE_<X>=y` resolved against the vendor's own
     `external-packages/` and then stock `buildroot/package/`. This is the only
     source that sees C dependencies: zbar parses every QR byte an attacker
     controls and appears in no Python manifest anywhere.
  2. requirements.txt / pyproject.toml — version pins, for targets with no OS
     tree. No hash, so a bound file is reported version-matched, not verified.
"""

from __future__ import annotations

import hashlib
import re
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

# A .mk assigns with make syntax: NAME_VERSION = 1.2.3
_MK_ASSIGN = re.compile(r"^\s*([A-Z0-9_]+?)_(VERSION|SITE|SOURCE|LICENSE)\s*=\s*(.+?)\s*$", re.M)
# .hash lines: "sha256  <hex>  <filename>", with comments and other algos mixed in
_HASH_LINE = re.compile(r"^\s*sha256\s+([0-9a-f]{64})\s+(\S+)\s*$", re.M | re.I)
# defconfig selections
_BR2_ON = re.compile(r"^\s*BR2_PACKAGE_([A-Z0-9_]+)\s*=\s*y\s*$", re.M)
# NAME_DEPENDENCIES = a b $(VAR)   /   NAME_DEPENDENCIES += c
# buildroot states the dependency graph outright — ~5000 such lines. It is the
# only machine-readable account of what a C library actually pulls in, and it is
# how a chain like zbar -> libv4l -> jpeg gets followed to its end.
_MK_DEPS = re.compile(r"^\s*[A-Z0-9_]+_DEPENDENCIES\s*[+:]?=\s*(.+?)\s*$", re.M)
# $(call github,org,repo,tag)
_GITHUB = re.compile(r"\$\(call\s+github\s*,\s*([^,]+?)\s*,\s*([^,]+?)\s*,\s*([^)]+?)\s*\)")
# a pinned requirement: name==1.2.3 (extras/markers tolerated, ranges ignored)
_REQ_PIN = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+-]+)")

ARCHIVE_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip")

# Package names buildroot selects that are not third-party code we could audit
# (config knobs, host tools, firmware blobs). Keeping them out of the manifest
# stops it reading as noise; they are still listed under `unresolved`.
_SKIP_PREFIXES = ("HOST_", "BUSYBOX_CONFIG", "PYTHON3_")


@dataclass
class Dep:
    """One third-party dependency of the target."""
    name: str                      # buildroot package dir name, or PyPI name
    version: str = ""
    site: str = ""                 # upstream URL, informational only — never fetched
    source: str = ""               # expected archive filename
    license: str = ""
    sha256: str = ""               # from the target's own .hash file, if any
    origin: str = ""               # which manifest named it
    # Which hardware/build profiles select it. A dev image ships dropbear, git
    # and strace; the production image does not. Reporting them together would
    # turn "SSH daemon on the device" — a real finding if true of production —
    # into a claim about an image nobody runs.
    profiles: list[str] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)     # unconditional edges
    requires_if: list[str] = field(default_factory=list)  # guarded by an ifeq on config
    # filled in by bind_libs
    local: Path | None = None      # archive or directory the operator supplied
    #: How the model must address this package's source: `vendor/<...>/`. The
    #: audit cannot cite what it cannot find, and left to guess it invents.
    root: str = ""
    status: str = "missing"        # verified | identified | name-matched |
                                   # unverified | version-mismatch | missing
    note: str = ""

    @property
    def readable(self) -> bool:
        return self.local is not None


def _expand(value: str, ctx: dict[str, str]) -> str:
    """Resolve $(VAR) references within one package's own assignments."""
    for _ in range(4):                       # nested refs are shallow in practice
        m = re.search(r"\$\((\w+)\)", value)
        if not m:
            break
        value = value.replace(m.group(0), ctx.get(m.group(1), ""))
    return value


def parse_mk(path: Path) -> dict[str, str]:
    """Pull VERSION/SITE/SOURCE/LICENSE out of a buildroot .mk file.

    A .mk may define several packages (rare), so assignments are collected by
    their full prefix and the longest-named one wins — that is the package the
    file is named for.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    raw: dict[str, str] = {}
    for prefix, key, val in _MK_ASSIGN.findall(text):
        raw[f"{prefix}_{key}"] = val.strip()
    if not raw:
        return {}
    prefixes = {k.rsplit("_", 1)[0] for k in raw}
    prefix = max(prefixes, key=len)
    ctx = {k: v for k, v in raw.items()}
    out = {}
    for key in ("VERSION", "SITE", "SOURCE", "LICENSE"):
        v = raw.get(f"{prefix}_{key}", "")
        if v:
            out[key.lower()] = _expand(v, ctx)
    # Most DEPENDENCIES lines sit inside `ifeq ($(BR2_PACKAGE_X),y)` blocks, and
    # taking them unconditionally made zbar look like it depended on qt5base,
    # imagemagick and sdl2 — 204 transitive packages for an image that has none
    # of them. Track nesting: level 0 is what this package always needs, deeper
    # lines are conditional and only count when a resolved .config says the
    # guard is on.
    reqs: list[str] = []
    cond: list[str] = []
    depth = 0
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(("ifeq", "ifneq", "ifdef", "ifndef")):
            depth += 1
            continue
        if s.startswith("endif"):
            depth = max(0, depth - 1)
            continue
        m = _MK_DEPS.match(line)
        if not m:
            continue
        for tok in m.group(1).split():
            if tok.startswith(("host-", "$(")):
                continue
            bucket = reqs if depth == 0 else cond
            if tok not in reqs and tok not in cond:
                bucket.append(tok)
    if reqs:
        out["requires"] = " ".join(reqs)
    if cond:
        out["requires_if"] = " ".join(cond)
    # $(call github,org,repo,tag) -> a real URL, and the conventional filename
    m = _GITHUB.search(out.get("site", ""))
    if m:
        org, repo, tag = (_expand(g, ctx) for g in m.groups())
        out["site"] = f"https://github.com/{org}/{repo}/archive/{tag}"
        out.setdefault("source", f"{repo}-{tag}.tar.gz")
    return out


def parse_hash(path: Path) -> dict[str, str]:
    """filename -> sha256, ignoring md5 lines, comments and licence-file hashes."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return {fn: h.lower() for h, fn in _HASH_LINE.findall(text)}


def find_os_root(repo: Path) -> Path | None:
    """Walk up from the audited repo looking for a buildroot external tree.

    The target is often the application repo nested inside the OS repo — the
    audit is pointed at `seedsigner-stock`, while `opt/external-packages` lives
    one level up in `seedsigner-os-stock`.
    """
    for cand in [repo, *repo.parents][:4]:
        if (cand / "opt" / "external-packages").is_dir() or (cand / "opt" / "buildroot").is_dir():
            return cand
    return None


def _package_dirs(os_root: Path) -> list[Path]:
    """Where package definitions live, vendor overrides first."""
    return [d for d in (os_root / "opt" / "external-packages",
                        os_root / "opt" / "buildroot" / "package") if d.is_dir()]


def _defconfigs(os_root: Path) -> list[Path]:
    """The vendor's own hardware profiles — NOT buildroot's board catalogue.

    buildroot ships ~300 defconfigs for every board it supports. Globbing them
    all pulled in armbian firmware, TI SGX blobs and three RTL wifi drivers, none
    of which this device has ever contained. Only `opt/<profile>/configs/` is the
    vendor's declaration of what actually ships.
    """
    out: list[Path] = []
    for d in (os_root / "opt").glob("*"):
        if d.is_dir() and d.name != "buildroot":
            out.extend(d.rglob("*defconfig*"))
    return [p for p in out if p.is_file()]


def parse_resolved_config(path: Path) -> set[str]:
    """BR2_PACKAGE_* from a built tree's output/.config.

    A defconfig lists only what the vendor typed; the resolved .config lists
    what Kconfig actually turned on once every `select` was followed. It is the
    difference between guessing at an ifeq and evaluating it.
    """
    return set(_BR2_ON.findall(path.read_text(encoding="utf-8", errors="replace")))


def resolve(repo: Path, config: Path | None = None,
            follow: str | bool = "python") -> tuple[list[Dep], list[str]]:
    """Return (dependencies, notes-about-resolution).

    `config`: a resolved buildroot `output/.config` from a local build. Without
    it, conditional dependency edges cannot be evaluated and are reported but
    not followed.
    `follow`: how far to walk transitively.
      "python" (default) — Python packages only. Short enough to follow every
        time, and it is where implementation bugs actually live: a C library
        like libsecp256k1 is heavily reviewed, while the Python layer calling it
        decides whether that review means anything.
      "all"/True — the whole graph, including C. Long, and mostly conditional on
        buildroot config, so pair it with a resolved `.config`.
      False — direct dependencies only.
    """
    deps: dict[str, Dep] = {}
    notes: list[str] = []

    os_root = find_os_root(repo)
    if os_root:
        pkg_dirs = _package_dirs(os_root)
        by_profile: dict[str, set[str]] = {}
        for dc in _defconfigs(os_root):
            # opt/pi0-dev/configs/pi0-dev_defconfig -> "pi0-dev"
            prof = dc.stem.replace("_defconfig", "") or dc.parent.parent.name
            by_profile.setdefault(prof, set()).update(
                _BR2_ON.findall(dc.read_text(encoding="utf-8", errors="replace")))
        selected = set().union(*by_profile.values()) if by_profile else set()
        notes.append(f"buildroot tree at {os_root}: {len(selected)} BR2_PACKAGE_* selected "
                     f"across {len(by_profile)} vendor profile(s): "
                     + ", ".join(sorted(by_profile)))
        for sym in sorted(selected):
            if sym.startswith(_SKIP_PREFIXES):
                continue
            dirname = sym.lower().replace("_", "-")
            profs = sorted(p for p, syms in by_profile.items() if sym in syms)
            found = next((d / dirname for d in pkg_dirs if (d / dirname).is_dir()), None)
            if found is None:
                continue                     # a config knob, not a package
            mk = next((p for p in found.glob("*.mk")), None)
            if mk is None:
                continue
            info = parse_mk(mk)
            ver = info.get("version", "")
            # Some .mk files build their version from BR2_* config symbols that
            # only exist after `make menuconfig`, or from $(call qstrip,...).
            # Report those honestly rather than emitting "$(call qstrip,)" or a
            # half-expanded ".10" as if it were a real version.
            if not ver or "$(" in ver or ver.startswith("."):
                deps[dirname] = Dep(name=dirname, version=ver or "?", origin=f"{found.parent.name}/{dirname}",
                                    profiles=profs, status="unresolved-version",
                                    note="version is a build-time config expression; "
                                         "resolve it from the built image")
                continue
            dep = Dep(name=dirname, version=ver,
                      site=info.get("site", ""), license=info.get("license", ""),
                      origin=f"{found.parent.name}/{dirname}", profiles=profs,
                      requires=info.get("requires", "").split(),
                      requires_if=info.get("requires_if", "").split())
            dep.source = info.get("source") or ""
            for hp in found.glob("*.hash"):
                hashes = parse_hash(hp)
                if dep.source and dep.source in hashes:
                    dep.sha256 = hashes[dep.source]
                elif hashes:
                    # pick the archive-looking entry; licence files are hashed too
                    for fn, h in hashes.items():
                        if fn.endswith(ARCHIVE_SUFFIXES):
                            dep.source, dep.sha256 = dep.source or fn, h
                            break
            deps[dirname] = dep
        # Close the graph. A defconfig names only what the vendor selected;
        # everything those packages pull in is equally present on the device and
        # equally part of the TCB. zbar is selected, libv4l and jpeg are not —
        # yet every QR byte passes through all three. Follow the edges until
        # nothing new appears.
        enabled = parse_resolved_config(config) if config and config.is_file() else None
        if enabled is not None:
            notes.append(f"resolved .config supplied: {len(enabled)} packages actually "
                         f"enabled; conditional edges evaluated against it")
            for d in deps.values():
                extra = [c for c in d.requires_if
                         if c.upper().replace("-", "_") in enabled]
                d.requires = list(dict.fromkeys(d.requires + extra))
        py_only = follow == "python"
        def _wanted(name: str) -> bool:
            return not py_only or name.startswith("python-")
        frontier = ([n for d in deps.values() for n in d.requires if _wanted(n)]
                    if follow else [])
        depth = 0
        while frontier and depth < 12:
            nxt: list[str] = []
            for name in frontier:
                if name in deps:
                    continue
                found = next((d / name for d in pkg_dirs if (d / name).is_dir()), None)
                mk = next(found.glob("*.mk"), None) if found else None
                if mk is None:
                    continue
                info = parse_mk(mk)
                ver = info.get("version", "")
                dep = Dep(name=name, version="?" if ("$(" in ver or not ver) else ver,
                          site=info.get("site", ""), license=info.get("license", ""),
                          origin=f"{found.parent.name}/{name} (transitive)",
                          requires=info.get("requires", "").split(),
                          requires_if=info.get("requires_if", "").split())
                dep.source = info.get("source") or ""
                for hp in found.glob("*.hash"):
                    hashes = parse_hash(hp)
                    if dep.source and dep.source in hashes:
                        dep.sha256 = hashes[dep.source]
                deps[name] = dep
                nxt.extend(n for n in dep.requires if _wanted(n))
            frontier, depth = nxt, depth + 1
        direct = sum(1 for d in deps.values() if "(transitive)" not in d.origin)
        if follow:
            scope = "python-only" if follow == "python" else "full"
            notes.append(f"dependency graph ({scope}) closed at depth {depth}: {direct} "
                         f"selected directly, {len(deps) - direct} pulled in transitively"
                         + ("" if enabled is not None else
                            " (unconditional edges only — no resolved .config supplied, "
                            "so conditional dependencies are listed but not followed)"))
        else:
            notes.append(f"{direct} packages selected directly; transitive chain not "
                         f"followed (pass follow=True, ideally with a resolved .config)")
    else:
        notes.append("no buildroot tree found above the target")

    # Python pins — a fallback, and a cross-check where an OS tree exists
    for req in list(repo.glob("requirements*.txt")) + list(repo.glob("*/requirements*.txt")):
        for line in req.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _REQ_PIN.match(line)
            if not m:
                continue
            name, ver = m.group(1).lower(), m.group(2)
            key = f"python-{name}"
            if key in deps:
                if deps[key].version != ver:
                    notes.append(f"version disagreement: {key} is {deps[key].version} in "
                                 f"buildroot but {ver} in {req.name}")
                continue
            deps.setdefault(name, Dep(name=name, version=ver, origin=req.name,
                                      site=f"https://pypi.org/project/{name}/{ver}/",
                                      source=f"{name}-{ver}.tar.gz"))
    return sorted(deps.values(), key=lambda d: d.name), notes


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def bind_libs(deps: list[Dep], libs: Path | None) -> list[Dep]:
    """Match each dependency to something the operator put in --libs.

    Accepts an archive (verified against the pinned sha256 when the target ships
    one) or an already-unpacked directory (version-matched by name only — there
    is nothing to hash). A file whose hash does NOT match is reported as such and
    never silently used: wrong bytes are worse than no bytes, because a finding
    written against them would cite source the target does not ship.
    """
    if libs is None or not libs.is_dir():
        return deps
    entries = list(libs.iterdir())
    by_name = {e.name: e for e in entries}
    for d in deps:
        cand = None
        if d.source and d.source in by_name:
            cand = by_name[d.source]
        if cand is None:                      # fall back to <name>-<version>.* / dirs
            stem = f"{d.name}-{d.version}"
            alt = f"{d.name.replace('python-', '')}-{d.version}"
            for e in entries:
                if e.name in (stem, alt) or e.name.startswith((stem + ".", alt + ".")):
                    cand = e
                    break
        if cand is None:
            continue
        if cand.is_dir():
            # The directory name is whatever the operator typed. Ask the package
            # what it actually is: a `pillow-ep-10.3.0/` copied out of
            # site-packages turned out to contain Pillow 12.3.0, and binding it
            # on the strength of its name would have had findings cite code two
            # major versions away from what the device runs.
            _, declared, why = identify(cand)
            if declared and declared != d.version:
                d.status = "version-mismatch"
                d.note = (f"directory is named for {d.version} but {why} declares "
                          f"{declared}; the target pins {d.version}")
                continue
            d.local = cand
            d.status = "identified" if declared else "name-matched"
            d.note = (f"{why} confirms {declared}" if declared else
                      "matched on directory name only — nothing inside declares a "
                      "version, so this is the weakest binding here")
            continue
        got = sha256_file(cand)
        if d.sha256 and got == d.sha256:
            d.local, d.status = cand, "verified"
        elif d.sha256:
            d.status, d.note = "hash-mismatch", f"expected {d.sha256[:16]}…, got {got[:16]}…"
        else:
            _, declared, why = identify(cand)
            if declared and declared != d.version:
                d.status = "version-mismatch"
                d.note = f"{why} declares {declared}; the target pins {d.version}"
                continue
            d.local, d.status = cand, "unverified"
            d.note = (f"no pinned hash in the target; {why} declares {declared}"
                      if declared else
                      f"no pinned hash in the target; sha256 of supplied file is {got}")

    # Second pass: whatever the filename convention missed, ask the package who
    # it is. `PIL-10.3.0/` is Pillow 10.3.0 is buildroot's `python-pillow-ep` —
    # three names, one library, and only the package itself can say so.
    for entry, dep, why in match_by_identity(deps, libs):
        if dep is None:
            continue
        if entry.is_dir():
            dep.local, dep.status = entry, "identified"
        else:
            got = sha256_file(entry)
            if dep.sha256 and got != dep.sha256:
                dep.status = "hash-mismatch"
                dep.note = f"identity matches but bytes do not: {why}"
                continue
            dep.local = entry
            dep.status = "verified" if dep.sha256 else "identified"
        dep.note = why
    return deps


def _common_root(names: list[str]) -> str:
    """The single top-level directory every member shares, or "".

    An sdist is conventionally `embit-0.8.0/src/embit/psbt.py` — the archive
    carries its own version-named root. Unpacking that inside our own
    `<pkg>-<version>/` wrapper produced
    `vendor/python-embit-0.8.0/embit-0.8.0/src/embit/psbt.py`: four levels before
    any source. On one run the model never found it, guessed
    `vendor/embit-0.8.0/psbt.py`, and cited line numbers in a file it had not
    opened. Strip the redundant level, as `tar --strip-components=1` would.
    """
    roots = set()
    for n in names:
        parts = Path(n.replace("\\", "/")).parts
        if not parts:
            return ""
        roots.add(parts[0])
        if len(roots) > 1:
            return ""
    if len(roots) != 1:
        return ""
    root = roots.pop()
    # A tarball normally lists its root directory as a member in its own right,
    # so "an entry equal to the root" does NOT mean this is a single-file
    # archive — checking that was why the first version never stripped anything.
    # Require instead that something actually lives beneath the root.
    if not any(n.replace("\\", "/").startswith(root + "/") for n in names):
        return ""
    return root


def _import_root(tree: Path, dep: Dep) -> Path:
    """Shallowest directory under `tree` holding importable source.

    What the model needs to cite is `.../src/embit/`, not the sdist root two
    levels above it full of setup.py and egg-info.
    """
    stem = normalize_name(dep.name).replace("-", "_")
    for cand in (tree / "src" / stem, tree / stem,
                 tree / "src" / stem.replace("_", ""), tree / stem.replace("_", "")):
        if cand.is_dir():
            return cand
    # Fall back to the shallowest directory containing any source file.
    best = tree
    try:
        for p in sorted(tree.rglob("*.py"), key=lambda q: len(q.parts))[:1]:
            best = p.parent
    except OSError:
        pass
    return best


def extract(deps: list[Dep], dest: Path) -> list[Dep]:
    """Unpack verified archives into `dest/<name>-<version>/`, once.

    Members escaping the destination are skipped rather than trusted — these are
    archives named by a file inside the audited tree, so they get the same
    suspicion as everything else here.
    """
    dest.mkdir(parents=True, exist_ok=True)
    for d in deps:
        if d.local is None:
            continue
        if d.local.is_dir():
            d.root = _rel_vendor(_import_root(d.local, d), dest)
            continue
        out = dest / f"{d.name}-{d.version}"
        if out.is_dir():
            d.local = out
            d.root = _rel_vendor(_import_root(out, d), dest)
            continue
        try:
            if d.local.name.endswith(".zip"):
                with zipfile.ZipFile(d.local) as z:
                    def _zip_ok(info) -> bool:
                        n = Path(info.filename)
                        if n.is_absolute() or ".." in n.parts:
                            return False
                        # zipfile does not recreate symlinks, but a symlink
                        # entry is still a pointer to a path outside the tree;
                        # drop it (and any device/special entry) the way tar's
                        # "data" filter does on the tar path below.
                        mode = info.external_attr >> 16
                        if mode and stat.S_ISLNK(mode):
                            return False
                        if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                            return False
                        return True
                    names = [n for n in z.namelist()
                             if _zip_ok(z.getinfo(n))]
                    strip = _common_root(names)
                    z.extractall(out, members=names)
            else:
                with tarfile.open(d.local) as t:
                    members = [m for m in t.getmembers() if not Path(m.name).is_absolute()
                               and ".." not in Path(m.name).parts]
                    strip = _common_root([m.name for m in members])
                    # The name check above misses symlinks pointing outside the
                    # destination; tarfile's "data" filter rejects those, plus
                    # devices and setuid bits. Available from 3.12.
                    try:
                        t.extractall(out, members=members, filter="data")
                    except TypeError:
                        t.extractall(out, members=members)
            if strip and (out / strip).is_dir():
                _lift(out / strip, out)
            d.local = out
            d.root = _rel_vendor(_import_root(out, d), dest)
        except Exception as e:                # a corrupt archive must not kill the run
            d.status, d.note = "extract-failed", f"{type(e).__name__}: {e}"
    return deps


def _lift(inner: Path, out: Path) -> None:
    """Move `inner`'s children up into `out`, then remove `inner`."""
    import shutil
    for child in list(inner.iterdir()):
        target = out / child.name
        if target.exists():                   # name clash: leave the tree as-is
            return
        shutil.move(str(child), str(target))
    try:
        inner.rmdir()
    except OSError:
        pass


def _rel_vendor(path: Path, dest: Path) -> str:
    """Express a path under the vendor root the way the model must cite it."""
    try:
        return "vendor/" + path.relative_to(dest).as_posix()
    except ValueError:
        return ""


def render_manifest(deps: list[Dep], notes: list[str], libs: Path | None) -> str:
    """audit-notes/dependencies.md — what is in the TCB, and what we can read."""
    counts: dict[str, int] = {}
    for d in deps:
        counts[d.status] = counts.get(d.status, 0) + 1
    lines = ["# Dependency manifest (harness-generated)", ""]
    lines.append(f"- Supplied library directory: `{libs}`" if libs
                 else "- Supplied library directory: **none** (`--libs` not given)")
    lines.append(f"- Dependencies resolved: {len(deps)} — "
                 + (", ".join(f"{v} {k}" for k, v in sorted(counts.items())) or "none"))
    for n in notes:
        lines.append(f"- {n}")
    lines += ["",
              "**A defect must not be claimed from the absence of a check in the target "
              "when the layer below it is unreadable** — that is `UNVERIFIED`, naming the "
              "row here that would settle it.",
              "",
              "`readable at` is the exact path prefix to cite. Open those files with "
              "`read_file` / `grep` before claiming anything about what a library does. "
              "A citation into a path that does not exist is worse than no citation at "
              "all, because it reads as evidence — reconstruct nothing from memory.",
              "",
              "| package | version | status | readable at | pinned sha256 | profiles |",
              "|---|---|---|---|---|---|"]
    for d in deps:
        lines.append(f"| `{d.name}` | {d.version or '?'} | {d.status} "
                     f"| {('`' + d.root + '/`') if d.root else '—'} "
                     f"| `{d.sha256[:16] + '…' if d.sha256 else '—'}` "
                     f"| {', '.join(d.profiles) or d.origin} |")
    unreadable = [d for d in deps if not d.readable]
    if unreadable:
        lines += ["", "## Not readable in this run", "",
                  "Every check these libraries perform on the target's behalf is invisible "
                  "to this audit. Supply them via `--libs` to close the gap.", ""]
        for d in unreadable:
            want = d.source or f"{d.name}-{d.version}"
            lines.append(f"- `{d.name}` {d.version} — expected `{want}`"
                         + (f" ({d.note})" if d.note else ""))
    return "\n".join(lines) + "\n"


def chain(deps: list[Dep], root: str, _seen: set[str] | None = None,
          _depth: int = 0) -> list[tuple[int, Dep | str]]:
    """Depth-first walk from one package to the bottom of its dependency chain.

    A cryptographic primitive is only as safe as the way it is called, so an
    audit of `embit` that stops at `embit` has not finished: the question of
    which secp256k1 backend the image actually builds is answered further down.
    Each level reports whether its source is readable, because the chain stops
    being auditable at the first level that is not — and that stopping point is
    the honest limit of any claim made about the layers below it.
    """
    by = {d.name: d for d in deps}
    _seen = set() if _seen is None else _seen
    if root in _seen or _depth > 12:
        return [(_depth, f"{root} (cycle)")] if root in _seen else []
    _seen.add(root)
    d = by.get(root)
    if d is None:
        return [(_depth, root)]          # named but not resolvable — a leaf
    out: list[tuple[int, Dep | str]] = [(_depth, d)]
    for req in d.requires:
        out.extend(chain(deps, req, _seen, _depth + 1))
    return out


def render_chain(deps: list[Dep], roots: list[str]) -> str:
    lines = ["", "## Dependency chains", "",
             "A library that is safe in isolation can still be used unsafely, so a "
             "chain is only audited to the depth at which its source is readable. "
             "The first `[unreadable]` below is where any claim about the layers "
             "beneath it becomes `UNVERIFIED`.", ""]
    for root in roots:
        rows = chain(deps, root)
        if len(rows) <= 1 and not any(isinstance(r[1], Dep) for r in rows):
            continue
        # A buildroot python-* package usually declares no DEPENDENCIES at all —
        # a Python package states its own requirements in setup.py/pyproject,
        # which is only readable once --libs supplies the source. Saying "depth
        # 0" without saying why would read as "nothing below here", which is the
        # exact false confidence this whole module exists to prevent.
        head = rows[0][1]
        if len(rows) == 1 and isinstance(head, Dep) and not head.requires:
            lines.append("```")
            mark = "readable" if head.readable else "unreadable"
            lines.append(f"{head.name} {head.version}  [{mark}]")
            lines.append(f"  └─ (no dependencies declared by the build system; "
                         f"{'read its own metadata for the real chain' if head.readable else 'supply source via --libs to read its own metadata'})")
            lines.append("```")
            lines.append("")
            continue
        lines.append("```")
        for depth, item in rows:
            pad = "  " * depth + ("└─ " if depth else "")
            if isinstance(item, str):
                lines.append(f"{pad}{item}  [not resolvable]")
            else:
                mark = {"verified": "[verified]", "version-matched": "[readable]",
                        "unverified": "[readable, unhashed]"}.get(item.status, "[unreadable]")
                lines.append(f"{pad}{item.name} {item.version}  {mark}")
        lines.append("```")
        lines.append("")
    return chr(10).join(lines)


# ---------------------------------------------------------------- identify ---
# Name matching alone is brittle. A directory copied straight out of site-packages
# is named for the IMPORT name (`PIL`), the buildroot package is named for the
# vendor's variant (`python-pillow-ep`), and the distribution calls itself
# `pillow` — three names for one library, none of them equal. So read what the
# package says about itself instead of trusting what it was filed under.

_PEP503 = re.compile(r"[-_.]+")
_META_NAME = re.compile(r"^Name:\s*(.+?)\s*$", re.M | re.I)
_META_VER = re.compile(r"^Version:\s*(.+?)\s*$", re.M | re.I)
_PY_NAME = re.compile(r"""^\s*name\s*=\s*['"]([^'"]+)['"]""", re.M)
_PY_VER = re.compile(r"""^\s*version\s*=\s*['"]([^'"]+)['"]""", re.M)
_DUNDER_VER = re.compile(r"""^__version__\s*=\s*['"]([^'"]+)['"]""", re.M)

# Where a package states its identity, strongest evidence first.
_META_FILES = ("PKG-INFO", "METADATA")
_BUILD_FILES = ("pyproject.toml", "setup.py", "setup.cfg")
_VER_FILES = ("_version.py", "version.py", "__init__.py")


def _same_dep_name(a: str, b: str) -> bool:
    """Do these two normalized names denote the same dependency?

    A raw substring test (`"lib" in "libuv"`) bound a dependency to any
    candidate whose name merely contained it — `lib` matched `libuv`, `libpng`,
    `libsecp256k1`, silently vendoring the wrong package. Compare on token
    boundaries: exact equality, or one name's hyphen-separated tokens appearing
    as a contiguous run in the other (so `libsecp256k1` still matches
    `trezor-libsecp256k1`, but `lib` matches only a `lib` token)."""
    if a == b:
        return True
    ta, tb = a.split("-"), b.split("-")
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if not short:
        return False
    return any(long_[i:i + len(short)] == short
               for i in range(len(long_) - len(short) + 1))


def normalize_name(name: str) -> str:
    """PEP 503 normalisation, minus the packaging conventions around it.

    Buildroot prefixes `python-`; SeedSigner suffixes its Pillow fork `-ep`. Both
    are packaging decoration, not identity.
    """
    n = _PEP503.sub("-", name.strip().lower())
    if n.startswith("python-"):
        n = n[len("python-"):]
    return n.removesuffix("-ep")


def _identify_text(text: str, kind: str) -> tuple[str, str, str]:
    if kind in _META_FILES:
        n, v = _META_NAME.search(text), _META_VER.search(text)
        if n and v:
            return n.group(1), v.group(1), f"{kind} Name/Version"
    if kind in _BUILD_FILES:
        n, v = _PY_NAME.search(text), _PY_VER.search(text)
        if n:
            return n.group(1), (v.group(1) if v else ""), f"{kind} name/version"
    m = _DUNDER_VER.search(text)
    if m:
        return "", m.group(1), f"{kind} __version__"
    return "", "", ""


def identify(path: Path) -> tuple[str, str, str]:
    """-> (declared name, declared version, what said so). Blanks when silent."""
    try:
        if path.is_dir():
            for kind in _META_FILES + _BUILD_FILES:
                for cand in list(path.glob(kind)) + list(path.glob(f"*.*-info/{kind}")):
                    n, v, why = _identify_text(
                        cand.read_text(encoding="utf-8", errors="replace")[:20000], kind)
                    if n or v:
                        return n, v, why
            # An unpacked package directory has no metadata of its own — the
            # dist-info sits beside it in site-packages and does not travel. The
            # dunder is all that is left, and it is weaker: it gives a version
            # but never a name.
            for kind in _VER_FILES:
                cand = path / kind
                if cand.is_file():
                    n, v, why = _identify_text(
                        cand.read_text(encoding="utf-8", errors="replace")[:20000], kind)
                    if v:
                        return n, v, why
            return "", "", ""

        if path.name.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
                for kind in _META_FILES + _BUILD_FILES:
                    for nm in names:
                        if nm.rsplit("/", 1)[-1] == kind and nm.count("/") <= 2:
                            n, v, why = _identify_text(
                                z.read(nm).decode("utf-8", "replace")[:20000], kind)
                            if n or v:
                                return n, v, why
            return "", "", ""

        with tarfile.open(path) as t:
            members = t.getnames()
            for kind in _META_FILES + _BUILD_FILES:
                for nm in members:
                    if nm.rsplit("/", 1)[-1] == kind and nm.count("/") <= 2:
                        f = t.extractfile(nm)
                        if f is None:
                            continue
                        n, v, why = _identify_text(
                            f.read(20000).decode("utf-8", "replace"), kind)
                        if n or v:
                            return n, v, why
    except Exception:
        return "", "", ""
    return "", "", ""


def match_by_identity(deps: list[Dep], libs: Path) -> list[tuple[Path, Dep, str]]:
    """Pair leftover library entries with unbound dependencies, by declared identity.

    Deliberately conservative. The version must match exactly, because a library
    at the wrong version proves nothing about the one the target ships. An entry
    that could be two different dependencies is left unbound rather than guessed
    at — a wrong pairing would have a finding cite code the device never runs.
    """
    out: list[tuple[Path, Dep, str]] = []
    unbound = [d for d in deps if not d.readable and d.version and d.version != "?"]
    for entry in sorted(libs.iterdir()):
        if any(e[0] == entry for e in out):
            continue
        name, ver, why = identify(entry)
        if not ver:
            continue
        cands = []
        for d in unbound:
            if d.version != ver or any(e[1] is d for e in out):
                continue
            dn = normalize_name(d.name)
            # With a declared name, compare identities. Without one (a bare
            # package dir), fall back to the directory's own name — still better
            # than the filename convention, since the version now agrees too.
            cn = normalize_name(name or entry.name.split("-")[0])
            if _same_dep_name(cn, dn):
                cands.append(d)
        if len(cands) == 1:
            out.append((entry, cands[0],
                        f"{why}: declares {name or entry.name} {ver}"))
        elif len(cands) > 1:
            out.append((entry, None,
                        f"ambiguous — {ver} matches "
                        + ", ".join(c.name for c in cands)))
    return out
