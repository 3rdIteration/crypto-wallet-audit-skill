"""Pick the audit module (A-E) for a target, from what the target actually is.

`--module` is one value, so a batch over a folder of mixed targets audited
JavaCard applets against the MCU-firmware checklist unless the operator split
the folder by hand and remembered which was which.

Two sources, strongest first:

  1. `reference/DEVICE_PROFILES.md` — a maintained table mapping each known
     device to its audit-scope repos and its module(s). If the target's git
     origin or directory name matches a listed repo, the answer is not a guess:
     the spec already says which module that repo belongs to.
  2. Structural evidence — linker scripts and MCU vendor SDKs mean A, a
     JavaCard import means C, a buildroot/Yocto/Android tree means B, and so on.
     Weaker, and reported as such.

Nothing here guesses silently. Every decision carries the reason that produced
it, and an unconfident detection says so rather than picking a module and
letting a whole run proceed against the wrong checklist.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

MODULES = ("A", "B", "C", "D", "E")

#: A `Module(s)` cell like `A + D`, `B (scoped) + D`, `D (+B for app internals)`.
#: Only a leading standalone letter counts — the software-wallet table reuses
#: that column for prose, and prose must not be read as a module.
_LEAD_MODULE = re.compile(r"^([A-E])\b")
#: `org/repo` inside backticks, as the table writes audit scopes.
_SLUG = re.compile(r"`([A-Za-z0-9][\w.-]*/[\w.-]+)`")
_ORIGIN_SLUG = re.compile(r"[:/]([\w.-]+/[\w.-]+?)(?:\.git)?/?$")


@dataclass
class Pick:
    module: str = ""
    reason: str = ""
    confidence: str = "none"        # profile | structural | none
    candidates: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        return (f"{self.module or '?'} ({self.confidence}: {self.reason})"
                if self.module else f"undetermined ({self.reason})")


#: The role the table gives a repo inside a multi-repo scope cell. A row like
#: `A + C + D` spans three codebases and names which is which; taking the row's
#: first letter for every slug in it put the Keycard *applet* under the MCU
#: firmware module.
_ROLE_MODULE = (
    # Deliberately narrow. A bare `card` would match "microSD card" and a bare
    # `app` matches any repo whose NAME ends in -app, which is how the BitBox02
    # firmware first came out as D.
    (re.compile(r"applet|java\s*card|secure\s+element", re.I), "C"),
    (re.compile(r"firmware|device", re.I), "A"),
    (re.compile(r"companion|client|sdk|suite|bridge|\bcli\b", re.I), "D"),
)
_ALL_MODULES = re.compile(r"\b([A-E])\b")


def parse_device_profiles(text: str) -> dict[str, tuple[str, str]]:
    """-> {repo_slug_lower: (module_letter, device_name)}.

    Resolution is by specificity, because the same repo appears in more than one
    row: `keycard-tech/status-keycard` is one of three codebases under Keycard
    Shell (`A + C + D`) and the sole scope of Status Keycard standalone (`C`).
    The single-repo row is the authoritative statement about that repo.

    Ranked best-first:
      3  the row lists exactly one repo — it can only mean that repo
      2  the row lists one module — every repo in it shares that module
      1  the row names the repo's role, e.g. `(card applet)` -> C
      0  fall back to the row's leading letter
    """
    best: dict[str, tuple[int, str, str]] = {}
    mod_idx = 5                     # default column position of Module(s)
    for line in text.splitlines():
        if not line.startswith("|") or set(line.strip("| ")) <= set("-: "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        # Locate the Module(s) column from the header rather than trusting a
        # fixed index: a column added to the fleet table used to shift every
        # row's module cell and silently mislabel every pick.
        header_idx = next((i for i, c in enumerate(cells)
                           if c.lower().startswith("module")), None)
        if header_idx is not None and any(
                c.lower() in ("device", "project") for c in cells):
            mod_idx = header_idx
            continue                # this is the header row, not data
        if len(cells) <= mod_idx or cells[0] in ("#", ""):
            continue
        lead = _LEAD_MODULE.match(cells[mod_idx])
        if not lead:
            continue                      # TBD, or prose in the module column
        device, scope = cells[1], cells[2]
        letters = set(_ALL_MODULES.findall(cells[mod_idx]))
        slugs = _SLUG.findall(scope)
        for slug in slugs:
            key = slug.lower()
            if len(slugs) == 1:
                rank, letter = 3, lead.group(1)
            elif len(letters) == 1:
                rank, letter = 2, lead.group(1)
            else:
                # what the table says this particular repo is, from the note
                # written right after it
                # Only this repo's own note: the text between it and the next
                # backticked slug. A fixed-width window ran into the following
                # repo's role and filed the BitBox02 *firmware* under D because
                # the companion app was named a few characters later.
                after = scope.split(f"`{slug}`", 1)[-1].split("`", 1)[0]
                role = next((m for rx, m in _ROLE_MODULE
                             if rx.search(after) and m in letters), "")
                rank, letter = (1, role) if role else (0, lead.group(1))
            if rank > best.get(key, (-1,))[0]:
                best[key] = (rank, letter, device)
    return {k: (v[1], v[2]) for k, v in best.items()}


def origin_slug(origin: str) -> str:
    """`https://github.com/org/repo.git` -> `org/repo`."""
    m = _ORIGIN_SLUG.search((origin or "").strip())
    return m.group(1).lower() if m else ""


# ------------------------------------------------------------- structural ----
# Ordered: the first family whose evidence appears wins. C before A because a
# JavaCard applet tree also contains build files that look generically native.
_STRUCTURAL: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("C", "Java Card applet sources",
     ("*.java",),
     ("javacard.framework", "javacardx.", "APDU apdu", "extends Applet",
      "GlobalPlatform", "SELECT_APPLET")),
    ("A", "bare-metal / RTOS firmware",
     ("*.ld", "*.c", "*.h", "*.rs", "*.cpp", "*.hpp", "*.cc", "*.ino", "platformio.ini"),
     ("stm32", "nrf52", "esp_idf", "esp32", "FreeRTOS", "zephyr",
      "CMSIS", "K210", "atsamd", "vector_table", "__attribute__((section",
      "boardctl", "MICROPY_", "rp2040", "rp2350", "pico/stdlib", "pico_sdk",
      "hardware/gpio.h", "[env:", "framework = arduino")),
    ("B", "embedded Linux / Android image",
     ("*.mk", "*.bb", "*.bbappend", "*defconfig*", "*.py"),
     ("BR2_PACKAGE", "buildroot", "yocto", "bitbake", "LOCAL_MODULE",
      "AndroidManifest", "systemd", "/proc/cpuinfo", "raspberrypi")),
    ("D", "host-side companion software",
     ("package.json", "*.ts", "*.tsx", "*.kt", "*.swift", "*.py"),
     ("electron", "react-native", "hidapi", "webusb", "@ledgerhq",
      "udev", "TrezorConnect", "usb.core.find")),
    ("E", "software wallet holding its own keys",
     ("*.py", "*.ts", "*.java", "*.cs", "*.cpp", "*.dart"),
     ("wallet.dat", "electrum", "descriptor wallet", "keystore",
      "mnemonic", "seed phrase")),
)

_SKIP_DIRS = {".git", "node_modules", "__pycache__", "build", "dist",
              "target", "vendor", "third_party", "audit-notes"}
_MAX_FILES = 4000          # a 5 GB firmware tree must not turn this into a walk
_MAX_BYTES = 400_000


def _scan(repo: Path) -> dict[str, int]:
    """Count structural hits per module, reading a bounded slice of the tree."""
    import os
    hits = {m: 0 for m in MODULES}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames
                       if d not in _SKIP_DIRS and not d.startswith((".", "audit-notes"))]
        for fn in filenames:
            if seen >= _MAX_FILES:
                return hits
            p = Path(dirpath) / fn
            for letter, _why, globs, tokens in _STRUCTURAL:
                if not any(p.match(g) for g in globs):
                    continue
                seen += 1
                try:
                    if p.stat().st_size > _MAX_BYTES:
                        break
                    body = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    break
                low = body.lower()
                hits[letter] += sum(1 for t in tokens if t.lower() in low)
                break
    return hits


def detect(repo: Path, skill_root: Path, origin: str = "") -> Pick:
    """Decide the module for `repo`. Never raises; an undecided Pick is valid."""
    repo = Path(repo)
    try:
        profiles = parse_device_profiles(
            (Path(skill_root) / "reference" / "DEVICE_PROFILES.md")
            .read_text(encoding="utf-8"))
    except OSError:
        profiles = {}

    # 1. the target IS a listed audit-scope repo
    slug = origin_slug(origin)
    if slug and slug in profiles:
        letter, device = profiles[slug]
        return Pick(letter, f"{slug} is the audit scope for {device} "
                            f"in DEVICE_PROFILES", "profile")

    # 2. the directory (or origin) name matches a listed repo's name half
    name = repo.name.lower()
    by_repo_name: dict[str, list[tuple[str, str, str]]] = {}
    for s, (letter, device) in profiles.items():
        by_repo_name.setdefault(s.split("/")[-1], []).append((letter, device, s))
    for key in (slug.split("/")[-1] if slug else "", name):
        if not key:
            continue
        got = by_repo_name.get(key)
        if got and len({g[0] for g in got}) == 1:
            letter, device, s = got[0]
            return Pick(letter, f"directory name matches `{s}` ({device}) "
                                f"in DEVICE_PROFILES", "profile")

    # 3. structural evidence
    hits = _scan(repo)
    ranked = sorted(hits.items(), key=lambda kv: -kv[1])
    top, top_n = ranked[0]
    second_n = ranked[1][1] if len(ranked) > 1 else 0
    cands = [f"{k}={v}" for k, v in ranked if v]
    if top_n >= 3 and top_n >= second_n * 2:
        why = next(w for l, w, _g, _t in _STRUCTURAL if l == top)
        return Pick(top, f"{why} ({', '.join(cands)})", "structural", cands)
    if top_n:
        return Pick("", f"structural evidence is not decisive ({', '.join(cands)})",
                    "none", cands)
    return Pick("", "no device-profile match and no structural evidence", "none")
