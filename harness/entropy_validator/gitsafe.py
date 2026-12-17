"""Run git against a hostile target with everything that could execute turned off.

The harness runs git on the host against the target: provenance (rev-parse,
status, ls-files), submodule fill, release worktrees. Git executes things a
repository can configure:

- core.fsmonitor in a repo's own .git/config runs a command on every `git
  status`; hooks run on checkout; filter drivers (filter.<name>.smudge/clean,
  bound by an attacker-controlled .gitattributes) run on checkout
- .gitmodules URLs are attacker-chosen: an ssh:// or git@host: URL makes the
  host's ssh client connect to the attacker and offer the user's keys, which
  identifies them; file:// and ext:: reach the local machine
- credential helpers and prompts answer whatever server asks

A freshly cloned repo cannot carry its own .git/config, but a target that
arrives as an archive can. Command-line -c beats every config file, includes
and all, so these overrides hold whatever the repo says.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

#: A hooks directory that does not exist: no hook can run. A fixed path under
#: this module's own directory (never created) rather than tempfile, so the
#: package stays importable with the standard library alone.
NO_HOOKS = str(Path(__file__).resolve().parent / "_nonexistent-hooks-dir")

#: Transports git may use, beyond https, when the operator opts in for a run
#: against a TRUSTED local tree. Colon-separated, e.g. "file" or "file:ssh".
#: Unset (the default) means https only. A hostile target never sets this.
PROTOCOL_ENV = "WALLET_AUDIT_GIT_PROTOCOLS"


def _extra_protocols() -> list[str]:
    return [p.strip().lower() for p in os.environ.get(PROTOCOL_ENV, "").split(":")
            if p.strip()]


def safe_opts() -> list[str]:
    opts = [
        "-c", "core.fsmonitor=false",
        "-c", f"core.hooksPath={NO_HOOKS}",
        "-c", "protocol.allow=never",           # every transport off ...
        "-c", "protocol.https.allow=always",    # ... except https
        "-c", "credential.helper=",              # empty value clears the helper list
        "-c", "core.askPass=",
        "-c", "core.sshCommand=false",           # belt and braces: ssh cannot connect
        "-c", "core.pager=cat",
        "-c", "submodule.recurse=false",
        "-c", "core.longpaths=true",
    ]
    for proto in _extra_protocols():
        if re.fullmatch(r"[a-z]+", proto):
            opts += ["-c", f"protocol.{proto}.allow=always"]
            if proto == "ssh":
                opts = [o for o in opts if o != "core.sshCommand=false"]
    return opts


#: Back-compat constant for callers/tests that read a static list (https-only).
SAFE_OPTS = safe_opts()

#: Config keys a repository can use to make git execute something or reach out.
HAZARD_RE = re.compile(
    r"^\s*(?:core\.(?:fsmonitor|hookspath|sshcommand|gitproxy|askpass|pager|editor"
    r"|attributesfile|excludesfile)|filter\.[^.]+\.(?:clean|smudge|process)"
    r"|diff\.[^.]+\.(?:textconv|command)|merge\.[^.]+\.driver|credential\..*"
    r"|include\.path|includeif\..*|uploadpack\..*|alias\..*|sequence\.editor"
    r"|gpg\.program|http\.proxy|url\..*\.insteadof)\s*=", re.I | re.M)


def env() -> dict:
    """The environment for a git child: no prompts, https only, no LFS fetch."""
    e = dict(os.environ)
    allow = ["https", *(p for p in _extra_protocols() if re.fullmatch(r"[a-z]+", p))]
    e.update(GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL=":".join(allow),
             GIT_PROTOCOL_FROM_USER="0", GIT_LFS_SKIP_SMUDGE="1",
             GCM_INTERACTIVE="never")
    e.pop("GIT_ASKPASS", None)
    e.pop("SSH_ASKPASS", None)
    return e


def _repo_config_text(repo: Path) -> str:
    cfg = Path(repo) / ".git" / "config"
    try:
        return cfg.read_text(encoding="utf-8", errors="replace") if cfg.is_file() else ""
    except OSError:
        return ""


def filter_overrides(repo: Path) -> list[str]:
    """Blank every filter driver the repo's config defines: -c cannot clear
    them in general, only by name, so the names come from the config itself.

    The subsection may be quoted (`[filter "x"]`) or bare (`[filter x]`, legal
    whenever the name has no whitespace) — matching only the quoted form let a
    hostile repo keep a live smudge/process driver."""
    names = set()
    for q, bare in re.findall(
            r'^\s*\[\s*filter\s+(?:"([^"]+)"|([A-Za-z0-9._-]+))\s*\]',
            _repo_config_text(repo), re.I | re.M):
        names.add(q or bare)
    out = []
    for n in sorted(names):
        out += ["-c", f"filter.{n}.smudge=", "-c", f"filter.{n}.clean=",
                "-c", f"filter.{n}.process=", "-c", f"filter.{n}.required=false"]
    return out


def hazards(repo: Path) -> list[str]:
    """Config lines in the repo's own .git/config that could make git execute
    something or reach out -- neutralised by SAFE_OPTS, reported so a human
    knows the target arrived with them."""
    text = _repo_config_text(repo)
    flat, section = [], ""
    for line in text.splitlines():
        m = re.match(r'^\s*\[\s*([^\]"\s]+)(?:\s+"([^"]*)"|\s+([A-Za-z0-9._-]+))?\s*\]', line)
        if m:
            sub = m.group(2) if m.group(2) is not None else m.group(3)
            section = m.group(1) + (f".{sub}" if sub is not None else "")
            continue
        m = re.match(r"^\s*([A-Za-z][\w-]*)\s*=", line)
        if m and section:
            flat.append(f"{section}.{m.group(1)} =")
    found = [f for f in flat if HAZARD_RE.search(f)]
    gitfile = Path(repo) / ".git"
    if gitfile.is_file():
        found.append(".git is a file pointing elsewhere (gitdir:)")
    return found


def cmd(repo, *args) -> list[str]:
    """`git -C repo <args>` with the overrides above."""
    return ["git", *safe_opts(), *filter_overrides(Path(repo)), "-C", str(repo), *args]
