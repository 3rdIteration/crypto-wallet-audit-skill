#!/usr/bin/env python3
"""run_shell is read-only: search and read commands, never code.

The model used to run Python in the sandbox -- one-liners that imported the
target's modules, heredoc scripts of its own, the target's test suite. The
container has no network and mounts the target noexec, but an interpreter
needs no exec bit: the target's own code ran, and that is too much attack
surface to give a hostile repository. So run_shell takes a fixed set of
commands that read, search and summarise files, and refuses everything that
interprets or launches something: no python/node/perl/awk/sh, no scripts,
no `./x` or `/path/x`, no `$(...)`, backticks, process substitution,
heredocs, redirection into files, backgrounding or `xargs`, and none of the
flags that make an allowed tool run a program (`find -exec`, `rg --pre`,
`sort --compress-program`, sed's `e` command, ...).

An allowlist, not a denylist: a command nobody thought of is refused. The
sandbox stays as the second layer.
"""

from __future__ import annotations

import re
import shlex

#: Read, search and summarise. Nothing here interprets a program or starts one
#: given the flag checks below. No binary PARSER either (objdump, readelf, nm,
#: size, file, strings, dropped 2026-11-08): a crafted binary that exploits one
#: is the likeliest way left to run code. Binaries are listed, not inspected
#: (binaries.py). xxd/od/hexdump only print bytes.
ALLOWED = frozenset("""
    rg grep egrep fgrep cat head tail sed wc ls find sort uniq cut tr nl tac
    rev paste join comm column fold expand unexpand fmt stat du diff cmp
    xxd od hexdump md5sum sha1sum sha256sum
    sha512sum b2sum basename dirname realpath readlink pwd echo printf true
    false test [ seq tree cd
""".split())

#: Flags that make an allowed command run another program or write files.
_BAD_FLAGS = {
    "find": re.compile(r"^-(exec|execdir|ok|okdir|delete|fprint\w*|fprintf|fls)$"),
    "rg": re.compile(r"^(--pre(-glob)?(=.*)?|-z|--search-zip"
                     r"|--hostname-bin(=.*)?)$"),
    "sort": re.compile(r"^(--compress-program(=.*)?|-o|--output(=.*)?)$"),
    "tree": re.compile(r"^(-o|--fromfile)$"),
    # GNU diff --pipe=CMD (and -| CMD) feeds each file through an external
    # program before comparing: an exec flag on an allowed command.
    "diff": re.compile(r"^(--pipe(=.*)?|-\|)$"),
}

#: Commands whose second file operand is an OUTPUT file (`uniq IN OUT`,
#: `xxd -r IN OUT`): at most one operand.
_ONE_OPERAND = frozenset({"uniq", "xxd"})

#: sed: print-only scripts. An address (N, $, /re/, N,M, /a/,/b/) then p or =,
#: separated by ; -- the `sed -n '120,180p' file` the models use. Anything else
#: (s///e, w, e, r, -i) is refused.
_SED_ADDR = r"(?:\d+|\$|/(?:\\.|[^/\\])*/)"
_SED_SCRIPT = re.compile(
    rf"^\s*(?:{_SED_ADDR}(?:\s*,\s*{_SED_ADDR})?\s*[p=]\s*;?\s*)+$")

#: Redirections that only throw output away or merge it.
_HARMLESS_REDIRECT = re.compile(r"\s*(?:\d?>&\d|\d?>\s*/dev/null)")

_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ASSIGNED_NAME = re.compile(r"(?:^|[\s;&|])([A-Za-z_][A-Za-z0-9_]*)=")
_EXPANSION = re.compile(r"\$\{?[#!]?([A-Za-z_][A-Za-z0-9_]*)")
_SYSTEM_PATH = re.compile(r"(?:^|[\s=:'\"])/(?:proc|sys)(?:/|\b)|environ\b")
#: Variables that change what runs or how.
_DANGER_VARS = re.compile(r"^(PATH|LD_\w+|BASH_ENV|ENV|IFS|PS4|PROMPT_COMMAND|"
                          r"PYTHON\w*|NODE_\w+|PERL\w*|GIT_\w+|SHELLOPTS|BASHOPTS)=")

DESCRIPTION = (
    "Read-only: run_shell takes search and read commands only, never code. "
    "Allowed: rg, grep, cat, head, tail, sed -n 'A,Bp', wc, ls, find (no "
    "-exec/-delete), sort, uniq, cut, tr, diff, cmp, stat, du, xxd, od, "
    "sha256sum, echo, printf, cd, joined with "
    "|, &&, || or ;. Refused: every interpreter and shell (python, node, perl, "
    "awk, bash, sh), scripts and paths to programs, $(...) and backticks, "
    "heredocs, writing files, xargs, git, and binary parsers (objdump, readelf, "
    "nm, file, strings): binaries are not inspected; the harness lists them in "
    "the report. To see what code does, read it.")


def _refuse(why: str) -> str:
    return (f"REFUSED: {why}. run_shell is read-only -- search and read "
            f"commands only; no code runs here, not even a one-line script. Read "
            f"the code (read_file, grep, quote_file) and reason about it instead.")


def check(command: str) -> str | None:
    """None when `command` may run; otherwise the refusal to return."""
    cmd = str(command or "")
    if not cmd.strip():
        return _refuse("empty command")
    if "\n" in cmd.strip() or "\r" in cmd:
        return _refuse("multi-line commands (scripts, heredocs) are not allowed")
    if "`" in cmd or "$(" in cmd or "<(" in cmd or ">(" in cmd:
        return _refuse("command substitution is not allowed")
    if "<<" in cmd:
        return _refuse("heredocs are not allowed")
    # The process environment holds what the model must never see (an API
    # key, tokens): no expansion of a variable the command did not set itself,
    # and no /proc or /sys (/proc/<pid>/environ is the same environment).
    assigned = set(_ASSIGNED_NAME.findall(cmd))
    for name in _EXPANSION.findall(cmd):
        if name not in assigned:
            return _refuse(f"${name} is not allowed: only variables this command sets "
                           f"itself may be expanded")
    # `//proc` and `/./proc` open the same files as `/proc`: collapse repeated
    # separators (with optional dot segments) before the system-path check,
    # or the block is bypassed by spelling.
    if _SYSTEM_PATH.search(re.sub(r"/(?:\.*/)+", "/", cmd)):
        return _refuse("/proc, /sys and environment files are not allowed")
    stripped = _HARMLESS_REDIRECT.sub(" ", cmd)
    try:
        lex = shlex.shlex(stripped, posix=True, punctuation_chars="|&;<>()")
        lex.whitespace_split = True
        lex.commenters = ""
        tokens = list(lex)
    except ValueError as e:
        return _refuse(f"could not parse the command ({e})")
    segments, cur = [], []
    for tok in tokens:
        if tok in ("|", "||", "&&", ";"):
            segments.append(cur)
            cur = []
        elif tok and set(tok) <= set("|&;<>()"):
            return _refuse(f"`{tok}` is not allowed (only |, &&, || and ; join "
                           f"commands; no redirection into files, no subshells, "
                           f"no background jobs)")
        else:
            cur.append(tok)
    segments.append(cur)
    for seg in segments:
        if not seg:
            continue
        # standalone assignments (`EX="-g !x"`) are data; a prefix assignment
        # (`X=1 cmd`) changes how cmd runs and is refused
        if all(_ASSIGN.match(w) for w in seg):
            bad = [w for w in seg if _DANGER_VARS.match(w)]
            if bad:
                return _refuse(f"setting {bad[0].split('=')[0]} is not allowed")
            continue
        if _ASSIGN.match(seg[0]):
            return _refuse("environment assignments before a command are not allowed")
        prog = seg[0]
        if "/" in prog or "\\" in prog or prog.startswith(("$", "~", ".")):
            return _refuse(f"`{prog}`: only the listed commands run, by name, never "
                           f"a script or a path to a program")
        if prog not in ALLOWED:
            return _refuse(f"`{prog}` is not on the read-only list")
        bad = _BAD_FLAGS.get(prog)
        if bad is not None:
            hit = next((a for a in seg[1:] if bad.match(a)), None)
            if hit:
                return _refuse(f"`{prog} {hit}` can run a program or write a file")
        if prog in _ONE_OPERAND:
            operands = [a for a in seg[1:] if not a.startswith("-")]
            if len(operands) > 1:
                return _refuse(f"`{prog}` with a second file operand writes that file")
        if prog == "sed":
            why = _check_sed(seg[1:])
            if why:
                return _refuse(why)
    return None


def _check_sed(args: list[str]) -> str | None:
    scripts, quiet, i = [], False, 0
    while i < len(args):
        a = args[i]
        if a in ("-n", "--quiet", "--silent"):
            quiet = True
        elif a in ("-e", "--expression"):
            i += 1
            scripts.append(args[i] if i < len(args) else "")
        elif a.startswith("--expression="):
            scripts.append(a.split("=", 1)[1])
        elif a.startswith("-") and a not in ("-E", "-r", "-s", "-u", "-z", "--"):
            if re.match(r"^-[nErsuz]+$", a):
                quiet = quiet or "n" in a
            else:
                return f"`sed {a}` is not allowed (no in-place edits, no script files)"
        elif not scripts:
            scripts.append(a)
        i += 1
    if not quiet:
        return "sed is allowed as `sed -n 'A,Bp' file` (print lines) only"
    for s in scripts:
        if not _SED_SCRIPT.match(s):
            return (f"sed script `{s}` is not allowed: only line printing "
                    f"(`120,180p`, `/re/p`, `$p`)")
    return None
