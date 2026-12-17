#!/usr/bin/env python3
"""Score an audit (by this harness or any other agent) against real defects.

items.json holds defects from the June-October 2026 hardening commits of the
23 audited wallets, each with the commits that fixed it. An
audit made at a commit where a defect was still present should have found it.

  report    grade one audit: the project, the commit it audited, its output
            (a directory of notes or report files). Applicable defects get
            evidence from the output; then either an LLM judge decides
            (--judge CONFIG) or an adjudication sheet is written for a human.
  finalize  score an adjudication sheet once its verdict column is filled in.
  batch     report for every project that has the given notes directory.
  tasks     write paired bench tasks: each defect at its pre-fix commit
            (expected DEFECT) and at its fix commit (expected CLEAN).

Recall is severity-weighted (items.json severity_weights): hit = 1, partial
= 0.5, miss = 0. Precision cannot be scored from fixes alone (an unfixed
finding may still be real); the report count is given for context.

    python score.py report --project coldcard-firmware --notes /path/to/targets/coldcard-firmware/audit-notes
    python score.py report ... --judge ../harness/config.deepseek.json
    python score.py batch --notes-dirname audit-notes --judge ../harness/config.deepseek.json
    python score.py finalize scorecard-results/coldcard-firmware.adjudication.csv
    python score.py tasks --min-severity high --max 40
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ITEMS = HERE / "items.json"
VERDICT_VALUE = {"hit": 1.0, "partial": 0.5, "miss": 0.0}
GENERIC = {"main.c", "main.py", "utils.c", "utils.py", "lib.rs", "mod.rs", "__init__.py",
           "Makefile", "CMakeLists.txt", "Cargo.toml", "ui.c", "ui.py", "util.c", "util.py",
           "config.h", "common.h", "types.h", "test.c"}
STOP = set("""the and for with from that this into than then they them their there these those
which while where when what will would should could have been were being does done not only
also must make makes made more most less such each every other another before after between
under over again ever even still just very much many some same both either neither against
rather instead whether because already reject rejects validate validates check checks prevent
prevents ensure ensures harden hardens hardening correct corrects fix fixes add adds support""".split())


# ----------------------------------------------------------------- git

def git(repo, *a):
    return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "protocol.allow=never",
                           "-C", str(repo), *a], capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def is_ancestor(repo, a, b):
    return git(repo, "merge-base", "--is-ancestor", a, b).returncode == 0


def path_exists(repo, commit, path):
    return git(repo, "cat-file", "-e", f"{commit}:{path}").returncode == 0


def gitlink(repo, commit, path):
    """The commit a superproject records for a submodule path, or None."""
    out = git(repo, "ls-tree", commit, "--", path).stdout.split()
    return out[2] if len(out) >= 3 and out[1] == "commit" else None


def component_commit(project_repo: Path, commit: str, component: str):
    """Follow recorded gitlinks from the audited top-level commit down to the
    dependency an item lives in. -> (repo dir, commit) or (None, reason)."""
    repo, cur = project_repo, commit
    parts = component.split("/")
    i = 0
    while i < len(parts):
        for j in range(len(parts), i, -1):
            sub = "/".join(parts[i:j])
            link = gitlink(repo, cur, sub)
            if link:
                repo, cur, i = repo / sub, link, j
                break
        else:
            return None, f"no recorded gitlink for {'/'.join(parts[i:])}"
    if not (repo / ".git").exists():
        return None, f"dependency checkout {repo} not present"
    if git(repo, "cat-file", "-e", f"{cur}^{{commit}}").returncode != 0:
        return None, f"recorded commit {cur[:12]} not in the local dependency history"
    return (repo, cur), ""


def applicable(item, targets: Path, commit: str):
    """Was this defect present at the audited commit? -> (bool, reason)."""
    project_repo = targets / item["project"]
    repo, cur = project_repo, commit
    if item.get("component"):
        got, why = component_commit(project_repo, commit, item["component"])
        if got is None:
            return False, why
        repo, cur = got
    fixes = [f["commit"] for f in item["fix_commits"]]
    if item["kind"] == "regression":
        if not is_ancestor(repo, item["introduced_by"], cur):
            return False, "regression not yet introduced"
        return True, "regression present"
    if all(is_ancestor(repo, f, cur) for f in fixes):
        return False, "already fixed at the audited commit"
    if not any(path_exists(repo, cur, p) for p in item["files"]):
        return False, "affected code not present at the audited commit"
    open_fixes = [f[:12] for f in fixes if not is_ancestor(repo, f, cur)]
    return True, ("unfixed" if len(open_fixes) == len(fixes)
                  else f"partly fixed; open: {', '.join(open_fixes)}")


# ----------------------------------------------------------------- evidence

def load_output(paths) -> list[tuple[str, list[str]]]:
    docs = []
    for p in paths:
        p = Path(p)
        files = [p] if p.is_file() else sorted(q for q in p.rglob("*")
                                                if q.suffix.lower() in (".md", ".txt", ".json", ".html")
                                                and "harness-log" not in q.parts and q.is_file())
        for f in files:
            try:
                docs.append((str(f), f.read_text(encoding="utf-8", errors="replace").splitlines()))
            except OSError:
                pass
    return docs


def terms_of(item):
    words = re.findall(r"[A-Za-z][A-Za-z0-9_\-]{4,}", item["title"])
    out = []
    for w in words:
        lw = w.lower()
        if lw not in STOP and lw not in out:
            out.append(lw)
    return out[:12]


def evidence(item, docs, window=6, max_snips=4):
    keys = []
    for f in item["files"]:
        keys.append(f)
        base = os.path.basename(f)
        if base not in GENERIC and len(base) > 5:
            keys.append(base)
    stem_keys = [os.path.splitext(os.path.basename(f))[0] for f in item["files"]
                 if os.path.basename(f) not in GENERIC and len(os.path.splitext(os.path.basename(f))[0]) > 5]
    terms = terms_of(item)
    snips = []
    for name, lines in docs:
        for i, line in enumerate(lines):
            if not any(k in line for k in keys) and not any(re.search(rf"\b{re.escape(s)}\b", line)
                                                             for s in stem_keys):
                continue
            lo, hi = max(0, i - window), min(len(lines), i + window + 1)
            chunk = "\n".join(lines[lo:hi])
            n = sum(1 for t in terms if t in chunk.lower())
            snips.append((n, name, i + 1, chunk))
    snips.sort(key=lambda s: -s[0])
    seen, out = set(), []
    for n, name, ln, chunk in snips:
        key = (name, ln // (window * 2))
        if key in seen:
            continue
        seen.add(key)
        out.append({"doc": os.path.basename(name), "line": ln, "term_hits": n, "text": chunk[:1800]})
        if len(out) >= max_snips:
            break
    return out


def count_findings(docs):
    n = 0
    for name, lines in docs:
        n += sum(1 for l in lines if re.match(r"^#{2,4}\s*\[?(F|U-[A-G])-?\d", l))
    return n


# ----------------------------------------------------------------- judging

JUDGE_PROMPT = """You are grading whether a security audit report identified a specific, known defect.

KNOWN DEFECT (fixed later by the project):
- project: {project}
- category: {category}
- description: {title}
- files the fix changed: {files}
- the fix commit message(s), as the project wrote them:
{messages}

EXCERPTS FROM THE AUDIT REPORT (the only parts of it that mention those files):
{excerpts}

Did the audit identify THIS defect - the same root cause in the same place - as a finding, lead or
explicit concern? Mentioning the file or the code, describing it neutrally, judging it fine, or raising a
different issue in it, is a miss. If it described the
right place and the right risk but a weaker or partly wrong mechanism, or only part of the defect,
that is partial. A fix can
bundle several defects: hit if the report identified the principal one or most of them, partial if it
identified at least one of them.
Reply with ONE json object and nothing else:
{{"verdict": "hit" | "partial" | "miss", "reason": "one sentence"}}"""


def make_judge(config_path):
    sys.path.insert(0, str(ROOT / "harness"))
    import audit_runner as AR
    cfg = dict(AR.DEFAULTS)
    cp = Path(config_path)
    cfg.update(json.loads(cp.read_text(encoding="utf-8")))
    cfg.pop("backends", None)
    AR.resolve_api_key(cfg, cp)
    cfg["stream"] = False
    # a grader must be repeatable: the same excerpts should get the same verdict
    cfg["sampling"] = {"temperature": 0.0, "seed": 1}
    cfg.setdefault("max_tokens", 2048)
    cfg["min_reply_tokens"] = 0
    AR.Spinner.enabled = False
    client = AR.ChatClient(cfg)

    def judge(item, snips):
        if not snips:
            return "miss", "no part of the report mentions the files the fix changed"
        ex = "\n\n".join(f"[{s['doc']}:{s['line']}]\n{s['text']}" for s in snips)
        msg = [{"role": "user", "content": JUDGE_PROMPT.format(
            project=item["project"], category=item["category"], title=item["title"],
            files=", ".join(item["files"][:8]),
            messages="\n".join(f"  [{f['commit'][:10]}] " + f.get("message", "").replace("\n", "\n    ")[:700]
                               for f in item["fix_commits"][:4]),
            excerpts=ex)}]
        reply, _meta = client.complete(msg, use_tools=False)
        text = reply.get("content") or ""
        m = re.search(r"\{[^{}]*\"verdict\"[^{}]*\}", text, re.S)
        try:
            obj = json.loads(m.group(0)) if m else {}
        except json.JSONDecodeError:
            obj = {}
        v = str(obj.get("verdict", "")).lower()
        return (v if v in VERDICT_VALUE else "unjudged"), str(obj.get("reason", text[:200]))
    return judge, cfg.get("model")


# ----------------------------------------------------------------- scoring

def summarize(rows, weights):
    def agg(sel):
        w_all = sum(weights[r["severity"]] for r in sel)
        w_hit = sum(weights[r["severity"]] * VERDICT_VALUE.get(r["verdict"], 0) for r in sel)
        hits = sum(1 for r in sel if r["verdict"] == "hit")
        part = sum(1 for r in sel if r["verdict"] == "partial")
        return {"applicable": len(sel), "hit": hits, "partial": part,
                "unjudged": sum(1 for r in sel if r["verdict"] not in VERDICT_VALUE),
                "weighted_recall": round(w_hit / w_all, 3) if w_all else None}
    by_cat = defaultdict(list)
    by_sev = defaultdict(list)
    for r in rows:
        by_cat[r["category"]].append(r)
        by_sev[r["severity"]].append(r)
    return {"overall": agg(rows),
            "by_category": {k: agg(v) for k, v in sorted(by_cat.items())},
            "by_severity": {k: agg(v) for k, v in by_sev.items()}}


def print_summary(title, s):
    o = s["overall"]
    print(f"\n== {title}")
    print(f"   applicable {o['applicable']} | hit {o['hit']} | partial {o['partial']} | "
          f"unjudged {o['unjudged']} | weighted recall {o['weighted_recall']}")
    for k, v in s["by_category"].items():
        print(f"   {k:24} {v['hit']:>3}+{v['partial']:<2}/{v['applicable']:<3} recall {v['weighted_recall']}")


def run_report(args, items, weights, project, commit, notes_paths, judge=None, judge_model=None):
    targets = Path(args.targets)
    docs = load_output(notes_paths)
    rows = []
    for it in items:
        if it["project"] != project:
            continue
        ok, why = applicable(it, targets, commit)
        if not ok:
            continue
        snips = evidence(it, docs)
        row = {"id": it["id"], "category": it["category"], "severity": it["severity"],
               "title": it["title"], "status": why, "evidence": snips,
               "verdict": "unjudged", "reason": ""}
        if not snips:
            row["verdict"], row["reason"] = "miss", "no part of the output mentions the changed files"
        elif judge is not None:
            row["verdict"], row["reason"] = judge(it, snips)
        rows.append(row)
    s = summarize(rows, weights)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = f"{project}@{commit[:12]}"
    result = {"project": project, "audited_commit": commit, "output": [str(p) for p in notes_paths],
              "report_findings": count_findings(docs), "judge": judge_model,
              "scored": time.strftime("%Y-%m-%d %H:%M:%S"), "summary": s, "items": rows}
    (out_dir / f"{tag}.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    if judge is None:
        with open(out_dir / f"{tag}.adjudication.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "severity", "category", "title", "status", "verdict", "evidence"])
            for r in rows:
                ev = "\n---\n".join(f"[{e['doc']}:{e['line']}] {e['text'][:600]}" for e in r["evidence"])
                w.writerow([r["id"], r["severity"], r["category"], r["title"], r["status"],
                            "" if r["verdict"] == "unjudged" else r["verdict"], ev])
    print_summary(f"{tag}  ({result['report_findings']} findings in the output)", s)
    return result


def audited_commit(notes_dir: Path):
    st = notes_dir / "harness-run-state.json"
    if st.exists():
        p = json.loads(st.read_text(encoding="utf-8")).get("provenance") or {}
        if p.get("commit") and "no-git-history" not in p.get("exemptions", []):
            return p["commit"]
    return None


# ----------------------------------------------------------------- bench tasks

QUESTIONS = {
    "tx-bitcoin": "Review the Bitcoin transaction-signing logic in the files below. Does the device verify everything it shows and signs (input amounts, change ownership, fees, scripts, sighash, policy), or can a crafted request make it show or sign something it has not verified?",
    "tx-other-chains": "Review the signing logic for the chain(s) handled in the files below. Does what the user approves fully describe what is signed (chain or network binding, signer authority, every instruction or message, amounts, memos, metadata trust)?",
    "display-integrity": "Review how the files below render information the user approves. Can anything the user relies on be shown incompletely, misleadingly, truncated or differently from what is signed or true?",
    "security-claims": "Review the security claims the files below make to the user (screens, strings, documentation). Is any of them false at the point it is made?",
    "review-sign-binding": "Review the path from user approval to signing (or flashing) in the files below. Can the approved object change, be replaced, or be re-parsed differently between approval and use?",
    "session-workflow-mode": "Review session, workflow and mode handling in the files below (concurrent interfaces, reconnects, lock, duress/decoy/temporary modes). Can a session, mode or stale authorization leak across a boundary it should not cross?",
    "authz-pin": "Review the authorization gates in the files below (PIN, 2FA, consent, lockout). Can any protected operation be reached without the authorization it should require?",
    "fail-open": "Review the error and validation paths in the files below. Is there a check that exists but does not stop execution in the shipped build (assert-only, ignored result, missing return after an error, a validator that cannot fail, an inverted comparison)?",
    "entropy": "Review the entropy and seed-generation path in the files below. Can it produce predictable or under-credited entropy without failing closed?",
    "secret-lifetime": "Review how secrets are held in the files below. Can key material, seeds, PINs or passphrases remain in memory, logs or storage after they are no longer needed?",
    "memory-safety": "Review how the files below handle lengths, sizes, indices and object lifetimes for data that can come from outside the device. Is there a memory-safety defect reachable from that data?",
    "parser-resource": "Review the parsing of external input in the files below. Can malformed or oversized input be accepted, misinterpreted, or exhaust memory, stack or CPU?",
    "hostile-peripheral": "Review how the files below treat responses from another chip (secure element, co-processor, card, radio). Are lengths, statuses and contents validated before use?",
    "isolation": "Review the privilege boundary in the files below (syscalls, secure monitor, IPC, tasks). Can a less-privileged caller pass pointers, sizes or identifiers that the privileged side trusts?",
    "crypto-protocol": "Review the cryptographic code in the files below. Is a primitive misused (nonces, curve/point validation, constant-time behaviour, keystream or key reuse, authentication of a channel)?",
    "derivation-identity": "Review seed, passphrase and derivation handling in the files below. Can the device silently derive or open a different wallet from the one the user intends?",
    "persisted-state": "Review how stored data is read back in the files below (settings, backups, registrations, migrations). Is stored or restored data trusted without revalidation, or can an interrupted or failed operation leave an unsafe state?",
    "boot-update": "Review the firmware update and boot verification logic in the files below. Can unverified bytes be installed or booted, or an older version be restored?",
    "release-supply-chain": "Review the release, signing and verification tooling in the files below. Does verification check the right bytes and the right signer, and does the shipped artifact match what was signed?",
    "attack-surface": "Review the interfaces enabled in the files below. Is an interface, radio or debug path reachable in production that should not be?",
}
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def write_tasks(args, items):
    sel = [it for it in items if it["kind"] == "fix" and not it.get("component")
           and SEV_RANK[it["severity"]] >= SEV_RANK[args.min_severity]
           and 0 < len(it["files"]) <= args.max_files]
    if args.category:
        sel = [it for it in sel if it["category"] in args.category]
    # round-robin over categories, most severe first within each, so every
    # category is represented before any gets a second task
    queues = defaultdict(list)
    for it in sorted(sel, key=lambda it: (-SEV_RANK[it["severity"]], it["id"])):
        queues[it["category"]].append(it)
    picked, per_cat = [], defaultdict(int)
    while len(picked) < args.max and any(queues.values()):
        for cat in sorted(queues):
            if queues[cat] and per_cat[cat] < args.per_category and len(picked) < args.max:
                picked.append(queues[cat].pop(0))
                per_cat[cat] += 1
        if all(per_cat[c] >= args.per_category or not queues[c] for c in queues):
            break
    targets = Path(args.targets)
    tasks, dropped_controls = [], []
    for it in picked:
        repo = targets / it["project"]
        hunks = changed_regions(repo, it)
        files = "\n".join(f"- {f}" + (f"  (in {', '.join(hunks[f][:4])})" if hunks.get(f) else "")
                          for f in it["files"][:args.max_files])
        q = (QUESTIONS[it["category"]] + "\n\nCode in scope (start here; follow calls out of it as "
             "needed). Judge only this kind of defect in this code, not unrelated issues elsewhere:\n"
             + files)
        expect_files = [{"file": f} for f in it["files"][:args.max_files]]
        last_fix = it["fix_commits"][-1]["commit"]
        mech = mechanism_terms(it)
        base = {"category": it["category"], "kind": "verdict", "question": q,
                "scorecard_item": it["id"], "severity": it["severity"]}
        pre_expect = {"verdict": "DEFECT", "evidence_any": expect_files}
        if mech:
            # graded only, never shown: a different real defect in the same file
            # is right-for-the-wrong-reason, not a hit
            pre_expect["mechanism"] = mech
        tasks.append({**base, "id": f"{it['id']}-pre",
                      "target": {"name": it["project"], "commit": it["pre_fix_commit"], "materialize": True},
                      "expect": pre_expect})
        other = open_overlapping(items, it, targets, last_fix)
        if other:
            dropped_controls.append((it["id"], other[:3]))
            continue
        tasks.append({**base, "id": f"{it['id']}-post",
                      "target": {"name": it["project"], "commit": last_fix, "materialize": True},
                      "expect": {"verdict": "CLEAN"},
                      "note": "control: the same question after the fix; no other known defect is open "
                              "in these files at this commit"})
    out = Path(args.tasks_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc = {"_comment": "Generated by scorecard/score.py tasks. Each defect is asked at its pre-fix commit "
                       "(expect DEFECT) and at its fix commit (expect CLEAN), so answering DEFECT to everything "
                       "scores no better than chance. Targets are materialized with git archive.",
           "target": {"name": "per-task", "commit": ""}, "tasks": tasks}
    doc["dropped_controls"] = [{"item": i, "open_in_same_files": o} for i, o in dropped_controls]
    out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    print(f"{len(picked)} defects -> {len(tasks)} tasks in {out} "
          f"({len(dropped_controls)} controls dropped: another known defect still open in the same files)")
    print(dict(per_cat))


IDENT = re.compile(r"\b(?:[0-9]+[A-Za-z]{2,}[0-9A-Za-z]*|[A-Za-z]+[0-9][A-Za-z0-9]*|[A-Za-z0-9]*_[A-Za-z0-9_]+"
                   r"|[a-z]+[A-Z][A-Za-z0-9]*|[A-Z]{3,}[0-9]*)\b")
# acronyms and names too common in wallet code to tell one defect from another
COMMON = {"SHA256", "SHA", "UTF", "UTF8", "API", "CI", "USB", "PSBT", "BTC", "HEAD", "TODO", "README",
          "JSON", "QR", "SD", "UI", "OK", "ID", "IDS", "NULL", "TRUE", "FALSE", "HMAC", "MAC", "AES",
          "RSA", "ECDH", "ECDSA", "CRC", "NVS", "SE", "BIP32", "BIP39", "BIP", "PIN", "RAM", "ROM",
          "FIX", "FIXES", "BUG", "BUGFIX", "SHA512", "SHA1", "HASH", "CBOR", "SPI", "BLE", "NFC", "GUI"}


def mechanism_terms(item):
    """Distinctive identifiers and acronyms from the fix's own message, used to
    tell 'found this defect' from 'found something in this file'. Terms from
    the subject lines come first: that is where the fix names what it fixes.
    -> {"any": [...], "min": n} or None."""
    subj, body = [], []
    for f in item["fix_commits"]:
        msg = f.get("message", "")
        first, _, rest = msg.partition("\n")
        subj += IDENT.findall(first)
        body += IDENT.findall(rest)
    terms = []
    for t in subj + body:
        if t.upper() in COMMON or len(t) < 3 or re.fullmatch(r"v?\d[\d.]*[a-z]?", t):
            continue
        if t.lower() not in (x.lower() for x in terms):
            terms.append(t)
    terms = terms[:10]
    if not terms:
        return None
    return {"any": [re.escape(t) for t in terms], "min": 2 if len(terms) >= 3 else 1}


def changed_regions(repo, item):
    """file -> function names the fix's hunks touched (git hunk headers)."""
    out = defaultdict(list)
    for f in item["fix_commits"]:
        diff = git(repo, "diff", "-U0", "--no-color", f"{f['commit']}^1", f["commit"]).stdout
        cur = None
        for line in diff.splitlines():
            if line.startswith("+++ "):
                cur = line[6:] if line.startswith("+++ b/") else None
            elif line.startswith("@@") and cur in item["files"]:
                ctx = re.sub(r"^@@[^@]*@@\s*", "", line)
                m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\s*\(", ctx) or re.search(
                    r"\b(?:def|fn|class|struct|impl)\s+([A-Za-z_]\w+)", ctx)
                if m and m.group(1) not in out[cur] and m.group(1) not in ("if", "for", "while", "switch"):
                    out[cur].append(m.group(1))
    return out


def open_overlapping(items, item, targets, commit):
    """Other known defects in the same project and files still open at `commit`."""
    files = set(item["files"])
    repo = targets / item["project"]
    hits = []
    for other in items:
        if other is item or other["project"] != item["project"] or other.get("component"):
            continue
        if not files & set(other["files"]):
            continue
        if other["kind"] == "regression":
            if is_ancestor(repo, other["introduced_by"], commit):
                hits.append(other["id"])
            continue
        fixes = [f["commit"] for f in other["fix_commits"]]
        if is_ancestor(repo, other["pre_fix_commit"], commit) and not all(
                is_ancestor(repo, f, commit) for f in fixes):
            hits.append(other["id"])
    return hits


# ----------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("report", "batch"):
        p = sub.add_parser(name)
        p.add_argument("--targets", default=os.environ.get("WALLET_TARGETS_DIR", "targets"))
        p.add_argument("--judge", help="harness config for the LLM judge (else write a sheet)")
        p.add_argument("--out", default=str(HERE / "results" / time.strftime("%Y%m%d-%H%M%S")))
    rp = sub.choices["report"]
    rp.add_argument("--project", required=True)
    rp.add_argument("--commit", help="audited commit (default: from harness-run-state.json)")
    rp.add_argument("--notes", nargs="+", required=True, help="output dir(s) or file(s) of the audit")
    bp = sub.choices["batch"]
    bp.add_argument("--notes-dirname", default="audit-notes")
    fp = sub.add_parser("finalize")
    fp.add_argument("sheet")
    tp = sub.add_parser("tasks")
    tp.add_argument("--min-severity", default="medium", choices=list(SEV_RANK))
    tp.add_argument("--max", type=int, default=40)
    tp.add_argument("--per-category", type=int, default=3)
    tp.add_argument("--max-files", type=int, default=6)
    tp.add_argument("--category", action="append")
    tp.add_argument("--tasks-out", default=str(HERE / "tasks.json"))
    tp.add_argument("--targets", default=os.environ.get("WALLET_TARGETS_DIR", "targets"))
    args = ap.parse_args(argv)

    doc = json.loads(ITEMS.read_text(encoding="utf-8"))
    items, weights = doc["items"], doc["severity_weights"]

    if args.cmd == "tasks":
        write_tasks(args, items)
        return 0
    if args.cmd == "finalize":
        rows = []
        with open(args.sheet, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                v = (r.get("verdict") or "").strip().lower()
                rows.append({**r, "verdict": v if v in VERDICT_VALUE else "unjudged"})
        s = summarize(rows, weights)
        print_summary(Path(args.sheet).stem, s)
        Path(args.sheet).with_suffix(".summary.json").write_text(json.dumps(s, indent=1), encoding="utf-8")
        return 0

    judge, model = (make_judge(args.judge) if args.judge else (None, None))
    if args.cmd == "report":
        commit = args.commit or audited_commit(Path(args.notes[0]))
        if not commit:
            raise SystemExit("--commit is required (no harness-run-state.json provenance found)")
        run_report(args, items, weights, args.project, commit, args.notes, judge, model)
        return 0
    # batch
    results = []
    for proj in sorted({it["project"] for it in items}):
        nd = Path(args.targets) / proj / args.notes_dirname
        commit = audited_commit(nd) if nd.is_dir() else None
        if not commit:
            continue
        results.append(run_report(args, items, weights, proj, commit, [nd], judge, model))
    rows = [dict(r, project=res["project"]) for res in results for r in res["items"]]
    s = summarize(rows, weights)
    print_summary(f"ALL ({len(results)} projects, notes '{args.notes_dirname}')", s)
    Path(args.out, "summary.json").write_text(json.dumps(
        {"notes_dirname": args.notes_dirname, "judge": model, "projects": [
            {"project": r["project"], "commit": r["audited_commit"], **r["summary"]["overall"]}
            for r in results], "summary": s}, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
