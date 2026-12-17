"""A citation into an installed copy is not evidence about the device."""
import sys, tempfile, pathlib, types

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "harness"))
from entropy_validator.citations import (RepoIndex, verify_citations, Citation,
                                         UNPINNED_RE, UNPINNED_CONTEXT_RE)

PROV = types.SimpleNamespace(empty_submodules=[], sha="", dirty=False)

tmp = pathlib.Path(tempfile.mkdtemp())
repo = tmp / "repo"; (repo / "src").mkdir(parents=True)
(repo / "src" / "psbt.py").write_text("\n".join(f"line {i}" for i in range(50)),
                                      encoding="utf-8")
vendor = tmp / "vendor"; (vendor / "python-embit-0.8.0" / "embit").mkdir(parents=True)
(vendor / "python-embit-0.8.0" / "embit" / "ec.py").write_text(
    "\n".join(f"# {i}" for i in range(300)), encoding="utf-8")
idx = RepoIndex(repo, vendor=vendor)


def run(path, line=217):
    cits = [Citation(path=path, a=line, b=line, line_no=9, context="signing")]
    return {f.id: f for f in verify_citations(cits, idx, PROV, "findings.md")[0]}


# --- 1. the real shape from the run: an absolute path into site-packages
bad = run(r"C:\Users\someone\AppData\Local\Programs\Python\Python313\Lib\site-packages\embit\ec.py")
print("[1]", sorted(bad))
assert "CIT-UNPINNED" in bad, "an installed copy passed as evidence"
f = bad["CIT-UNPINNED"]
print("    msg   :", f.message[:96])
print("    remedy:", f.remedy[:110])
assert "vendor/" in f.remedy and "UNVERIFIED" in f.remedy

# --- 2. the same file cited under the pinned vendor root is fine
ok = run("vendor/python-embit-0.8.0/embit/ec.py", line=10)
print("[2] vendor citation ->", sorted(ok) or "clean")
assert "CIT-UNPINNED" not in ok

# --- 3. ordinary target citations are untouched
ok2 = run("src/psbt.py", line=10)
print("[3] target citation ->", sorted(ok2) or "clean")
assert "CIT-UNPINNED" not in ok2

# --- 4. the pattern itself, on shapes seen in the wild and one that must NOT fire
for p in (r"C:\x\site-packages\embit\ec.py", "/usr/lib/python3.11/hashlib.py",
          "~/.venv/lib/embit/ec.py", "node_modules/foo/index.js",
          "project/venv/lib/x.py"):
    assert UNPINNED_RE.search(p), p
for p in ("src/seedsigner/models/psbt_parser.py",
          "vendor/python-embit-0.8.0/embit/ec.py",
          "opt/external-packages/python-embit/python-embit.mk",
          # a target file that merely mentions the word must not trip it
          "src/tools/venv_helper.py"):
    assert not UNPINNED_RE.search(p), p
print("[4] pattern matches installed roots only")

# --- 5. the raw-line pattern: a drive letter yes, a URL scheme no. Jade's
#        `fetch_assets.sh:20` finding quoted `wget ... https://assets...` and
#        was rejected as an installed copy because `https://` ends in `s:/`.
for ctx in (r"see C:\Python313\Lib\site-packages\embit\ec.py:217",
            "(D:/tools/embit/ec.py:3)"):
    assert UNPINNED_CONTEXT_RE.search(ctx), ctx
for ctx in ("`wget -O ./tmp_assets.json https://assets.blockstream.info/`",
            "fetched over http://example.org/x and ftp://mirror/y"):
    assert not UNPINNED_CONTEXT_RE.search(ctx), ctx
ok3 = {f.id for f in verify_citations(
    [Citation(path="src/psbt.py", a=10, b=10, line_no=9,
              context="`src/psbt.py:10`: `wget https://assets.blockstream.info/`")],
    idx, PROV, "report.md")[0]}
assert "CIT-UNPINNED" not in ok3, ok3
print("[5] a URL in the line is not an install path")

print("\nALL CHECKS PASSED")
