"""The model must be able to read dependency source, and cite it, without
library code ever passing as target evidence."""
import sys, pathlib, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
import audit_runner as ar
from entropy_validator.citations import (RepoIndex, Citation,
                                         verify_citations)
import types
PROV = types.SimpleNamespace(empty_submodules=[], sha='', dirty=False)

tmp = pathlib.Path(tempfile.mkdtemp())
repo = tmp / "repo"; (repo / "src").mkdir(parents=True)
(repo / "src" / "psbt_parser.py").write_text(
    "def sign(psbt, root):\n    return psbt.sign_with(root)\n", encoding="utf-8")
notes = repo / "audit-notes"; notes.mkdir()
vendor = notes / "vendor-src"
(vendor / "embit-0.8.0" / "embit").mkdir(parents=True)
(vendor / "embit-0.8.0" / "embit" / "psbt.py").write_text(
    "\n".join(["# embit psbt"] + [f"# pad {i}" for i in range(40)]
              + ["    def sign_with(self, root, sighash=SIGHASH.DEFAULT):",
                 "        # won't sign if PSBT asks for a different sighash",
                 "        pass"]), encoding="utf-8")

tb = ar.ToolBox(ar.DEFAULTS, repo, notes, vendor=vendor)

r = tb.dispatch("read_file", {"path": "vendor/embit-0.8.0/embit/psbt.py",
                              "start_line": 41, "end_line": 44})
print("[1] read vendor source:\n   ", r.splitlines()[1][:70])
assert "sign_with" in r

g = tb.dispatch("grep", {"pattern": "sighash", "path": "vendor/embit-0.8.0"})
print("[2] grep vendor:\n   ", g.splitlines()[1][:78])
assert "vendor/" in g, "vendor hits must keep their prefix"

# --- 3. a default grep must NOT reach into vendor source
g2 = tb.dispatch("grep", {"pattern": "sighash", "path": "."})
print("[3] default grep sees vendor? ->", "vendor/" in g2)
assert "vendor/" not in g2, "library code leaked into a target sweep"

# --- 4. escapes are refused. dispatch() RETURNS errors rather than raising, so
# a try/except here would pass without testing anything — check the payload.
(tmp / "secret.txt").write_text("SECRET\n", encoding="utf-8")
for bad in ("vendor/../../../secret.txt",
            "vendor/embit-0.8.0/../../../../secret.txt"):
    out = tb.dispatch("read_file", {"path": bad})
    assert "SECRET" not in out, f"traversal succeeded: {bad}"
    assert "escapes vendor root" in out, out[:80]
print("[4] traversal out of vendor -> refused, content never returned")

# --- 5. with no vendor loaded, the error tells the model what to do
tb2 = ar.ToolBox(ar.DEFAULTS, repo, notes)
r2 = tb2.dispatch("read_file", {"path": "vendor/embit-0.8.0/embit/psbt.py"})
print("[5]", r2[:96])
assert "UNVERIFIED" in r2 and "--libs" in r2

# --- 6. citations resolve vendor paths, and bare basenames never relocate there
idx = RepoIndex(repo, vendor=vendor)
print("[6] vendor cite  ->", idx.resolve("vendor/embit-0.8.0/embit/psbt.py"))
assert idx.resolve("vendor/embit-0.8.0/embit/psbt.py")[1] == "ok"
print("    bare 'psbt.py' ->", idx.resolve("psbt.py"))
assert "embit" not in str(idx.resolve("psbt.py")[0]), \
    "a bare basename relocated into library source — library code would be cited as target evidence"

print("\nALL CHECKS PASSED")

# --- 7. an invented vendor path is refused, and the loaded packages are named
cits = [Citation(path="vendor/embit-0.8.0/psbt.py", a=956, b=978,
                 line_no=11, context="sign_with")]
bad = {f.id: f for f in verify_citations(cits, idx, PROV, "report.md")[0]}
print("[7]", sorted(bad))
assert "CIT-VENDOR-MISSING" in bad, "an invented library citation passed as evidence"
vf = bad["CIT-VENDOR-MISSING"]
print("    remedy:", vf.remedy[:120])
assert "embit-0.8.0" in vf.remedy, "does not name what IS loaded"
assert "list_dir" in vf.remedy
assert "CIT-PATH-MISSING" not in bad, "reported as a target typo instead"

print()
print("ALL CHECKS PASSED (incl. invented-citation refusal)")

# --- 8. an abbreviated but UNIQUE vendor path resolves; the model read
#        vendor/python-embit-0.8.0/embit/psbt.py and wrote vendor/embit/psbt.py
print("[8] abbreviated ->", idx.resolve("vendor/embit/psbt.py"))
rel, status = idx.resolve("vendor/embit/psbt.py")
assert status == "relocated" and rel == "vendor/embit-0.8.0/embit/psbt.py", (rel, status)

# --- 9. ...but a bare basename still must not reach library source
assert idx.resolve("psbt.py") == (None, "missing"), idx.resolve("psbt.py")
print("[9] bare basename still cannot reach vendor")

print()
print("ALL CHECKS PASSED (incl. abbreviated vendor resolution)")
