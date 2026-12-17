"""Dependency resolution and --libs binding. Stdlib only, offline, no fixtures on D:."""

import ast
import hashlib
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import deps  # noqa: E402


def _write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def make_os_tree(root: Path):
    """A miniature of the real layout: vendor profiles + external + stock package."""
    # vendor hardware profiles — production and dev
    _write(root / "opt" / "pi0" / "configs" / "pi0_defconfig",
           "BR2_PACKAGE_PYTHON_EMBIT=y\nBR2_PACKAGE_ZBAR=y\n"
           "BR2_PACKAGE_PYTHON_URTYPES=y\nBR2_PACKAGE_HOST_MTOOLS=y\n")
    _write(root / "opt" / "pi0-dev" / "configs" / "pi0-dev_defconfig",
           "BR2_PACKAGE_PYTHON_EMBIT=y\nBR2_PACKAGE_ZBAR=y\nBR2_PACKAGE_DROPBEAR=y\n")
    # buildroot's own board catalogue must be ignored entirely
    _write(root / "opt" / "buildroot" / "configs" / "qemu_arm_defconfig",
           "BR2_PACKAGE_ARMBIAN_FIRMWARE=y\nBR2_PACKAGE_TI_SGX_DEMOS=y\n")

    _write(root / "opt" / "external-packages" / "python-embit" / "python-embit.mk",
           "PYTHON_EMBIT_VERSION = 0.8.0\n"
           "PYTHON_EMBIT_SOURCE = embit-$(PYTHON_EMBIT_VERSION).tar.gz\n"
           "PYTHON_EMBIT_SITE = https://files.pythonhosted.org/packages/83/88/abc\n"
           "PYTHON_EMBIT_LICENSE = MIT\n")
    _write(root / "opt" / "external-packages" / "python-embit" / "python-embit.hash",
           "# md5, sha256 from pypi\n"
           "md5  caf6ad1aed678dbf50b00b94e54a8462  embit-0.8.0.tar.gz\n"
           "sha256\t" + "a" * 64 + "  embit-0.8.0.tar.gz\n")
    _write(root / "opt" / "buildroot" / "package" / "zbar" / "zbar.mk",
           "ZBAR_VERSION = 0.23.93\nZBAR_SOURCE = zbar-$(ZBAR_VERSION).tar.bz2\n"
           "ZBAR_SITE = https://www.linuxtv.org/downloads/zbar\nZBAR_LICENSE = LGPL-2.1+\n")
    _write(root / "opt" / "buildroot" / "package" / "zbar" / "zbar.hash",
           "sha256  " + "b" * 64 + "  zbar-0.23.93.tar.bz2\n"
           "sha256  " + "c" * 64 + "  LICENSE.md\n")
    _write(root / "opt" / "buildroot" / "package" / "dropbear" / "dropbear.mk",
           "DROPBEAR_VERSION = 2024.86\nDROPBEAR_SITE = https://matt.ucc.asn.au/dropbear\n")
    _write(root / "opt" / "external-packages" / "python-urtypes" / "python-urtypes.mk",
           "PYTHON_URTYPES_VERSION = 0.1.0\n"
           "PYTHON_URTYPES_SITE = $(call github,selfcustody,urtypes,v$(PYTHON_URTYPES_VERSION))\n")
    # the application repo, nested one level down as in the real layout
    _write(root / "app" / "requirements.txt", "embit==0.8.0\npytest==7.4.2\n")
    return root / "app"


class TestParsers(unittest.TestCase):
    def test_hash_takes_sha256_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.hash"
            _write(p, "md5  deadbeef  a.tar.gz\nsha256  " + "f" * 64 + "  a.tar.gz\n")
            self.assertEqual(deps.parse_hash(p), {"a.tar.gz": "f" * 64})

    def test_mk_expands_own_variables(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "python-embit.mk"
            _write(p, "PYTHON_EMBIT_VERSION = 0.8.0\n"
                      "PYTHON_EMBIT_SOURCE = embit-$(PYTHON_EMBIT_VERSION).tar.gz\n")
            self.assertEqual(deps.parse_mk(p)["source"], "embit-0.8.0.tar.gz")

    def test_mk_resolves_github_call(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "python-urtypes.mk"
            _write(p, "PYTHON_URTYPES_VERSION = 0.1.0\n"
                      "PYTHON_URTYPES_SITE = $(call github,selfcustody,urtypes,v$(PYTHON_URTYPES_VERSION))\n")
            got = deps.parse_mk(p)
            self.assertEqual(got["site"], "https://github.com/selfcustody/urtypes/archive/v0.1.0")
            self.assertEqual(got["source"], "urtypes-v0.1.0.tar.gz")


class TestResolve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = make_os_tree(Path(self.tmp.name))
        self.deps, self.notes = deps.resolve(self.repo)
        self.by = {d.name: d for d in self.deps}

    def tearDown(self):
        self.tmp.cleanup()

    def test_finds_os_root_above_the_app_repo(self):
        self.assertEqual(deps.find_os_root(self.repo), Path(self.tmp.name))

    def test_ignores_buildroots_own_board_catalogue(self):
        """The bug that pulled in armbian firmware and TI SGX blobs."""
        self.assertNotIn("armbian-firmware", self.by)
        self.assertNotIn("ti-sgx-demos", self.by)

    def test_resolves_vendor_and_stock_packages_with_hashes(self):
        self.assertEqual(self.by["python-embit"].version, "0.8.0")
        self.assertEqual(self.by["python-embit"].sha256, "a" * 64)
        self.assertEqual(self.by["zbar"].version, "0.23.93")
        self.assertEqual(self.by["zbar"].sha256, "b" * 64)   # not the LICENSE hash

    def test_dev_only_packages_are_distinguishable_from_production(self):
        self.assertEqual(self.by["dropbear"].profiles, ["pi0-dev"])
        self.assertIn("pi0", self.by["zbar"].profiles)

    def test_host_tools_skipped(self):
        self.assertNotIn("host-mtools", self.by)

    def test_requirements_supplement_and_disagreements_are_reported(self):
        self.assertIn("pytest", self.by)                      # python-only dep
        self.assertEqual(self.by["pytest"].origin, "requirements.txt")


class TestChain(unittest.TestCase):
    """Conditional edges must not be followed as if they were real."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = make_os_tree(self.root)
        # zbar's real shape: two unconditional deps, three behind ifeq guards
        _write(self.root / "opt" / "buildroot" / "package" / "zbar" / "zbar.mk",
               "ZBAR_VERSION = 0.23.93\n"
               "ZBAR_DEPENDENCIES = libv4l jpeg $(TARGET_NLS_DEPENDENCIES)\n"
               "ifeq ($(BR2_PACKAGE_IMAGEMAGICK),y)\n"
               "ZBAR_DEPENDENCIES += imagemagick\n"
               "endif\n"
               "ifeq ($(BR2_PACKAGE_DBUS),y)\n"
               "ZBAR_DEPENDENCIES += dbus\n"
               "endif\n")
        for name in ("libv4l", "jpeg", "imagemagick", "dbus"):
            _write(self.root / "opt" / "buildroot" / "package" / name / f"{name}.mk",
                   f"{name.upper().replace('-', '_')}_VERSION = 1.0\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_conditional_edges_are_separated_from_real_ones(self):
        ds, _ = deps.resolve(self.repo, follow=True)
        z = {d.name: d for d in ds}["zbar"]
        self.assertEqual(z.requires, ["libv4l", "jpeg"])
        self.assertEqual(sorted(z.requires_if), ["dbus", "imagemagick"])

    def test_default_follows_python_only(self):
        """C chains are long and mostly conditional; Python chains are short and
        are where call-site bugs live. An earlier version of this test asserted
        on the substring "not followed", which also appears in the unrelated
        caveat about conditional edges — it passed without testing anything."""
        ds, notes = deps.resolve(self.repo)
        self.assertNotIn("libv4l", {d.name for d in ds})    # C dep, not followed
        self.assertTrue(any("(python-only)" in n for n in notes), notes)

    def test_explicit_false_follows_nothing(self):
        ds, notes = deps.resolve(self.repo, follow=False)
        self.assertNotIn("libv4l", {d.name for d in ds})
        self.assertTrue(any("transitive chain not followed" in n for n in notes), notes)

    def test_following_pulls_in_unconditional_deps_only(self):
        ds, _ = deps.resolve(self.repo, follow=True)
        names = {d.name for d in ds}
        self.assertIn("libv4l", names)
        self.assertNotIn("imagemagick", names)   # guarded, and not enabled

    def test_resolved_config_turns_a_conditional_edge_into_a_real_one(self):
        cfg = self.root / "output" / ".config"
        _write(cfg, "BR2_PACKAGE_ZBAR=y\nBR2_PACKAGE_DBUS=y\n")
        ds, notes = deps.resolve(self.repo, config=cfg, follow=True)
        names = {d.name for d in ds}
        self.assertIn("dbus", names)             # guard evaluated true
        self.assertNotIn("imagemagick", names)   # guard evaluated false
        self.assertTrue(any("resolved .config" in n for n in notes))

    def test_chain_render_marks_where_source_runs_out(self):
        ds, _ = deps.resolve(self.repo, follow=True)
        out = deps.render_chain(ds, ["zbar"])
        self.assertIn("zbar", out)
        self.assertIn("libv4l", out)
        self.assertIn("[unreadable]", out)


class TestBindLibs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = make_os_tree(self.root)
        self.libs = self.root / "libs"
        self.libs.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _tarball(self, name: str, payload: bytes = b"print('hi')\n") -> str:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            info = tarfile.TarInfo("pkg/mod.py")
            info.size = len(payload)
            t.addfile(info, io.BytesIO(payload))
        raw = buf.getvalue()
        (self.libs / name).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_matching_hash_is_verified(self):
        real = self._tarball("embit-0.8.0.tar.gz")
        _write(self.root / "opt" / "external-packages" / "python-embit" / "python-embit.hash",
               f"sha256  {real}  embit-0.8.0.tar.gz\n")
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["python-embit"].status, "verified")
        self.assertTrue(by["python-embit"].readable)

    def test_wrong_bytes_are_refused_not_silently_used(self):
        """A finding written against the wrong source would cite code the target
        does not ship — worse than having no source at all."""
        self._tarball("embit-0.8.0.tar.gz")          # hash won't match the pinned aaaa…
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["python-embit"].status, "hash-mismatch")
        self.assertFalse(by["python-embit"].readable)
        self.assertIn("expected", by["python-embit"].note)

    def test_unpacked_directory_binds_on_its_name_alone(self):
        """Weakest binding available: nothing inside declares a version."""
        (self.libs / "embit-0.8.0").mkdir()
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["python-embit"].status, "name-matched")
        self.assertTrue(by["python-embit"].readable)

    def test_absent_dependency_stays_missing(self):
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["zbar"].status, "missing")
        self.assertFalse(by["zbar"].readable)

    def test_extract_refuses_path_traversal(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name in ("../escaped.py", "pkg/ok.py"):
                info = tarfile.TarInfo(name)
                info.size = 2
                t.addfile(info, io.BytesIO(b"x\n"))
        raw = buf.getvalue()
        (self.libs / "embit-0.8.0.tar.gz").write_bytes(raw)
        _write(self.root / "opt" / "external-packages" / "python-embit" / "python-embit.hash",
               f"sha256  {hashlib.sha256(raw).hexdigest()}  embit-0.8.0.tar.gz\n")
        ds, _ = deps.resolve(self.repo)
        ds = deps.bind_libs(ds, self.libs)
        dest = self.root / "vendor"
        deps.extract(ds, dest)
        self.assertFalse((self.root / "escaped.py").exists())
        # `pkg/` is the archive's single common root once the traversal member is
        # filtered out, so flattening lifts ok.py one level. What matters is that
        # nothing escaped and the safe member survived somewhere inside.
        base = dest / "python-embit-0.8.0"
        self.assertEqual([p.name for p in base.rglob("ok.py")], ["ok.py"])


class TestIdentity(unittest.TestCase):
    """Ask the package who it is, rather than trusting what it was filed under."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = make_os_tree(self.root)
        self.libs = self.root / "libs"; self.libs.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _sdist(self, arcname: str, pkg: str, name: str, version: str):
        """A real sdist: PKG-INFO at the archive root, as PyPI ships them."""
        meta = (f"Metadata-Version: 2.1\n"
                f"Name: {name}\n"
                f"Version: {version}\n")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for member, body in ((f"{pkg}/PKG-INFO", meta),
                                 (f"{pkg}/{name}/__init__.py", "x = 1\n")):
                info = tarfile.TarInfo(member)
                data = body.encode()
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        (self.libs / arcname).write_bytes(buf.getvalue())

    def test_identifies_an_sdist_by_pkg_info(self):
        self._sdist("whatever.tar.gz", "embit-0.8.0", "embit", "0.8.0")
        self.assertEqual(deps.identify(self.libs / "whatever.tar.gz")[:2], ("embit", "0.8.0"))

    def test_binds_a_misnamed_archive_by_identity(self):
        """The filename convention misses it; the metadata does not.

        urtypes is the right subject here: the fixture pins no hash for it, so
        identity is the only evidence available."""
        self._sdist("some-random-download.tar.gz", "urtypes-0.1.0", "urtypes", "0.1.0")
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertTrue(by["python-urtypes"].readable)
        self.assertIn("urtypes", by["python-urtypes"].note)

    def test_identity_never_overrides_a_hash_mismatch(self):
        """An archive that says it is embit 0.8.0 but whose bytes are not the
        pinned ones is still refused. Identity answers "which package"; only the
        hash answers "the bytes the target actually ships"."""
        self._sdist("embit-0.8.0.tar.gz", "embit-0.8.0", "embit", "0.8.0")
        ds, _ = deps.resolve(self.repo)          # fixture pins sha256 aaaa…
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["python-embit"].status, "hash-mismatch")
        self.assertFalse(by["python-embit"].readable)

    def test_name_normalisation_crosses_packaging_conventions(self):
        # buildroot's python-pillow-ep, PyPI's pillow, the import name PIL
        self.assertEqual(deps.normalize_name("python-pillow-ep"), "pillow")
        self.assertEqual(deps.normalize_name("Pillow"), "pillow")
        self.assertEqual(deps.normalize_name("python_urtypes"), "urtypes")

    def test_directory_declaring_the_wrong_version_is_refused(self):
        """The case that actually happened: a directory named for the pinned
        version, containing a copy two major versions newer."""
        d = self.libs / "embit-0.8.0"; d.mkdir()
        (d / "_version.py").write_text(
            '__version__ = "0.9.9"' + chr(10), encoding="utf-8")
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["python-embit"].status, "version-mismatch")
        self.assertFalse(by["python-embit"].readable)
        self.assertIn("0.9.9", by["python-embit"].note)

    def test_directory_with_no_metadata_is_marked_as_the_weakest_binding(self):
        d = self.libs / "embit-0.8.0"; d.mkdir()
        (d / "__init__.py").write_text("x = 1" + chr(10), encoding="utf-8")
        ds, _ = deps.resolve(self.repo)
        by = {d.name: d for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(by["python-embit"].status, "name-matched")
        self.assertIn("weakest", by["python-embit"].note)

    def test_ambiguity_is_left_unbound_rather_than_guessed(self):
        """Two dependencies at the same version, one nondescript archive."""
        self._sdist("mystery.tar.gz", "thing-0.8.0", "thing", "0.8.0")
        ds, _ = deps.resolve(self.repo)
        before = {d.name: d.status for d in ds}
        after = {d.name: d.status for d in deps.bind_libs(ds, self.libs)}
        self.assertEqual(before, after)      # nothing bound on a name nobody claims


class TestExtractLayout(unittest.TestCase):
    """The path the model is told to cite must be the path that exists."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = make_os_tree(self.root)
        self.libs = self.root / "libs"; self.libs.mkdir()
        self.dest = self.root / "vendor-src"

    def tearDown(self):
        self.tmp.cleanup()

    def _tar(self, arcname, members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            roots = {m.split("/")[0] for m in members if "/" in m}
            for r in sorted(roots):                 # sdists list their own root
                d = tarfile.TarInfo(r); d.type = tarfile.DIRTYPE
                t.addfile(d)
            for m in members:
                info = tarfile.TarInfo(m); info.size = 2
                t.addfile(info, io.BytesIO(b"x" + bytes([10])))
        raw = buf.getvalue()
        (self.libs / arcname).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def _run(self, arcname, members):
        h = self._tar(arcname, members)
        _write(self.root / "opt" / "external-packages" / "python-embit" / "python-embit.hash",
               "sha256  " + h + "  " + arcname + chr(10))
        ds, _ = deps.resolve(self.repo)
        ds = deps.bind_libs(ds, self.libs)
        ds = deps.extract(ds, self.dest)
        return {d.name: d for d in ds}["python-embit"]

    def test_sdist_root_is_stripped(self):
        """embit-0.8.0.tar.gz holds embit-0.8.0/src/embit/psbt.py; unpacked
        inside our own <pkg>-<version>/ that was four levels deep and the model
        never found it."""
        d = self._run("embit-0.8.0.tar.gz",
                      ["embit-0.8.0/setup.py", "embit-0.8.0/src/embit/psbt.py"])
        self.assertTrue((self.dest / "python-embit-0.8.0" / "src" / "embit" / "psbt.py").is_file())
        self.assertFalse((self.dest / "python-embit-0.8.0" / "embit-0.8.0").exists())

    def test_reported_root_is_the_import_directory_and_exists(self):
        d = self._run("embit-0.8.0.tar.gz",
                      ["embit-0.8.0/setup.py", "embit-0.8.0/src/embit/psbt.py"])
        self.assertEqual(d.root, "vendor/python-embit-0.8.0/src/embit")
        on_disk = self.dest / d.root[len("vendor/"):]
        self.assertTrue(on_disk.is_dir())
        self.assertTrue((on_disk / "psbt.py").is_file())

    def test_flat_archive_is_left_alone(self):
        d = self._run("embit-0.8.0.tar.gz", ["psbt.py", "ec.py"])
        self.assertTrue((self.dest / "python-embit-0.8.0" / "psbt.py").is_file())

    def test_multi_root_archive_is_left_alone(self):
        d = self._run("embit-0.8.0.tar.gz", ["a/one.py", "b/two.py"])
        base = self.dest / "python-embit-0.8.0"
        self.assertTrue((base / "a" / "one.py").is_file())
        self.assertTrue((base / "b" / "two.py").is_file())

    def test_manifest_publishes_the_readable_root(self):
        d = self._run("embit-0.8.0.tar.gz",
                      ["embit-0.8.0/src/embit/psbt.py"])
        ds, notes = deps.resolve(self.repo)
        ds = deps.extract(deps.bind_libs(ds, self.libs), self.dest)
        md = deps.render_manifest(ds, notes, self.libs)
        self.assertIn("readable at", md)
        self.assertIn("vendor/python-embit-0.8.0/src/embit/", md)


class TestManifest(unittest.TestCase):
    def test_manifest_names_what_it_could_not_read(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_os_tree(Path(d))
            ds, notes = deps.resolve(repo)
            md = deps.render_manifest(ds, notes, None)
            self.assertIn("## Not readable in this run", md)
            self.assertIn("zbar", md)
            self.assertIn("UNVERIFIED", md)     # the rule the manifest must restate


class TestOffline(unittest.TestCase):
    BANNED = {"socket", "urllib", "http", "requests", "ssl", "ftplib", "subprocess"}

    def test_module_cannot_reach_the_network(self):
        """The whole point of --libs: the harness never downloads anything."""
        tree = ast.parse((ROOT / "harness" / "deps.py").read_text(encoding="utf-8"))
        seen = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                seen.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                seen.add((node.module or "").split(".")[0])
        self.assertFalse(seen & self.BANNED, f"network-capable import: {seen & self.BANNED}")


if __name__ == "__main__":
    unittest.main(verbosity=1)
