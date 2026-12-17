#!/usr/bin/env python3
"""An OS image's build profile is a build file governing security symbols.

shieldsigner populates `seedsigner-os` specifically so the harness can see its
build profiles, and the harness could not see them. `opt/` carries one profile
per board and variant -- pi0, pi0-dev, pi0-smartcard, pi02w, pi4, luckfox,
lafrite-smartcard -- and of the nine shapes checked, only `external.mk` was
classified as a build file. A finding correctly citing
`opt/pi0/configs/pi0_defconfig` to prove what the production image contains was
told it "cites only non-build files": the same false positive class as
CMakeLists.txt and Cargo.toml in ab40639, one layer out.

Buildroot's own selection symbols were missing too -- `CONFIG_DEVMEM=y` matched
because kernel and busybox configs use CONFIG_*, while `BR2_PACKAGE_DROPBEAR=y`
did not.

Widening a path classifier risks sweeping up source, so the negative cases here
matter as much as the positive ones. Measured over every archived artifact: 522
distinct cited paths, zero classification flips.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

from entropy_validator import citations as C              # noqa: E402

#: Real paths from seedsigner-os at SeSi-0.8.7+ShSi-B13-pre.
PROFILE_FILES = (
    "seedsigner-os/opt/pi0/configs/pi0_defconfig",
    "seedsigner-os/opt/pi0/board/kernel.config",
    "seedsigner-os/opt/pi0/board/busybox.config",
    "seedsigner-os/opt/pi0/board/boot_cmdline.txt",
    "seedsigner-os/opt/pi0/board/boot_config.txt",
    "seedsigner-os/opt/pi0/Config.in",
    "seedsigner-os/opt/pi0/external.mk",
    "seedsigner-os/opt/pi0/external.desc",
    "seedsigner-os/opt/pi0/board/post-build.sh",
    "seedsigner-os/opt/pi0/board/post-image-seedsigner.sh",
    "seedsigner-os/opt/pi0-dev/board/genimage-rpi-seedsigner.cfg",
)

#: Source and runtime data that must NOT be read as build files. fstab and the
#: init.d scripts are audit-relevant in their own right -- they are what the
#: profile PRODUCES -- but they are not the thing that selects a symbol, and
#: calling them build files would let a build-guard claim satisfy itself with
#: the wrong citation.
NOT_BUILD_FILES = (
    "src/seedsigner/models/psbt_parser.py",
    "seedsigner-os/opt/rootfs-overlay/etc/fstab",
    "seedsigner-os/opt/rootfs-overlay/etc/init.d/S02seedsigner",
    "core/embed/rng.c",
    "f469-disco/libs/common/embit/src/embit/psbt.py",
    "src/main.py",
    "bootloader/core/bootloader.c",
)


class TestProfileFilesAreBuildFiles(unittest.TestCase):
    def test_each_profile_shape_is_classified(self):
        for p in PROFILE_FILES:
            with self.subTest(path=p):
                self.assertTrue(C.BUILD_FILE_RE.search(p), p)

    def test_source_and_runtime_data_are_not(self):
        for p in NOT_BUILD_FILES:
            with self.subTest(path=p):
                self.assertIsNone(C.BUILD_FILE_RE.search(p), p)

    def test_the_prose_variant_matches_them_undecorated(self):
        """BUILD_FILE_IN_TEXT_RE ends at the filename, because in a sentence the
        path always carries a `:123-456` tail."""
        for frag in ("cited at `opt/pi0/configs/pi0_defconfig:41-43`",
                     "see opt/pi0/board/kernel.config:118 for the driver",
                     "the `Config.in` entry selects it",
                     "busybox.config:77 omits the shell"):
            with self.subTest(frag=frag):
                self.assertIsNotNone(C.BUILD_FILE_IN_TEXT_RE.search(frag), frag)


class TestBuildrootSelectionSymbols(unittest.TestCase):
    def test_br2_symbols_are_selection_constructs(self):
        for line in ('BR2_PACKAGE_DROPBEAR=y',
                     'BR2_TARGET_GENERIC_GETTY_PORT="tty1"',
                     '# BR2_PACKAGE_OPENSSH is not set'):
            with self.subTest(line=line):
                self.assertIsNotNone(C.BUILD_SELECT_RE.search(line), line)

    def test_kernel_and_busybox_config_symbols_still_match(self):
        for line in ('CONFIG_DEVMEM=y', '# CONFIG_DEVMEM is not set',
                     'CONFIG_BUSYBOX_SH=y'):
            with self.subTest(line=line):
                self.assertIsNotNone(C.BUILD_SELECT_RE.search(line), line)

    def test_ordinary_code_is_not_a_selection_construct(self):
        for line in ('int x = 3;', 'return rand();', 'value = inp.utxo.value'):
            with self.subTest(line=line):
                self.assertIsNone(C.BUILD_SELECT_RE.search(line), line)


class TestTheRunbookSendsTheAuditThere(unittest.TestCase):
    """Recognising the files is half of it; nothing had told the audit to read
    them. A populated submodule would have been walked and never interrogated."""

    RB = (ROOT / "runbook" / "RUNBOOK.md").read_text(encoding="utf-8")

    def test_profiles_are_named_in_phase_0(self):
        self.assertIn("OS image build profiles", self.RB)

    def test_the_variant_pair_is_the_unit_of_review(self):
        self.assertIn("-dev", self.RB)
        self.assertIn("WHICH PROFILE SHIPS", self.RB)

    def test_an_undetermined_profile_is_unverified_not_assumed(self):
        """The failure mode to avoid is guessing in either direction."""
        self.assertIn("UNVERIFIED with the build script named", self.RB)

    def test_script_orchestrated_profiles_are_covered(self):
        """luckfox is 117 files of shell, Docker and env vars where pi0 is ten
        declarative ones; the declarative guidance alone would mislead."""
        self.assertIn("Script-orchestrated profiles", self.RB)
        self.assertIn("Find the real driver", self.RB)
        self.assertIn("ENTRYPOINT", self.RB)

    def test_an_uninvoked_assertion_is_named_a_dead_guard(self):
        self.assertIn("dead guard", self.RB)

    def test_the_parameterised_assertion_trap_is_stated(self):
        """A green assert-readonly-rootfs.sh passed read-only=off confirms the
        rootfs is writable. Matching declared intent is not the property."""
        self.assertIn("AT THOSE VALUES", self.RB)
        self.assertIn("coverage gap, not a", self.RB)

    def test_generated_config_precedence_is_covered(self):
        """ESP-IDF seeds sdkconfig from sdkconfig.defaults only when absent, so
        a tracked generated config is what builds while the documented one is
        what a reviewer reads. kiss-signer ships both."""
        self.assertIn("generated file WINS", self.RB)
        self.assertIn("sdkconfig.defaults", self.RB)
        self.assertIn("prj.conf", self.RB)

    def test_it_asks_for_any_difference_not_just_security_symbols(self):
        self.assertIn("report any difference", self.RB)
        self.assertIn("absent from the defaults", self.RB)

    def test_inert_sub_options_are_excluded(self):
        """kiss-signer's committed sdkconfig carries 8 CONFIG_ESP_WIFI_*=y
        sub-options with no gating symbol. A rule without this fires on every
        ESP-IDF project in the fleet."""
        self.assertIn("no gating symbol set are not a difference", self.RB)

    def test_radio_must_be_disabled_by_assertion(self):
        self.assertIn("by assertion, not by absence", self.RB)
        self.assertIn("CONFIG_SLAVE_", self.RB)

    def test_the_companion_radio_surface_is_named(self):
        """ESP32-P4 has no radio of its own, which is exactly why a configured
        SLAVE_* companion block gets missed."""
        self.assertIn("COMPANION radio", self.RB)
        self.assertIn("SOC_WIFI_SUPPORTED", self.RB)

    def test_the_entropy_consequence_is_coupled_to_it(self):
        """Disabling radio is right for attack surface and can demote
        esp_random() to a PRNG. Recommending one without tracing the other is
        half an answer."""
        i = self.RB.index("by assertion, not by absence")
        window = self.RB[i:i + 2200]
        self.assertIn("esp_random", window)
        self.assertIn("bootloader_random_enable", window)
        self.assertIn("UNRESOLVED, not M", window)

    def test_the_security_relevant_files_are_enumerated(self):
        for token in ("_defconfig", "busybox.config", "boot_cmdline.txt",
                      "init.d", "fstab"):
            with self.subTest(token=token):
                self.assertIn(token, self.RB)


if __name__ == "__main__":
    unittest.main(verbosity=1)
