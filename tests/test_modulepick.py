#!/usr/bin/env python3
"""Module auto-selection. Stdlib only, offline.

--module is one value for a whole batch, so a folder of mixed targets audited
Java Card applets against the MCU-firmware checklist unless the operator split
it by hand. DEVICE_PROFILES.md already maps each device's audit-scope repos to
their module; this reads that rather than guessing.
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))

import modulepick as mp  # noqa: E402

PROFILES = (ROOT / "reference" / "DEVICE_PROFILES.md").read_text(encoding="utf-8")


class TestProfileTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.map = mp.parse_device_profiles(PROFILES)

    def test_the_table_still_yields_mappings(self):
        """Guard: if the table's shape changes, every test below goes vacuous."""
        self.assertGreater(len(self.map), 20, "DEVICE_PROFILES stopped parsing")

    def test_firmware_repo_maps_to_A(self):
        self.assertEqual(self.map["trezor/trezor-firmware"][0], "A")
        self.assertEqual(self.map["keepkey/keepkey-firmware"][0], "A")

    def test_a_single_repo_row_beats_a_multi_repo_row(self):
        """`keycard-tech/status-keycard` is one of three codebases under Keycard
        Shell (`A + C + D`) and the whole scope of Status Keycard standalone
        (`C`). The applet is C; taking the multi-row's leading letter made it A.
        """
        self.assertEqual(self.map["keycard-tech/status-keycard"][0], "C")

    def test_role_note_disambiguates_within_a_multi_module_row(self):
        """Row 41 names which repo is which: `(device firmware)` vs
        `(card applet)`. The shell is the firmware half."""
        self.assertEqual(self.map["keycard-tech/keycard-shell"][0], "A")

    def test_a_companion_note_does_not_capture_the_firmware(self):
        """BitBox02's row is `A + D` over two repos, the second marked
        `(companion)`. A fixed-width look-ahead read that note as belonging to
        the firmware and filed the firmware under D."""
        self.assertEqual(self.map["bitboxswiss/bitbox02-firmware"][0], "A")

    def test_prose_in_the_module_column_is_not_read_as_a_module(self):
        for _slug, (letter, _dev) in self.map.items():
            self.assertIn(letter, mp.MODULES)


class TestOriginSlug(unittest.TestCase):
    def test_forms(self):
        for url in ("https://github.com/Trezor/trezor-firmware.git",
                    "https://github.com/Trezor/trezor-firmware",
                    "git@github.com:Trezor/trezor-firmware.git",
                    "https://github.com/Trezor/trezor-firmware/"):
            self.assertEqual(mp.origin_slug(url), "trezor/trezor-firmware", url)

    def test_empty(self):
        self.assertEqual(mp.origin_slug(""), "")


class TestDetect(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def repo(self, name, files):
        d = self.root / name
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return d

    def test_origin_match_wins_and_is_reported_as_profile(self):
        d = self.repo("anything", {"x.txt": "hi"})
        got = mp.detect(d, ROOT, "https://github.com/trezor/trezor-firmware.git")
        self.assertEqual(got.module, "A")
        self.assertEqual(got.confidence, "profile")
        self.assertIn("DEVICE_PROFILES", got.reason)

    def test_directory_name_match_when_there_is_no_origin(self):
        d = self.repo("trezor-firmware", {"x.txt": "hi"})
        got = mp.detect(d, ROOT, "")
        self.assertEqual(got.module, "A")
        self.assertEqual(got.confidence, "profile")

    def test_structural_javacard(self):
        d = self.repo("unknown-applet", {
            "src/Wallet.java": ("import javacard.framework.*;\n"
                                "public class W extends Applet {\n"
                                "  public void process(APDU apdu) {}\n"
                                "}\n"),
            "src/Util.java": "import javacardx.crypto.*;\nclass U {}\n"})
        got = mp.detect(d, ROOT, "")
        self.assertEqual(got.module, "C")
        self.assertEqual(got.confidence, "structural")

    def test_structural_mcu_firmware(self):
        d = self.repo("unknown-fw", {
            "boot.ld": "MEMORY { FLASH : ORIGIN = 0x08000000 }\n",
            "main.c": "#include <stm32f4xx.h>\nvoid FreeRTOS_start(void);\n",
            "hal.c": "/* CMSIS */ __attribute__((section(\".isr\"))) int vector_table;\n"})
        got = mp.detect(d, ROOT, "")
        self.assertEqual(got.module, "A")

    def test_structural_rp2350_cpp_firmware_is_not_a_software_wallet(self):
        """getAlby/goldfish (2026-12-15): RP2350 signer firmware in C++ under
        PlatformIO scored A=0 and was picked as E (software wallet) because
        .cpp files were only counted for E and its mnemonic code matched."""
        d = self.repo("unknown-signer", {
            "firmware/platformio.ini": "[env:board]\nplatform = raspberrypi\n"
                                       "board = rp2350\nframework = arduino\n",
            "firmware/src/seed.cpp": "#include <pico/stdlib.h>\n// mnemonic from seed phrase\n",
            "firmware/src/ui.cpp": "#include \"hardware/gpio.h\"\nvoid rp2350_init();\n",
            "firmware/src/bip39.cpp": "// mnemonic, seed phrase\n"})
        got = mp.detect(d, ROOT, "")
        self.assertEqual(got.module, "A")

    def test_nothing_recognisable_stays_undecided(self):
        """An undecided pick keeps the model's phase-0 choice; it must not
        invent a module and run a whole audit on the wrong checklist."""
        d = self.repo("mystery", {"README.md": "hello\n", "a.txt": "b\n"})
        got = mp.detect(d, ROOT, "")
        self.assertEqual(got.module, "")
        self.assertEqual(got.confidence, "none")

    def test_weak_evidence_is_not_decisive(self):
        """One stray token is not a module."""
        d = self.repo("mystery2", {"notes.py": "# mentions mnemonic once\n"})
        got = mp.detect(d, ROOT, "")
        self.assertEqual(got.module, "")


if __name__ == "__main__":
    unittest.main(verbosity=1)
