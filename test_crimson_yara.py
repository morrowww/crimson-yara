import unittest

from crimson_yara import CrimsonYaraEngine, run_demo_scan


class TestCrimsonYara(unittest.TestCase):
    def test_hex_wildcard_matching(self):
        eng = CrimsonYaraEngine()
        hits = eng.scan_bytes(b"\x11\x22MZ\xaa\xbbPE\x00\x00", "blob.bin")
        names = {h.rule_name for h in hits}
        self.assertIn("EMBEDDED_PE_HEADER_MARKER", names)

    def test_demo_scan_returns_expected_matches(self):
        rep = run_demo_scan()
        self.assertGreaterEqual(len(rep["matches"]), 3)


if __name__ == "__main__":
    unittest.main()
