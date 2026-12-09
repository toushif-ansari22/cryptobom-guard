# cbom-ignore-file
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from cryptobom_guard.cbom import build_cbom
from cryptobom_guard.cli import main
from cryptobom_guard.rules import RULES
from cryptobom_guard.scanner import scan_path, scan_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "samples", "vulnerable_services")
MODERN = os.path.join(ROOT, "samples", "modern_service")


def names(findings):
    return {f.name for f in findings}


def rule(rule_id):
    return next(r for r in RULES if r.id == rule_id)


class ScannerTests(unittest.TestCase):
    def test_detects_all_planted_weak_crypto(self):
        found = names(scan_path(VULN))
        for expected in ["MD5", "SHA-1", "DES", "ECB mode", "RC4", "RSA-1024",
                         "TLS 1.0", "TLS 1.1", "ECDSA", "AES"]:
            self.assertIn(expected, found)

    def test_rsa_key_size_from_python_ast(self):
        f = scan_text("key = RSA.generate(1024)\n", "x.py")
        self.assertIn("RSA-1024", names(f))
        self.assertNotIn("RSA", names(f))  # generic RSA dropped on same line

    def test_modern_rsa_size_is_quantum_not_broken(self):
        f = scan_text("k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n", "x.py")
        self.assertEqual(f[0].name, "RSA-3072")
        self.assertEqual(f[0].status, "quantum-vulnerable")

    def test_tls12_and_13_not_flagged_as_old(self):
        tls10, tls11 = rule("TLS10").pattern, rule("TLS11").pattern
        for safe in ["ssl.PROTOCOL_TLSv1_2", "TLSv1.2", "TLSv1.3", "VersionTLS12"]:
            self.assertIsNone(tls10.search(safe), safe)
            self.assertIsNone(tls11.search(safe), safe)
        self.assertIsNotNone(tls10.search("ssl.PROTOCOL_TLSv1"))
        self.assertIsNotNone(tls11.search("ssl.PROTOCOL_TLSv1_1"))

    def test_ml_dsa_not_mistaken_for_dsa(self):
        self.assertEqual(names(scan_text("alg = 'ML-DSA-65'\n", "x.py")), {"ML-DSA"})

    def test_comments_and_ignore_markers_skipped(self):
        self.assertEqual(scan_text("# md5 is bad\n", "x.py"), [])
        self.assertEqual(scan_text("h = md5(x)  # cbom-ignore\n", "x.py"), [])

    def test_modern_service_is_pqc_ready(self):
        found = scan_path(MODERN)
        self.assertIn("X25519+ML-KEM-768 (hybrid)", names(found))
        self.assertFalse([f for f in found if f.status == "broken"])


class CbomTests(unittest.TestCase):
    def test_cbom_structure(self):
        cbom = build_cbom(scan_path(VULN), "vulnerable_services")
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        refs = [c["bom-ref"] for c in cbom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        for c in cbom["components"]:
            self.assertEqual(c["type"], "cryptographic-asset")
            self.assertIn("cryptoProperties", c)

    def test_high_sensitivity_raises_quantum_risk(self):
        findings = scan_text("x = ECDH()\n", "x.py")
        low = build_cbom(findings, "t", "low")["components"][0]["properties"][1]["value"]
        high = build_cbom(findings, "t", "high")["components"][0]["properties"][1]["value"]
        self.assertGreater(int(high), int(low))


class CliTests(unittest.TestCase):
    def test_gate_fails_on_vulnerable_and_passes_on_modern(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["gate", VULN]), 1)
            self.assertEqual(main(["gate", MODERN]), 0)

    def test_scan_writes_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "cbom.json")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", VULN, "-o", out]), 0)
            with open(out) as fh:
                self.assertTrue(json.load(fh)["components"])


if __name__ == "__main__":
    unittest.main()
