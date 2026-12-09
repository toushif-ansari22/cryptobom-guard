# cbom-ignore-file
import os
import unittest

from cryptobom_guard import scanner
from cryptobom_guard.ast_scanner import available
from cryptobom_guard.scanner import scan_path, scan_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "samples", "vulnerable_services")

needs_ts = unittest.skipUnless(available(".java") and available(".go"),
                               "tree-sitter grammars not installed")


def names(findings):
    return {f.name for f in findings}


@needs_ts
class JavaAstTests(unittest.TestCase):
    def test_rsa_key_size_on_a_different_line(self):
        src = ('class A { void f() throws Exception {\n'
               '  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
               '  g.initialize(1024);\n'
               '} }\n')
        hits = [f for f in scan_text(src, "A.java") if f.name == "RSA-1024"]
        self.assertEqual([f.line for f in hits], [3])

    def test_initialize_without_rsa_is_ignored(self):
        src = 'class A { void f() { x.initialize(1024); y = Cipher.getInstance("AES"); } }\n'
        self.assertNotIn("RSA-1024", names(scan_text(src, "A.java")))

    def test_comment_after_code_not_flagged(self):
        self.assertEqual(scan_text("class A { int x = 1; /* uses MD5 */ }\n", "A.java"), [])
        self.assertEqual(scan_text("class A { int x = 1; // uses SHA-1\n}\n", "A.java"), [])

    def test_log_message_not_flagged_but_algorithm_string_is(self):
        log = 'class A { void f() { System.out.println("md5 check skipped"); } }\n'
        self.assertEqual(scan_text(log, "A.java"), [])
        algo = 'class A { void f() { MessageDigest.getInstance("MD5"); } }\n'
        self.assertIn("MD5", names(scan_text(algo, "A.java")))

    def test_rsa_key_gen_parameter_spec(self):
        src = 'class A { void f() { new RSAKeyGenParameterSpec(2048, x); } }\n'
        found = [f for f in scan_text(src, "A.java") if f.name == "RSA-2048"]
        self.assertEqual(found[0].status, "quantum-vulnerable")

    def test_ignore_marker_still_works(self):
        src = 'class A { void f() { MessageDigest.getInstance("MD5"); } } // cbom-ignore\n'
        self.assertEqual(scan_text(src, "A.java"), [])


@needs_ts
class GoAstTests(unittest.TestCase):
    def test_rsa_generate_key_size(self):
        src = 'package main\nfunc f() { rsa.GenerateKey(rand.Reader, 1024) }\n'
        found = [f for f in scan_text(src, "k.go") if f.name == "RSA-1024"]
        self.assertEqual(found[0].status, "broken")

    def test_import_and_tls_constant(self):
        src = 'package main\nimport "crypto/md5"\nvar c = tls.Config{MinVersion: tls.VersionTLS10}\n'
        found = names(scan_text(src, "m.go"))
        self.assertIn("MD5", found)
        self.assertIn("TLS 1.0", found)

    def test_tls12_constant_is_fine(self):
        src = 'package main\nvar c = tls.Config{MinVersion: tls.VersionTLS12}\n'
        self.assertEqual(scan_text(src, "m.go"), [])

    def test_go_comment_not_flagged(self):
        self.assertEqual(scan_text("package main\n// uses MD5\nfunc f() {}\n", "m.go"), [])


@needs_ts
class SampleRepoTests(unittest.TestCase):
    def test_key_service_sample(self):
        found = [f for f in scan_path(VULN) if f.path.endswith("KeyService.java")]
        self.assertEqual({f.name for f in found}, {"RSA", "RSA-1024"})
        self.assertNotIn("MD5", names(found))


class FallbackTests(unittest.TestCase):
    def test_regex_fallback_still_detects(self):
        scanner.USE_AST = False
        try:
            src = 'MessageDigest.getInstance("MD5");\n'
            self.assertIn("MD5", names(scan_text(src, "A.java")))
        finally:
            scanner.USE_AST = True


if __name__ == "__main__":
    unittest.main()
