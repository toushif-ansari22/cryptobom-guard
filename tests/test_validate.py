# cbom-ignore-file
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from cryptobom_guard.cbom import build_cbom
from cryptobom_guard.cli import main
from cryptobom_guard.scanner import scan_path
from cryptobom_guard.validate import load_validator, validate_cbom

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "samples", "vulnerable_services")
MODERN = os.path.join(ROOT, "samples", "modern_service")

needs_schema = unittest.skipUnless(load_validator() is not None, "jsonschema not installed")


@needs_schema
class ValidateTests(unittest.TestCase):
    def test_generated_cbom_is_valid_for_all_samples(self):
        for path in (VULN, MODERN):
            for sensitivity in ("low", "medium", "high"):
                cbom = build_cbom(scan_path(path), "t", sensitivity)
                self.assertEqual(validate_cbom(cbom), [], path)

    def test_empty_scan_is_valid(self):
        self.assertEqual(validate_cbom(build_cbom([], "empty")), [])

    def test_invalid_documents_are_rejected(self):
        good = build_cbom(scan_path(VULN), "t")
        bad = copy.deepcopy(good)
        bad["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] = "nope"
        self.assertTrue(validate_cbom(bad))
        bad = copy.deepcopy(good)
        del bad["specVersion"]
        self.assertTrue(validate_cbom(bad))

    def test_cli_scan_validate_and_validate_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "cbom.json")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", VULN, "-o", out, "--validate"]), 0)
                self.assertEqual(main(["validate", out]), 0)
            with open(out) as fh:
                doc = json.load(fh)
            del doc["bomFormat"]
            with open(out, "w") as fh:
                json.dump(doc, fh)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["validate", out]), 1)


if __name__ == "__main__":
    unittest.main()
