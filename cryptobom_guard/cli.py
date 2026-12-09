"""Command line interface: `scan` builds a CBOM, `gate` is the CI/CD policy check."""
import argparse
import json
import os
import sys
from collections import OrderedDict

from .cbom import build_cbom
from .risk import effective_score, readiness
from .scanner import scan_path
from .validate import validate_cbom

ICON = {"broken": "BROKEN ", "quantum-vulnerable": "QUANTUM", "ok": "ok     ", "pqc": "PQC-OK "}


def _summary(findings, sensitivity):
    groups = OrderedDict()
    for f in findings:
        groups.setdefault(f.name, []).append(f)
    rows = sorted(groups.items(), key=lambda kv: -max(effective_score(i, sensitivity) for i in kv[1]))
    print("%-30s %-8s %5s  %s" % ("ALGORITHM / PROTOCOL", "STATUS", "RISK", "HITS"))
    print("-" * 56)
    for name, items in rows:
        risk = max(effective_score(i, sensitivity) for i in items)
        print("%-30s %-8s %5d  %d" % (name, ICON[items[0].status], risk, len(items)))
    print("-" * 56)
    print("Quantum Readiness Score: %d/100" % readiness(findings, sensitivity))


def cmd_scan(args):
    if not os.path.exists(args.path):
        print("error: path not found: %s" % args.path, file=sys.stderr)
        return 2
    findings = scan_path(args.path, args.exclude)
    cbom = build_cbom(findings, os.path.basename(os.path.abspath(args.path)), args.sensitivity)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(cbom, fh, indent=2)
    _summary(findings, args.sensitivity)
    print("CBOM written to %s (%d crypto assets)" % (args.output, len(cbom["components"])))
    if args.validate:
        return _report_validation(cbom)
    return 0


def _report_validation(document):
    errors = validate_cbom(document)
    if errors is None:
        print("validation skipped: install jsonschema (pip install -r requirements.txt)")
        return 3
    if errors:
        print("CBOM INVALID against CycloneDX 1.6 (%d error(s)):" % len(errors))
        for e in errors[:20]:
            print("  - " + e)
        return 1
    print("CBOM valid: passes the official CycloneDX 1.6 JSON schema")
    return 0


def cmd_validate(args):
    try:
        with open(args.file, "r", encoding="utf-8") as fh:
            document = json.load(fh)
    except (OSError, ValueError) as exc:
        print("error: cannot read %s: %s" % (args.file, exc), file=sys.stderr)
        return 2
    return _report_validation(document)


def cmd_gate(args):
    if not os.path.exists(args.path):
        print("error: path not found: %s" % args.path, file=sys.stderr)
        return 2
    bad = {"broken"} | ({"quantum-vulnerable"} if args.fail_on_quantum else set())
    hits = [f for f in scan_path(args.path, args.exclude) if f.status in bad]
    for f in hits:
        print("%s:%d: %s [%s] -> %s" % (f.path, f.line, f.name, f.status, f.advice))
    if hits:
        print("\nGATE FAILED: %d finding(s)" % len(hits))
        return 1
    print("GATE PASSED: no blocked cryptography found")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="cryptobom-guard",
                                description="Cryptographic inventory and crypto-agility engine")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a path and write a CycloneDX CBOM")
    s.add_argument("path")
    s.add_argument("-o", "--output", default="cbom.json")
    s.add_argument("--sensitivity", choices=["low", "medium", "high"], default="medium",
                   help="how long the protected data must stay secret (affects quantum risk)")
    s.add_argument("--exclude", action="append", default=[], help="directory name to skip")
    s.add_argument("--validate", action="store_true",
                   help="also validate the CBOM against the CycloneDX 1.6 schema")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("validate", help="validate a CBOM file against the CycloneDX 1.6 schema")
    v.add_argument("file")
    v.set_defaults(func=cmd_validate)

    g = sub.add_parser("gate", help="CI/CD gate: exit 1 if deprecated crypto is found")
    g.add_argument("path")
    g.add_argument("--fail-on-quantum", action="store_true",
                   help="also fail on quantum-vulnerable algorithms (RSA/ECC)")
    g.add_argument("--exclude", action="append", default=[])
    g.set_defaults(func=cmd_gate)

    args = p.parse_args(argv)
    return args.func(args)
