# CryptoBOM-Guard

Automated cryptographic inventory and crypto-agility engine (Infotact Solutions
internship project, Cyber Security domain).

It scans code and configs for cryptography in use, flags broken and
quantum-vulnerable algorithms, scores "Harvest Now, Decrypt Later" exposure,
and exports a standard **CycloneDX 1.6 CBOM** (Cryptographic Bill of Materials).

## Quick start

```bash
python -m cryptobom_guard scan samples/vulnerable_services -o cbom.json --sensitivity high
python -m cryptobom_guard gate samples/vulnerable_services   # exit 1 = blocked crypto found
python -m cryptobom_guard gate samples/modern_service        # exit 0
python -m unittest discover -s tests -v
```

Suppress a finding on a line with `cbom-ignore`, or a whole file with
`cbom-ignore-file` in its first 5 lines.

## Status (Week 1 MVP)

| Module | Status |
|---|---|
| Source scanner (regex, multi-language) + Python AST RSA key sizes | done (MVP) |
| Risk scoring (sensitivity-weighted) + Quantum Readiness Score | done (v1) |
| CycloneDX CBOM generator | done (not yet validated against the official schema) |
| CI/CD policy gate | done |
| Tree-sitter AST scanner | TODO |
| Binary / Docker layer scanner | TODO |
| Passive TLS fingerprinter (own lab traffic only) | TODO |
| Auto-remediation PR bot | TODO |
| React dashboard | TODO |

## Roadmap (from project document)

- [x] Week 1: scanner core, rules, CBOM output
- [ ] Week 1-2: Tree-sitter scanner, TLS fingerprinter
- [ ] Week 2: binary signature engine, CBOM schema validation
- [ ] Mid-project review: mock multi-language repo, prove detection across code, binaries, TLS
- [ ] Week 3: refined risk scoring, auto-remediation PR bot
- [ ] Week 4: CI/CD gate polish, React dashboard
- [ ] Final: documentation, report, PPT, demo

## Known limitations

- Detection is line-based regex, so it can miss multi-line constructs and
  can false-positive on strings. Tree-sitter replaces this next.
- Algorithm names inside comments are skipped on purpose.
- Risk scoring is a simple explainable first version.
