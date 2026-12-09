# CryptoBOM-Guard

Automated cryptographic inventory and crypto-agility engine (Infotact Solutions
internship project, Cyber Security domain).

It scans code and configs for cryptography in use, flags broken and
quantum-vulnerable algorithms, scores "Harvest Now, Decrypt Later" exposure,
and exports a standard **CycloneDX 1.6 CBOM** (Cryptographic Bill of Materials).

## Quick start

```bash
pip install -r requirements.txt   # optional: enables the Tree-sitter scanner
python -m cryptobom_guard scan samples/vulnerable_services -o cbom.json --sensitivity high
python -m cryptobom_guard validate cbom.json                 # check against CycloneDX 1.6 schema
python -m cryptobom_guard gate samples/vulnerable_services   # exit 1 = blocked crypto found
python -m cryptobom_guard gate samples/modern_service        # exit 0
python -m unittest discover -s tests -v
```

Suppress a finding on a line with `cbom-ignore`, or a whole file with
`cbom-ignore-file` in its first 5 lines.

## Status (Week 1 MVP)

| Module | Status |
|---|---|
| Source scanner: regex for all files, Python `ast` for RSA sizes | done (MVP) |
| Tree-sitter AST scanner (Java, Go): ignores comments, reads multi-line RSA key sizes | done (v1) |
| Risk scoring (sensitivity-weighted) + Quantum Readiness Score | done (v1) |
| CycloneDX 1.6 CBOM generator | done |
| CBOM validation against the official CycloneDX 1.6 JSON schema | done (`validate`, `scan --validate`, CI) |
| CI/CD policy gate | done |
| Tree-sitter for more languages (C/C++, JS, Rust) | TODO |
| Binary / Docker layer scanner | TODO |
| Passive TLS fingerprinter (own lab traffic only) | TODO |
| Auto-remediation PR bot | TODO |
| React dashboard | TODO |

## Roadmap (from project document)

- [x] Week 1: scanner core, rules, CBOM output
- [ ] Week 1-2: Tree-sitter scanner, TLS fingerprinter
- [x] CBOM schema validation (done early)
- [ ] Week 2: binary signature engine
- [ ] Mid-project review: mock multi-language repo, prove detection across code, binaries, TLS
- [ ] Week 3: refined risk scoring, auto-remediation PR bot
- [ ] Week 4: CI/CD gate polish, React dashboard
- [ ] Final: documentation, report, PPT, demo

## Known limitations

- Java and Go use Tree-sitter; other languages and config files still use
  line-based regex (can false-positive on strings, miss multi-line code).
- RSA key size on a different line is only linked to getInstance("RSA") within
  the same Java method; it does not follow values through variables yet.
- Algorithm names inside comments are skipped on purpose.
- Risk scoring is a simple explainable first version.
