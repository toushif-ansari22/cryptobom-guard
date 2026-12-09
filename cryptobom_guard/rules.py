# cbom-ignore-file
"""Detection rules (Week 1 MVP: line-based regex).

Status values:
  broken              - breakable / deprecated today, fix immediately
  quantum-vulnerable  - secure today, but broken by a future quantum computer
  ok                  - acceptable today
  pqc                 - post-quantum ready
"""
import re
from collections import namedtuple

Rule = namedtuple(
    "Rule", "id name primitive asset_type status base_score version pattern advice"
)


def _r(pattern, flags=0):
    return re.compile(pattern, flags)


I = re.I

RULES = [
    # ---- broken today ----
    Rule("MD5", "MD5", "hash", "algorithm", "broken", 85, None,
         _r(r"\bmd5\b", I), "Collision-broken. Use SHA-256 or SHA-3."),
    Rule("SHA1", "SHA-1", "hash", "algorithm", "broken", 80, None,
         _r(r"\bsha-?1\b", I), "Collision attacks are practical. Use SHA-256 or SHA-3."),
    Rule("DES", "DES", "block-cipher", "algorithm", "broken", 95, None,
         _r(r"(?<![0-9A-Za-z])DES(?![0-9A-Za-z])"), "56-bit key. Use AES-256-GCM."),
    Rule("3DES", "3DES", "block-cipher", "algorithm", "broken", 75, None,
         _r(r"\b(?:3DES|TripleDES|DESede|DES3)\b", I), "Deprecated (Sweet32). Use AES-256-GCM."),
    Rule("RC4", "RC4", "stream-cipher", "algorithm", "broken", 90, None,
         _r(r"\b(?:RC4|ARC4|ARCFOUR)\b", I), "Biased keystream. Use AES-GCM or ChaCha20-Poly1305."),
    Rule("BLOWFISH", "Blowfish", "block-cipher", "algorithm", "broken", 60, None,
         _r(r"\bblowfish\b", I), "64-bit block. Use AES-256-GCM."),
    Rule("ECB", "ECB mode", "block-cipher", "algorithm", "broken", 60, None,
         _r(r"\bECB\b"), "ECB leaks patterns. Use GCM or CBC+HMAC."),
    Rule("SSLV2", "SSLv2", "other", "protocol", "broken", 100, "SSLv2",
         _r(r"(?<![a-z0-9])(?:SSLv2|PROTOCOL_SSLv2)\b", I), "Disable. Use TLS 1.3."),
    Rule("SSLV3", "SSLv3", "other", "protocol", "broken", 100, "SSLv3",
         _r(r"(?<![a-z0-9])(?:SSLv3|PROTOCOL_SSLv3)\b", I), "Disable (POODLE). Use TLS 1.3."),
    Rule("TLS10", "TLS 1.0", "other", "protocol", "broken", 90, "1.0",
         _r(r"(?<![a-z0-9])TLSv1(?:\.0)?(?![\d._]*[1-9])|VersionTLS10\b", I),
         "Deprecated (RFC 8996). Use TLS 1.2+ (prefer 1.3)."),
    Rule("TLS11", "TLS 1.1", "other", "protocol", "broken", 85, "1.1",
         _r(r"(?<![a-z0-9])TLSv1[._]1(?!\d)|VersionTLS11\b", I),
         "Deprecated (RFC 8996). Use TLS 1.2+ (prefer 1.3)."),
    # ---- quantum-vulnerable ----
    Rule("RSA", "RSA", "pke", "algorithm", "quantum-vulnerable", 70, None,
         _r(r"(?<![A-Za-z])RSA(?![a-z])|(?<=with)RSA|\brsa\b"), "Shor-breakable. Plan migration to ML-KEM / ML-DSA (hybrid first)."),
    Rule("ECDSA", "ECDSA", "signature", "algorithm", "quantum-vulnerable", 70, None,
         _r(r"ECDSA", I), "Shor-breakable. Plan migration to ML-DSA."),
    Rule("ECDH", "ECDH", "key-agree", "algorithm", "quantum-vulnerable", 70, None,
         _r(r"ECDH", I), "Shor-breakable. Use hybrid X25519+ML-KEM-768."),
    Rule("X25519", "X25519", "key-agree", "algorithm", "quantum-vulnerable", 65, None,
         _r(r"\bX25519\b", I), "Use hybrid X25519+ML-KEM-768."),
    Rule("ED25519", "Ed25519", "signature", "algorithm", "quantum-vulnerable", 65, None,
         _r(r"\bEd25519\b", I), "Plan migration to ML-DSA."),
    Rule("DSA", "DSA", "signature", "algorithm", "quantum-vulnerable", 75, None,
         _r(r"(?<![A-Za-z-])DSA(?![A-Za-z])"), "Legacy. Plan migration to ML-DSA."),
    Rule("DH", "Diffie-Hellman", "key-agree", "algorithm", "quantum-vulnerable", 70, None,
         _r(r"\bDiffie-?Hellman\b", I), "Use hybrid X25519+ML-KEM-768."),
    # ---- ok today ----
    Rule("AES", "AES", "block-cipher", "algorithm", "ok", 5, None,
         _r(r"\bAES\b", I), "Fine. Prefer 256-bit keys for long-term secrecy."),
    Rule("SHA2", "SHA-2", "hash", "algorithm", "ok", 5, None,
         _r(r"\bsha-?(?:256|384|512)\b", I), "Fine."),
    Rule("CHACHA", "ChaCha20", "stream-cipher", "algorithm", "ok", 5, None,
         _r(r"\bchacha20\b", I), "Fine."),
    # ---- post-quantum ready ----
    Rule("HYBRID", "X25519+ML-KEM-768 (hybrid)", "kem", "algorithm", "pqc", 0, None,
         _r(r"X25519(?:MLKEM768|Kyber768)", I), "PQC-ready hybrid key exchange."),
    Rule("MLKEM", "ML-KEM", "kem", "algorithm", "pqc", 0, None,
         _r(r"(?<![A-Za-z0-9])(?:ML-KEM(?:-\d+)?|Kyber(?:\d+)?)(?![A-Za-z0-9])", I), "PQC-ready."),
    Rule("MLDSA", "ML-DSA", "signature", "algorithm", "pqc", 0, None,
         _r(r"(?<![A-Za-z0-9])(?:ML-DSA(?:-\d+)?|Dilithium\d*)(?![A-Za-z0-9])", I), "PQC-ready."),
]

# RSA key sizes we recognise when reading numbers out of code
KNOWN_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192}
