# cbom-ignore-file
"""Source scanner: walks a directory and finds cryptographic usage.

Java and Go files go through the Tree-sitter scanner (ast_scanner). Python
uses the stdlib `ast` module for RSA key sizes plus regex. Everything else,
and any file when Tree-sitter is not installed, uses the regex scanner.
"""
import ast
import os
import re
from dataclasses import dataclass
from typing import Optional

from . import ast_scanner
from .rules import KNOWN_SIZES, RULES

SCAN_EXT = {
    ".py", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".cc", ".cs",
    ".js", ".ts", ".rb", ".php", ".conf", ".cfg", ".ini", ".yaml", ".yml",
    ".properties", ".toml", ".sh", ".tf",
}
SPECIAL_NAMES = {"Dockerfile"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".idea"}
IGNORE_LINE = "cbom-ignore"
IGNORE_FILE = "cbom-ignore-file"
COMMENT_PREFIXES = ("#", "//", "/*", "*")
MAX_FILE_BYTES = 1_000_000
USE_AST = True  # set False to force the regex scanner everywhere

KEY_SIZE_RE = re.compile(r"\brsa\D{0,40}?(\d{3,4})\b", re.I)
GENRSA_RE = re.compile(r"genrsa\b[^\n]*?\b(\d{3,4})\b", re.I)


@dataclass
class Finding:
    path: str
    line: int
    name: str
    rule_id: str
    status: str
    score: int
    primitive: str
    asset_type: str
    version: Optional[str]
    param: Optional[str]
    advice: str
    snippet: str


def _from_rule(rule, path, line, snippet):
    return Finding(path, line, rule.name, rule.id, rule.status, rule.base_score,
                   rule.primitive, rule.asset_type, rule.version, None,
                   rule.advice, snippet)


def _sized_rsa(path, line, size, snippet):
    if size < 2048:
        rule_id, status, score = "RSA-WEAK-KEY", "broken", 95
        advice = "Key below 2048 bits is unsafe today. Use >= 3072-bit now, plan ML-KEM/ML-DSA."
    else:
        rule_id, status, score = "RSA", "quantum-vulnerable", 70
        advice = "Shor-breakable. Plan migration to ML-KEM / ML-DSA (hybrid first)."
    return Finding(path, line, "RSA-%d" % size, rule_id, status, score, "pke",
                   "algorithm", None, str(size), advice, snippet)


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _dotted(node.value) + "." + node.attr
    return ""


def _py_rsa_sizes(text):
    """Return [(line, key_size)] for rsa generate calls in Python source."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func).lower()
        if "rsa" not in name or "generate" not in name:
            continue
        sizes = []
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, int):
                sizes.append(arg.value)
        for kw in node.keywords:
            if kw.arg in ("key_size", "bits", "keysize") and isinstance(kw.value, ast.Constant):
                if isinstance(kw.value.value, int):
                    sizes.append(kw.value.value)
        sizes = [s for s in sizes if s in KNOWN_SIZES]
        if sizes:
            found.append((node.lineno, sizes[0]))
    return found


def _dedupe(findings):
    seen = set()
    unique = []
    for f in findings:
        key = (f.path, f.line, f.name)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    sized_lines = {(f.path, f.line) for f in unique if f.name.startswith("RSA-")}
    return [f for f in unique if not (f.name == "RSA" and (f.path, f.line) in sized_lines)]


def _scan_with_ast(text, relpath, ext):
    """Tree-sitter path. Returns None if this file type is not supported."""
    result = ast_scanner.extract(text, ext)
    if result is None:
        return None
    tokens, sizes = result
    lines = text.splitlines()
    out = []

    def usable(no):
        return 1 <= no <= len(lines) and IGNORE_LINE not in lines[no - 1]

    for no, token in tokens:
        if not usable(no):
            continue
        for rule in RULES:
            if rule.pattern.search(token):
                out.append(_from_rule(rule, relpath, no, lines[no - 1].strip()[:120]))
    for no, size in sizes:
        if usable(no):
            out.append(_sized_rsa(relpath, no, size, lines[no - 1].strip()[:120]))
    return out


def _scan_with_regex(text, relpath):
    out = []
    lines = text.splitlines()
    for no, line in enumerate(lines, 1):
        s = line.strip()
        if not s or IGNORE_LINE in line or s.startswith(COMMENT_PREFIXES):
            continue
        snippet = s[:120]
        for rule in RULES:
            if rule.pattern.search(line):
                out.append(_from_rule(rule, relpath, no, snippet))
        for rx in (KEY_SIZE_RE, GENRSA_RE):
            m = rx.search(line)
            if m and int(m.group(1)) in KNOWN_SIZES:
                out.append(_sized_rsa(relpath, no, int(m.group(1)), snippet))
    if relpath.endswith(".py"):
        for no, size in _py_rsa_sizes(text):
            if no <= len(lines) and IGNORE_LINE not in lines[no - 1]:
                out.append(_sized_rsa(relpath, no, size, lines[no - 1].strip()[:120]))
    return out


def scan_text(text, relpath):
    if IGNORE_FILE in "\n".join(text.splitlines()[:5]):
        return []
    ext = os.path.splitext(relpath)[1].lower()
    out = _scan_with_ast(text, relpath, ext) if USE_AST else None
    if out is None:
        out = _scan_with_regex(text, relpath)
    return _dedupe(out)


def iter_files(root, excludes=()):
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and x not in excludes]
        for f in sorted(files):
            if os.path.splitext(f)[1].lower() in SCAN_EXT or f in SPECIAL_NAMES:
                yield os.path.join(d, f)


def scan_path(root, excludes=()):
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    findings = []
    for path in iter_files(root, set(excludes)):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        findings.extend(scan_text(text, os.path.relpath(path, base).replace(os.sep, "/")))
    return findings
