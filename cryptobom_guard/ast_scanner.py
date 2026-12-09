# cbom-ignore-file
"""Tree-sitter based extraction (Java, Go).

Compared with the regex scanner this:
  * ignores comments completely (comments are separate nodes),
  * only matches algorithm names in short, space-free string literals and in
    identifiers, so log messages like "md5 check skipped" are not flagged,
  * reads RSA key sizes even when they are on a different line from
    getInstance("RSA"), and from Go's rsa.GenerateKey(rand.Reader, 2048).

If tree-sitter or a grammar is missing, `extract` returns None and the caller
falls back to the regex scanner.
"""
import importlib

from .rules import KNOWN_SIZES, RULES

LANGS = {".java": "tree_sitter_java", ".go": "tree_sitter_go"}
STRING_LEAVES = {"string_fragment", "interpreted_string_literal_content",
                 "raw_string_literal_content"}
INT_LITERALS = {"decimal_integer_literal", "int_literal"}
SCOPE_TYPES = {"method_declaration", "constructor_declaration"}
MAX_ALGO_LITERAL = 64

_RSA = next(r for r in RULES if r.id == "RSA").pattern
_parsers = {}


def _parser(ext):
    if ext in _parsers:
        return _parsers[ext]
    parser = None
    module = LANGS.get(ext)
    if module:
        try:
            from tree_sitter import Language, Parser
            parser = Parser(Language(importlib.import_module(module).language()))
        except Exception:
            parser = None
    _parsers[ext] = parser
    return parser


def available(ext):
    return _parser(ext) is not None


def _text(node, src):
    return src[node.start_byte:node.end_byte].decode("utf-8", "ignore")


def _leaves(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if n.child_count == 0:
            yield n
        else:
            stack.extend(reversed(n.children))


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _int_args(call_node, src):
    """Integer literals in a call's argument list that look like RSA key sizes."""
    args = call_node.child_by_field_name("arguments")
    sizes = []
    if args is None:
        return sizes
    for child in args.children:
        if child.type in INT_LITERALS:
            try:
                value = int(_text(child, src).replace("_", ""), 0)
            except ValueError:
                continue
            if value in KNOWN_SIZES:
                sizes.append(value)
    return sizes


def _scope(node):
    cur = node.parent
    while cur is not None:
        if cur.type in SCOPE_TYPES:
            return cur
        cur = cur.parent
    return None


def _scope_mentions_rsa(scope, root, src, cache):
    node = scope or root
    key = (node.start_byte, node.end_byte)
    if key not in cache:
        cache[key] = any(
            leaf.type in STRING_LEAVES and _RSA.search(_text(leaf, src))
            for leaf in _leaves(node))
    return cache[key]


def extract(text, ext):
    """Return (tokens, rsa_sizes) or None when this file type is unsupported.

    tokens:    [(line, text)] algorithm-like strings and identifiers
    rsa_sizes: [(line, key_size)]
    """
    parser = _parser(ext)
    if parser is None:
        return None
    src = text.encode("utf-8", "ignore")
    root = parser.parse(src).root_node

    tokens = []
    for leaf in _leaves(root):
        t = _text(leaf, src)
        if leaf.type in STRING_LEAVES:
            if t and " " not in t.strip() and len(t) <= MAX_ALGO_LITERAL:
                tokens.append((leaf.start_point[0] + 1, t))
        elif leaf.type.endswith("identifier"):
            tokens.append((leaf.start_point[0] + 1, t))

    sizes = []
    cache = {}
    for node in _walk(root):
        line = node.start_point[0] + 1
        if ext == ".java":
            if node.type == "method_invocation":
                name = node.child_by_field_name("name")
                if name is not None and _text(name, src) == "initialize":
                    if _scope_mentions_rsa(_scope(node), root, src, cache):
                        sizes.extend((line, s) for s in _int_args(node, src))
            elif node.type == "object_creation_expression":
                type_node = node.child_by_field_name("type")
                if type_node is not None and "RSAKeyGenParameterSpec" in _text(type_node, src):
                    sizes.extend((line, s) for s in _int_args(node, src))
        elif ext == ".go" and node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "selector_expression":
                field = fn.child_by_field_name("field")
                operand = fn.child_by_field_name("operand")
                if (field is not None and _text(field, src) == "GenerateKey"
                        and operand is not None and "rsa" in _text(operand, src).lower()):
                    sizes.extend((line, s) for s in _int_args(node, src))
    return tokens, sizes
