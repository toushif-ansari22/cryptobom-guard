# cbom-ignore-file
"""Validate a CBOM against the official CycloneDX 1.6 JSON schema.

Needs the optional `jsonschema` package. `load_validator()` returns None when
it is not installed, so the rest of the tool keeps working without it.
"""
import json
import os

SCHEMA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schemas")


def load_validator():
    try:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT7
    except ImportError:
        return None

    def read(name):
        with open(os.path.join(SCHEMA_DIR, name), "r", encoding="utf-8") as fh:
            return json.load(fh)

    resources = []
    for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
        schema = read(name)
        resource = Resource.from_contents(schema, default_specification=DRAFT7)
        resources.append((schema["$id"], resource))
        resources.append((name, resource))
    registry = Registry().with_resources(resources)
    return Draft7Validator(read("bom-1.6.schema.json"), registry=registry)


def validate_cbom(document):
    """Return a list of human-readable schema errors ([] means valid).
    Returns None if validation is unavailable (jsonschema not installed)."""
    validator = load_validator()
    if validator is None:
        return None
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    return ["%s: %s" % ("/".join(str(p) for p in e.absolute_path) or "(root)", e.message[:200])
            for e in errors]
