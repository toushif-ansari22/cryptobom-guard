"""CycloneDX 1.6 CBOM generator (cryptographic-asset components)."""
import datetime
import re
import uuid
from collections import OrderedDict

from . import __version__
from .risk import effective_score, readiness

QUANTUM_LEVEL = {"broken": 0, "quantum-vulnerable": 0, "ok": 1, "pqc": 3}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def build_cbom(findings, target, sensitivity="medium"):
    groups = OrderedDict()
    for f in findings:
        groups.setdefault(f.name, []).append(f)

    components = []
    for name, items in groups.items():
        f = items[0]
        if f.asset_type == "protocol":
            crypto = {"assetType": "protocol",
                      "protocolProperties": {"type": "tls", "version": f.version}}
        else:
            algo = {"primitive": f.primitive,
                    "nistQuantumSecurityLevel": QUANTUM_LEVEL[f.status]}
            if f.param:
                algo["parameterSetIdentifier"] = f.param
            crypto = {"assetType": "algorithm", "algorithmProperties": algo}
        risk = max(effective_score(i, sensitivity) for i in items)
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/%s/%s" % (f.asset_type, _slug(name)),
            "name": name,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [
                {"location": i.path, "line": i.line} for i in items[:500]]},
            "properties": [
                {"name": "cbom:status", "value": f.status},
                {"name": "cbom:risk-score", "value": str(risk)},
                {"name": "cbom:occurrences", "value": str(len(items))},
                {"name": "cbom:recommendation", "value": f.advice},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "cryptobom-guard",
                                      "version": __version__}]},
            "component": {"type": "application", "name": target},
            "properties": [
                {"name": "cbom:quantum-readiness-score", "value": str(readiness(findings, sensitivity))},
                {"name": "cbom:data-sensitivity", "value": sensitivity},
            ],
        },
        "components": components,
    }
