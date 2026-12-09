"""Quantum-exposure risk scoring (simple, explainable first version)."""

SENSITIVITY = {"low": 0.6, "medium": 1.0, "high": 1.3}


def effective_score(finding, sensitivity="medium"):
    """0-100. 'Harvest Now, Decrypt Later' matters most for data that must stay
    secret for years, so quantum-vulnerable findings scale with sensitivity."""
    score = float(finding.score)
    if finding.status == "quantum-vulnerable":
        score *= SENSITIVITY[sensitivity]
    return min(100, int(round(score)))


def readiness(findings, sensitivity="medium"):
    """Quantum Readiness Score, 0-100 (100 = nothing risky found)."""
    if not findings:
        return 100
    mean_risk = sum(effective_score(f, sensitivity) for f in findings) / len(findings)
    return int(round(100 - mean_risk))
