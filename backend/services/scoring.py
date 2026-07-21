from __future__ import annotations


WEIGHTS = {"critical": 30, "high": 18, "medium": 9, "low": 3, "info": 1}


def calculate_security_score(findings: list[dict]) -> int:
    penalty = 0
    for finding in findings:
        severity = str(finding.get("severity", "low")).lower()
        penalty += WEIGHTS.get(severity, 3)
        if "secret" in str(finding.get("title", "")).lower():
            penalty += 8
        if str(finding.get("tool", "")).lower() in {"pip-audit", "safety"}:
            penalty += 4
    return max(0, min(100, 100 - penalty))


def severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity = str(finding.get("severity", "low")).lower()
        if severity in counts:
            counts[severity] += 1
    return counts
