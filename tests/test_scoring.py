import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from services.scoring import calculate_security_score, severity_counts


def test_score_penalizes_high_risk_and_secrets():
    findings = [
        {"severity": "critical", "title": "Command Injection"},
        {"severity": "high", "title": "Hardcoded Secret"},
        {"severity": "low", "title": "Debug mode"},
    ]
    assert calculate_security_score(findings) == 41


def test_severity_counts():
    findings = [{"severity": "high"}, {"severity": "high"}, {"severity": "low"}]
    assert severity_counts(findings) == {"critical": 0, "high": 2, "medium": 0, "low": 1}
