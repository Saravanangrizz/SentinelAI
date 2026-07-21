import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from services.repository_intelligence import analyze_repository, build_ai_security_review
from services.scanner_service import _pattern_scan


def test_repository_intelligence_detects_flask_routes_and_database():
    sample = Path(__file__).resolve().parents[1] / "sample-project"
    profile = analyze_repository(sample)
    assert profile["framework"] == "Flask"
    assert profile["api_routes"]
    assert "Public HTTP routes" in profile["attack_surface"]
    assert profile["project_complexity"] in {"Low", "Medium", "High"}


def test_ai_security_review_contains_v2_sections():
    sample = Path(__file__).resolve().parents[1] / "sample-project"
    findings = _pattern_scan(sample)
    review = build_ai_security_review(sample, findings, 42)
    assert review["repository"]["architecture_overview"]
    assert review["agents"]
    assert review["attack_paths"]
    assert review["threat_model"]["stride"]
    assert review["prioritization"]["fix_first"]
    assert review["explainable_fixes"]
    assert review["pull_request"]["title"]
    assert review["roadmap"]
    assert review["security_evolution"]["projected_score"] >= 42
    assert review["consultant_brief"]["issues"]
    assert review["understanding_timeline"]
    assert review["reasoning_panel"]["confidence"]
    assert review["business_impact"]
    assert review["executive_brief"]["seven_day_action_plan"]
