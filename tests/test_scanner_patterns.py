import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from services.scanner_service import _pattern_scan


def test_pattern_scan_detects_sample_vulnerabilities():
    sample = Path(__file__).resolve().parents[1] / "sample-project"
    titles = {finding["title"] for finding in _pattern_scan(sample)}
    assert "SQL Injection" in titles
    assert "Command Injection" in titles
    assert "Hardcoded Secret" in titles
    assert "Unsafe Deserialization" in titles
