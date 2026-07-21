from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from services.ai_service import analyze_finding
from services.repository_intelligence import build_ai_security_review
from services.scoring import calculate_security_score
from utils import read_code_window, run_command


PYTHON_PATTERNS = [
    ("SQL Injection", "high", "A03: Injection", re.compile(r"execute\(\s*f?[\"'].*SELECT|SELECT .*{.*}", re.I)),
    ("Cross-Site Scripting", "medium", "A03: Injection", re.compile(r"render_template_string|Markup\(", re.I)),
    ("Command Injection", "critical", "A03: Injection", re.compile(r"subprocess\.(run|call|Popen|check_output|check_call).*shell\s*=\s*True|os\.system\(", re.I)),
    ("Hardcoded Secret", "high", "A07: Identification and Authentication Failures", re.compile(r"(?i)(api[_-]?key|secret|password)\s*=\s*[\"'][^\"']{8,}")),
    ("Weak Cryptography", "medium", "A02: Cryptographic Failures", re.compile(r"hashlib\.(md5|sha1)\(")),
    ("Insecure Flask Debug Mode", "medium", "A05: Security Misconfiguration", re.compile(r"app\.run\(.*debug\s*=\s*True", re.S)),
    ("Unsafe Deserialization", "critical", "A08: Software and Data Integrity Failures", re.compile(r"pickle\.loads?|yaml\.load\(")),
]


def scan_project(project_path: Path, include_external: bool = True) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    findings.extend(_pattern_scan(project_path))
    if include_external:
        findings.extend(_bandit_scan(project_path))
        findings.extend(_semgrep_scan(project_path))
        findings.extend(_dependency_scan(project_path))
    deduped = _dedupe(findings)
    for finding in deduped:
        analysis = analyze_finding(finding)
        finding.update(analysis)
    security_score = calculate_security_score(deduped)
    ai_review = build_ai_security_review(project_path, deduped, security_score)
    return {
        "project_name": project_path.name,
        "findings": deduped,
        "security_score": security_score,
        "summary": _summary(deduped),
        "ai_review": ai_review,
    }


def _pattern_scan(project_path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for file_path in project_path.rglob("*.py"):
        if any(part.startswith(".") or part == "__pycache__" for part in file_path.parts):
            continue
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        for title, severity, owasp, pattern in PYTHON_PATTERNS:
            for match in pattern.finditer(text):
                line = text[: match.start()].count("\n") + 1
                findings.append(
                    {
                        "tool": "SentinelAI",
                        "rule_id": title.lower().replace(" ", "-"),
                        "title": title,
                        "severity": severity,
                        "file_path": str(file_path.relative_to(project_path)),
                        "line": line,
                        "code": read_code_window(file_path, line),
                        "owasp": owasp,
                        "cvss": _cvss(severity),
                        "recommendation": _recommendation(title),
                    }
                )
    return findings


def _bandit_scan(project_path: Path) -> list[dict[str, Any]]:
    code, out, _ = run_command(["bandit", "-r", ".", "-f", "json"], project_path)
    if code == 127 or not out:
        return []
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        return []
    findings = []
    for issue in payload.get("results", []):
        severity = str(issue.get("issue_severity", "LOW")).lower()
        file_path = Path(issue.get("filename", "")).as_posix().replace(project_path.as_posix() + "/", "")
        line = int(issue.get("line_number", 1))
        findings.append(
            {
                "tool": "Bandit",
                "rule_id": issue.get("test_id", "bandit"),
                "title": issue.get("issue_text", "Bandit finding"),
                "severity": severity,
                "file_path": file_path,
                "line": line,
                "code": issue.get("code", ""),
                "owasp": "A05: Security Misconfiguration",
                "cvss": _cvss(severity),
                "recommendation": "Review Bandit guidance and replace unsafe APIs with secure framework primitives.",
            }
        )
    return findings


def _semgrep_scan(project_path: Path) -> list[dict[str, Any]]:
    code, out, _ = run_command(["semgrep", "--config", "p/python", "--json", "."], project_path, timeout=120)
    if code == 127 or not out:
        return []
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        return []
    findings = []
    for result in payload.get("results", []):
        extra = result.get("extra", {})
        severity = str(extra.get("severity", "INFO")).lower()
        line = int(result.get("start", {}).get("line", 1))
        path = result.get("path", "unknown")
        findings.append(
            {
                "tool": "Semgrep",
                "rule_id": result.get("check_id", "semgrep"),
                "title": extra.get("message", "Semgrep finding"),
                "severity": "low" if severity == "info" else severity,
                "file_path": path,
                "line": line,
                "code": read_code_window(project_path / path, line),
                "owasp": "A03: Injection",
                "cvss": _cvss(severity),
                "recommendation": "Follow Semgrep rule guidance and add a regression test for this code path.",
            }
        )
    return findings


def _dependency_scan(project_path: Path) -> list[dict[str, Any]]:
    requirements = project_path / "requirements.txt"
    if not requirements.exists():
        return []
    findings: list[dict[str, Any]] = []
    code, out, _ = run_command(["pip-audit", "-r", str(requirements), "-f", "json"], project_path, timeout=120)
    if code != 127 and out:
        try:
            for dep in json.loads(out).get("dependencies", []):
                for vuln in dep.get("vulns", []):
                    findings.append(_dependency_finding("pip-audit", dep.get("name", "dependency"), vuln))
        except json.JSONDecodeError:
            pass
    safety_code, safety_out, _ = run_command(["safety", "scan", "--json", "--file", str(requirements)], project_path, timeout=120)
    if safety_code != 127 and safety_out:
        try:
            for vuln in json.loads(safety_out).get("vulnerabilities", []):
                findings.append(_dependency_finding("Safety", vuln.get("package_name", "dependency"), vuln))
        except json.JSONDecodeError:
            pass
    return findings


def _dependency_finding(tool: str, package: str, vuln: dict[str, Any]) -> dict[str, Any]:
    title = f"Vulnerable dependency: {package}"
    return {
        "tool": tool,
        "rule_id": str(vuln.get("id") or vuln.get("vulnerability_id") or "dependency"),
        "title": title,
        "severity": "high",
        "file_path": "requirements.txt",
        "line": 1,
        "code": package,
        "owasp": "A06: Vulnerable and Outdated Components",
        "cvss": float(vuln.get("cvss", 8.0) or 8.0),
        "recommendation": str(vuln.get("fix_versions") or vuln.get("fixed_versions") or "Upgrade to a patched version."),
    }


def _dedupe(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, int, str]] = set()
    deduped = []
    for finding in findings:
        key = (finding["title"], finding["file_path"], finding["line"], finding["severity"])
        if key not in seen:
            seen.add(key)
            deduped.append(finding)
    return deduped


def _cvss(severity: str) -> float:
    return {"critical": 9.6, "high": 8.1, "medium": 5.7, "low": 3.1, "info": 1.0}.get(severity.lower(), 5.0)


def _recommendation(title: str) -> str:
    if "SQL" in title:
        return "Use parameterized queries or an ORM query builder instead of formatting SQL strings."
    if "Command" in title:
        return "Pass argument arrays to subprocess with shell disabled and validate allowed commands."
    if "Secret" in title:
        return "Move secrets into environment variables or a managed secrets store and rotate exposed values."
    if "Debug" in title:
        return "Disable Flask debug mode in every deployed environment."
    return "Use safe APIs, least privilege, validation, and regression tests."


def _summary(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "No high-confidence vulnerabilities were found by the configured scanners."
    high_risk = sum(1 for f in findings if f.get("severity") in {"critical", "high"})
    return f"{len(findings)} findings detected, including {high_risk} high-risk issues requiring priority remediation."
