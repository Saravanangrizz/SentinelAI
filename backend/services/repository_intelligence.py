from __future__ import annotations

import ast
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from services.scoring import severity_counts


def build_ai_security_review(project_path: Path, findings: list[dict[str, Any]], score: int) -> dict[str, Any]:
    profile = analyze_repository(project_path)
    counts = severity_counts(findings)
    top_findings = sorted(findings, key=lambda item: _severity_rank(item.get("severity", "low")), reverse=True)[:5]
    attack_paths = build_attack_paths(profile, findings)
    priorities = prioritize_findings(findings)
    confidence = _confidence_score(profile, findings)
    explainable_fixes = build_explainable_fixes(findings)
    evolution = build_security_evolution(score, priorities)
    return {
        "repository": profile,
        "architecture_diagram": build_architecture_diagram(profile),
        "security_review": {
            "executive_summary": _executive_summary(profile, findings, score),
            "overall_risk_score": 100 - score,
            "top_risks": [_risk_sentence(finding) for finding in top_findings],
            "likely_attack_surface": profile["attack_surface"],
            "business_impact": _business_impact(findings),
            "developer_impact": _developer_impact(findings),
            "estimated_remediation_time": _estimated_time(findings),
            "confidence_score": confidence,
        },
        "agents": build_agent_summaries(profile, findings, attack_paths, priorities),
        "attack_paths": attack_paths,
        "attack_graph": build_attack_graph(attack_paths, findings),
        "threat_model": build_threat_model(profile, findings),
        "prioritization": priorities,
        "explainable_fixes": explainable_fixes,
        "pull_request": build_pull_request_summary(profile, findings),
        "reports": build_business_reports(profile, findings, score),
        "roadmap": build_security_roadmap(findings),
        "security_evolution": evolution,
        "consultant_brief": build_consultant_brief(profile, findings, priorities, evolution),
        "understanding_timeline": build_understanding_timeline(profile, findings),
        "reasoning_panel": build_reasoning_panel(profile, findings, priorities, confidence),
        "business_impact": build_business_impact_cards(findings),
        "executive_brief": build_executive_brief(profile, findings, score, attack_paths, evolution),
        "live_score": {
            "overall_score": score,
            "confidence": confidence,
            "risk_trend": "Improving after critical fixes" if score < 70 else "Stable",
            "drivers": _score_drivers(findings),
        },
        "insights": build_insights(profile, findings),
    }


def analyze_repository(project_path: Path) -> dict[str, Any]:
    files = [path for path in project_path.rglob("*") if path.is_file() and not _ignored(path)]
    py_files = [path for path in files if path.suffix == ".py"]
    extensions = Counter(path.suffix.lower() for path in files if path.suffix)
    package_files = [path.name for path in files if path.name in {"requirements.txt", "pyproject.toml", "package.json"}]
    imports = Counter()
    routes: list[dict[str, str]] = []
    database_signals: set[str] = set()
    auth_signals: set[str] = set()
    external_apis: set[str] = set()
    middleware: set[str] = set()
    secrets: list[str] = []
    config_files = [str(path.relative_to(project_path)) for path in files if path.name.lower() in {".env", "config.py", "settings.py"} or "config" in path.name.lower()]

    for file_path in py_files:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        for match in re.finditer(r"@app\.route\([\"']([^\"']+)", text):
            routes.append({"method": "HTTP", "path": match.group(1), "file": str(file_path.relative_to(project_path))})
        for match in re.finditer(r"(?i)(api[_-]?key|secret|password|token)\s*=\s*[\"'][^\"']{8,}", text):
            secrets.append(str(file_path.relative_to(project_path)))
        lowered = text.lower()
        if "sqlite3" in lowered or "sqlalchemy" in lowered:
            database_signals.add("SQLite/SQLAlchemy")
        if "jwt" in lowered or "login" in lowered or "password" in lowered:
            auth_signals.add("Token/password authentication")
        if "requests." in lowered or "httpx." in lowered:
            external_apis.add("Outbound HTTP API")
        if "before_request" in lowered or "after_request" in lowered:
            middleware.add("Flask request middleware")
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    imports[alias.name.split(".")[0]] += 1

    framework = _framework(imports, files)
    app_type = "Python web application" if framework != "Unknown" else "Python project"
    architecture = _architecture(framework, bool(routes), bool(database_signals), bool(package_files))
    attack_surface = _attack_surface(routes, external_apis, secrets, package_files)
    languages = _languages(extensions)
    layers = _layers(framework, routes, database_signals, external_apis, auth_signals)

    return {
        "application_type": app_type,
        "languages": languages,
        "framework": framework,
        "frameworks": [framework] if framework != "Unknown" else [],
        "services": _services(files, database_signals, external_apis),
        "architecture": architecture,
        "layers": layers,
        "authentication_flow": list(auth_signals) or ["No explicit authentication flow detected"],
        "api_routes": routes[:20],
        "database_layer": list(database_signals) or ["No database layer detected"],
        "cloud_integrations": _cloud_integrations(files),
        "middleware": list(middleware) or ["No middleware detected"],
        "third_party_integrations": list(external_apis) or ["No outbound integrations detected"],
        "secrets": sorted(set(secrets)),
        "configuration": config_files or package_files,
        "repository_structure": _repository_structure(project_path, files),
        "security_boundaries": _security_boundaries(routes, database_signals, external_apis, auth_signals),
        "entry_points": [route["path"] for route in routes] or ["No public route entry points detected"],
        "sensitive_assets": _sensitive_assets(secrets, database_signals, auth_signals),
        "project_complexity": _complexity(len(files), len(py_files), len(routes)),
        "architecture_overview": _architecture_overview(framework, routes, database_signals, external_apis),
        "architecture_layers": {
            "authentication_layer": list(auth_signals) or ["No explicit authentication layer detected"],
            "api_layer": [route["path"] for route in routes[:10]] or ["No API layer detected"],
            "business_logic": _business_logic_modules(project_path, py_files),
            "data_layer": list(database_signals) or ["No data layer detected"],
            "external_services": list(external_apis) or ["No external service integration detected"],
        },
        "ai_repository_summary": _ai_repository_summary(app_type, languages, framework, routes, database_signals, auth_signals, external_apis),
        "security_posture_summary": _security_posture_summary(routes, database_signals, auth_signals, secrets, external_apis),
        "attack_surface": attack_surface,
    }


def build_architecture_diagram(profile: dict[str, Any]) -> dict[str, Any]:
    nodes = [
        {"id": "client", "label": "Client / Browser", "type": "frontend"},
        {"id": "app", "label": f"{profile['framework']} App", "type": "backend"},
    ]
    edges = [{"source": "client", "target": "app", "label": "HTTP requests"}]
    if profile["api_routes"]:
        nodes.append({"id": "routes", "label": "API Routes", "type": "api"})
        edges.append({"source": "app", "target": "routes", "label": "dispatch"})
    if profile["database_layer"][0] != "No database layer detected":
        nodes.append({"id": "db", "label": "Database Layer", "type": "database"})
        edges.append({"source": "routes", "target": "db", "label": "queries"})
    if profile["third_party_integrations"][0] != "No outbound integrations detected":
        nodes.append({"id": "external", "label": "External APIs", "type": "external"})
        edges.append({"source": "app", "target": "external", "label": "outbound calls"})
    if profile["authentication_flow"][0] != "No explicit authentication flow detected":
        nodes.append({"id": "auth", "label": "Authentication", "type": "auth"})
        edges.append({"source": "routes", "target": "auth", "label": "identity checks"})
    return {"nodes": nodes, "edges": edges}


def build_agent_summaries(profile: dict[str, Any], findings: list[dict[str, Any]], attack_paths: list[dict[str, Any]], priorities: dict[str, list[dict[str, str]]]) -> list[dict[str, str]]:
    return [
        {"name": "Architecture Agent", "conclusion": profile["architecture_overview"]},
        {"name": "Vulnerability Agent", "conclusion": f"Reviewed {len(findings)} scanner-backed findings and grouped them by exploitability and remediation value."},
        {"name": "Attack Simulation Agent", "conclusion": f"Identified {len(attack_paths)} plausible attack path(s) from exposed entry points to impact."},
        {"name": "Secure Coding Agent", "conclusion": "Recommended focused code changes that avoid broad rewrites and preserve existing application behavior."},
        {"name": "Reviewer Agent", "conclusion": f"Marked {len(priorities['fix_first'])} issue(s) as fix-first because they affect exposed execution, data access, or secrets."},
    ]


def build_attack_paths(profile: dict[str, Any], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    titles = " ".join(f.get("title", "") for f in findings).lower()
    paths = []
    if "command injection" in titles:
        paths.append(
            {
                "name": "Remote command execution through public input",
                "attack_goal": "Gain server-side command execution and pivot to secrets or data.",
                "steps": ["Public route", "Untrusted parameter", "Shell command execution", "Host compromise", "Secret or data theft"],
                "required_conditions": ["Route is reachable", "Input reaches subprocess", "Shell execution is enabled"],
                "exploitation_steps": ["Send crafted command input", "Escape intended command arguments", "Execute attacker-controlled payload", "Read environment or local files"],
                "exploit_likelihood": "High",
                "estimated_difficulty": "Low",
                "estimated_impact": "Critical",
                "business_impact": "A successful exploit could give an attacker server-level execution and access to environment secrets.",
                "business_consequences": "Service compromise, data exposure, incident response cost, and possible customer notification.",
                "detection_difficulty": "Medium",
                "mitigation_strategy": "Remove shell=True, pass argument arrays, validate allowed targets, and add execution logging.",
                "mitigation_order": ["Remove shell=True and command strings", "Allowlist command arguments", "Add regression tests", "Monitor command execution logs"],
            }
        )
    if "sql injection" in titles:
        paths.append(
            {
                "name": "Database access through query manipulation",
                "attack_goal": "Extract or alter records by changing the database query shape.",
                "steps": ["Public API", "User-controlled identifier", "String-built SQL", "Unauthorized database read", "Credential exposure"],
                "required_conditions": ["Public input controls query text", "Database account has useful read permissions"],
                "exploitation_steps": ["Submit SQL metacharacters", "Bypass intended filter", "Enumerate tables or sensitive rows", "Exfiltrate records"],
                "exploit_likelihood": "High",
                "estimated_difficulty": "Low",
                "estimated_impact": "High",
                "business_impact": "Attackers may extract account records or pivot into administrative data.",
                "business_consequences": "Customer data disclosure, compliance exposure, reputational damage, and remediation cost.",
                "detection_difficulty": "Medium",
                "mitigation_strategy": "Replace string-built queries with parameterized queries and centralize database access.",
                "mitigation_order": ["Use parameterized queries", "Centralize database access", "Add input validation", "Log suspicious query patterns"],
            }
        )
    if "hardcoded secret" in titles:
        paths.append(
            {
                "name": "Credential theft from source exposure",
                "attack_goal": "Use a committed secret to access external systems or impersonate the app.",
                "steps": ["Repository access", "Hardcoded secret", "External service authentication", "Data access", "Persistence"],
                "required_conditions": ["Secret is committed", "Secret remains valid", "Secret grants non-trivial permissions"],
                "exploitation_steps": ["Locate the key", "Test it against the service", "Use granted permissions", "Maintain access until rotation"],
                "exploit_likelihood": "Medium",
                "estimated_difficulty": "Low",
                "estimated_impact": "High",
                "business_impact": "Exposed keys can lead to unauthorized API usage, unexpected cost, or downstream data access.",
                "business_consequences": "Unauthorized spend, downstream data access, and emergency key rotation.",
                "detection_difficulty": "High",
                "mitigation_strategy": "Rotate the key, move secrets to environment variables, and add secret scanning in CI.",
                "mitigation_order": ["Rotate exposed secrets", "Move secrets to environment variables", "Add secret scanning", "Restrict key scopes"],
            }
        )
    return paths or [
        {
            "name": "General application hardening path",
            "attack_goal": "Reduce broad application risk before individual weaknesses become exploitable chains.",
            "steps": ["Repository review", "Configuration weakness", "Expanded attack surface", "Operational impact"],
            "required_conditions": ["Weak controls remain in reachable code paths"],
            "exploitation_steps": ["Probe exposed routes", "Identify misconfiguration", "Chain with lower-risk findings"],
            "exploit_likelihood": "Low",
            "estimated_difficulty": "Medium",
            "estimated_impact": "Medium",
            "business_impact": "Risk is present but no clear high-confidence exploit chain was detected.",
            "business_consequences": "Higher maintenance burden and uncertain production risk.",
            "detection_difficulty": "Medium",
            "mitigation_strategy": "Patch dependencies, tighten configuration, and re-scan after changes.",
            "mitigation_order": ["Patch dependencies", "Review configuration", "Add security tests"],
        }
    ]


def build_attack_graph(attack_paths: list[dict[str, Any]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    for path_index, path in enumerate(attack_paths):
        previous = None
        for step_index, step in enumerate(path.get("steps", [])):
            node_id = f"path-{path_index}-step-{step_index}"
            related = _related_findings(step, findings)
            nodes.append(
                {
                    "id": node_id,
                    "label": step,
                    "threat": path.get("name", "Attack path"),
                    "risk": path.get("estimated_impact", path.get("exploit_likelihood", "Medium")),
                    "evidence": [item.get("title", "") for item in related],
                    "affected_files": sorted({str(item.get("file_path")) for item in related if item.get("file_path")}),
                    "remediation": path.get("mitigation_strategy", ""),
                    "related_vulnerabilities": [item.get("title", "") for item in related],
                    "owasp": sorted({str(item.get("owasp")) for item in related if item.get("owasp")}),
                    "dependencies": ["Application runtime", "Repository source"],
                }
            )
            if previous:
                edges.append({"source": previous, "target": node_id, "label": "enables"})
            previous = node_id
    return {"nodes": nodes, "edges": edges}


def build_threat_model(profile: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "assets": ["Source code", "Application data", "Secrets and API keys", "Runtime host", "User sessions"],
        "trust_boundaries": ["Browser to backend HTTP boundary", "Backend to database boundary", "Backend to external API boundary"],
        "threat_actors": ["Unauthenticated internet user", "Authenticated low-privilege user", "Compromised dependency", "Insider with repository access"],
        "attack_surface": profile["attack_surface"],
        "entry_points": [route["path"] for route in profile["api_routes"]] or ["Uploaded project entry points inferred from code"],
        "security_assumptions": ["Inputs are validated before sensitive operations", "Secrets are not committed", "Dependencies are patched", "Debug tooling is disabled in production"],
        "abuse_cases": _abuse_cases(findings),
        "stride": {
            "Spoofing": "Authentication paths and token handling should be centralized and tested.",
            "Tampering": "User-controlled data must not shape commands, SQL, templates, or serialized payloads.",
            "Repudiation": "Security-sensitive actions need logs that are useful during incident response.",
            "Information Disclosure": "Secrets, debug errors, and database reads are the primary disclosure risks.",
            "Denial of Service": "Unsafe parsing, subprocess calls, and outdated dependencies can be abused for availability impact.",
            "Elevation of Privilege": "Injection flaws can turn ordinary request access into database or host-level control.",
        },
    }


def prioritize_findings(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
    buckets = {"fix_first": [], "fix_later": [], "monitor": [], "ignore": []}
    for finding in findings:
        severity = finding.get("severity", "low")
        title = finding.get("title", "Finding")
        item = {
            "title": title,
            "file": f"{finding.get('file_path')}:{finding.get('line')}",
            "reason": _priority_reason(finding),
        }
        if severity in {"critical", "high"}:
            buckets["fix_first"].append(item)
        elif severity == "medium":
            buckets["fix_later"].append(item)
        elif "dependency" in title.lower():
            buckets["monitor"].append(item)
        else:
            buckets["monitor"].append(item)
    if not buckets["ignore"]:
        buckets["ignore"].append({"title": "No low-value findings ignored", "file": "-", "reason": "All current findings provide useful remediation signal."})
    return buckets


def build_explainable_fixes(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    explanations = []
    for finding in findings:
        severity = finding.get("severity", "medium")
        title = finding.get("title", "Security finding")
        explanations.append(
            {
                "title": title,
                "file": f"{finding.get('file_path')}:{finding.get('line')}",
                "why_this_fix": _fix_why(title),
                "security_principle": _security_principle(title),
                "owasp": finding.get("owasp", "OWASP mapping unavailable"),
                "evidence_used": [finding.get("file_path", "unknown file"), finding.get("code", "").strip()[:220]],
                "files_involved": [finding.get("file_path", "unknown file")],
                "dependencies": _fix_dependencies(title),
                "estimated_effort": _finding_effort(finding),
                "possible_side_effects": _side_effects(title),
                "risk_reduction": f"{severity.title()} -> Low" if severity in {"critical", "high", "medium"} else "Low -> Informational",
                "confidence_score": _finding_confidence(finding),
            }
        )
    return explanations


def build_security_evolution(score: int, priorities: dict[str, list[dict[str, str]]]) -> dict[str, Any]:
    current = score
    steps = [{"label": "Current", "score": current, "time": "Now", "difficulty": "Baseline", "expected_improvement": 0}]
    improvement_plan = [("Fix critical exploit paths", 18, "1 day", "Medium"), ("Remove secrets and unsafe configuration", 12, "Half day", "Low"), ("Patch dependencies", 7, "Half day", "Low"), ("Add monitoring and regression tests", 5, "1 day", "Medium")]
    if not priorities.get("fix_first"):
        improvement_plan = [("Patch dependency and configuration drift", 6, "Half day", "Low"), ("Add security regression checks", 4, "Half day", "Low")]
    running = current
    roadmap = []
    for index, (label, improvement, time, difficulty) in enumerate(improvement_plan, start=1):
        running = min(100, running + improvement)
        steps.append({"label": label, "score": running, "time": time, "difficulty": difficulty, "expected_improvement": improvement})
        roadmap.append({"priority": f"Priority {index}", "action": label, "time": time, "difficulty": difficulty, "expected_improvement": f"+{improvement} points"})
    return {"current_score": current, "projected_score": running, "steps": steps, "roadmap": roadmap}


def build_consultant_brief(profile: dict[str, Any], findings: list[dict[str, Any]], priorities: dict[str, list[dict[str, str]]], evolution: dict[str, Any]) -> dict[str, Any]:
    fix_first = priorities.get("fix_first", [])[:3]
    issues = []
    for item in fix_first:
        finding = next((candidate for candidate in findings if candidate.get("title") == item["title"] and str(candidate.get("file_path")) in item["file"]), {})
        issues.append(
            {
                "title": item["title"],
                "why_urgent": item["reason"],
                "impact": finding.get("impact") or _business_impact([finding]),
                "evidence": item["file"],
                "fix": finding.get("recommendation", "Apply the recommended secure coding change and re-scan."),
                "whether_exploitable": "Likely exploitable" if finding.get("severity") in {"critical", "high"} else "Potentially exploitable",
                "business_impact": _finding_business_impact(finding),
                "estimated_risk_reduction": _risk_reduction_points(finding),
                "files_affected": [str(finding.get("file_path", item["file"]))],
                "confidence": _finding_confidence(finding),
            }
        )
    while len(issues) < 3:
        issues.append(
            {
                "title": "No additional immediate issue",
                "why_urgent": "SentinelAI did not find another high-confidence urgent item.",
                "impact": "Monitor during regular security review.",
                "evidence": "-",
                "fix": "Continue dependency updates and security testing.",
                "whether_exploitable": "Not currently evident",
                "business_impact": "Low",
                "estimated_risk_reduction": "0%",
                "files_affected": [],
                "confidence": 70,
            }
        )
    first = issues[0]
    return {
        "opening": "I've completed my investigation. Three issues require immediate attention.",
        "issues": issues,
        "single_fix_advice": f"If you only have time to fix one issue today, fix {first['title']}. It can improve the projected score toward {evolution.get('projected_score', 100)}/100.",
        "engineer_note": f"The repository appears to be a {profile.get('architecture', 'software project')}; focus first on reachable entry points and sensitive assets.",
    }


def build_understanding_timeline(profile: dict[str, Any], findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [
        {"step": "Repository Uploaded", "status": "complete", "detail": "Source files were unpacked and indexed."},
        {"step": "Architecture Understood", "status": "complete", "detail": profile.get("architecture_overview", "")},
        {"step": "Authentication Detected", "status": "complete", "detail": ", ".join(profile.get("authentication_flow", []))},
        {"step": "Business Logic Identified", "status": "complete", "detail": ", ".join(profile.get("architecture_layers", {}).get("business_logic", []))},
        {"step": "Sensitive Assets Found", "status": "complete", "detail": ", ".join(profile.get("sensitive_assets", []))},
        {"step": "Attack Surface Generated", "status": "complete", "detail": ", ".join(profile.get("attack_surface", []))},
        {"step": "Threat Analysis Complete", "status": "complete", "detail": f"{len(findings)} finding(s) mapped to risk."},
        {"step": "Fix Plan Generated", "status": "complete", "detail": "Prioritized remediation plan and PR summary created."},
    ]


def build_reasoning_panel(profile: dict[str, Any], findings: list[dict[str, Any]], priorities: dict[str, list[dict[str, str]]], confidence: int) -> dict[str, Any]:
    observed = [
        f"{len(profile.get('api_routes', []))} route(s) detected",
        f"{len(findings)} scanner-backed finding(s)",
        ", ".join(profile.get("attack_surface", [])),
    ]
    return {
        "observed_evidence": observed,
        "relationships": ["Findings reachable from public routes are prioritized above isolated configuration issues.", "Secrets and data-layer findings raise business impact because they can compound with injection paths."],
        "reasoning": "SentinelAI weighs exploitability, reachability, asset sensitivity, and remediation leverage before assigning priority.",
        "confidence": confidence,
        "alternative_interpretation": "If these routes are internal-only or protected by infrastructure controls, exploit likelihood may be lower, but secure code fixes are still recommended.",
        "final_recommendation": priorities.get("fix_first", [{}])[0].get("reason", "Maintain current posture and continue monitoring."),
    }


def build_business_impact_cards(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "title": finding.get("title", "Security finding"),
            "financial_risk": _impact_level(finding, "financial"),
            "operational_risk": _impact_level(finding, "operational"),
            "compliance_risk": _impact_level(finding, "compliance"),
            "reputation_risk": _impact_level(finding, "reputation"),
            "customer_impact": _customer_impact(finding),
            "data_exposure": "High" if any(word in finding.get("title", "").lower() for word in ["sql", "secret", "deserialization"]) else "Medium",
            "downtime": "Possible" if finding.get("severity") in {"critical", "high"} else "Unlikely",
            "recovery_cost": _recovery_cost(finding),
        }
        for finding in findings[:8]
    ]


def build_executive_brief(profile: dict[str, Any], findings: list[dict[str, Any]], score: int, attack_paths: list[dict[str, Any]], evolution: dict[str, Any]) -> dict[str, Any]:
    top = sorted(findings, key=lambda item: _severity_rank(item.get("severity", "low")), reverse=True)[:3]
    return {
        "overall_security_score": score,
        "top_three_risks": [_risk_sentence(item) for item in top],
        "highest_business_impact": _business_impact(top),
        "most_likely_attack_path": attack_paths[0]["name"] if attack_paths else "No clear attack path detected",
        "estimated_risk_reduction_after_fixes": f"{score}/100 -> {evolution.get('projected_score', score)}/100",
        "seven_day_action_plan": ["Fix critical injection and execution paths", "Rotate exposed secrets", "Patch high-risk dependencies", "Run a clean SentinelAI rescan"],
        "thirty_day_roadmap": ["Centralize authorization checks", "Add security regression tests", "Automate dependency and secret scanning", "Add production security monitoring"],
        "manager_summary": f"{profile.get('application_type', 'The application')} has a current score of {score}/100. The fastest risk reduction comes from fixing reachable exploit chains first.",
    }


def build_pull_request_summary(profile: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    fix_first = [f for f in findings if f.get("severity") in {"critical", "high"}][:5]
    files = sorted({str(f.get("file_path")) for f in fix_first})
    return {
        "title": "Harden high-risk security paths identified by SentinelAI",
        "commit_message": "fix: remediate high-risk security findings",
        "files_to_modify": files,
        "description": "This PR removes exploitable patterns from the highest-risk application paths while preserving existing behavior.",
        "security_explanation": "The changes focus on injection prevention, secret handling, safer runtime configuration, and dependency hygiene.",
        "testing_checklist": ["Run unit tests", "Run SentinelAI scan again", "Exercise affected routes manually", "Verify secrets are supplied by environment"],
    }


def build_business_reports(profile: dict[str, Any], findings: list[dict[str, Any]], score: int) -> dict[str, dict[str, str]]:
    risk_level = "Critical" if score < 40 else "High" if score < 70 else "Moderate" if score < 90 else "Low"
    fix_time = _estimated_time(findings)
    return {
        "developer": {
            "risk_level": risk_level,
            "summary": f"{len(findings)} actionable findings were mapped to code locations, attack paths, and remediation order.",
            "estimated_fix_time": fix_time,
            "recommended_priority": "Start with command execution, SQL construction, secrets, and production configuration.",
        },
        "executive": {
            "risk_level": risk_level,
            "summary": f"The application has a security score of {score}/100. SentinelAI found risks that could affect data confidentiality, uptime, or operating cost.",
            "estimated_cost": "Low engineering cost now; potentially high incident cost if internet-facing issues remain unresolved.",
            "recommended_priority": "Fund a short remediation sprint and require a clean rescan before launch.",
        },
    }


def build_security_roadmap(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [
        {"phase": "Sprint 1", "focus": "Critical fixes", "goal": "Remove command execution, unsafe deserialization, and SQL injection paths."},
        {"phase": "Sprint 2", "focus": "Authentication", "goal": "Centralize auth checks and strengthen session/token handling."},
        {"phase": "Sprint 3", "focus": "Secrets", "goal": "Rotate exposed keys and enforce environment-backed secret management."},
        {"phase": "Sprint 4", "focus": "Dependencies", "goal": "Patch vulnerable packages and automate dependency review."},
        {"phase": "Sprint 5", "focus": "Monitoring", "goal": "Add security logging, alerting, and recurring SentinelAI scans."},
    ]


def build_insights(profile: dict[str, Any], findings: list[dict[str, Any]]) -> list[str]:
    insights = []
    if profile["api_routes"]:
        insights.append(f"This project exposes {len(profile['api_routes'])} route(s); prioritize findings reachable from those entry points.")
    if any("SQL" in f.get("title", "") for f in findings):
        insights.append("Database access appears to accept user-controlled values without a central validation boundary.")
    if any("Secret" in f.get("title", "") for f in findings):
        insights.append("Secrets are present in source code; rotate them before treating this repository as clean.")
    if any("Command" in f.get("title", "") for f in findings):
        insights.append("User input can influence process execution, making this the highest-value remediation path.")
    if profile["framework"] == "Flask":
        insights.append("Flask configuration and route handlers are compact, so targeted secure changes should be low effort.")
    return insights or ["No cross-repository risk pattern stood out beyond individual scanner findings."]


def _ignored(path: Path) -> bool:
    return any(part in {".git", "__pycache__", "node_modules", ".venv", "dist"} for part in path.parts)


def _framework(imports: Counter[str], files: list[Path]) -> str:
    names = {path.name for path in files}
    if imports["flask"] or "app.py" in names:
        return "Flask"
    if imports["django"] or "manage.py" in names:
        return "Django"
    if imports["fastapi"]:
        return "FastAPI"
    if "package.json" in names:
        return "React/Node"
    return "Unknown"


def _architecture(framework: str, has_routes: bool, has_db: bool, has_dependencies: bool) -> str:
    parts = [framework]
    if has_routes:
        parts.append("route-driven API")
    if has_db:
        parts.append("database-backed")
    if has_dependencies:
        parts.append("dependency-managed")
    return ", ".join(parts)


def _attack_surface(routes: list[dict[str, str]], external_apis: set[str], secrets: list[str], packages: list[str]) -> list[str]:
    surface = []
    if routes:
        surface.append("Public HTTP routes")
    if external_apis:
        surface.append("Outbound third-party API calls")
    if secrets:
        surface.append("Committed secrets")
    if packages:
        surface.append("Dependency supply chain")
    return surface or ["Local code paths"]


def _languages(extensions: Counter[str]) -> list[str]:
    mapping = {".py": "Python", ".ts": "TypeScript", ".tsx": "TypeScript/React", ".js": "JavaScript", ".jsx": "JavaScript/React", ".sql": "SQL", ".yml": "YAML", ".yaml": "YAML", ".json": "JSON"}
    languages = [mapping[suffix] for suffix, _ in extensions.most_common() if suffix in mapping]
    return sorted(set(languages)) or ["Unknown"]


def _services(files: list[Path], database_signals: set[str], external_apis: set[str]) -> list[str]:
    names = {path.name.lower() for path in files}
    services = []
    if "docker-compose.yml" in names:
        services.append("Docker Compose services")
    if database_signals:
        services.append("Application database")
    if external_apis:
        services.append("External API client")
    return services or ["Single application service"]


def _layers(framework: str, routes: list[dict[str, str]], database_signals: set[str], external_apis: set[str], auth_signals: set[str]) -> list[str]:
    layers = [f"{framework} application layer"]
    if auth_signals:
        layers.append("Authentication layer")
    if routes:
        layers.append("API layer")
        layers.append("Business logic layer")
    if database_signals:
        layers.append("Data layer")
    if external_apis:
        layers.append("External integration layer")
    return layers


def _cloud_integrations(files: list[Path]) -> list[str]:
    text_names = " ".join(path.name.lower() for path in files)
    integrations = []
    for name in ["aws", "azure", "gcp", "render", "railway", "vercel", "netlify"]:
        if name in text_names:
            integrations.append(name.upper() if name in {"aws", "gcp"} else name.title())
    return integrations or ["No cloud integration detected"]


def _repository_structure(project_path: Path, files: list[Path]) -> list[str]:
    top_dirs = sorted({path.relative_to(project_path).parts[0] for path in files if len(path.relative_to(project_path).parts) > 1})
    top_files = sorted({path.name for path in files if len(path.relative_to(project_path).parts) == 1})[:8]
    return top_dirs[:8] + top_files


def _security_boundaries(routes: list[dict[str, str]], database_signals: set[str], external_apis: set[str], auth_signals: set[str]) -> list[str]:
    boundaries = []
    if routes:
        boundaries.append("User input to route handlers")
    if auth_signals:
        boundaries.append("Unauthenticated to authenticated session boundary")
    if database_signals:
        boundaries.append("Application to database boundary")
    if external_apis:
        boundaries.append("Application to third-party API boundary")
    return boundaries or ["Repository trust boundary not explicit"]


def _sensitive_assets(secrets: list[str], database_signals: set[str], auth_signals: set[str]) -> list[str]:
    assets = ["Source code"]
    if secrets:
        assets.append("Committed credentials")
    if database_signals:
        assets.append("Database records")
    if auth_signals:
        assets.append("User identities and sessions")
    return assets


def _business_logic_modules(project_path: Path, py_files: list[Path]) -> list[str]:
    candidates = []
    for path in py_files:
        relative = str(path.relative_to(project_path))
        lowered = relative.lower()
        if any(token in lowered for token in ["service", "controller", "route", "view", "app"]):
            candidates.append(relative)
    return candidates[:8] or [str(path.relative_to(project_path)) for path in py_files[:5]] or ["No business logic files detected"]


def _ai_repository_summary(app_type: str, languages: list[str], framework: str, routes: list[dict[str, str]], database_signals: set[str], auth_signals: set[str], external_apis: set[str]) -> str:
    return (
        f"This repository is a {app_type} using {', '.join(languages)} with {framework} as the primary framework. "
        f"It exposes {len(routes)} route(s), {'uses a database layer' if database_signals else 'does not show a clear database layer'}, "
        f"{'has authentication signals' if auth_signals else 'has no explicit authentication flow'}, and "
        f"{'calls external APIs' if external_apis else 'does not show outbound API integrations'}."
    )


def _security_posture_summary(routes: list[dict[str, str]], database_signals: set[str], auth_signals: set[str], secrets: list[str], external_apis: set[str]) -> list[str]:
    summary = []
    summary.append("Authentication architecture detected." if auth_signals else "Authentication architecture is not clearly centralized.")
    summary.append("Database access exists and should enforce centralized validation." if database_signals else "No database access layer was detected.")
    summary.append("External API secrets require environment-backed management." if external_apis or secrets else "External API secret exposure was not evident.")
    summary.append("Public routes define the primary attack surface." if routes else "No public HTTP attack surface was detected.")
    return summary


def _complexity(file_count: int, py_count: int, route_count: int) -> str:
    score = file_count + py_count * 2 + route_count * 3
    if score > 80:
        return "High"
    if score > 25:
        return "Medium"
    return "Low"


def _related_findings(step: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    step_lower = step.lower()
    related = []
    for finding in findings:
        title = finding.get("title", "").lower()
        if any(token in title or token in step_lower for token in ["command", "sql", "secret", "debug", "dependency", "deserialization"] if token in title + step_lower):
            related.append(finding)
    return related[:3] or findings[:1]


def _fix_why(title: str) -> str:
    lowered = title.lower()
    if "sql" in lowered:
        return "Parameterized queries separate code from data, eliminating arbitrary SQL execution through user input."
    if "command" in lowered:
        return "Argument arrays with shell disabled prevent user input from being interpreted as operating-system syntax."
    if "secret" in lowered:
        return "Environment-backed secrets prevent repository readers from gaining reusable credentials."
    if "deserialization" in lowered:
        return "Safe parsers avoid executing attacker-controlled object graphs."
    if "dependency" in lowered:
        return "Upgrading removes known vulnerable code paths from the runtime supply chain."
    return "The recommended change reduces attack surface while preserving current behavior."


def _security_principle(title: str) -> str:
    lowered = title.lower()
    if "sql" in lowered or "command" in lowered:
        return "Input validation and command/query separation"
    if "secret" in lowered:
        return "Secret management and least privilege"
    if "debug" in lowered:
        return "Secure configuration by default"
    if "dependency" in lowered:
        return "Supply-chain hygiene"
    return "Defense in depth"


def _fix_dependencies(title: str) -> list[str]:
    lowered = title.lower()
    if "dependency" in lowered:
        return ["requirements.txt", "package manager lockfile"]
    if "sql" in lowered:
        return ["Database driver", "Data access layer"]
    if "command" in lowered:
        return ["subprocess runtime", "Operating system command allowlist"]
    if "secret" in lowered:
        return ["Environment variables", "Secrets manager"]
    return ["Application code"]


def _finding_effort(finding: dict[str, Any]) -> str:
    severity = finding.get("severity", "low")
    if severity == "critical":
        return "30-90 minutes"
    if severity == "high":
        return "20-60 minutes"
    if severity == "medium":
        return "15-45 minutes"
    return "Under 20 minutes"


def _side_effects(title: str) -> str:
    lowered = title.lower()
    if "sql" in lowered:
        return "Requires query refactoring and regression testing for affected data paths."
    if "command" in lowered:
        return "Requires validating allowed command arguments and expected command output."
    if "secret" in lowered:
        return "Requires deployment environment configuration and secret rotation."
    if "dependency" in lowered:
        return "May require compatibility testing after package upgrade."
    return "Low functional risk if covered by tests."


def _finding_confidence(finding: dict[str, Any]) -> int:
    tool = str(finding.get("tool", "")).lower()
    severity = finding.get("severity", "low")
    base = 88 if tool == "sentinelai" else 82
    if severity in {"critical", "high"}:
        base += 6
    return min(base, 96)


def _finding_business_impact(finding: dict[str, Any]) -> str:
    title = finding.get("title", "").lower()
    if "command" in title:
        return "Potential host compromise and incident response cost."
    if "sql" in title:
        return "Potential customer or business data disclosure."
    if "secret" in title:
        return "Potential unauthorized external service access and spend."
    if "dependency" in title:
        return "Potential exposure to known public exploits."
    return "Operational and security maintenance risk."


def _risk_reduction_points(finding: dict[str, Any]) -> str:
    severity = finding.get("severity", "low")
    return {"critical": "20-30%", "high": "12-20%", "medium": "5-10%", "low": "1-3%"}.get(severity, "3-5%")


def _impact_level(finding: dict[str, Any], category: str) -> str:
    severity = finding.get("severity", "low")
    title = finding.get("title", "").lower()
    if severity == "critical":
        return "High"
    if category == "compliance" and any(word in title for word in ["sql", "secret"]):
        return "High"
    if severity == "high":
        return "Medium-High"
    if severity == "medium":
        return "Medium"
    return "Low"


def _customer_impact(finding: dict[str, Any]) -> str:
    title = finding.get("title", "").lower()
    if "sql" in title:
        return "Possible customer record exposure."
    if "command" in title:
        return "Possible service compromise or outage."
    if "secret" in title:
        return "Possible indirect exposure through third-party services."
    return "Limited direct customer impact."


def _recovery_cost(finding: dict[str, Any]) -> str:
    severity = finding.get("severity", "low")
    if severity == "critical":
        return "High if exploited; low if fixed before launch."
    if severity == "high":
        return "Moderate if exploited; low if fixed now."
    return "Low"


def _architecture_overview(framework: str, routes: list[dict[str, str]], db: set[str], apis: set[str]) -> str:
    return f"{framework} application with {len(routes)} detected route(s), {'a database layer' if db else 'no clear database layer'}, and {'external API usage' if apis else 'no outbound API usage detected'}."


def _severity_rank(severity: str) -> int:
    return {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(severity.lower(), 0)


def _executive_summary(profile: dict[str, Any], findings: list[dict[str, Any]], score: int) -> str:
    return f"SentinelAI analyzed a {profile['application_type']} and found {len(findings)} security findings. The score is {score}/100, driven by exposed code paths, dependency health, and secret/injection risk."


def _risk_sentence(finding: dict[str, Any]) -> str:
    return f"{finding.get('severity', 'medium').title()}: {finding.get('title')} in {finding.get('file_path')}:{finding.get('line')}"


def _business_impact(findings: list[dict[str, Any]]) -> str:
    if any(f.get("severity") == "critical" for f in findings):
        return "Critical issues could lead to host compromise, sensitive data access, or costly service abuse."
    if any(f.get("severity") == "high" for f in findings):
        return "High-risk issues could expose secrets, data, or privileged application behavior."
    return "Current risk is mainly operational and should be managed through hardening and dependency updates."


def _developer_impact(findings: list[dict[str, Any]]) -> str:
    return f"Developers should address {sum(1 for f in findings if f.get('severity') in {'critical', 'high'})} high-priority issue(s) before feature work continues."


def _estimated_time(findings: list[dict[str, Any]]) -> str:
    high = sum(1 for f in findings if f.get("severity") in {"critical", "high"})
    medium = sum(1 for f in findings if f.get("severity") == "medium")
    hours = high * 3 + medium * 1.5
    if hours <= 4:
        return "Half day"
    if hours <= 12:
        return "1-2 days"
    return "3-5 days"


def _confidence_score(profile: dict[str, Any], findings: list[dict[str, Any]]) -> int:
    score = 60
    if profile["framework"] != "Unknown":
        score += 10
    if profile["api_routes"]:
        score += 10
    if findings:
        score += 15
    return min(score, 95)


def _score_drivers(findings: list[dict[str, Any]]) -> list[str]:
    counts = severity_counts(findings)
    return [
        f"{counts['critical']} critical findings",
        f"{counts['high']} high findings",
        f"{counts['medium']} medium findings",
        "Secret exposure" if any("secret" in f.get("title", "").lower() for f in findings) else "No secret exposure detected",
        "Dependency health reviewed",
    ]


def _abuse_cases(findings: list[dict[str, Any]]) -> list[str]:
    cases = []
    if any("Command" in f.get("title", "") for f in findings):
        cases.append("Attacker submits a crafted host parameter to execute commands on the server.")
    if any("SQL" in f.get("title", "") for f in findings):
        cases.append("Attacker manipulates an ID parameter to extract database rows.")
    if any("Secret" in f.get("title", "") for f in findings):
        cases.append("Repository reader uses a committed API key against a production service.")
    return cases or ["Attacker chains lower-risk configuration and dependency weaknesses into broader impact."]


def _priority_reason(finding: dict[str, Any]) -> str:
    title = finding.get("title", "")
    if any(word in title.lower() for word in ["command", "sql", "deserialization"]):
        return "Likely exploitable from user-controlled input and can produce direct security impact."
    if "secret" in title.lower():
        return "Secrets in source code remain exploitable until rotated and removed."
    if "dependency" in title.lower():
        return "Patch during the next dependency maintenance window unless exploitability is confirmed."
    return "Address after the direct exploit paths are remediated."


def review_to_json(review: dict[str, Any]) -> str:
    return json.dumps(review, ensure_ascii=True)


def review_from_json(value: str | None) -> dict[str, Any]:
    if not value:
        return {}
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return {}
