from __future__ import annotations

from pathlib import Path

from flask import Blueprint, jsonify, request

from database import session_scope
from models import Finding, Scan
from routes.auth import current_user_id
from services.repository_intelligence import review_to_json
from services.scanner_service import scan_project
from utils import clone_repository, copy_sample_project, extract_zip

scanner_bp = Blueprint("scanner", __name__)


@scanner_bp.post("/upload")
def upload():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    if "file" in request.files:
        project_path = extract_zip(request.files["file"])
    elif request.json and request.json.get("sample"):
        project_path = copy_sample_project()
    elif request.json and request.json.get("github_url"):
        project_path = clone_repository(str(request.json["github_url"]))
    else:
        return jsonify({"error": "Upload a ZIP file or request the sample project."}), 400
    return jsonify({"project_path": str(project_path), "project_name": project_path.name})


@scanner_bp.post("/scan")
def scan():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    data = request.get_json(force=True)
    project_path = Path(data.get("project_path", ""))
    if not project_path.exists():
        return jsonify({"error": "Project path was not found."}), 404
    result = scan_project(project_path, include_external=not bool(data.get("fast")))
    with session_scope() as session:
        scan_model = Scan(
            user_id=user_id,
            project_name=result["project_name"],
            source_type=data.get("source_type", "upload"),
            security_score=result["security_score"],
            summary=result["summary"],
            ai_review_json=review_to_json(result.get("ai_review", {})),
        )
        session.add(scan_model)
        session.flush()
        for item in result["findings"]:
            session.add(Finding(scan_id=scan_model.id, **_finding_fields(item)))
        result["scan_id"] = scan_model.id
    return jsonify(result)


def _finding_fields(item: dict) -> dict:
    allowed = {
        "tool",
        "rule_id",
        "title",
        "severity",
        "file_path",
        "line",
        "code",
        "owasp",
        "cvss",
        "explanation",
        "impact",
        "recommendation",
        "fix_before",
        "fix_after",
        "fix_explanation",
    }
    return {key: item.get(key, "") for key in allowed}
