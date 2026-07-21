from __future__ import annotations

from flask import Blueprint, jsonify

from database import session_scope
from models import Scan
from routes.auth import current_user_id
from services.repository_intelligence import review_from_json
from services.scoring import severity_counts

history_bp = Blueprint("history", __name__)


@history_bp.get("/history")
def history():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    with session_scope() as session:
        scans = session.query(Scan).filter_by(user_id=user_id).order_by(Scan.created_at.desc()).all()
        return jsonify([_scan_payload(scan) for scan in scans])


def _scan_payload(scan: Scan) -> dict:
    findings = [_finding_payload(finding) for finding in scan.findings]
    return {
        "id": scan.id,
        "project_name": scan.project_name,
        "security_score": scan.security_score,
        "summary": scan.summary,
        "ai_review": review_from_json(scan.ai_review_json),
        "created_at": scan.created_at.isoformat(),
        "counts": severity_counts(findings),
        "findings": findings,
    }


def _finding_payload(finding) -> dict:
    return {column.name: getattr(finding, column.name) for column in finding.__table__.columns}
