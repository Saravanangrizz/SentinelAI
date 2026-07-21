from __future__ import annotations

from flask import Blueprint, jsonify, request

from database import session_scope
from models import Finding, Scan
from routes.auth import current_user_id
from services.ai_service import chat, generate_fix

ai_bp = Blueprint("ai", __name__)


@ai_bp.post("/fix")
def fix():
    if not current_user_id():
        return jsonify({"error": "Authentication required."}), 401
    data = request.get_json(force=True)
    with session_scope() as session:
        finding = session.get(Finding, int(data.get("finding_id", 0)))
        if not finding:
            return jsonify({"error": "Finding not found."}), 404
        payload = {column.name: getattr(finding, column.name) for column in Finding.__table__.columns}
        generated = generate_fix(payload)
        finding.fix_before = generated["before"]
        finding.fix_after = generated["after"]
        finding.fix_explanation = generated["explanation"]
        return jsonify(generated)


@ai_bp.post("/chat")
def chat_route():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    data = request.get_json(force=True)
    scan_id = data.get("scan_id")
    context = "No scan selected."
    with session_scope() as session:
        if scan_id:
            scan = session.get(Scan, int(scan_id))
            if scan and scan.user_id == user_id:
                context = f"{scan.project_name}: {scan.summary}. Score {scan.security_score}."
    return jsonify({"message": chat(context, data.get("messages", []))})
