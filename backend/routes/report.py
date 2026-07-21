from __future__ import annotations

from flask import Blueprint, jsonify, request, send_file

from database import session_scope
from models import Scan
from routes.auth import current_user_id
from routes.history import _scan_payload
from services.report_service import build_pdf_report

report_bp = Blueprint("report", __name__)


@report_bp.get("/report")
def report():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    scan_id = int(request.args.get("scan_id", "0"))
    with session_scope() as session:
        scan = session.get(Scan, scan_id)
        if not scan or scan.user_id != user_id:
            return jsonify({"error": "Scan not found."}), 404
        payload = _scan_payload(scan)
        path = build_pdf_report(scan.id, payload)
    return send_file(path, as_attachment=True, download_name=path.name)
