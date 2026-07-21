from __future__ import annotations

from flask import Blueprint, jsonify, request

from database import session_scope
from models import User
from routes.auth import current_user_id
from services.ai_service import model_registry

settings_bp = Blueprint("settings", __name__)


@settings_bp.get("/models")
def models():
    return jsonify(model_registry())


@settings_bp.post("/settings")
def settings():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    data = request.get_json(force=True)
    with session_scope() as session:
        user = session.get(User, user_id)
        if not user:
            return jsonify({"error": "User not found."}), 404
        user.name = data.get("name", user.name)
        user.api_key_encrypted = data.get("api_key", user.api_key_encrypted)
        return jsonify({"user": {"id": user.id, "email": user.email, "name": user.name}})


@settings_bp.delete("/account")
def delete_account():
    user_id = current_user_id()
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401
    with session_scope() as session:
        user = session.get(User, user_id)
        if user:
            session.delete(user)
    return jsonify({"deleted": True})
