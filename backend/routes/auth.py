from __future__ import annotations

from flask import Blueprint, jsonify, request

from database import session_scope
from models import User
from utils import hash_password, make_token, parse_token, verify_password

auth_bp = Blueprint("auth", __name__)


@auth_bp.post("/register")
def register():
    data = request.get_json(force=True)
    email = str(data.get("email", "")).lower().strip()
    password = str(data.get("password", ""))
    if not email or len(password) < 8:
        return jsonify({"error": "Email and an 8+ character password are required."}), 400
    with session_scope() as session:
        if session.query(User).filter_by(email=email).first():
            return jsonify({"error": "An account with this email already exists."}), 409
        user = User(email=email, name=data.get("name", "Developer"), password_hash=hash_password(password))
        session.add(user)
        session.flush()
        return jsonify({"token": make_token(user.id), "user": {"id": user.id, "email": user.email, "name": user.name}})


@auth_bp.post("/login")
def login():
    data = request.get_json(force=True)
    email = str(data.get("email", "")).lower().strip()
    with session_scope() as session:
        user = session.query(User).filter_by(email=email).first()
        if not user or not verify_password(user.password_hash, str(data.get("password", ""))):
            return jsonify({"error": "Invalid credentials."}), 401
        return jsonify({"token": make_token(user.id), "user": {"id": user.id, "email": user.email, "name": user.name}})


def current_user_id() -> int | None:
    header = request.headers.get("Authorization", "")
    token = header.replace("Bearer ", "", 1) if header.startswith("Bearer ") else None
    return parse_token(token)
