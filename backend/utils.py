from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import subprocess
import zipfile
from pathlib import Path
from urllib.parse import urlparse
from typing import Any

try:
    from werkzeug.security import check_password_hash, generate_password_hash
    from werkzeug.utils import secure_filename
except ModuleNotFoundError:
    check_password_hash = None  # type: ignore[assignment]
    generate_password_hash = None  # type: ignore[assignment]

    def secure_filename(filename: str) -> str:
        return re.sub(r"[^A-Za-z0-9_.-]", "_", filename)


ROOT = Path(__file__).resolve().parent
UPLOAD_DIR = ROOT / "uploads"
SCAN_DIR = ROOT / "scans"
REPORT_DIR = ROOT / "reports"
for directory in (UPLOAD_DIR, SCAN_DIR, REPORT_DIR):
    directory.mkdir(exist_ok=True)


def hash_password(password: str) -> str:
    if generate_password_hash is None:
        salt = secrets.token_hex(16)
        digest = hashlib.sha256(f"{salt}:{password}".encode()).hexdigest()
        return f"sha256${salt}${digest}"
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)


def verify_password(password_hash: str, password: str) -> bool:
    if check_password_hash is None:
        _, salt, digest = password_hash.split("$", 2)
        expected = hashlib.sha256(f"{salt}:{password}".encode()).hexdigest()
        return secrets.compare_digest(digest, expected)
    return check_password_hash(password_hash, password)


def make_token(user_id: int) -> str:
    secret = os.getenv("APP_SECRET", "sentinelai-dev-secret")
    nonce = secrets.token_hex(16)
    digest = hashlib.sha256(f"{user_id}:{nonce}:{secret}".encode()).hexdigest()
    return f"{user_id}.{nonce}.{digest}"


def parse_token(token: str | None) -> int | None:
    if not token or token.count(".") != 2:
        return None
    user_id, nonce, digest = token.split(".")
    secret = os.getenv("APP_SECRET", "sentinelai-dev-secret")
    expected = hashlib.sha256(f"{user_id}:{nonce}:{secret}".encode()).hexdigest()
    return int(user_id) if secrets.compare_digest(digest, expected) and user_id.isdigit() else None


def extract_zip(file_storage: Any) -> Path:
    upload_name = secure_filename(file_storage.filename or "project.zip")
    destination = UPLOAD_DIR / f"{secrets.token_hex(8)}-{upload_name}"
    file_storage.save(destination)
    target = SCAN_DIR / destination.stem
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(destination) as archive:
        for member in archive.infolist():
            resolved = (target / member.filename).resolve()
            if not str(resolved).startswith(str(target.resolve())):
                raise ValueError("ZIP archive contains unsafe paths")
            archive.extract(member, target)
    return target


def copy_sample_project() -> Path:
    sample = ROOT.parent / "sample-project"
    target = SCAN_DIR / f"sample-{secrets.token_hex(6)}"
    shutil.copytree(sample, target)
    return target


def clone_repository(github_url: str) -> Path:
    parsed = urlparse(github_url)
    if parsed.scheme not in {"https", "http"} or parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        raise ValueError("Only public GitHub HTTPS URLs are supported.")
    name = secure_filename(Path(parsed.path).stem or "repository")
    target = SCAN_DIR / f"github-{name}-{secrets.token_hex(6)}"
    code, _, error = run_command(["git", "clone", "--depth", "1", github_url, str(target)], ROOT, timeout=120)
    if code != 0:
        raise ValueError(f"Unable to clone repository: {error.strip() or 'git clone failed'}")
    return target


def run_command(command: list[str], cwd: Path, timeout: int = 60) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
        return completed.returncode, completed.stdout, completed.stderr
    except FileNotFoundError:
        return 127, "", f"{command[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{' '.join(command)} timed out"


def read_code_window(path: Path, line: int, radius: int = 3) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    start = max(0, line - radius - 1)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])


def redact_secret(text: str) -> str:
    patterns = [
        (re.compile(r"(sk-[A-Za-z0-9_-]{12,})"), "sk-***REDACTED***"),
        (re.compile(r"(?i)(api[_-]?key\s*=\s*[\"']).+?([\"'])"), r"\1***REDACTED***\2"),
    ]
    for pattern, replacement in patterns:
        text = pattern.sub(replacement, text)
    return text
