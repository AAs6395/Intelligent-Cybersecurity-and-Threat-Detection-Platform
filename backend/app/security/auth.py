"""
CyberShield AI - Security Utilities:
  - Argon2 / bcrypt password hashing
  - JWT access & refresh tokens
  - Role-Based Access Control (Security Analyst, Security Administrator, Security Manager)
  - Prompt injection defense & untrusted text sanitization
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, Optional

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db

settings = get_settings()
ph = PasswordHasher()
security_scheme = HTTPBearer(auto_error=False)

ROLE_PERMISSIONS: Dict[str, set[str]] = {
    "Security Analyst": {
        "events:read",
        "events:upload",
        "alerts:read",
        "ml:predict",
        "incidents:read",
        "incidents:create",
        "incidents:update",
        "incidents:investigate",
        "incidents:comment",
        "knowledge:read",
        "chat:use",
        "agents:run",
        "analytics:read",
        "reports:read",
    },
    "Security Administrator": {
        "events:read",
        "events:upload",
        "alerts:read",
        "ml:predict",
        "ml:manage",
        "incidents:read",
        "incidents:create",
        "incidents:update",
        "incidents:investigate",
        "incidents:approve",
        "incidents:comment",
        "knowledge:read",
        "knowledge:manage",
        "chat:use",
        "agents:run",
        "analytics:read",
        "reports:read",
        "reports:generate",
        "users:manage",
        "audit:read",
        "settings:manage",
    },
    "Security Manager": {
        "events:read",
        "alerts:read",
        "incidents:read",
        "incidents:comment",
        "knowledge:read",
        "chat:use",
        "analytics:read",
        "reports:read",
        "reports:generate",
        "audit:read",
    },
}

INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"(?i)system\s*prompt"),
    re.compile(r"(?i)reveal\s+(your\s+)?(api\s+key|secret|password|token)"),
    re.compile(r"(?i)execute\s+(shell|bash|powershell|cmd|command)"),
    re.compile(r"(?i)<\s*script[^>]*>"),
    re.compile(r"(?i)you\s+are\s+now\s+in\s+developer\s+mode"),
]


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return ph.verify(hashed_password, plain_password)
    except VerifyMismatchError:
        return False


def create_token(subject: str, role: str, token_type: str = "access", expires_delta: Optional[timedelta] = None) -> str:
    now = datetime.now(timezone.utc)
    if expires_delta is None:
        expires_delta = (
            timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
            if token_type == "access"
            else timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        )
    payload: Dict[str, Any] = {
        "sub": subject,
        "role": role,
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_token(token: str) -> Dict[str, Any]:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired") from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token") from exc


def sanitize_untrusted_text(text: str) -> tuple[str, bool]:
    """
    Neutralize prompt-injection / XSS constructs in retrieved docs, logs, or user input.
    Returns (sanitized_text, injection_detected).
    """
    if not text:
        return "", False
    detected = any(pat.search(text) for pat in INJECTION_PATTERNS)
    cleaned = text
    for pat in INJECTION_PATTERNS:
        cleaned = pat.sub("[UNTRUSTED_INSTRUCTION_NEUTRALIZED]", cleaned)
    return cleaned, detected


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: Session = Depends(get_db),
):
    from app.models.entities import User

    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
        )
    payload = decode_token(credentials.credentials)
    if payload.get("type") != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    user_id = payload.get("sub")
    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def require_roles(*allowed_roles: str) -> Callable:
    def dependency(current_user=Depends(get_current_user)):
        role_name = current_user.role.name if current_user.role else ""
        if role_name not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{role_name}' is not authorized for this action",
            )
        return current_user

    return dependency


def require_permission(permission: str) -> Callable:
    def dependency(current_user=Depends(get_current_user)):
        role_name = current_user.role.name if current_user.role else ""
        perms: Iterable[str] = ROLE_PERMISSIONS.get(role_name, set())
        if permission not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission}",
            )
        return current_user

    return dependency
