"""Authentication & User Profile API Routes."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import AuditLog, Role, User
from app.schemas.api_schemas import LoginRequest, RefreshRequest, RegisterRequest, TokenResponse
from app.security.auth import (
    ROLE_PERMISSIONS,
    create_token,
    decode_token,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _serialize_user(user: User) -> dict:
    role_name = user.role.name if user.role else "Security Analyst"
    return {
        "id": user.id,
        "email": user.email,
        "username": user.username,
        "full_name": user.full_name,
        "role": role_name,
        "permissions": sorted(ROLE_PERMISSIONS.get(role_name, set())),
        "is_active": user.is_active,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
    }


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter((User.email == payload.email) | (User.username == payload.username)).first():
        raise HTTPException(status_code=409, detail="Email or username already registered")

    # Public registration defaults safely to Security Analyst unless seeded admin creates elevated roles
    target_role_name = payload.role_name if payload.role_name in {"Security Analyst", "Security Manager"} else "Security Analyst"
    role = db.query(Role).filter(Role.name == target_role_name).first()
    if not role:
        raise HTTPException(status_code=400, detail="Requested role does not exist")

    user = User(
        email=payload.email,
        username=payload.username,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role_id=role.id,
        is_active=True,
    )
    db.add(user)
    db.flush()
    db.add(
        AuditLog(
            actor_id=user.id,
            actor_username=user.username,
            actor_role=role.name,
            action="USER_REGISTER",
            resource_type="User",
            resource_id=user.id,
            details=f"Registered user with role {role.name}",
        )
    )
    db.commit()
    db.refresh(user)

    return TokenResponse(
        access_token=create_token(user.id, role.name, "access"),
        refresh_token=create_token(user.id, role.name, "refresh"),
        user=_serialize_user(user),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ident = payload.email_or_username.strip().lower()
    user = db.query(User).filter((User.email == ident) | (User.username == payload.email_or_username.strip())).first()
    if not user or not verify_password(payload.password, user.password_hash):
        db.add(
            AuditLog(
                actor_username=payload.email_or_username[:80],
                actor_role="Anonymous",
                action="LOGIN_FAILED",
                resource_type="Auth",
                status="denied",
                details=f"Invalid login attempt from {request.client.host if request.client else 'unknown'}",
            )
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled")

    user.last_login_at = datetime.now(timezone.utc)
    role_name = user.role.name if user.role else "Security Analyst"
    db.add(
        AuditLog(
            actor_id=user.id,
            actor_username=user.username,
            actor_role=role_name,
            action="USER_LOGIN",
            resource_type="Auth",
            resource_id=user.id,
            details="Successful JWT login",
        )
    )
    db.commit()
    db.refresh(user)

    return TokenResponse(
        access_token=create_token(user.id, role_name, "access"),
        refresh_token=create_token(user.id, role_name, "refresh"),
        user=_serialize_user(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_token(payload: RefreshRequest, db: Session = Depends(get_db)):
    decoded = decode_token(payload.refresh_token)
    if decoded.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    user = db.query(User).filter(User.id == decoded.get("sub")).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    role_name = user.role.name if user.role else "Security Analyst"
    return TokenResponse(
        access_token=create_token(user.id, role_name, "access"),
        refresh_token=create_token(user.id, role_name, "refresh"),
        user=_serialize_user(user),
    )


@router.get("/profile")
def get_profile(current_user: User = Depends(get_current_user)):
    return _serialize_user(current_user)
