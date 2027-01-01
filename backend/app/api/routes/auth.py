import re
import time
import uuid
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.auth import (
    ROLE_ADMIN,
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    require_roles,
)
from backend.app.db.session import get_db
from backend.app.db.models import OrganizationRecord, UserRecord
from backend.app.schemas.auth import (
    RegisterOrgRequest,
    LoginRequest,
    UserCreateRequest,
    UserRoleUpdateRequest,
    UserResponse,
    TokenResponse,
)
from backend.app.services.audit_service import record_audit_event

router = APIRouter()


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower().strip()).strip("-")
    return slug or f"org-{uuid.uuid4().hex[:8]}"


def _to_user_response(user: UserRecord, org_name: str = None) -> UserResponse:
    return UserResponse(
        id=user.id,
        org_id=user.org_id,
        organization_name=org_name or (user.organization.name if user.organization else None),
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_organization_and_admin(
    payload: RegisterOrgRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Registers a new organization and its initial ADMIN user.
    Never allows joining an existing organization via public registration.
    """
    email_clean = payload.email.strip().lower()
    if "@" not in email_clean:
        raise HTTPException(status_code=422, detail="Valid email address is required.")

    existing_user = db.query(UserRecord).filter(UserRecord.email == email_clean).first()
    if existing_user:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    slug = _slugify(payload.organization_slug or payload.organization_name)
    if db.query(OrganizationRecord).filter(OrganizationRecord.slug == slug).first():
        slug = f"{slug}-{uuid.uuid4().hex[:6]}"

    now_ts = time.time()
    org = OrganizationRecord(
        id=f"org-{uuid.uuid4().hex[:12]}",
        name=payload.organization_name.strip(),
        slug=slug,
        is_active=True,
        created_at=now_ts,
    )
    db.add(org)
    db.flush()

    user = UserRecord(
        id=f"usr-{uuid.uuid4().hex[:12]}",
        org_id=org.id,
        email=email_clean,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=ROLE_ADMIN,
        is_active=True,
        created_at=now_ts,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    client_ip = request.client.host if request.client else None
    record_audit_event(
        db=db,
        org_id=org.id,
        user_id=user.id,
        action="ORG_REGISTER",
        resource_type="organization",
        resource_id=org.id,
        metadata={"organization_name": org.name, "admin_email": user.email, "role": user.role},
        ip_address=client_ip,
    )

    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        expires_in_seconds=settings.JWT_EXPIRE_MINUTES * 60,
        user=_to_user_response(user, org.name),
    )


@router.post("/auth/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authenticates a user with email and password and issues a Bearer JWT."""
    email_clean = payload.email.strip().lower()
    user = db.query(UserRecord).filter(UserRecord.email == email_clean).first()
    client_ip = request.client.host if request.client else None

    if not user or not verify_password(payload.password, user.password_hash):
        record_audit_event(
            db=db,
            org_id=user.org_id if user else None,
            user_id=user.id if user else None,
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id=user.id if user else email_clean,
            metadata={"email": email_clean, "reason": "invalid_credentials"},
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        record_audit_event(
            db=db,
            org_id=user.org_id,
            user_id=user.id,
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id=user.id,
            metadata={"email": email_clean, "reason": "inactive_user"},
            ip_address=client_ip,
        )
        raise HTTPException(status_code=403, detail="User account is disabled.")

    record_audit_event(
        db=db,
        org_id=user.org_id,
        user_id=user.id,
        action="LOGIN_SUCCESS",
        resource_type="user",
        resource_id=user.id,
        metadata={"email": user.email, "role": user.role},
        ip_address=client_ip,
    )

    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        expires_in_seconds=settings.JWT_EXPIRE_MINUTES * 60,
        user=_to_user_response(user),
    )


@router.get("/auth/me", response_model=UserResponse)
def get_me(current_user: UserRecord = Depends(get_current_user)):
    return _to_user_response(current_user)


@router.post("/auth/refresh", response_model=TokenResponse)
def refresh_access_token(
    request: Request,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Issues a fresh Bearer JWT for an already-authenticated active user without creating/altering organizations."""
    _ = (request, db)
    token = create_access_token(current_user)
    return TokenResponse(
        access_token=token,
        expires_in_seconds=settings.JWT_EXPIRE_MINUTES * 60,
        user=_to_user_response(current_user),
    )


@router.get("/auth/users", response_model=List[UserResponse])
def list_org_users(
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    users = db.query(UserRecord).filter(UserRecord.org_id == current_user.org_id).all()
    return [_to_user_response(u) for u in users]


@router.post("/auth/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_org_user(
    payload: UserCreateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    email_clean = payload.email.strip().lower()
    if "@" not in email_clean:
        raise HTTPException(status_code=422, detail="Valid email address is required.")
    if db.query(UserRecord).filter(UserRecord.email == email_clean).first():
        raise HTTPException(status_code=409, detail="User with this email already exists.")

    user = UserRecord(
        id=f"usr-{uuid.uuid4().hex[:12]}",
        org_id=current_user.org_id,
        email=email_clean,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        created_at=time.time(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="ADMIN_USER_CREATE",
        resource_type="user",
        resource_id=user.id,
        metadata={"created_email": user.email, "assigned_role": user.role},
        ip_address=request.client.host if request.client else None,
    )
    return _to_user_response(user)


@router.patch("/auth/users/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: str,
    payload: UserRoleUpdateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    target = (
        db.query(UserRecord)
        .filter(UserRecord.id == user_id, UserRecord.org_id == current_user.org_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="User not found in organization.")

    old_role = target.role
    target.role = payload.role
    db.commit()
    db.refresh(target)

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="ADMIN_ROLE_UPDATE",
        resource_type="user",
        resource_id=target.id,
        metadata={"old_role": old_role, "new_role": target.role},
        ip_address=request.client.host if request.client else None,
    )
    return _to_user_response(target)
