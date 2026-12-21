from pydantic import BaseModel, Field, field_validator
from typing import Optional
from backend.app.core.auth import VALID_ROLES


class RegisterOrgRequest(BaseModel):
    organization_name: str = Field(..., min_length=2, max_length=150)
    organization_slug: Optional[str] = Field(None, min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserCreateRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field("VIEWER", description="ADMIN, SECURITY_ANALYST, or VIEWER")

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        role_upper = v.strip().upper()
        if role_upper not in VALID_ROLES:
            raise ValueError(f"Invalid role '{v}'. Must be one of {sorted(VALID_ROLES)}.")
        return role_upper


class UserRoleUpdateRequest(BaseModel):
    role: str

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        role_upper = v.strip().upper()
        if role_upper not in VALID_ROLES:
            raise ValueError(f"Invalid role '{v}'. Must be one of {sorted(VALID_ROLES)}.")
        return role_upper


class UserResponse(BaseModel):
    id: str
    org_id: str
    organization_name: Optional[str] = None
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: float


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserResponse
