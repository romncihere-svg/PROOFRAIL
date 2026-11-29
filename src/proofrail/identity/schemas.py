"""Pydantic request and response schemas for Identity, Authentication, and Authorization."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserRegisterRequest(BaseModel):
    """Payload for human user registration / provisioning."""

    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    tenant_id: UUID
    role: str = Field(default="operator", pattern="^(admin|security_lead|operator|auditor)$")


class UserRegisterResponse(BaseModel):
    """Response returned upon successful user creation."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
    full_name: str
    tenant_id: UUID
    role: str
    is_active: bool
    created_at: datetime


class LoginRequest(BaseModel):
    """Payload for human operator login."""

    email: EmailStr
    password: str
    tenant_id: UUID | None = None


class LoginResponse(BaseModel):
    """Response returned upon successful authentication."""

    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user_id: UUID
    email: str
    role: str
    tenant_id: UUID
    authorized_tenants: list[UUID]


class LogoutResponse(BaseModel):
    """Response returned upon successful session termination."""

    status: str = "logged_out"
    detail: str = "Session token has been invalidated"


class PrincipalResponse(BaseModel):
    """Identity and authorization context of the current authenticated principal."""

    principal_id: str
    principal_type: str  # "user" | "agent"
    primary_tenant_id: UUID
    authorized_tenants: list[UUID]
    email: str | None = None
    role: str | None = None
    environment_id: UUID | None = None
    organization_id: UUID | None = None
    permissions: list[str] = Field(default_factory=list)


class AgentCreateRequest(BaseModel):
    """Payload for provisioning a new AI Agent identity."""

    name: str = Field(min_length=1, max_length=255)
    identity_urn: str = Field(min_length=3, max_length=255)
    framework: str = Field(default="custom", max_length=64)
    permissions: list[str] = Field(default_factory=lambda: ["actions:propose", "actions:read"])
    environment_id: UUID | None = None


class AgentResponse(BaseModel):
    """Representation of a registered AI Agent."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    name: str
    framework: str
    identity_urn: str
    permissions: list[str]
    is_active: bool
    environment_id: UUID | None
    created_at: datetime


class ApiKeyCreateRequest(BaseModel):
    """Payload for issuing a new Agent API key."""

    name: str = Field(min_length=1, max_length=255)
    scopes: list[str] | None = None
    environment_id: UUID | None = None
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class ApiKeyCreateResponse(BaseModel):
    """Returned once upon key creation. Displays raw secret to caller."""

    id: UUID
    tenant_id: UUID
    agent_id: UUID | None
    environment_id: UUID | None
    key_prefix: str
    name: str
    scopes: list[str]
    raw_key: str  # Displayed ONLY upon initial creation or rotation
    expires_at: datetime | None
    created_at: datetime


class ApiKeyMetadataResponse(BaseModel):
    """Metadata response for API key inspection. Never exposes secret material."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    agent_id: UUID | None
    environment_id: UUID | None
    key_prefix: str
    name: str
    scopes: list[str]
    is_active: bool
    expires_at: datetime | None
    revoked_at: datetime | None
    superseded_by_id: UUID | None
    last_used_at: datetime | None
    created_at: datetime


class ApiKeyRotateResponse(BaseModel):
    """Response returned upon key rotation."""

    new_key: ApiKeyCreateResponse
    superseded_key_id: UUID


class ApiKeyRevokeResponse(BaseModel):
    """Confirmation of API key revocation."""

    id: UUID
    is_active: bool
    revoked_at: datetime | None


class MembershipResponse(BaseModel):
    """Tenant membership details for a user."""

    membership_id: UUID | None = None
    tenant_id: UUID
    tenant_name: str
    tenant_slug: str
    organization_id: UUID
    role: str
    status: str = "active"
    is_active: bool = True


class MembershipAssignRequest(BaseModel):
    """Payload to provision or update a user's membership and role in a tenant."""

    email: EmailStr
    tenant_id: UUID
    role: str = Field(default="operator", pattern="^(admin|security_lead|operator|auditor)$")
    full_name: str | None = None
    password: str | None = None


class MembershipUpdateRequest(BaseModel):
    """Payload to update an existing user's role or status within a tenant."""

    role: str | None = Field(default=None, pattern="^(admin|security_lead|operator|auditor)$")
    status: str | None = Field(default=None, pattern="^(active|suspended|revoked)$")


class InvitationCreateRequest(BaseModel):
    """Payload to issue a cryptographically secure, expiring user invitation."""

    email: EmailStr
    role: str = Field(default="operator", pattern="^(admin|security_lead|operator|auditor)$")
    tenant_id: UUID | None = None
    expires_in_days: int = Field(default=7, ge=1, le=30)


class InvitationCreateResponse(BaseModel):
    """Response returned upon invitation issuance. Displays raw token once to caller."""

    id: UUID
    tenant_id: UUID
    email: str
    role: str
    invitation_token: str
    expires_at: datetime
    created_at: datetime


class InvitationAcceptRequest(BaseModel):
    """Payload to claim an invitation and establish user account credentials."""

    invitation_token: str
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class InvitationAcceptResponse(BaseModel):
    """Confirmation of successful invitation claiming."""

    user_id: UUID
    tenant_id: UUID
    email: str
    role: str
    status: str = "accepted"


class PermissionInspectResponse(BaseModel):
    """Overview of effective capabilities and restrictions for current principal."""

    principal_id: str
    principal_type: str
    role: str | None
    effective_permissions: list[str]
    prohibited_permissions: list[str]
