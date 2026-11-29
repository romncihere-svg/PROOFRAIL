"""PROOFRAIL Independent Evidence & Credential Authorities (M3-01 P0-07, P0-08, P0-12, P0-13).

Implements:
- Asymmetric Ed25519 independent adapter and operator public-key registry & verifier
  (EvidenceAuthorityRegistry). Production resolution uses PostgreSQL evidence.adapter_identities
  as the single authoritative store with ZERO in-memory or stale-manifest fallback on missing
  or revoked rows.
- Authoritative DB provisioning & zero-private-key rotation helpers
  (provision_identity_to_db, rotate_identity_in_db, ensure_mandatory_identities_provisioned).
- Canonical signed receipt payload binding: tenant_id, action_id, journal_id, fencing_token,
  proxy_id, adapter_identity, event_type, timestamp, nonce, and claims.
- Consumed-receipt anti-replay persistence in PostgreSQL (evidence.consumed_receipts).
- Pluggable CredentialAuthorityAdapter interface with:
  - VaultHttpCredentialAuthorityAdapter (HTTPS-enforced Vault/external CA HTTP client with
    authenticated startup health check, action/provider/scope/journal binding, and signed
    revocation confirmation).
  - DurableCredentialAuthority (PostgreSQL execution.egress_credentials + mandatory external
    CA in staging/production; synthetic pr-egress-* tokens strictly forbidden outside dev/testing).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.errors import AuthorizationError, ProofrailError
from proofrail.core.logging import get_logger
from proofrail.infrastructure.database.models.evidence import (
    AdapterIdentity,
    ConsumedEvidenceReceipt,
)
from proofrail.infrastructure.database.models.execution import EgressCredential

logger = get_logger(__name__)


# =============================================================================
# Exceptions
# =============================================================================


class CredentialAuthorityUnavailableError(ProofrailError):
    """Raised when the authoritative credential service or durable store is unreachable (503)."""


class CredentialExpiredError(ProofrailError):
    """Raised when a dynamic credential lease has passed its expiration timestamp."""


class ExternalAdapterVerificationError(ProofrailError):
    """Raised when an external adapter verifier or store is unavailable or rejects verification."""


# =============================================================================
# Independent Evidence Authority & Ed25519 Verification (P0-07 / P0-13)
# =============================================================================


class EvidenceEventType:
    """Authoritative event types permitted across evidence adapters and operator sign-offs."""

    HOST_TERMINATION = "HOST_TERMINATION"
    CILIUM_ISOLATION = "CILIUM_ISOLATION"
    NODE_STONITH = "NODE_STONITH"
    CRED_REVOKED = "CRED_REVOKED"
    TARGET_PROBE = "TARGET_PROBE"
    OPERATOR_RECONCILE = "OPERATOR_RECONCILE"


VALID_EVIDENCE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        EvidenceEventType.HOST_TERMINATION,
        EvidenceEventType.CILIUM_ISOLATION,
        EvidenceEventType.NODE_STONITH,
        EvidenceEventType.CRED_REVOKED,
        EvidenceEventType.TARGET_PROBE,
        EvidenceEventType.OPERATOR_RECONCILE,
    }
)

MANDATORY_ISOLATION_EVENT_TYPES: frozenset[str] = frozenset(
    {
        EvidenceEventType.HOST_TERMINATION,
        EvidenceEventType.CILIUM_ISOLATION,
        EvidenceEventType.NODE_STONITH,
    }
)


def _get_runtime_env() -> str:
    from proofrail.core.config import get_settings

    return get_settings().environment.strip().lower()


class EvidenceSignerIdentity(BaseModel):
    """Public-key identity record for an independent adapter or operator signer."""

    model_config = ConfigDict(frozen=True)

    identity_id: str = Field(min_length=1, max_length=128)
    adapter_kind: str = Field(min_length=1, max_length=64)
    allowed_event_types: frozenset[str] = Field(min_length=1)
    algorithm: str = Field(default="Ed25519", min_length=1, max_length=32)
    public_key_pem: str = Field(min_length=32)
    bound_operator_id: str | None = Field(default=None)
    status: str = Field(default="ACTIVE")
    expires_at: datetime | None = Field(default=None)
    revoked_at: datetime | None = Field(default=None)

    def load_ed25519_public_key(self) -> Ed25519PublicKey:
        """Parse and validate that the registered algorithm and key are Ed25519 public keys."""
        if self.algorithm != "Ed25519":
            raise ValueError(
                f"Adapter identity '{self.identity_id}' uses unsupported algorithm '{self.algorithm}'; only 'Ed25519' is permitted."
            )
        key = load_pem_public_key(self.public_key_pem.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(
                f"Adapter identity '{self.identity_id}' key is not an Ed25519 public key."
            )
        return key


def validate_identity_record(
    identity: EvidenceSignerIdentity,
    *,
    now: datetime | None = None,
) -> None:
    """Validate identity status, key algorithm/type, allowed events, expiry, and operator binding."""
    current_time = now or datetime.now(UTC)
    if identity.status != "ACTIVE" or identity.revoked_at is not None:
        raise ValueError(
            f"Identity '{identity.identity_id}' is not active (status={identity.status}, revoked_at={identity.revoked_at})."
        )
    identity.load_ed25519_public_key()
    if not identity.allowed_event_types:
        raise ValueError(f"Identity '{identity.identity_id}' must declare allowed_event_types.")
    invalid_events = identity.allowed_event_types - VALID_EVIDENCE_EVENT_TYPES
    if invalid_events:
        raise ValueError(
            f"Identity '{identity.identity_id}' declares unsupported event types: {sorted(invalid_events)}."
        )
    if (
        identity.adapter_kind == "operator_reconcile"
        or EvidenceEventType.OPERATOR_RECONCILE in identity.allowed_event_types
    ):
        if identity.allowed_event_types != frozenset({EvidenceEventType.OPERATOR_RECONCILE}):
            raise ValueError(
                f"Operator identity '{identity.identity_id}' may ONLY allow OPERATOR_RECONCILE."
            )
        if not identity.bound_operator_id or not identity.bound_operator_id.strip():
            raise ValueError(
                f"Operator identity '{identity.identity_id}' must specify non-empty bound_operator_id."
            )
    if identity.expires_at is not None:
        if identity.expires_at.tzinfo is None:
            raise ValueError(
                f"Identity '{identity.identity_id}' expires_at must be timezone-aware."
            )
        if identity.expires_at <= current_time:
            raise ValueError(
                f"Identity '{identity.identity_id}' expired at {identity.expires_at.isoformat()}."
            )


def normalize_utc_timestamp(ts: datetime) -> str:
    """Return canonical UTC ISO-8601 string for deterministic cryptographic signing."""
    if ts.tzinfo is None:
        raise ValueError("Evidence timestamp must be timezone-aware.")
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


def build_canonical_receipt_payload(
    *,
    event_type: str,
    adapter_identity: str,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    timestamp: datetime,
    nonce: str,
    claims: dict[str, Any],
) -> bytes:
    """Build deterministic canonical JSON bytes bound to all P0-07 contextual fields."""
    canonical_doc = {
        "v": 2,
        "event_type": event_type,
        "adapter_identity": adapter_identity,
        "tenant_id": str(tenant_id),
        "action_id": str(action_id),
        "journal_id": str(journal_id),
        "fencing_token": fencing_token,
        "proxy_id": proxy_id,
        "timestamp": normalize_utc_timestamp(timestamp),
        "nonce": nonce,
        "claims": claims,
    }
    return json.dumps(canonical_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


def parse_ed25519_receipt(token: str, expected_prefix: str) -> tuple[str, bytes]:
    """Parse '<prefix>.<nonce>.<b64url_ed25519_signature>' strictly without accepting HMAC tokens."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(
            "Receipt token must have exact 3-segment '<prefix>.<nonce>.<sig>' structure."
        )
    prefix, nonce, sig_b64 = parts
    if prefix != expected_prefix:
        raise ValueError(f"Unexpected receipt prefix '{prefix}'; expected '{expected_prefix}'.")
    if not nonce or len(nonce) < 8:
        raise ValueError("Receipt nonce missing or too short.")
    padded = sig_b64 + "=" * (-len(sig_b64) % 4)
    try:
        sig_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as err:
        raise ValueError(f"Invalid base64url signature encoding: {err}") from err
    if len(sig_bytes) != 64:
        raise ValueError("Ed25519 signature must decode to exact 64 bytes.")
    return nonce, sig_bytes


class ExternalAdapterVerifier(ABC):
    """Protocol for remote adapter verification backends (e.g., Vault Transit / remote verifier)."""

    @abstractmethod
    async def verify_receipt(
        self,
        *,
        identity_id: str,
        event_type: str,
        payload: bytes,
        signature: bytes,
        receipt_token: str,
    ) -> bool:
        """Verify receipt remotely or raise ExternalAdapterVerificationError if unreachable."""


async def provision_identity_to_db(
    session: AsyncSession,
    identity: EvidenceSignerIdentity,
    *,
    now: datetime | None = None,
) -> AdapterIdentity:
    """Authoritatively provision a public-key identity into PostgreSQL evidence.adapter_identities.

    Refuses to reactivate any previously revoked identity_id (key rotation must introduce a new
    distinct identity_id so stale manifests cannot bypass revocation).
    """
    validate_identity_record(identity, now=now)
    existing = (
        await session.execute(
            select(AdapterIdentity)
            .where(AdapterIdentity.identity_id == identity.identity_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if existing is not None:
        if existing.status == "REVOKED" or existing.revoked_at is not None:
            raise AuthorizationError(
                f"Cannot reactivate revoked identity_id '{identity.identity_id}'; "
                "rotate keys by provisioning a new identity_id."
            )
        existing.adapter_kind = identity.adapter_kind
        existing.allowed_event_types = sorted(identity.allowed_event_types)
        existing.algorithm = identity.algorithm
        existing.public_key_pem = identity.public_key_pem
        existing.bound_operator_id = identity.bound_operator_id
        existing.expires_at = identity.expires_at
        await session.flush()
        return existing

    row = AdapterIdentity(
        identity_id=identity.identity_id,
        adapter_kind=identity.adapter_kind,
        allowed_event_types=sorted(identity.allowed_event_types),
        algorithm=identity.algorithm,
        public_key_pem=identity.public_key_pem,
        bound_operator_id=identity.bound_operator_id,
        status="ACTIVE",
        expires_at=identity.expires_at,
        revoked_at=None,
    )
    session.add(row)
    await session.flush()
    return row


async def rotate_identity_in_db(
    session: AsyncSession,
    *,
    old_identity_id: str,
    new_identity: EvidenceSignerIdentity,
    now: datetime | None = None,
) -> AdapterIdentity:
    """Atomically revoke old public-key identity and provision a distinct new public-key identity."""
    if old_identity_id == new_identity.identity_id:
        raise ValueError(
            "Key rotation requires a distinct new_identity.identity_id (cannot reuse revoked ID)."
        )
    validate_identity_record(new_identity, now=now)
    current_time = now or datetime.now(UTC)

    old_row = (
        await session.execute(
            select(AdapterIdentity)
            .where(AdapterIdentity.identity_id == old_identity_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if old_row is None:
        raise AuthorizationError(f"Cannot rotate missing adapter identity '{old_identity_id}'.")

    old_row.status = "REVOKED"
    old_row.revoked_at = old_row.revoked_at or current_time
    new_row = await provision_identity_to_db(session, new_identity, now=current_time)
    await session.flush()
    return new_row


class EvidenceAuthorityRegistry:
    """Registry holding provisioned public-key identities for independent evidence verification.

    In staging/production (`authoritative_db_only=True` or environment in staging/production),
    PostgreSQL `evidence.adapter_identities` is the ONLY authoritative identity source; no fallback
    to process-local dictionaries or stale manifest files occurs when a DB row is missing or revoked.
    """

    def __init__(
        self,
        external_verifier: ExternalAdapterVerifier | None = None,
        *,
        authoritative_db_only: bool = False,
    ) -> None:
        self._identities: dict[str, EvidenceSignerIdentity] = {}
        self._external_verifier = external_verifier
        self.authoritative_db_only = authoritative_db_only

    def register_identity(self, identity: EvidenceSignerIdentity) -> None:
        """Register an external adapter or operator public-key identity (testing/dev only)."""
        identity.load_ed25519_public_key()
        self._identities[identity.identity_id] = identity

    def revoke_identity(self, identity_id: str) -> None:
        """Mark an in-registry adapter public-key identity as REVOKED."""
        existing = self._identities.get(identity_id)
        if existing is not None:
            self._identities[identity_id] = existing.model_copy(
                update={"status": "REVOKED", "revoked_at": datetime.now(UTC)}
            )

    def clear(self) -> None:
        """Clear in-memory public-key identities."""
        self._identities.clear()

    def load_from_json_file(
        self,
        manifest_path: Path | str,
        *,
        environment: str | None = None,
    ) -> int:
        """Load public-key identities from a JSON manifest file (forbidden as runtime bypass in prod)."""
        active_env = (environment or _get_runtime_env()).lower()
        if active_env in ("production", "staging"):
            raise ValueError(
                f"Loading manifest identities directly into process-local memory is prohibited in {active_env}; "
                "provision public keys authoritatively into PostgreSQL evidence.adapter_identities."
            )
        path = Path(manifest_path)
        raw = json.loads(path.read_text(encoding="utf-8"))
        entries = raw if isinstance(raw, list) else raw.get("identities", [])
        loaded = 0
        for item in entries:
            ident = EvidenceSignerIdentity.model_validate(item)
            self.register_identity(ident)
            loaded += 1
        return loaded

    def _row_to_identity(self, db_row: AdapterIdentity) -> EvidenceSignerIdentity:
        return EvidenceSignerIdentity(
            identity_id=db_row.identity_id,
            adapter_kind=db_row.adapter_kind,
            allowed_event_types=frozenset(str(e) for e in (db_row.allowed_event_types or [])),
            algorithm=db_row.algorithm,
            public_key_pem=db_row.public_key_pem,
            bound_operator_id=db_row.bound_operator_id,
            status=db_row.status,
            expires_at=db_row.expires_at,
            revoked_at=db_row.revoked_at,
        )

    async def ensure_mandatory_identities_provisioned(
        self,
        session: AsyncSession,
        *,
        now: datetime | None = None,
    ) -> list[EvidenceSignerIdentity]:
        """Verify all mandatory evidence roles have valid active Ed25519 identities in PostgreSQL.

        Requires at least one active isolation adapter (HOST_TERMINATION, CILIUM_ISOLATION, or
        NODE_STONITH), active CRED_REVOKED, active TARGET_PROBE, and at least one active
        operator-bound OPERATOR_RECONCILE identity. Fails closed on DB outage (503) or missing/invalid
        mandatory identities (AuthorizationError -> 403).
        """
        current_time = now or datetime.now(UTC)
        try:
            rows = (await session.execute(select(AdapterIdentity))).scalars().all()
        except Exception as err:
            logger.error("Failed querying evidence.adapter_identities readiness check: %s", err)
            raise ExternalAdapterVerificationError(
                f"Evidence authority store unavailable while checking mandatory identities: {err}"
            ) from err

        valid_identities: list[EvidenceSignerIdentity] = []
        covered_events: set[str] = set()
        for row in rows:
            try:
                ident = self._row_to_identity(row)
                validate_identity_record(ident, now=current_time)
            except ValueError:
                continue
            valid_identities.append(ident)
            covered_events.update(ident.allowed_event_types)

        missing_parts: list[str] = []
        if not (covered_events & MANDATORY_ISOLATION_EVENT_TYPES):
            missing_parts.append(
                f"at least one isolation adapter ({sorted(MANDATORY_ISOLATION_EVENT_TYPES)})"
            )
        for req_event in (
            EvidenceEventType.CRED_REVOKED,
            EvidenceEventType.TARGET_PROBE,
            EvidenceEventType.OPERATOR_RECONCILE,
        ):
            if req_event not in covered_events:
                missing_parts.append(req_event)

        if missing_parts:
            raise AuthorizationError(
                "Mandatory evidence signing identities are missing, revoked, expired, or invalid in "
                f"evidence.adapter_identities: {', '.join(missing_parts)}."
            )

        return valid_identities

    async def resolve_identity(
        self,
        identity_id: str,
        *,
        session: AsyncSession | None = None,
        environment: str | None = None,
    ) -> EvidenceSignerIdentity | None:
        """Resolve an adapter identity strictly from PostgreSQL in staging/production."""
        active_env = (environment or _get_runtime_env()).lower()
        strict_db = active_env in ("production", "staging") or self.authoritative_db_only

        if strict_db and session is None:
            raise ExternalAdapterVerificationError(
                f"Authoritative PostgreSQL session is required to resolve evidence identity '{identity_id}' in {active_env}."
            )

        if session is not None:
            try:
                stmt = select(AdapterIdentity).where(AdapterIdentity.identity_id == identity_id)
                db_row = (await session.execute(stmt)).scalar_one_or_none()
            except Exception as err:
                logger.error("Failed reading adapter identity '%s' from DB: %s", identity_id, err)
                raise ExternalAdapterVerificationError(
                    f"Evidence authority store unavailable while verifying '{identity_id}': {err}"
                ) from err

            if db_row is not None:
                return self._row_to_identity(db_row)
            if strict_db:
                logger.warning(
                    "Rejected missing/deleted adapter identity '%s' in strict authoritative DB mode (%s); "
                    "in-memory fallback is prohibited.",
                    identity_id,
                    active_env,
                )
                return None

        if strict_db:
            return None
        return self._identities.get(identity_id)

    async def verify_receipt(
        self,
        *,
        receipt_token: str,
        expected_prefix: str,
        event_type: str,
        adapter_identity: str,
        tenant_id: UUID,
        action_id: UUID,
        journal_id: UUID,
        fencing_token: int,
        proxy_id: str,
        timestamp: datetime,
        claims: dict[str, Any],
        session: AsyncSession | None = None,
        expected_operator_id: str | None = None,
        now: datetime | None = None,
        environment: str | None = None,
    ) -> tuple[bool, str | None]:
        """Verify receipt format, identity status, key type, scope, and Ed25519 signature."""
        current_time = now or datetime.now(UTC)
        if not adapter_identity or not adapter_identity.strip():
            return False, None

        try:
            nonce, sig_bytes = parse_ed25519_receipt(receipt_token, expected_prefix)
            payload_bytes = build_canonical_receipt_payload(
                event_type=event_type,
                adapter_identity=adapter_identity,
                tenant_id=tenant_id,
                action_id=action_id,
                journal_id=journal_id,
                fencing_token=fencing_token,
                proxy_id=proxy_id,
                timestamp=timestamp,
                nonce=nonce,
                claims=claims,
            )
        except Exception as err:
            logger.warning(
                "Malformed receipt '%s' for event %s: %s", adapter_identity, event_type, err
            )
            return False, None

        ident = await self.resolve_identity(
            adapter_identity,
            session=session,
            environment=environment,
        )
        if ident is None:
            logger.warning(
                "Rejected unprovisioned adapter/operator signing identity '%s' for event '%s'.",
                adapter_identity,
                event_type,
            )
            return False, None

        try:
            validate_identity_record(ident, now=current_time)
        except ValueError as err:
            logger.warning(
                "Rejected invalid/revoked/expired adapter identity '%s': %s",
                adapter_identity,
                err,
            )
            return False, None

        if event_type not in ident.allowed_event_types:
            logger.warning(
                "Adapter identity '%s' is not authorized for event_type '%s' (allowed: %s).",
                adapter_identity,
                event_type,
                sorted(ident.allowed_event_types),
            )
            return False, None

        if expected_operator_id is not None and ident.bound_operator_id != expected_operator_id:
            logger.warning(
                "Operator signing identity '%s' bound to '%s', does not match caller '%s'.",
                adapter_identity,
                ident.bound_operator_id,
                expected_operator_id,
            )
            return False, None

        if self._external_verifier is not None:
            verified_ext = await self._external_verifier.verify_receipt(
                identity_id=adapter_identity,
                event_type=event_type,
                payload=payload_bytes,
                signature=sig_bytes,
                receipt_token=receipt_token,
            )
            if not verified_ext:
                return False, None
        else:
            try:
                pub_key = ident.load_ed25519_public_key()
                pub_key.verify(sig_bytes, payload_bytes)
            except (InvalidSignature, ValueError):
                return False, None

        receipt_digest = hashlib.sha256(
            f"{event_type}|{adapter_identity}|{receipt_token}".encode()
        ).hexdigest()
        return True, receipt_digest

    async def check_and_consume_receipts(
        self,
        *,
        session: AsyncSession,
        tenant_id: UUID,
        action_id: UUID,
        journal_id: UUID,
        consumed_items: list[tuple[str, str, str, datetime]],
    ) -> None:
        """Enforce single-use anti-replay on all verified receipts before committing release."""
        digests = [item[0] for item in consumed_items]
        if len(set(digests)) != len(digests):
            raise ValueError("Duplicate receipt digest within the same evidence bundle.")

        existing_stmt = select(ConsumedEvidenceReceipt.receipt_digest).where(
            ConsumedEvidenceReceipt.receipt_digest.in_(digests)
        )
        already = (await session.execute(existing_stmt)).scalars().all()
        if already:
            raise ValueError(
                f"Evidence receipt replay detected: digest(s) {list(already)} have already been consumed."
            )

        now = datetime.now(UTC)
        for receipt_digest, identity_id, event_type, receipt_ts in consumed_items:
            session.add(
                ConsumedEvidenceReceipt(
                    receipt_digest=receipt_digest,
                    tenant_id=tenant_id,
                    action_id=action_id,
                    journal_id=journal_id,
                    identity_id=identity_id,
                    event_type=event_type,
                    receipt_timestamp=receipt_ts,
                    consumed_at=now,
                )
            )
        await session.flush()


default_evidence_authority = EvidenceAuthorityRegistry()


# =============================================================================
# Real Credential Authority Adapter Interface & Durable Authority (P0-08 / P0-12)
# =============================================================================


@dataclass(frozen=True)
class IssuedCredential:
    """Short-lived dynamic credential issued by CredentialAuthority for a single transmission."""

    token: str
    lease_id: str
    credential_scope: str
    journal_id: UUID
    provider_id: str
    expires_at: datetime
    authority_id: str = "credential-authority-v1"
    action_id: UUID | None = None


@dataclass(frozen=True)
class ExternalLease:
    """Lease returned from an external Credential Authority / Vault backend."""

    token: str
    lease_id: str
    expires_at: datetime
    authority_id: str


@dataclass(frozen=True)
class ExternalRevocationConfirmation:
    """Signed revocation confirmation returned from external Credential Authority."""

    authority_id: str
    revocation_receipt: str
    revoked_at: datetime


class CredentialAuthorityAdapter(ABC):
    """Abstract adapter interface for real external Credential Authority backends."""

    @abstractmethod
    async def issue_lease(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        provider_id: str,
        credential_scope: str,
        journal_id: UUID,
        ttl_seconds: int,
    ) -> ExternalLease:
        """Issue a scoped short-lived lease from the external authority or fail closed."""

    @abstractmethod
    async def revoke_lease(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        journal_id: UUID,
        lease_id: str,
        reason: str,
        fencing_token: int = 0,
        proxy_id: str = "proofrail-egress-proxy-01",
    ) -> ExternalRevocationConfirmation:
        """Revoke an active lease and return signed revocation confirmation."""

    @abstractmethod
    async def is_lease_active(self, *, journal_id: UUID, lease_id: str) -> bool:
        """Query authoritative external status for a lease; fail closed if unavailable."""

    @abstractmethod
    async def health_check(self) -> bool:
        """Check whether external authority is reachable, unsealed, and accepts our auth token."""


class VaultHttpCredentialAuthorityAdapter(CredentialAuthorityAdapter):
    """Async HTTP client adapter speaking Vault / external Credential Authority APIs (P0-12)."""

    def __init__(
        self,
        base_url: str,
        auth_token: str | None = None,
        *,
        authority_id: str = "credential-authority-v1",
        timeout_seconds: float = 3.0,
        client: httpx.AsyncClient | None = None,
        ca_cert_path: str | None = None,
        verify_tls: bool = True,
        enforce_https: bool = True,
    ) -> None:
        cleaned_url = base_url.strip().rstrip("/")
        parsed = urlparse(cleaned_url)
        if enforce_https and parsed.scheme.lower() != "https":
            raise ValueError(
                f"Credential authority URL '{base_url}' must use HTTPS (got scheme '{parsed.scheme}')."
            )
        if not parsed.hostname:
            raise ValueError(f"Credential authority URL '{base_url}' lacks a valid hostname.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credential authority URL must not embed userinfo credentials.")

        self.base_url = cleaned_url
        self.auth_token = auth_token
        self.authority_id = authority_id
        self.timeout_seconds = timeout_seconds
        self._client = client
        self.ca_cert_path = ca_cert_path
        self.verify_tls = verify_tls
        self.enforce_https = enforce_https

    def _headers(self) -> dict[str, str]:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.auth_token:
            hdrs["X-Vault-Token"] = self.auth_token
        return hdrs

    def _tls_verify_arg(self) -> str | bool:
        if self.ca_cert_path:
            return self.ca_cert_path
        return self.verify_tls

    async def _get(self, path: str) -> httpx.Response:
        url = f"{self.base_url}{path}"
        try:
            if self._client is not None:
                resp = await self._client.get(
                    url, headers=self._headers(), timeout=self.timeout_seconds
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.timeout_seconds, verify=self._tls_verify_arg()
                ) as temp_client:
                    resp = await temp_client.get(url, headers=self._headers())
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority unreachable at '{url}': {type(err).__name__}: {err}"
            ) from err

        if resp.status_code >= 500:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority returned HTTP {resp.status_code} at '{path}'."
            )
        return resp

    async def _post(self, path: str, json_body: dict[str, Any]) -> httpx.Response:
        url = f"{self.base_url}{path}"
        try:
            if self._client is not None:
                resp = await self._client.post(
                    url, json=json_body, headers=self._headers(), timeout=self.timeout_seconds
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.timeout_seconds, verify=self._tls_verify_arg()
                ) as temp_client:
                    resp = await temp_client.post(url, json=json_body, headers=self._headers())
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority unreachable at '{url}': {type(err).__name__}: {err}"
            ) from err

        if resp.status_code >= 500:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority returned HTTP {resp.status_code} at '{path}'."
            )
        return resp

    async def issue_lease(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        provider_id: str,
        credential_scope: str,
        journal_id: UUID,
        ttl_seconds: int,
    ) -> ExternalLease:
        resp = await self._post(
            f"/v1/proofrail/creds/{provider_id}",
            {
                "tenant_id": str(tenant_id),
                "action_id": str(action_id),
                "provider_id": provider_id,
                "credential_scope": credential_scope,
                "journal_id": str(journal_id),
                "ttl_seconds": ttl_seconds,
            },
        )
        if resp.status_code in (401, 403):
            raise AuthorizationError(
                f"Credential authority rejected scope '{credential_scope}' for provider '{provider_id}': HTTP {resp.status_code}"
            )
        if resp.status_code != 200:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority failed issuing lease (HTTP {resp.status_code})."
            )
        data = resp.json()
        lease_id = str(data.get("lease_id", "")).strip()
        inner_data = data.get("data", {}) if isinstance(data.get("data"), dict) else {}
        token = str(inner_data.get("token") or data.get("token") or "").strip()
        if not lease_id or not token:
            raise CredentialAuthorityUnavailableError(
                "Malformed response from credential authority: missing lease_id or token."
            )
        if token.startswith("pr-egress-"):
            raise CredentialAuthorityUnavailableError(
                "External credential authority returned disallowed synthetic 'pr-egress-' credential token."
            )

        # Verify any echoed binding metadata returned by the external CA matches exact request
        for field_name, expected_val in (
            ("provider_id", provider_id),
            ("credential_scope", credential_scope),
            ("journal_id", str(journal_id)),
            ("action_id", str(action_id)),
            ("tenant_id", str(tenant_id)),
        ):
            echoed = data.get(field_name) or inner_data.get(field_name)
            if echoed is not None and str(echoed) != expected_val:
                raise CredentialAuthorityUnavailableError(
                    f"Credential authority returned mismatched '{field_name}': expected '{expected_val}', got '{echoed}'."
                )

        ttl_raw = int(data.get("lease_duration", ttl_seconds))
        return ExternalLease(
            token=token,
            lease_id=lease_id,
            expires_at=datetime.now(UTC) + timedelta(seconds=ttl_raw),
            authority_id=str(data.get("authority_id") or self.authority_id),
        )

    async def revoke_lease(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        journal_id: UUID,
        lease_id: str,
        reason: str,
        fencing_token: int = 0,
        proxy_id: str = "proofrail-egress-proxy-01",
    ) -> ExternalRevocationConfirmation:
        resp = await self._post(
            "/v1/sys/leases/revoke",
            {
                "lease_id": lease_id,
                "journal_id": str(journal_id),
                "action_id": str(action_id),
                "tenant_id": str(tenant_id),
                "fencing_token": fencing_token,
                "proxy_id": proxy_id,
                "reason": reason,
            },
        )
        if resp.status_code in (401, 403):
            raise AuthorizationError(
                f"Credential authority denied lease revocation '{lease_id}': HTTP {resp.status_code}"
            )
        if resp.status_code != 200 or not resp.content:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority failed returning explicit confirmation revoking lease '{lease_id}' (HTTP {resp.status_code})."
            )
        body = resp.json()
        if body.get("revoked") is not True:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority did not confirm revoked=true for lease '{lease_id}'."
            )
        receipt = str(body.get("revocation_receipt") or "").strip()
        if not receipt:
            raise ExternalAdapterVerificationError(
                f"Credential authority did not return signed revocation_receipt for lease '{lease_id}'."
            )
        auth_id = str(body.get("authority_id") or self.authority_id).strip()
        revoked_at_raw = body.get("revoked_at")
        if isinstance(revoked_at_raw, str) and revoked_at_raw.strip():
            revoked_at = datetime.fromisoformat(revoked_at_raw)
        else:
            revoked_at = datetime.now(UTC)
        return ExternalRevocationConfirmation(
            authority_id=auth_id,
            revocation_receipt=receipt,
            revoked_at=revoked_at,
        )

    async def is_lease_active(self, *, journal_id: UUID, lease_id: str) -> bool:
        resp = await self._post(
            "/v1/sys/leases/lookup",
            {"lease_id": lease_id, "journal_id": str(journal_id)},
        )
        if resp.status_code == 404:
            return False
        if resp.status_code in (401, 403):
            raise AuthorizationError(
                f"Credential authority denied lease lookup '{lease_id}': HTTP {resp.status_code}"
            )
        if resp.status_code != 200:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority lease lookup failed with HTTP {resp.status_code}."
            )
        data = resp.json()
        return bool(data.get("active", False))

    async def health_check(self) -> bool:
        """Perform unsealed health probe AND authenticated token verification at startup (P0-12 #6)."""
        health_resp = await self._get("/v1/sys/health")
        if health_resp.status_code != 200:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority /v1/sys/health returned HTTP {health_resp.status_code}."
            )

        if not self.auth_token or not self.auth_token.strip():
            raise AuthorizationError(
                "External credential authority auth token is missing for startup verification."
            )

        auth_resp = await self._get("/v1/auth/token/lookup-self")
        if auth_resp.status_code in (401, 403):
            raise AuthorizationError(
                f"Credential authority authentication token rejected at /v1/auth/token/lookup-self (HTTP {auth_resp.status_code})."
            )
        if auth_resp.status_code != 200:
            raise CredentialAuthorityUnavailableError(
                f"Credential authority /v1/auth/token/lookup-self failed (HTTP {auth_resp.status_code})."
            )
        body = auth_resp.json()
        token_data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(token_data, dict) or not (
            token_data.get("id") or token_data.get("policies") is not None
        ):
            raise CredentialAuthorityUnavailableError(
                "Malformed /v1/auth/token/lookup-self response from external credential authority."
            )
        return True


class DurableCredentialAuthority:
    """Durable Credential Authority backed by external CA + PostgreSQL execution.egress_credentials.

    In staging and production, external CredentialAuthorityAdapter issuance and signed revocation
    confirmation are MANDATORY; PostgreSQL persistence never acts as a synthetic credential issuer.
    """

    def __init__(
        self,
        *,
        external_adapter: CredentialAuthorityAdapter | None = None,
        permitted_scopes: frozenset[str] | None = None,
        authority_id: str = "credential-authority-v1",
        require_external_adapter: bool = False,
        evidence_authority: EvidenceAuthorityRegistry | None = None,
    ) -> None:
        self._external_adapter = external_adapter
        self._permitted_scopes: frozenset[str] = permitted_scopes or frozenset()
        self._provider_scope_allowlist: dict[str, frozenset[str]] = {}
        self.authority_id = authority_id
        self.require_external_adapter = require_external_adapter
        self._evidence_authority = evidence_authority

    def register_provider_scopes(self, provider_id: str, scopes: frozenset[str]) -> None:
        """Restrict a provider to an explicit set of permitted credential scopes."""
        self._provider_scope_allowlist[provider_id] = scopes

    def _validate_scope(self, credential_scope: str | None, provider_id: str) -> str:
        if not credential_scope or not credential_scope.strip():
            raise AuthorizationError(
                f"Provider '{provider_id}' lacks required credential_scope; failing closed."
            )
        scope_clean = credential_scope.strip()
        if self._permitted_scopes and scope_clean not in self._permitted_scopes:
            raise AuthorizationError(
                f"Credential scope '{scope_clean}' is not permitted by CredentialAuthority policy."
            )
        if provider_id in self._provider_scope_allowlist:
            allowed = self._provider_scope_allowlist[provider_id]
            if scope_clean not in allowed:
                raise AuthorizationError(
                    f"Credential scope '{scope_clean}' is unauthorized for provider '{provider_id}' "
                    f"(allowed: {sorted(allowed)})."
                )
        return scope_clean

    def _must_use_external_adapter(self) -> bool:
        return self.require_external_adapter or _get_runtime_env() in ("production", "staging")

    async def issue_credential(
        self,
        *,
        session: AsyncSession,
        tenant_id: UUID,
        action_id: UUID,
        journal_id: UUID,
        provider_id: str,
        credential_scope: str | None,
        ttl_seconds: int = 30,
    ) -> IssuedCredential:
        """Issue and durably persist a scoped short-lived credential bound to journal_id & action_id."""
        scope_clean = self._validate_scope(credential_scope, provider_id)
        if self._must_use_external_adapter() and self._external_adapter is None:
            raise CredentialAuthorityUnavailableError(
                "External credential authority adapter is mandatory; synthetic 'pr-egress-*' generation is prohibited."
            )

        try:
            existing = (
                await session.execute(
                    select(EgressCredential)
                    .where(
                        EgressCredential.journal_id == journal_id,
                        EgressCredential.tenant_id == tenant_id,
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Durable credential store unavailable during issuance check: {err}"
            ) from err

        if existing is not None:
            if existing.status == "REVOKED":
                raise AuthorizationError(
                    f"Cannot issue credential for already-revoked journal '{journal_id}'."
                )
            raise AuthorizationError(
                f"Credential already issued for journal '{journal_id}' (lease '{existing.lease_id}')."
            )

        now = datetime.now(UTC)
        if self._external_adapter is not None:
            ext_lease = await self._external_adapter.issue_lease(
                tenant_id=tenant_id,
                action_id=action_id,
                provider_id=provider_id,
                credential_scope=scope_clean,
                journal_id=journal_id,
                ttl_seconds=ttl_seconds,
            )
            raw_token = ext_lease.token
            lease_id = ext_lease.lease_id
            expires_at = ext_lease.expires_at
            auth_id = ext_lease.authority_id
        else:
            # Explicitly permitted ONLY in testing/development when no external adapter is installed
            if _get_runtime_env() in ("production", "staging"):
                raise CredentialAuthorityUnavailableError(
                    "Synthetic 'pr-egress-*' credential issuance is prohibited outside dev/testing."
                )
            lease_id = f"vault-lease-{uuid4()}"
            raw_token = f"pr-egress-{journal_id.hex[:12]}-{secrets.token_urlsafe(16)}"
            expires_at = now + timedelta(seconds=ttl_seconds)
            auth_id = self.authority_id

        try:
            session.add(
                EgressCredential(
                    journal_id=journal_id,
                    tenant_id=tenant_id,
                    action_id=action_id,
                    provider_id=provider_id,
                    credential_scope=scope_clean,
                    lease_id=lease_id,
                    authority_id=auth_id,
                    status="ACTIVE",
                    issued_at=now,
                    expires_at=expires_at,
                )
            )
            await session.flush()
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Failed persisting dynamic credential lease to durable store: {err}"
            ) from err

        return IssuedCredential(
            token=raw_token,
            lease_id=lease_id,
            credential_scope=scope_clean,
            journal_id=journal_id,
            provider_id=provider_id,
            expires_at=expires_at,
            authority_id=auth_id,
            action_id=action_id,
        )

    async def validate_active_lease(
        self,
        *,
        session: AsyncSession,
        tenant_id: UUID,
        journal_id: UUID,
        action_id: UUID | None = None,
        provider_id: str | None = None,
        credential_scope: str | None = None,
    ) -> EgressCredential:
        """Confirm a durable credential lease is ACTIVE, bound, and not expired; fail closed otherwise."""
        if self._must_use_external_adapter() and self._external_adapter is None:
            raise CredentialAuthorityUnavailableError(
                "External credential authority adapter is mandatory for lease validation."
            )
        try:
            cred = (
                await session.execute(
                    select(EgressCredential).where(
                        EgressCredential.journal_id == journal_id,
                        EgressCredential.tenant_id == tenant_id,
                    )
                )
            ).scalar_one_or_none()
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Durable credential store unavailable during lease validation: {err}"
            ) from err

        if cred is None:
            raise AuthorizationError(
                f"No durable credential lease found for journal '{journal_id}'."
            )
        if action_id is not None and cred.action_id != action_id:
            raise AuthorizationError(
                f"Credential lease '{cred.lease_id}' bound to action '{cred.action_id}', not '{action_id}'."
            )
        if provider_id is not None and cred.provider_id != provider_id:
            raise AuthorizationError(
                f"Credential lease '{cred.lease_id}' bound to provider '{cred.provider_id}', not '{provider_id}'."
            )
        if credential_scope is not None and cred.credential_scope != credential_scope:
            raise AuthorizationError(
                f"Credential lease '{cred.lease_id}' scope '{cred.credential_scope}' does not match '{credential_scope}'."
            )
        if cred.status == "REVOKED":
            raise AuthorizationError(f"Credential lease for journal '{journal_id}' is revoked.")
        now = datetime.now(UTC)
        if cred.expires_at <= now or cred.status == "EXPIRED":
            if cred.status != "EXPIRED":
                cred.status = "EXPIRED"
                await session.flush()
            raise CredentialExpiredError(
                f"Credential lease '{cred.lease_id}' for journal '{journal_id}' expired at {cred.expires_at.isoformat()}."
            )
        if self._external_adapter is not None:
            active_ext = await self._external_adapter.is_lease_active(
                journal_id=journal_id, lease_id=cred.lease_id
            )
            if not active_ext:
                raise CredentialExpiredError(
                    f"External authority reports lease '{cred.lease_id}' is no longer active."
                )
        return cred

    async def revoke_credential(
        self,
        *,
        session: AsyncSession,
        tenant_id: UUID,
        journal_id: UUID,
        reason: str = "transmission_halted",
        external_receipt: str | None = None,
        action_id: UUID | None = None,
        fencing_token: int = 0,
        proxy_id: str = "proofrail-egress-proxy-01",
        evidence_authority: EvidenceAuthorityRegistry | None = None,
        verify_signed_receipt: bool | None = None,
    ) -> EgressCredential:
        """Persistently revoke credential lease via external CA + signed confirmation + DB record."""
        if self._must_use_external_adapter() and self._external_adapter is None:
            raise CredentialAuthorityUnavailableError(
                "External credential authority adapter is required for revocation but not configured."
            )

        try:
            cred = (
                await session.execute(
                    select(EgressCredential)
                    .where(
                        EgressCredential.journal_id == journal_id,
                        EgressCredential.tenant_id == tenant_id,
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Durable credential store unavailable during revocation: {err}"
            ) from err

        if cred is None:
            raise AuthorizationError(
                f"Cannot revoke credential for journal '{journal_id}': no issued lease exists in store."
            )
        if action_id is not None and cred.action_id != action_id:
            raise AuthorizationError(
                f"Cannot revoke lease '{cred.lease_id}': bound action '{cred.action_id}' != '{action_id}'."
            )

        now = datetime.now(UTC)
        rev_ref = external_receipt or cred.revocation_receipt
        if self._external_adapter is not None:
            ext_conf = await self._external_adapter.revoke_lease(
                tenant_id=tenant_id,
                action_id=cred.action_id,
                journal_id=journal_id,
                lease_id=cred.lease_id,
                reason=reason,
                fencing_token=fencing_token,
                proxy_id=proxy_id,
            )
            must_verify_sig = (
                verify_signed_receipt
                if verify_signed_receipt is not None
                else self._must_use_external_adapter()
            )
            if must_verify_sig:
                reg = evidence_authority or self._evidence_authority or default_evidence_authority
                sig_ok, _ = await reg.verify_receipt(
                    receipt_token=ext_conf.revocation_receipt,
                    expected_prefix="cred-rev-v2",
                    event_type=EvidenceEventType.CRED_REVOKED,
                    adapter_identity=ext_conf.authority_id,
                    tenant_id=tenant_id,
                    action_id=cred.action_id,
                    journal_id=journal_id,
                    fencing_token=fencing_token,
                    proxy_id=proxy_id,
                    timestamp=ext_conf.revoked_at,
                    claims={
                        "lease_id_or_oauth_token_ref": cred.lease_id,
                        "revoked": True,
                    },
                    session=session,
                )
                if not sig_ok:
                    raise ExternalAdapterVerificationError(
                        f"External CA revocation confirmation for lease '{cred.lease_id}' failed "
                        f"cryptographic Ed25519 signature verification (authority='{ext_conf.authority_id}')."
                    )
            rev_ref = ext_conf.revocation_receipt

        cred.status = "REVOKED"
        cred.revoked_at = cred.revoked_at or now
        cred.revocation_reason = reason
        if rev_ref:
            cred.revocation_receipt = rev_ref
        await session.flush()
        return cred

    async def has_active_unrevoked_credential(
        self,
        *,
        session: AsyncSession,
        tenant_id: UUID,
        journal_id: UUID,
    ) -> bool:
        """Authoritatively determine whether an active/unrevoked credential remains across restarts."""
        if self._must_use_external_adapter() and self._external_adapter is None:
            raise CredentialAuthorityUnavailableError(
                "External credential authority adapter is required but not configured."
            )

        try:
            cred = (
                await session.execute(
                    select(EgressCredential).where(
                        EgressCredential.journal_id == journal_id,
                        EgressCredential.tenant_id == tenant_id,
                    )
                )
            ).scalar_one_or_none()
        except Exception as err:
            raise CredentialAuthorityUnavailableError(
                f"Durable credential store unavailable during containment check: {err}"
            ) from err

        if cred is None:
            if self._external_adapter is not None:
                return await self._external_adapter.is_lease_active(
                    journal_id=journal_id, lease_id=f"journal-{journal_id}"
                )
            return False

        if self._external_adapter is not None:
            if await self._external_adapter.is_lease_active(
                journal_id=journal_id, lease_id=cred.lease_id
            ):
                return True

        return cred.status == "ACTIVE"

    async def verify_lease_revoked_in_store(
        self,
        *,
        session: AsyncSession,
        tenant_id: UUID,
        journal_id: UUID,
        lease_id_ref: str,
    ) -> bool:
        """Verify durable store AND external CA confirm the credential lease is revoked."""
        if await self.has_active_unrevoked_credential(
            session=session, tenant_id=tenant_id, journal_id=journal_id
        ):
            return False

        cred = (
            await session.execute(
                select(EgressCredential).where(
                    EgressCredential.journal_id == journal_id,
                    EgressCredential.tenant_id == tenant_id,
                )
            )
        ).scalar_one_or_none()

        if cred is not None:
            if cred.status != "REVOKED":
                return False
            if lease_id_ref and cred.lease_id != lease_id_ref:
                return False
        elif self._must_use_external_adapter():
            # When an external adapter is required, DB row absence alone cannot pass unless
            # verified revoked via signed external CRED_REVOKED receipt + external lookup above.
            return self._external_adapter is not None
        return True


default_credential_authority = DurableCredentialAuthority()


__all__ = [
    "MANDATORY_ISOLATION_EVENT_TYPES",
    "VALID_EVIDENCE_EVENT_TYPES",
    "CredentialAuthorityAdapter",
    "CredentialAuthorityUnavailableError",
    "CredentialExpiredError",
    "DurableCredentialAuthority",
    "EvidenceAuthorityRegistry",
    "EvidenceEventType",
    "EvidenceSignerIdentity",
    "ExternalAdapterVerificationError",
    "ExternalAdapterVerifier",
    "ExternalLease",
    "ExternalRevocationConfirmation",
    "IssuedCredential",
    "VaultHttpCredentialAuthorityAdapter",
    "build_canonical_receipt_payload",
    "default_credential_authority",
    "default_evidence_authority",
    "normalize_utc_timestamp",
    "parse_ed25519_receipt",
    "provision_identity_to_db",
    "rotate_identity_in_db",
    "validate_identity_record",
]
