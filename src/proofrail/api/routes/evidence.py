"""PROOFRAIL Evidence Ledger, Merkle Receipt Export, and Stream C Crypto-Shredding API."""

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import require_permission, require_tenant_id
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import AuthorizationError
from proofrail.evidence.chain import build_action_receipt_bundle, flush_tenant_pending_events
from proofrail.evidence.schemas import (
    EphemeralStoreRequest,
    EphemeralVaultStatusResponse,
    EvidenceReceiptBundle,
    EvidenceRecordResponse,
    MerkleAnchorResponse,
    ShredActionRequest,
)
from proofrail.evidence.shredding import CryptoShreddingVault
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.models.evidence import (
    EphemeralVaultKey,
    EvidenceRecord,
    MerkleAnchor,
)
from proofrail.infrastructure.database.session import get_db_session

router = APIRouter(prefix="/evidence", tags=["Evidence Ledger"])


@router.post(
    "/commit",
    response_model=MerkleAnchorResponse | None,
    summary="Flush pending evidence events into chained BLAKE3 ledger records & Merkle anchor",
)
async def commit_pending_evidence(
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.AUDIT_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> MerkleAnchorResponse | None:
    del principal
    anchor = await flush_tenant_pending_events(db, tenant_id=tenant_id)
    await db.commit()
    return MerkleAnchorResponse.model_validate(anchor) if anchor else None


@router.get(
    "/records",
    response_model=list[EvidenceRecordResponse],
    summary="List committed tamper-evident ledger records for tenant",
)
async def list_evidence_records(
    action_id: UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.AUDIT_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[EvidenceRecordResponse]:
    del principal
    stmt = select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_id)
    if action_id:
        stmt = stmt.where(EvidenceRecord.action_id == action_id)
    stmt = stmt.order_by(EvidenceRecord.sequence_number.desc()).limit(limit)
    rows = list((await db.execute(stmt)).scalars().all())
    return [EvidenceRecordResponse.model_validate(r) for r in rows]


@router.get(
    "/merkle-anchors",
    response_model=list[MerkleAnchorResponse],
    summary="List signed BLAKE3 Merkle batch anchors for tenant",
)
async def list_merkle_anchors(
    limit: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.AUDIT_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[MerkleAnchorResponse]:
    del principal
    stmt = (
        select(MerkleAnchor)
        .where(MerkleAnchor.tenant_id == tenant_id)
        .order_by(MerkleAnchor.start_sequence.desc())
        .limit(limit)
    )
    rows = list((await db.execute(stmt)).scalars().all())
    return [MerkleAnchorResponse.model_validate(r) for r in rows]


@router.get(
    "/actions/{action_id}/receipt",
    response_model=EvidenceReceiptBundle,
    summary="Export offline-verifiable Evidence Receipt + Merkle inclusion proofs for an action",
)
async def get_action_receipt(
    action_id: UUID,
    flush: bool = Query(default=True),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.AUDIT_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> EvidenceReceiptBundle:
    del principal
    bundle = await build_action_receipt_bundle(
        db,
        tenant_id=tenant_id,
        action_id=action_id,
        flush_pending=flush,
    )
    await db.commit()
    return bundle


@router.post(
    "/actions/{action_id}/ephemeral",
    response_model=EphemeralVaultStatusResponse,
    summary="Encrypt and store a Stream C ephemeral payload envelope",
)
async def store_ephemeral_payload(
    action_id: UUID,
    body: EphemeralStoreRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> EphemeralVaultStatusResponse:
    del principal
    vault = CryptoShreddingVault()
    row = await vault.store_encrypted_payload(
        db,
        tenant_id=tenant_id,
        action_id=action_id,
        attempt_number=body.attempt_number,
        payload=body.payload,
    )
    await db.commit()
    return EphemeralVaultStatusResponse.model_validate(row)


@router.get(
    "/actions/{action_id}/ephemeral",
    summary="Decrypt Stream C payload envelope (returns HTTP 410 Gone after cryptographic shredding)",
)
async def read_ephemeral_payload(
    action_id: UUID,
    attempt_number: int = Query(default=1, ge=1),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.AUDIT_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    del principal
    vault = CryptoShreddingVault()
    payload = await vault.decrypt_payload(
        db,
        tenant_id=tenant_id,
        action_id=action_id,
        attempt_number=attempt_number,
    )
    return {"action_id": str(action_id), "attempt_number": attempt_number, "payload": payload}


@router.get(
    "/actions/{action_id}/shred-status",
    response_model=list[EphemeralVaultStatusResponse],
    summary="Inspect Stream C cryptographic erasure state for an action",
)
async def get_shred_status(
    action_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.AUDIT_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[EphemeralVaultStatusResponse]:
    del principal
    rows = list(
        (
            await db.execute(
                select(EphemeralVaultKey)
                .where(
                    EphemeralVaultKey.tenant_id == tenant_id,
                    EphemeralVaultKey.action_id == action_id,
                )
                .order_by(EphemeralVaultKey.attempt_number.asc())
            )
        )
        .scalars()
        .all()
    )
    return [EphemeralVaultStatusResponse.model_validate(r) for r in rows]


@router.post(
    "/actions/{action_id}/shred",
    response_model=list[EphemeralVaultStatusResponse],
    summary="Cryptographically shred Stream C sensitive payloads while preserving Merkle ledger integrity",
)
async def shred_action_payloads(
    action_id: UUID,
    body: ShredActionRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[EphemeralVaultStatusResponse]:
    if principal.principal_type != "user":
        raise AuthorizationError(
            "Only human operators can invoke Stream C cryptographic shredding."
        )
    vault = CryptoShreddingVault()
    rows = await vault.shred_action_keys(
        db,
        tenant_id=tenant_id,
        action_id=action_id,
        reason=body.reason,
    )
    await db.commit()
    return [EphemeralVaultStatusResponse.model_validate(r) for r in rows]
