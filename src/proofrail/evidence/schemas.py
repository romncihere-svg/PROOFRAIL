"""Pydantic v2 Schemas for PROOFRAIL Evidence Receipts, Merkle Anchors, and Crypto-Shredding."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class EvidenceRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    action_id: UUID
    event_type: str
    sequence_number: int
    prev_block_hash: str
    payload_hash: str
    block_hash: str
    platform_signature: str
    created_at: datetime


class MerkleProofStep(BaseModel):
    sibling_hash: str
    position: str = Field(pattern="^(left|right)$")


class MerkleAnchorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    merkle_root: str
    key_version: str
    start_sequence: int
    end_sequence: int
    total_events: int
    signed_manifest_uri: str
    signature: str
    anchored_at: datetime


class EvidenceReceiptBundle(BaseModel):
    """Self-contained verifiable Evidence Receipt exportable for offline `proofrail-verify` verification."""

    schema_version: str = "proofrail.evidence.receipt/v1"
    tenant_id: UUID
    action_id: UUID
    generated_at: datetime
    records: list[EvidenceRecordResponse]
    merkle_anchors: list[MerkleAnchorResponse]
    inclusion_proofs: dict[str, list[MerkleProofStep]] = Field(default_factory=dict)
    public_key_pem: str | None = None
    worm_manifest_uri: str | None = None
    crypto_shredded: bool = False


class EphemeralVaultStatusResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    action_id: UUID
    attempt_number: int
    kms_key_path: str
    s3_uri: str
    erasure_stage: str
    is_shredded: bool
    active_erasure_at: datetime | None = None
    permanent_destruction_at: datetime | None = None
    expires_at: datetime


class EphemeralStoreRequest(BaseModel):
    attempt_number: int = Field(default=1, ge=1)
    payload: dict[str, Any]


class ShredActionRequest(BaseModel):
    reason: str = Field(..., min_length=4, max_length=512)
