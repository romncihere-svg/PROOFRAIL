"""Tamper-Evident Evidence Chain Builder, 100ms Micro-Batch Committer, Hourly Anchors & WORM Archiver."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.config import Settings, get_settings
from proofrail.core.logging import get_logger
from proofrail.evidence.merkle import MerkleTree, ProofElement
from proofrail.evidence.schemas import (
    EvidenceReceiptBundle,
    EvidenceRecordResponse,
    MerkleAnchorResponse,
    MerkleProofStep,
)
from proofrail.evidence.shredding import CryptoShreddingVault, KeyManagementAdapter
from proofrail.evidence.signers import (
    EvidenceSigner,
    get_evidence_signer,
    initialize_evidence_signer_startup,
)
from proofrail.evidence.storage import S3EphemeralStore, WormArchiveBackend, get_worm_archive
from proofrail.idempotency.jcs import blake3_hash, jcs_canonicalize_bytes
from proofrail.infrastructure.database.models.evidence import (
    EphemeralVaultKey,
    EvidenceRecord,
    MerkleAnchor,
    PendingEvent,
)
from proofrail.infrastructure.database.models.execution import Action
from proofrail.infrastructure.database.session import (
    get_recovery_session_factory,
    get_session_factory,
)
from proofrail.observability.metrics import (
    EVIDENCE_DISCOVERY_CONSECUTIVE_FAILURES,
    EVIDENCE_DISCOVERY_FAILURES_TOTAL,
    EVIDENCE_HOURLY_SEALS_TOTAL,
)

logger = get_logger(__name__)

_GENESIS_PREV_HASH = "0" * 64


def compute_evidence_block_hash(
    *,
    tenant_id: UUID,
    action_id: UUID,
    event_type: str,
    sequence_number: int,
    prev_block_hash: str,
    payload_hash: str,
    created_at: datetime,
) -> str:
    """Compute canonical BLAKE3 block hash binding sequence, prev_block_hash, and payload_hash."""
    canonical = jcs_canonicalize_bytes(
        {
            "tenant_id": str(tenant_id),
            "action_id": str(action_id),
            "event_type": event_type,
            "sequence_number": sequence_number,
            "prev_block_hash": prev_block_hash,
            "payload_hash": payload_hash,
            "created_at": created_at.astimezone(UTC).isoformat(),
        }
    )
    return blake3_hash(canonical)


def _write_worm_manifest(
    *,
    tenant_id: UUID,
    anchor_id: UUID,
    manifest: dict[str, Any],
    key_prefix: str = "",
    worm_archive: WormArchiveBackend | None = None,
    settings: Settings | None = None,
) -> str:
    cfg = settings or get_settings()
    archive = worm_archive or get_worm_archive(cfg)
    prefix = f"{key_prefix.strip('/')}/" if key_prefix else ""
    key = f"{prefix}{tenant_id}/merkle-{anchor_id}.json"
    return archive.write_manifest(key=key, payload=jcs_canonicalize_bytes(manifest))


def initialize_evidence_runtime(
    settings: Settings | None = None,
    *,
    external_signer_transport: httpx.BaseTransport | None = None,
    worm_s3_client: Any = None,
    kms_adapter: KeyManagementAdapter | None = None,
    ephemeral_s3_store: S3EphemeralStore | None = None,
) -> None:
    """Verify production/staging evidence signer, S3 WORM Compliance lock, and Stream C KMS+S3 at startup."""
    cfg = settings or get_settings()
    signer = initialize_evidence_signer_startup(cfg, external_transport=external_signer_transport)
    logger.info(
        "Evidence signer initialized: kind=%s key_version=%s",
        signer.signer_kind,
        signer.key_version,
    )
    if cfg.environment in ("staging", "production"):
        worm = get_worm_archive(cfg, s3_client=worm_s3_client)
        worm.verify_compliance_ready()
        vault = CryptoShreddingVault(
            settings=cfg,
            kms_adapter=kms_adapter,
            s3_store=ephemeral_s3_store,
        )
        vault.verify_startup_health()


async def flush_tenant_pending_events(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    signer: EvidenceSigner | None = None,
    worm_archive: WormArchiveBackend | None = None,
    max_batch_size: int = 500,
) -> MerkleAnchor | None:
    """Seal pending events into contiguous BLAKE3 hash-chained records and a signed Merkle anchor."""
    # Serialize per-tenant chain extension across concurrent workers/processes
    await db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
        {"lock_key": f"proofrail-evidence:{tenant_id}"},
    )

    active_signer = signer or get_evidence_signer()

    pending = list(
        (
            await db.execute(
                select(PendingEvent)
                .where(PendingEvent.tenant_id == tenant_id)
                .order_by(PendingEvent.created_at.asc(), PendingEvent.id.asc())
                .limit(max_batch_size)
                .with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    if not pending:
        return None

    last_record = (
        await db.execute(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.sequence_number.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    prev_hash = last_record.block_hash if last_record else _GENESIS_PREV_HASH
    seq = (last_record.sequence_number + 1) if last_record else 1
    start_seq = seq

    committed_hashes: list[str] = []
    consumed_ids: list[UUID] = []

    for ev in pending:
        created_ts = (
            ev.created_at.astimezone(UTC)
            if ev.created_at.tzinfo
            else ev.created_at.replace(tzinfo=UTC)
        )
        block_hash = compute_evidence_block_hash(
            tenant_id=tenant_id,
            action_id=ev.action_id,
            event_type=ev.event_type,
            sequence_number=seq,
            prev_block_hash=prev_hash,
            payload_hash=ev.payload_hash,
            created_at=created_ts,
        )
        sig = active_signer.sign_digest(block_hash)
        rec = EvidenceRecord(
            id=ev.id,
            tenant_id=tenant_id,
            action_id=ev.action_id,
            event_type=ev.event_type,
            sequence_number=seq,
            prev_block_hash=prev_hash,
            payload_hash=ev.payload_hash,
            block_hash=block_hash,
            platform_signature=sig,
            created_at=created_ts,
        )
        db.add(rec)
        committed_hashes.append(block_hash)
        consumed_ids.append(ev.id)
        prev_hash = block_hash
        seq += 1

    end_seq = seq - 1
    tree = MerkleTree(committed_hashes)
    anchor_id = uuid4()
    anchored_at = datetime.now(UTC)
    root_sig = active_signer.sign_digest(tree.root)

    manifest = {
        "schema_version": "proofrail.worm.merkle-anchor/v1",
        "anchor_id": str(anchor_id),
        "tenant_id": str(tenant_id),
        "merkle_root": tree.root,
        "key_version": active_signer.key_version,
        "signer_kind": active_signer.signer_kind,
        "public_key_pem": active_signer.public_key_pem(),
        "start_sequence": start_seq,
        "end_sequence": end_seq,
        "total_events": len(committed_hashes),
        "leaf_block_hashes": committed_hashes,
        "signature": root_sig,
        "anchored_at": anchored_at.isoformat(),
    }
    manifest_uri = _write_worm_manifest(
        tenant_id=tenant_id,
        anchor_id=anchor_id,
        manifest=manifest,
        worm_archive=worm_archive,
    )

    anchor = MerkleAnchor(
        id=anchor_id,
        tenant_id=tenant_id,
        merkle_root=tree.root,
        key_version=active_signer.key_version,
        start_sequence=start_seq,
        end_sequence=end_seq,
        total_events=len(committed_hashes),
        signed_manifest_uri=manifest_uri,
        signature=root_sig,
        anchored_at=anchored_at,
    )
    db.add(anchor)

    await db.execute(delete(PendingEvent).where(PendingEvent.id.in_(consumed_ids)))
    await db.flush()
    return anchor


async def seal_hourly_merkle_root(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    window_end: datetime | None = None,
    signer: EvidenceSigner | None = None,
    worm_archive: WormArchiveBackend | None = None,
) -> MerkleAnchor | None:
    """Seal an hourly roll-up Merkle root across all micro-batches in the past 1-hour window."""
    await db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
        {"lock_key": f"proofrail-hourly:{tenant_id}"},
    )
    end_ts = (window_end or datetime.now(UTC)).astimezone(UTC)
    start_ts = end_ts - timedelta(hours=1)
    recs = list(
        (
            await db.execute(
                select(EvidenceRecord)
                .where(
                    EvidenceRecord.tenant_id == tenant_id,
                    EvidenceRecord.created_at >= start_ts,
                    EvidenceRecord.created_at <= end_ts,
                )
                .order_by(EvidenceRecord.sequence_number.asc())
            )
        )
        .scalars()
        .all()
    )
    if not recs:
        return None

    active_signer = signer or get_evidence_signer()
    tree = MerkleTree([r.block_hash for r in recs])
    existing_anchor = (
        await db.execute(
            select(MerkleAnchor)
            .where(
                MerkleAnchor.tenant_id == tenant_id,
                MerkleAnchor.merkle_root == tree.root,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing_anchor is not None:
        if existing_anchor.anchor_scope != "HOURLY":
            existing_anchor.anchor_scope = "HOURLY"
            await db.flush()
            EVIDENCE_HOURLY_SEALS_TOTAL.inc()
        return existing_anchor

    anchor_id = uuid4()
    root_sig = active_signer.sign_digest(tree.root)
    manifest = {
        "schema_version": "proofrail.worm.hourly-merkle-root/v1",
        "anchor_id": str(anchor_id),
        "tenant_id": str(tenant_id),
        "window_start": start_ts.isoformat(),
        "window_end": end_ts.isoformat(),
        "merkle_root": tree.root,
        "key_version": active_signer.key_version,
        "signer_kind": active_signer.signer_kind,
        "start_sequence": recs[0].sequence_number,
        "end_sequence": recs[-1].sequence_number,
        "total_events": len(recs),
        "signature": root_sig,
        "anchored_at": end_ts.isoformat(),
    }
    manifest_uri = _write_worm_manifest(
        tenant_id=tenant_id,
        anchor_id=anchor_id,
        manifest=manifest,
        key_prefix="hourly",
        worm_archive=worm_archive,
    )
    hourly_anchor = MerkleAnchor(
        id=anchor_id,
        tenant_id=tenant_id,
        merkle_root=tree.root,
        key_version=active_signer.key_version,
        start_sequence=recs[0].sequence_number,
        end_sequence=recs[-1].sequence_number,
        total_events=len(recs),
        signed_manifest_uri=manifest_uri,
        signature=root_sig,
        anchor_scope="HOURLY",
        anchored_at=end_ts,
    )
    db.add(hourly_anchor)
    await db.flush()
    EVIDENCE_HOURLY_SEALS_TOTAL.inc()
    return hourly_anchor


async def build_action_receipt_bundle(
    db: AsyncSession,
    *,
    tenant_id: UUID,
    action_id: UUID,
    flush_pending: bool = True,
) -> EvidenceReceiptBundle:
    """Commit pending events (optionally) and export a self-contained verifiable receipt."""
    signer = get_evidence_signer()
    if flush_pending:
        await flush_tenant_pending_events(db, tenant_id=tenant_id, signer=signer)

    action = (
        await db.execute(
            select(Action).where(Action.tenant_id == tenant_id, Action.id == action_id)
        )
    ).scalar_one_or_none()
    if action is None:
        from proofrail.core.errors import ActionNotFoundError

        raise ActionNotFoundError(str(action_id))

    records = list(
        (
            await db.execute(
                select(EvidenceRecord)
                .where(
                    EvidenceRecord.tenant_id == tenant_id,
                    EvidenceRecord.action_id == action_id,
                )
                .order_by(EvidenceRecord.sequence_number.asc())
            )
        )
        .scalars()
        .all()
    )

    anchors = list(
        (
            await db.execute(
                select(MerkleAnchor)
                .where(MerkleAnchor.tenant_id == tenant_id)
                .order_by(MerkleAnchor.start_sequence.asc())
            )
        )
        .scalars()
        .all()
    )

    inclusion_proofs: dict[str, list[MerkleProofStep]] = {}
    matched_anchors: list[MerkleAnchor] = []
    worm_uri: str | None = None

    for anchor in anchors:
        in_window = [
            r for r in records if anchor.start_sequence <= r.sequence_number <= anchor.end_sequence
        ]
        if not in_window:
            continue
        matched_anchors.append(anchor)
        worm_uri = worm_uri or anchor.signed_manifest_uri

        batch_records = list(
            (
                await db.execute(
                    select(EvidenceRecord)
                    .where(
                        EvidenceRecord.tenant_id == tenant_id,
                        EvidenceRecord.sequence_number >= anchor.start_sequence,
                        EvidenceRecord.sequence_number <= anchor.end_sequence,
                    )
                    .order_by(EvidenceRecord.sequence_number.asc())
                )
            )
            .scalars()
            .all()
        )
        if not batch_records:
            continue
        tree = MerkleTree([r.block_hash for r in batch_records])
        seq_to_idx = {r.sequence_number: i for i, r in enumerate(batch_records)}
        for r in in_window:
            idx = seq_to_idx.get(r.sequence_number)
            if idx is not None:
                proof_elems: list[ProofElement] = tree.proof_for_index(idx)
                inclusion_proofs[r.block_hash] = [
                    MerkleProofStep(sibling_hash=e.sibling_hash, position=e.position)
                    for e in proof_elems
                ]

    shredded_row = (
        await db.execute(
            select(EphemeralVaultKey.id)
            .where(
                EphemeralVaultKey.tenant_id == tenant_id,
                EphemeralVaultKey.action_id == action_id,
                EphemeralVaultKey.is_shredded.is_(True),
            )
            .limit(1)
        )
    ).scalar_one_or_none()

    return EvidenceReceiptBundle(
        tenant_id=tenant_id,
        action_id=action_id,
        generated_at=datetime.now(UTC),
        records=[EvidenceRecordResponse.model_validate(r) for r in records],
        merkle_anchors=[MerkleAnchorResponse.model_validate(a) for a in matched_anchors],
        inclusion_proofs=inclusion_proofs,
        public_key_pem=signer.public_key_pem(),
        worm_manifest_uri=worm_uri,
        crypto_shredded=shredded_row is not None,
    )


_active_committer: EvidenceBatchCommitter | None = None


def set_active_evidence_committer(committer: EvidenceBatchCommitter | None) -> None:
    """Register or clear the process-wide EvidenceBatchCommitter for readiness inspection."""
    global _active_committer
    _active_committer = committer


def get_active_evidence_committer() -> EvidenceBatchCommitter | None:
    """Return the active EvidenceBatchCommitter if started."""
    return _active_committer


class EvidenceBatchCommitter:
    """Durable multi-instance 100ms micro-batch committer & durable hourly Merkle root sealer."""

    def __init__(
        self,
        batch_interval_ms: int = 100,
        hourly_interval_seconds: float = 3600.0,
        failure_threshold: int | None = None,
    ) -> None:
        self.batch_interval_seconds = max(0.05, batch_interval_ms / 1000.0)
        self.hourly_interval_seconds = max(1.0, hourly_interval_seconds)
        self.failure_threshold = (
            failure_threshold
            if failure_threshold is not None
            else get_settings().evidence_discovery_failure_threshold
        )
        self._registered_tenants: set[UUID] = set()
        self._running = False
        self._task: asyncio.Task[None] | None = None
        self.consecutive_discovery_failures: int = 0
        self.last_discovery_error: str | None = None
        self.last_discovery_success_at: datetime | None = None

    def register_tenant(self, tenant_id: UUID) -> None:
        self._registered_tenants.add(tenant_id)

    def is_healthy(self) -> tuple[str, str | None]:
        """Return (status_str, error) reflecting durable discovery health."""
        if self.consecutive_discovery_failures >= self.failure_threshold:
            return (
                "DOWN",
                f"Persistent evidence tenant discovery failure ({self.consecutive_discovery_failures}x): "
                f"{self.last_discovery_error}",
            )
        if self.consecutive_discovery_failures > 0:
            return (
                "DEGRADED",
                f"Evidence tenant discovery failing ({self.consecutive_discovery_failures}x): "
                f"{self.last_discovery_error}",
            )
        return ("UP", None)

    def health_status(self) -> dict[str, Any]:
        """Return structured reliability status payload for /health/evidence & /readyz."""
        state, err = self.is_healthy()
        return {
            "status": state,
            "healthy": state == "UP",
            "consecutive_discovery_failures": self.consecutive_discovery_failures,
            "failure_threshold": self.failure_threshold,
            "last_discovery_error": err,
            "last_discovery_success_at": (
                self.last_discovery_success_at.isoformat()
                if self.last_discovery_success_at
                else None
            ),
        }

    async def discover_tenants(self, *, raise_on_error: bool = False) -> list[UUID]:
        """Discover tenants with pending evidence via proofrail_recovery DB procedure."""
        discovered: set[UUID] = set(self._registered_tenants)
        try:
            rec_factory = get_recovery_session_factory()
            async with rec_factory() as rec_sess:
                rows = (
                    (
                        await rec_sess.execute(
                            text(
                                "SELECT tenant_id FROM evidence.discover_pending_evidence_tenants(100)"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                await rec_sess.commit()
                for tid in rows:
                    discovered.add(tid if isinstance(tid, UUID) else UUID(str(tid)))
            self.consecutive_discovery_failures = 0
            self.last_discovery_error = None
            self.last_discovery_success_at = datetime.now(UTC)
            EVIDENCE_DISCOVERY_CONSECUTIVE_FAILURES.set(0)
        except Exception as exc:
            self.consecutive_discovery_failures += 1
            self.last_discovery_error = str(exc)
            EVIDENCE_DISCOVERY_FAILURES_TOTAL.labels(reason=type(exc).__name__).inc()
            EVIDENCE_DISCOVERY_CONSECUTIVE_FAILURES.set(self.consecutive_discovery_failures)
            logger.error(
                "ALERT: Durable evidence tenant discovery failed (consecutive=%d): %s",
                self.consecutive_discovery_failures,
                exc,
            )
            if raise_on_error:
                raise
        return sorted(discovered)

    async def _maybe_seal_durable_hourly(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        now: datetime,
    ) -> MerkleAnchor | None:
        """Check durable DB timestamps so hourly sealing schedule survives restarts across replicas."""
        last_hourly = (
            await session.execute(
                select(func.max(MerkleAnchor.anchored_at)).where(
                    MerkleAnchor.tenant_id == tenant_id,
                    MerkleAnchor.anchor_scope == "HOURLY",
                )
            )
        ).scalar_one_or_none()

        baseline = last_hourly
        if baseline is None:
            baseline = (
                await session.execute(
                    select(func.min(EvidenceRecord.created_at)).where(
                        EvidenceRecord.tenant_id == tenant_id,
                    )
                )
            ).scalar_one_or_none()
        if baseline is None:
            return None
        if (now - baseline.astimezone(UTC)).total_seconds() >= self.hourly_interval_seconds:
            return await seal_hourly_merkle_root(session, tenant_id=tenant_id, window_end=now)
        return None

    async def flush_once(self) -> int:
        tenants = await self.discover_tenants()
        if not tenants:
            return 0
        factory = get_session_factory()
        committed_batches = 0
        now = datetime.now(UTC)
        for tid in tenants:
            try:
                async with factory() as session:
                    await session.execute(
                        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                        {"tid": str(tid)},
                    )
                    anchor = await flush_tenant_pending_events(session, tenant_id=tid)
                    await self._maybe_seal_durable_hourly(session, tenant_id=tid, now=now)
                    await session.commit()
                    if anchor is not None:
                        committed_batches += 1
            except Exception as exc:
                logger.warning("Evidence micro-batch tick failed for tenant %s: %s", tid, exc)
        return committed_batches

    async def _loop(self) -> None:
        while self._running:
            await self.flush_once()
            await asyncio.sleep(self.batch_interval_seconds)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._loop(), name="evidence-microbatch-committer")

    async def stop(self) -> int:
        """Stop background loop and drain any remaining pending events before shutdown."""
        self._running = False
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        return await self.flush_once()
