"""PROOFRAIL Controlled Egress Proxy Service (DEC-17 / P0-03 / P0-04 / P0-05).

Coordinates the physical outbound execution boundary:
1. Retrieves authoritative Action metadata and protected raw payload across trust boundaries.
2. Validates endpoint against registered provider capabilities bound to target_system and action_type.
3. Validates destination DNS (IPv4/IPv6), pins validated IP, and enforces SSRF/HTTPS policies.
4. Issues a short-lived scoped credential from CredentialAuthority.
5. Executes the actual 5-step / 6-event socket protocol:
   - Step 1: TX_AUTHORIZE_GATE (DB gate lock + AUTHORIZED journal entry).
   - Step 2: CONNECTING (Establish & retain real TCP/TLS socket to pinned_ip; 0 mutation bytes sent).
   - Step 3: Revalidate gate & journal under DB lock (detect fence advancement / revocation).
   - Step 4: TX_START_TRANSMISSION (Durable WAL commit Event 1 before writing bytes).
   - Step 5: Socket write directly through the RETAINED TCP/TLS connection; validate redirects.
   - Step 6: TX_RELEASE_GATE (Explicit outcome classification; never marks SUCCEEDED from HTTP response).
6. Sanitizes response payloads and response headers before returning to worker.
"""

import asyncio
import json
import ssl
import time
from typing import Any
from uuid import UUID, uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from proofrail.core.config import get_settings
from proofrail.core.errors import ActionNotFoundError
from proofrail.core.logging import get_logger
from proofrail.core.sanitizer import sanitize_payload
from proofrail.egress.capabilities import (
    CredentialAuthority,
    ProviderEndpointDeclaration,
    ProviderRegistry,
    TargetCapabilityClass,
    _contains_crlf_or_null,
    default_credential_authority,
    default_registry,
    filter_outbound_headers,
    resolve_and_validate_destination,
    sanitize_response_headers,
    validate_provider_declaration,
)
from proofrail.egress.protocol import (
    DisallowedRedirectError,
    EgressAmbiguousOutcomeError,
    TargetOutcomeClass,
    UnregisteredEndpointError,
    WorkerNotAuthorizedForActionError,
    classify_target_outcome,
    execute_connecting_phase,
    tx_authorize_gate,
    tx_cancel_gate_pre_transmission,
    tx_release_gate,
    tx_start_transmission,
)
from proofrail.infrastructure.database.models.execution import (
    Action,
    ProtectedDispatchPayload,
)
from proofrail.infrastructure.database.session import (
    get_dispatcher_session_factory,
    get_proxy_session_factory,
    set_session_tenant_context,
)

logger = get_logger(__name__)

_MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024


class DispatchRequest(BaseModel):
    """Outbound dispatch request payload submitted by worker."""

    model_config = ConfigDict(frozen=True)

    action_id: UUID = Field(description="Action unique identifier")
    tenant_id: UUID = Field(description="Tenant unique identifier")
    worker_id: str | None = Field(default=None, description="Authenticated worker agent identity")
    worker_instance_id: str = Field(description="Unique worker process instance identifier")
    fencing_token: int = Field(description="Authoritative fencing token held by worker")
    target_endpoint: str = Field(description="Full target URL for outbound mutation")
    http_method: str = Field(default="POST", description="HTTP mutation method")
    headers: dict[str, str] = Field(default_factory=dict, description="Custom outbound headers")
    payload_digest: str = Field(description="SHA-256 digest of expected payload")


class DispatchResponse(BaseModel):
    """Sanitized response returned to worker following outbound transmission."""

    model_config = ConfigDict(frozen=True)

    action_id: UUID
    journal_id: UUID
    status: str
    http_status_code: int
    sanitized_response: dict[str, Any] | None
    sanitized_response_headers: dict[str, str] | None
    latency_ms: int
    attempt_number: int
    fencing_token: int


def _encode_http11_request(
    method: str,
    path_and_query: str,
    headers: dict[str, str],
    body: bytes,
) -> bytes:
    """Serialize a strict HTTP/1.1 request frame with CRLF/NUL injection checks."""
    request_line = f"{method.upper()} {path_and_query} HTTP/1.1"
    if _contains_crlf_or_null(request_line):
        raise ValueError("Invalid control characters in HTTP request line.")

    lines = [request_line]
    for name, value in headers.items():
        s_name = str(name)
        s_val = str(value)
        if _contains_crlf_or_null(s_name) or _contains_crlf_or_null(s_val):
            raise ValueError(f"Invalid control characters in outbound header '{s_name}'.")
        lines.append(f"{s_name}: {s_val}")

    header_block = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return header_block + body


async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
    """Decode an HTTP/1.1 Transfer-Encoding: chunked response body."""
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = await reader.readline()
        if not size_line:
            raise ConnectionError("Unexpected EOF while reading chunked HTTP size line.")
        size_str = size_line.split(b";", 1)[0].strip()
        chunk_size = int(size_str, 16)
        if chunk_size == 0:
            # Consume trailing headers up to empty line
            while True:
                trailer = await reader.readline()
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        total += chunk_size
        if total > _MAX_HTTP_RESPONSE_BYTES:
            raise ValueError("Target HTTP response exceeds maximum permitted buffer size.")
        chunk_data = await reader.readexactly(chunk_size)
        chunks.append(chunk_data)
        crlf = await reader.readline()
        if crlf not in (b"\r\n", b"\n"):
            raise ConnectionError("Malformed chunk delimiter in HTTP response.")
    return b"".join(chunks)


async def _read_http11_response(
    reader: asyncio.StreamReader,
    method: str,
) -> tuple[int, dict[str, str], bytes]:
    """Read and parse an HTTP/1.1 response from an already-open retained stream."""
    status_line = await reader.readline()
    if not status_line:
        raise ConnectionError("Target severed connection before sending HTTP status line.")

    parts = status_line.decode("latin-1").strip().split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise ConnectionError(f"Malformed HTTP status line from target: {status_line!r}")
    status_code = int(parts[1])

    resp_headers: dict[str, str] = {}
    while True:
        line = await reader.readline()
        if not line or line in (b"\r\n", b"\n"):
            break
        decoded = line.decode("latin-1").rstrip("\r\n")
        if ":" in decoded:
            hdr_name, hdr_val = decoded.split(":", 1)
            resp_headers[hdr_name.strip().lower()] = hdr_val.strip()

    if status_code in (204, 304) or method.upper() == "HEAD":
        return status_code, resp_headers, b""

    transfer_encoding = resp_headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        body = await _read_chunked_body(reader)
        return status_code, resp_headers, body

    if "content-length" in resp_headers:
        content_len = int(resp_headers["content-length"])
        if content_len > _MAX_HTTP_RESPONSE_BYTES:
            raise ValueError("Target HTTP response Content-Length exceeds safety limit.")
        if content_len == 0:
            return status_code, resp_headers, b""
        body = await reader.readexactly(content_len)
        return status_code, resp_headers, body

    # Connection: close fallback read until EOF
    body = await reader.read(_MAX_HTTP_RESPONSE_BYTES)
    return status_code, resp_headers, body


class ControlledEgressProxyService:
    """Core service orchestrating outbound mutation execution over the controlled egress proxy boundary."""

    def __init__(
        self,
        registry: ProviderRegistry | None = None,
        proxy_session_factory: async_sessionmaker[AsyncSession] | None = None,
        dispatcher_session_factory: async_sessionmaker[AsyncSession] | None = None,
        credential_authority: CredentialAuthority | None = None,
        proxy_id: str = "proofrail-egress-proxy-01",
    ) -> None:
        self.registry = registry or default_registry
        self.proxy_session_factory = proxy_session_factory or get_proxy_session_factory()
        self.dispatcher_session_factory = (
            dispatcher_session_factory or get_dispatcher_session_factory()
        )
        self.credential_authority = credential_authority or default_credential_authority
        self.proxy_id = proxy_id

    async def _retrieve_action_binding(
        self, tenant_id: UUID, action_id: UUID
    ) -> tuple[str, str, str]:
        """Fetch action_type, target_system, and wire_payload_digest for capability validation."""
        async with self.proxy_session_factory() as session:
            await set_session_tenant_context(session, tenant_id)
            stmt = select(
                Action.action_type, Action.target_system, Action.wire_payload_digest
            ).where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            row = (await session.execute(stmt)).one_or_none()
            if row is None:
                raise WorkerNotAuthorizedForActionError(
                    f"Action '{action_id}' not found in tenant '{tenant_id}'."
                )
            return str(row[0]), str(row[1]), str(row[2])

    async def _retrieve_protected_payload(self, tenant_id: UUID, action_id: UUID) -> dict[str, Any]:
        """Retrieve raw payload across the dedicated protected dispatcher boundary."""
        async with self.dispatcher_session_factory() as session:
            await set_session_tenant_context(session, tenant_id)
            stmt = select(ProtectedDispatchPayload).where(
                ProtectedDispatchPayload.tenant_id == tenant_id,
                ProtectedDispatchPayload.action_id == action_id,
            )
            protected = (await session.execute(stmt)).scalar_one_or_none()
            if protected is None:
                raise ActionNotFoundError(
                    f"Protected dispatch payload for action '{action_id}' not found."
                )
            return dict(protected.raw_payload)

    async def _perform_pre_transmission_handshake(
        self,
        pinned_ip: str,
        port: int,
        hostname: str,
        is_https: bool,
        timeout: float = 5.0,
        allow_insecure_tls: bool = False,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Step 2 Physical Handshake: Establish and retain real TCP/TLS connection with zero bytes written."""
        ssl_ctx: ssl.SSLContext | None = None
        server_hostname: str | None = None
        if is_https:
            ssl_ctx = ssl.create_default_context()
            server_hostname = hostname
            if allow_insecure_tls:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

        return await asyncio.wait_for(
            asyncio.open_connection(
                host=pinned_ip,
                port=port,
                ssl=ssl_ctx,
                server_hostname=server_hostname,
            ),
            timeout=timeout,
        )

    def _build_outbound_headers(
        self,
        request: DispatchRequest,
        decl: ProviderEndpointDeclaration,
        hostname: str,
        port: int,
        wire_bytes: bytes,
        issued_token: str,
        journal_id: UUID,
        operation_id: UUID,
    ) -> dict[str, str]:
        """Construct strictly filtered outbound HTTP headers with proxy & capability bindings."""
        filtered = filter_outbound_headers(
            headers=request.headers,
            declaration=decl,
        )
        host_header = hostname if port in (80, 443) else f"{hostname}:{port}"

        outbound: dict[str, str] = {"Host": host_header}
        outbound.update(filtered)

        # Authoritative credential & tracking headers override anything else
        outbound["Authorization"] = f"Bearer {issued_token}"
        outbound["Content-Type"] = "application/json"
        outbound["Content-Length"] = str(len(wire_bytes))
        outbound["Connection"] = "close"
        outbound["X-Proofrail-Proxy-ID"] = self.proxy_id
        outbound["X-Proofrail-Journal-ID"] = str(journal_id)
        outbound["X-Proofrail-Fencing-Token"] = str(request.fencing_token)

        if decl.capability_class == TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY:
            hdr_name = decl.idempotency_key_header or "Idempotency-Key"
            outbound[hdr_name] = str(operation_id)
        elif decl.capability_class == TargetCapabilityClass.CLASS_2_CONDITIONAL_PRECONDITION:
            if decl.conditional_write_semantics:
                pre_hdr = decl.conditional_write_semantics.get("precondition_header", "If-Match")
                if pre_hdr not in outbound and "ETag" in request.headers:
                    outbound[pre_hdr] = request.headers["ETag"]

        from proofrail.observability.telemetry import inject_trace_context

        trace_hdrs = inject_trace_context({})
        for k, v in trace_hdrs.items():
            outbound.setdefault(k, v)

        return outbound

    async def dispatch(
        self,
        request: DispatchRequest,
        client: httpx.AsyncClient | None = None,
        *,
        expected_environment_id: UUID | None = None,
        require_worker_id: bool = False,
    ) -> DispatchResponse:
        """Execute the physical 5-step outbound dispatch transmission protocol (DEC-17)."""
        journal_id = uuid4()
        start_time = time.monotonic()

        # 0a. Retrieve authoritative Action binding (action_type, target_system, expected_digest)
        action_type, target_system, expected_digest = await self._retrieve_action_binding(
            tenant_id=request.tenant_id, action_id=request.action_id
        )

        # 0b. Retrieve raw payload through protected dispatcher storage boundary
        raw_payload = await self._retrieve_protected_payload(
            tenant_id=request.tenant_id, action_id=request.action_id
        )
        wire_bytes = json.dumps(raw_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

        # 0c. Validate endpoint against registered provider capabilities bound to target_system & action_type
        active_env = get_settings().environment
        if active_env in ("production", "staging") and not self.registry.get_all():
            raise UnregisteredEndpointError(
                f"No validated provider declarations loaded in {active_env} egress registry; failing dispatch closed."
            )

        decl = self.registry.validate_request(
            url=request.target_endpoint,
            http_method=request.http_method,
            wire_payload_bytes=wire_bytes,
            claimed_payload_digest=request.payload_digest,
            expected_digest=expected_digest,
            action_type=action_type,
            target_system=target_system,
        )
        validate_provider_declaration(
            decl,
            environment=active_env,
            strict=(active_env in ("production", "staging")),
        )

        # 0d. Strict IPv4/IPv6 SSRF, DNS Rebinding, & HTTPS Enforcement (P0-05 / P0-09)
        dest_info = resolve_and_validate_destination(
            url=request.target_endpoint,
            declaration=decl,
        )

        # 0e. Durable Credential Issuance via authoritative Credential Authority (P0-08 / P0-12)
        if active_env in ("production", "staging") and (
            self.credential_authority._external_adapter is None
            or get_settings().credential_authority_backend.strip().lower() == "postgres"
        ):
            raise UnregisteredEndpointError(
                f"External CredentialAuthorityAdapter is mandatory in {active_env}; synthetic/postgres-only issuance prohibited."
            )
        async with self.proxy_session_factory() as session:
            await set_session_tenant_context(session, request.tenant_id)
            issued_cred = await self.credential_authority.issue_credential(
                session=session,
                tenant_id=request.tenant_id,
                action_id=request.action_id,
                journal_id=journal_id,
                provider_id=decl.provider_id,
                credential_scope=decl.credential_scope,
            )
            await session.commit()

        # ---------------------------------------------------------------------
        # Step 1: TX_AUTHORIZE_GATE (P0-06)
        # ---------------------------------------------------------------------
        async with self.proxy_session_factory() as session:
            await set_session_tenant_context(session, request.tenant_id)
            journal_entry = await tx_authorize_gate(
                session=session,
                action_id=request.action_id,
                tenant_id=request.tenant_id,
                worker_instance_id=request.worker_instance_id,
                fencing_token=request.fencing_token,
                target_endpoint=request.target_endpoint,
                payload_digest=request.payload_digest,
                proxy_id=self.proxy_id,
                journal_id=journal_id,
                worker_id=request.worker_id,
                expected_environment_id=expected_environment_id,
                require_worker_id=require_worker_id,
            )
            operation_id = journal_entry.operation_id
            await session.commit()

        retained_reader: asyncio.StreamReader | None = None
        retained_writer: asyncio.StreamWriter | None = None

        try:
            # -----------------------------------------------------------------
            # Step 2: CONNECTING Phase (Real TCP/TLS socket retained, 0 bytes sent) (P0-03)
            # -----------------------------------------------------------------
            if client is None:
                try:
                    (
                        retained_reader,
                        retained_writer,
                    ) = await self._perform_pre_transmission_handshake(
                        pinned_ip=dest_info.pinned_ip,
                        port=dest_info.port,
                        hostname=dest_info.hostname,
                        is_https=dest_info.is_https,
                        timeout=min(5.0, decl.timeout_seconds),
                        allow_insecure_tls=decl.allow_insecure_tls_for_testing,
                    )
                except Exception as conn_err:
                    conn_msg = f"{type(conn_err).__name__}: {str(conn_err)}"
                    logger.warning(
                        "Physical socket handshake failed before transmission on action %s: %s",
                        request.action_id,
                        conn_msg,
                    )
                    async with self.proxy_session_factory() as session:
                        await set_session_tenant_context(session, request.tenant_id)
                        await tx_cancel_gate_pre_transmission(
                            session=session,
                            action_id=request.action_id,
                            tenant_id=request.tenant_id,
                            fencing_token=request.fencing_token,
                            proxy_id=self.proxy_id,
                            journal_id=journal_id,
                            error_message=conn_msg,
                        )
                        await session.commit()

                    async with self.proxy_session_factory() as session:
                        await set_session_tenant_context(session, request.tenant_id)
                        await self.credential_authority.revoke_credential(
                            session=session,
                            tenant_id=request.tenant_id,
                            journal_id=journal_id,
                            action_id=request.action_id,
                            fencing_token=request.fencing_token,
                            proxy_id=self.proxy_id,
                            reason="pre_transmission_failure",
                        )
                        await session.commit()

                    raise EgressAmbiguousOutcomeError(
                        f"Physical TCP/TLS connection to '{dest_info.pinned_ip}:{dest_info.port}' failed before "
                        f"transmission: {conn_msg}. Gate safely released."
                    ) from conn_err

            # -----------------------------------------------------------------
            # Step 3: Revalidate gate and journal under database lock (P0-06)
            # -----------------------------------------------------------------
            async with self.proxy_session_factory() as session:
                await set_session_tenant_context(session, request.tenant_id)
                await execute_connecting_phase(
                    session=session,
                    action_id=request.action_id,
                    tenant_id=request.tenant_id,
                    fencing_token=request.fencing_token,
                    proxy_id=self.proxy_id,
                    journal_id=journal_id,
                )
                await session.commit()

            # -----------------------------------------------------------------
            # Step 4: TX_START_TRANSMISSION (WAL Event 1 Commit) (P0-03, P0-06)
            # -----------------------------------------------------------------
            async with self.proxy_session_factory() as session:
                await set_session_tenant_context(session, request.tenant_id)
                await tx_start_transmission(
                    session=session,
                    action_id=request.action_id,
                    tenant_id=request.tenant_id,
                    fencing_token=request.fencing_token,
                    proxy_id=self.proxy_id,
                    journal_id=journal_id,
                )
                await session.commit()

            # -----------------------------------------------------------------
            # Step 5: Socket Write through the RETAINED connection (P0-03, P0-05)
            # -----------------------------------------------------------------
            outbound_headers = self._build_outbound_headers(
                request=request,
                decl=decl,
                hostname=dest_info.hostname,
                port=dest_info.port,
                wire_bytes=wire_bytes,
                issued_token=issued_cred.token,
                journal_id=journal_id,
                operation_id=operation_id,
            )

            status_code: int | None = None
            raw_resp_headers: dict[str, str] = {}
            raw_resp_bytes: bytes = b""
            is_transport_error = False
            is_timeout_error = False
            error_summary: str | None = None
            disallowed_redirect_err: DisallowedRedirectError | None = None

            if client is not None:
                # Explicitly injected MockTransport client path (used only in mocked unit/integration tests)
                try:
                    # Exclude Host and Content-Length overrides that httpx manages internally for MockTransport
                    mock_headers = {
                        k: v
                        for k, v in outbound_headers.items()
                        if k.lower() not in ("host", "content-length", "connection")
                    }
                    http_resp = await client.request(
                        method=request.http_method,
                        url=request.target_endpoint,
                        headers=mock_headers,
                        content=wire_bytes,
                        follow_redirects=False,
                    )
                    status_code = http_resp.status_code
                    raw_resp_headers = {k.lower(): v for k, v in http_resp.headers.items()}
                    raw_resp_bytes = http_resp.content
                except httpx.TimeoutException as timeout_err:
                    is_timeout_error = True
                    is_transport_error = True
                    error_summary = f"TimeoutException: {timeout_err}"
                except Exception as net_err:
                    is_transport_error = True
                    error_summary = f"{type(net_err).__name__}: {net_err}"
            else:
                # Real socket path: write directly through retained TCP/TLS socket opened in Step 2!
                assert retained_writer is not None and retained_reader is not None
                try:
                    frame = _encode_http11_request(
                        method=request.http_method,
                        path_and_query=dest_info.path_and_query,
                        headers=outbound_headers,
                        body=wire_bytes,
                    )
                    retained_writer.write(frame)
                    await asyncio.wait_for(retained_writer.drain(), timeout=decl.timeout_seconds)
                    status_code, raw_resp_headers, raw_resp_bytes = await asyncio.wait_for(
                        _read_http11_response(retained_reader, request.http_method),
                        timeout=decl.timeout_seconds,
                    )
                except TimeoutError as timeout_err:
                    is_timeout_error = True
                    is_transport_error = True
                    error_summary = f"TimeoutError: {timeout_err}"
                except Exception as net_err:
                    is_transport_error = True
                    error_summary = f"{type(net_err).__name__}: {net_err}"

            # Validate redirects strictly against the original provider declaration
            if status_code in (300, 301, 302, 303, 307, 308) and "location" in raw_resp_headers:
                redirect_url = raw_resp_headers["location"]
                try:
                    self.registry.validate_redirect(
                        original_url=request.target_endpoint,
                        redirect_url=redirect_url,
                        original_declaration=decl,
                    )
                except DisallowedRedirectError as redir_err:
                    disallowed_redirect_err = redir_err
                    error_summary = str(redir_err)

        finally:
            if retained_writer is not None:
                try:
                    retained_writer.close()
                    await retained_writer.wait_closed()
                except Exception:
                    pass

        latency_ms = int((time.monotonic() - start_time) * 1000)

        raw_resp_data: dict[str, Any] = {}
        if raw_resp_bytes:
            try:
                parsed_json = json.loads(raw_resp_bytes.decode("utf-8"))
                raw_resp_data = (
                    parsed_json if isinstance(parsed_json, dict) else {"value": parsed_json}
                )
            except Exception:
                raw_resp_data = {"raw_text": raw_resp_bytes.decode("utf-8", errors="replace")}

        sanitized_resp = sanitize_payload(raw_resp_data)
        sanitized_req = sanitize_payload(raw_payload)
        sanitized_req_headers = sanitize_response_headers(outbound_headers)
        sanitized_resp_headers = sanitize_response_headers(raw_resp_headers)

        # ---------------------------------------------------------------------
        # Step 6: TX_RELEASE_GATE & Target Outcome Classification (P0-04, P0-06)
        # ---------------------------------------------------------------------
        is_class_1 = decl.capability_class == TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY
        outcome_class = classify_target_outcome(
            status_code=status_code,
            is_transport_error=is_transport_error,
            is_timeout=is_timeout_error,
            is_class_1=is_class_1,
        )
        from proofrail.observability import DISPATCH_OUTCOMES_TOTAL

        DISPATCH_OUTCOMES_TOTAL.labels(outcome=outcome_class.value).inc()

        async with self.proxy_session_factory() as session:
            await set_session_tenant_context(session, request.tenant_id)
            actual_attempt = await tx_release_gate(
                session=session,
                action_id=request.action_id,
                tenant_id=request.tenant_id,
                fencing_token=request.fencing_token,
                proxy_id=self.proxy_id,
                journal_id=journal_id,
                outcome_class=outcome_class,
                http_status_code=status_code,
                sanitized_request=sanitized_req,
                sanitized_response=sanitized_resp,
                wire_payload_digest=request.payload_digest,
                latency_ms=latency_ms,
                error_message=error_summary,
                sanitized_request_headers=sanitized_req_headers,
                sanitized_response_headers=sanitized_resp_headers,
            )
            await session.commit()

        if disallowed_redirect_err is not None:
            async with self.proxy_session_factory() as session:
                await set_session_tenant_context(session, request.tenant_id)
                await self.credential_authority.revoke_credential(
                    session=session,
                    tenant_id=request.tenant_id,
                    journal_id=journal_id,
                    action_id=request.action_id,
                    fencing_token=request.fencing_token,
                    proxy_id=self.proxy_id,
                    reason="disallowed_redirect",
                )
                await session.commit()
            raise disallowed_redirect_err

        if outcome_class == TargetOutcomeClass.AMBIGUOUS_FAILURE:
            async with self.proxy_session_factory() as session:
                await set_session_tenant_context(session, request.tenant_id)
                await self.credential_authority.revoke_credential(
                    session=session,
                    tenant_id=request.tenant_id,
                    journal_id=journal_id,
                    action_id=request.action_id,
                    fencing_token=request.fencing_token,
                    proxy_id=self.proxy_id,
                    reason="ambiguous_outcome",
                )
                await session.commit()
            raise EgressAmbiguousOutcomeError(
                f"Outbound mutation to '{request.target_endpoint}' produced an ambiguous outcome "
                f"(status={status_code}, error={error_summary}). Gate quarantined in TRANSMITTED_AMBIGUOUS."
            )

        if outcome_class == TargetOutcomeClass.REDIRECT:
            return DispatchResponse(
                action_id=request.action_id,
                journal_id=journal_id,
                status="REDIRECT",
                http_status_code=status_code or 302,
                sanitized_response=sanitized_resp,
                sanitized_response_headers=sanitized_resp_headers,
                latency_ms=latency_ms,
                attempt_number=actual_attempt,
                fencing_token=request.fencing_token,
            )

        if outcome_class == TargetOutcomeClass.DEFINITIVE_REJECTION:
            return DispatchResponse(
                action_id=request.action_id,
                journal_id=journal_id,
                status="FAILED",
                http_status_code=status_code or 400,
                sanitized_response=sanitized_resp,
                sanitized_response_headers=sanitized_resp_headers,
                latency_ms=latency_ms,
                attempt_number=actual_attempt,
                fencing_token=request.fencing_token,
            )

        if outcome_class == TargetOutcomeClass.RATE_LIMITED_OR_UNAVAILABLE:
            return DispatchResponse(
                action_id=request.action_id,
                journal_id=journal_id,
                status="QUEUED",
                http_status_code=status_code or 503,
                sanitized_response=sanitized_resp,
                sanitized_response_headers=sanitized_resp_headers,
                latency_ms=latency_ms,
                attempt_number=actual_attempt,
                fencing_token=request.fencing_token,
            )

        # Target accepted HTTP request -> DISPATCHED (Phase 2 independent verification remains separate!)
        return DispatchResponse(
            action_id=request.action_id,
            journal_id=journal_id,
            status="DISPATCHED",
            http_status_code=status_code or 200,
            sanitized_response=sanitized_resp,
            sanitized_response_headers=sanitized_resp_headers,
            latency_ms=latency_ms,
            attempt_number=actual_attempt,
            fencing_token=request.fencing_token,
        )


__all__ = [
    "ControlledEgressProxyService",
    "DispatchRequest",
    "DispatchResponse",
]
