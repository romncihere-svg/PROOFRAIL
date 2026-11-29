"""OpenTelemetry SDK Initialization, TLS OTLP Configuration & W3C TraceContext Middleware."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from fastapi import Request, Response
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter, SpanExporter
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from starlette.middleware.base import BaseHTTPMiddleware

from proofrail.core.config import Settings, get_settings
from proofrail.observability.metrics import INGRESS_LATENCY_SECONDS

_CONFIGURED = False
_PROPAGATOR = TraceContextTextMapPropagator()


class TelemetryConfigurationError(RuntimeError):
    """Raised fail-closed when production OTLP TLS telemetry cannot be configured."""


def setup_telemetry(
    settings: Settings | None = None,
    *,
    span_exporter: SpanExporter | None = None,
    force_reconfigure: bool = False,
) -> TracerProvider:
    """Configure OpenTelemetry TracerProvider with fail-closed TLS OTLP in staging/production."""
    global _CONFIGURED
    cfg = settings or get_settings()
    if _CONFIGURED and not force_reconfigure:
        existing = trace.get_tracer_provider()
        if isinstance(existing, TracerProvider):
            return existing

    resource = Resource.create(
        {"service.name": cfg.otel_service_name, "environment": cfg.environment}
    )
    provider = TracerProvider(resource=resource)
    is_prod_like = cfg.environment in ("staging", "production")

    if span_exporter is not None:
        provider.add_span_processor(BatchSpanProcessor(span_exporter))
    elif cfg.otel_exporter_otlp_endpoint:
        endpoint = cfg.otel_exporter_otlp_endpoint.strip()
        if is_prod_like and (
            not endpoint.startswith("https://") or not cfg.otel_exporter_verify_tls
        ):
            raise TelemetryConfigurationError(
                f"Production/staging OTLP telemetry requires HTTPS endpoint and verified TLS (got '{endpoint}')."
            )
        try:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

            exporter_kwargs: dict[str, Any] = {"endpoint": endpoint}
            if is_prod_like or endpoint.startswith("https://"):
                import grpc  # type: ignore[import-untyped]

                root_certs: bytes | None = None
                if cfg.otel_exporter_ca_cert_path:
                    root_certs = Path(cfg.otel_exporter_ca_cert_path).read_bytes()
                exporter_kwargs["credentials"] = grpc.ssl_channel_credentials(
                    root_certificates=root_certs
                )
                exporter_kwargs["insecure"] = False
            else:
                exporter_kwargs["insecure"] = True

            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(**exporter_kwargs)))
        except Exception as err:
            if is_prod_like:
                raise TelemetryConfigurationError(
                    f"Failed initializing TLS OTLP exporter in '{cfg.environment}': {err}"
                ) from err
            provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
    elif is_prod_like and cfg.otel_enabled:
        raise TelemetryConfigurationError(
            f"OTEL_EXPORTER_OTLP_ENDPOINT is required when otel_enabled=True in '{cfg.environment}'."
        )

    trace.set_tracer_provider(provider)
    _CONFIGURED = True
    return provider


def get_tracer(name: str = "proofrail") -> trace.Tracer:
    return trace.get_tracer(name)


def inject_trace_context(headers: dict[str, str]) -> dict[str, str]:
    """Inject W3C traceparent/tracestate headers into outbound target/proxy HTTP requests."""
    enriched = dict(headers)
    _PROPAGATOR.inject(enriched)
    return enriched


def extract_trace_context(headers: dict[str, str]) -> otel_context.Context:
    """Extract incoming W3C traceparent/tracestate context from HTTP request headers."""
    return _PROPAGATOR.extract(headers)


class TelemetryAndMetricsMiddleware(BaseHTTPMiddleware):
    """Records OpenTelemetry HTTP request spans (W3C TraceContext) and Prometheus request latency."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        t0 = time.perf_counter()
        parent_ctx = extract_trace_context({k.lower(): v for k, v in request.headers.items()})
        tracer = get_tracer("proofrail.http")
        with tracer.start_as_current_span(
            f"{request.method} {request.url.path}",
            context=parent_ctx,
            kind=trace.SpanKind.SERVER,
        ) as span:
            span.set_attribute("http.method", request.method)
            span.set_attribute("http.target", request.url.path)
            response = await call_next(request)
            span.set_attribute("http.status_code", response.status_code)
            elapsed = time.perf_counter() - t0
            INGRESS_LATENCY_SECONDS.labels(endpoint=request.url.path).observe(elapsed)
            carrier: dict[str, str] = {}
            _PROPAGATOR.inject(carrier)
            if "traceparent" in carrier:
                response.headers["traceparent"] = carrier["traceparent"]
            return response
