#!/usr/bin/env python3
"""Attributable Kubernetes CNI identification and policy-denial evidence verifier (P0-16).

Used by ``scripts/verify_linux_egress_isolation.sh --mode k8s`` (and covered by
unit/integration regression tests) to guarantee:
1. Node-level CNI identification combines Ready system agent pods AND node
   ``/etc/cni/net.d`` plugin configuration rather than pod-name substrings.
2. Before/after counter snapshots are compared immediately around each denial
   test phase rather than accepting pre-existing or unrelated non-zero drops.
3. Policy-denial verdicts or counter deltas must be attributable to the tested
   source pods/interfaces/endpoints and tested destinations/time window.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class CNIVerificationError(RuntimeError):
    """Base error for failed P0-16 CNI verification."""


class CNIUnsupportedError(CNIVerificationError):
    """Raised when cluster CNI lacks NetworkPolicy enforcement or fails prerequisites."""


class CNIObservabilityMissingError(CNIVerificationError):
    """Raised when CNI observability/counters required for attribution are unavailable."""


class CNIAttributionError(CNIVerificationError):
    """Raised when drops/counters are zero, historical, or unrelated to the tested traffic."""


SUPPORTED_POLICY_CNIS = frozenset(
    {"cilium", "calico", "antrea", "ovn-kubernetes", "kube-router", "weave"}
)
UNSUPPORTED_NON_POLICY_CNIS = frozenset({"kindnet", "flannel"})
SYSTEM_CNI_NAMESPACES = frozenset(
    {
        "kube-system",
        "cilium",
        "calico-system",
        "tigera-operator",
        "antrea",
        "ovn-kubernetes",
        "kube-ovn",
        "weave",
    }
)


@dataclass(frozen=True)
class FlowEndpointSpec:
    """Tested source pod metadata and node datapath identifiers."""

    namespace: str
    pod_name: str
    node_name: str
    ipv4: str
    ipv6: str
    node_iface: str = ""
    endpoint_id: str = ""


@dataclass(frozen=True)
class TargetSpec:
    """Destination address and port targeted in a denial test."""

    ip: str
    port: int


@dataclass(frozen=True)
class CNIDetectionResult:
    """Validated node-level CNI plugin and per-node agent pod mapping."""

    cni_kind: str
    version: str
    agent_pods_by_node: dict[str, tuple[str, str]]
    conflist_types: tuple[str, ...]


@dataclass
class EvidenceBundle:
    """Structured before/after snapshots and packet verdicts captured around denial tests."""

    cni_kind: str
    worker: FlowEndpointSpec
    proxy: FlowEndpointSpec
    worker_targets: tuple[TargetSpec, ...]
    proxy_targets: tuple[TargetSpec, ...]
    t_start_epoch: float
    t_end_epoch: float
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)
    t_worker_start: float | None = None
    t_worker_end: float | None = None
    t_proxy_start: float | None = None
    t_proxy_end: float | None = None
    worker_before: dict[str, Any] | None = None
    worker_after: dict[str, Any] | None = None
    proxy_before: dict[str, Any] | None = None
    proxy_after: dict[str, Any] | None = None


def _phase_slice(
    bundle: EvidenceBundle, role_key: str
) -> tuple[dict[str, Any], dict[str, Any], float, float]:
    """Return phase-specific (before, after, t_start, t_end), falling back to overall window."""
    if role_key == "worker":
        b = bundle.worker_before if bundle.worker_before is not None else bundle.before
        a = bundle.worker_after if bundle.worker_after is not None else bundle.after
        t0 = bundle.t_worker_start if bundle.t_worker_start is not None else bundle.t_start_epoch
        t1 = bundle.t_worker_end if bundle.t_worker_end is not None else bundle.t_end_epoch
        return b, a, t0, t1
    b = bundle.proxy_before if bundle.proxy_before is not None else bundle.before
    a = bundle.proxy_after if bundle.proxy_after is not None else bundle.after
    t0 = bundle.t_proxy_start if bundle.t_proxy_start is not None else bundle.t_start_epoch
    t1 = bundle.t_proxy_end if bundle.t_proxy_end is not None else bundle.t_end_epoch
    return b, a, t0, t1


def _extract_cni_types_from_configs(conflist_texts: list[str]) -> list[str]:
    """Parse CNI plugin ``type`` values from ``/etc/cni/net.d`` conf/conflist files."""
    found_types: list[str] = []
    for raw in conflist_texts:
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise CNIVerificationError(
                f"Malformed node CNI configuration JSON in /etc/cni/net.d: {exc}"
            ) from exc
        if isinstance(doc, dict):
            top_type = doc.get("type")
            if isinstance(top_type, str) and top_type.strip():
                found_types.append(top_type.strip().lower())
            plugins = doc.get("plugins")
            if isinstance(plugins, list):
                for plugin in plugins:
                    if isinstance(plugin, dict):
                        ptype = plugin.get("type")
                        if isinstance(ptype, str) and ptype.strip():
                            found_types.append(ptype.strip().lower())
    return found_types


def _classify_pod_agent(pod: dict[str, Any]) -> str | None:
    """Classify a system DaemonSet pod as a genuine node-level CNI agent."""
    meta = pod.get("metadata") or {}
    ns = str(meta.get("namespace") or "")
    labels = meta.get("labels") or {}
    owners = meta.get("ownerReferences") or []
    spec = pod.get("spec") or {}
    status = pod.get("status") or {}

    if ns not in SYSTEM_CNI_NAMESPACES:
        return None
    if status.get("phase") != "Running":
        return None
    container_statuses = status.get("containerStatuses") or []
    if not container_statuses or not all(bool(cs.get("ready")) for cs in container_statuses):
        return None

    is_daemonset_or_static = bool(spec.get("hostNetwork")) or any(
        isinstance(o, dict) and o.get("kind") in {"DaemonSet", "Node"} for o in owners
    )
    if not is_daemonset_or_static:
        return None

    k8s_app = str(labels.get("k8s-app") or "").lower()
    app = str(labels.get("app") or "").lower()
    component = str(labels.get("component") or "").lower()
    name_label = str(labels.get("name") or "").lower()
    containers = spec.get("containers") or []
    images = " ".join(str(c.get("image") or "").lower() for c in containers)
    cnames = " ".join(str(c.get("name") or "").lower() for c in containers)

    if k8s_app == "cilium" or (app == "cilium" and "cilium-agent" in cnames):
        return "cilium"
    if k8s_app == "calico-node" or ("calico-node" in cnames and "calico/node" in images):
        return "calico"
    if component == "antrea-agent" or app == "antrea" and "antrea-agent" in cnames:
        return "antrea"
    if app == "ovnkube-node" or "ovnkube-node" in cnames or "ovn-controller" in cnames:
        return "ovn-kubernetes"
    if k8s_app == "kube-router" or "kube-router" in cnames:
        return "kube-router"
    if name_label == "weave-net" or "weave-npc" in cnames:
        return "weave"
    if app == "kindnet" or "kindnet" in cnames:
        return "kindnet"
    if app == "flannel" or "kube-flannel" in cnames:
        return "flannel"
    return None


def identify_cni_from_node_evidence(
    *,
    required_nodes: list[str],
    pods: list[dict[str, Any]],
    node_conflists: dict[str, list[str]],
    node_agent_versions: dict[str, str],
) -> CNIDetectionResult:
    """Identify and cross-verify node CNI using Ready CNI agent pods and ``/etc/cni/net.d``."""
    unique_nodes = list(dict.fromkeys(required_nodes))
    if not unique_nodes:
        raise CNIUnsupportedError("No worker or proxy nodes supplied for CNI identification.")

    detected_per_node: dict[str, str] = {}
    agents_by_node: dict[str, tuple[str, str]] = {}

    for node in unique_nodes:
        node_agents: list[tuple[str, str, str]] = []
        for pod in pods:
            spec = pod.get("spec") or {}
            if spec.get("nodeName") != node:
                continue
            kind = _classify_pod_agent(pod)
            if kind is None:
                continue
            meta = pod.get("metadata") or {}
            node_agents.append(
                (kind, str(meta.get("namespace") or ""), str(meta.get("name") or ""))
            )

        if not node_agents:
            raise CNIUnsupportedError(
                f"No Ready system CNI agent DaemonSet pod found on node '{node}'."
            )

        kinds = {item[0] for item in node_agents}
        # Canal runs flannel + calico-node (Felix enforces NetworkPolicy)
        if kinds == {"calico", "flannel"}:
            selected_kind = "calico"
            ns, pname = next((ns, nm) for k, ns, nm in node_agents if k == "calico")
        elif len(kinds) > 1:
            raise CNIUnsupportedError(
                f"Ambiguous multiple CNI agents detected on node '{node}': {sorted(kinds)}"
            )
        else:
            selected_kind, ns, pname = node_agents[0]

        if selected_kind in UNSUPPORTED_NON_POLICY_CNIS:
            raise CNIUnsupportedError(
                f"Node '{node}' uses non-NetworkPolicy CNI '{selected_kind}' ({ns}/{pname}). "
                "Unsupported CNI environment treated as failed prerequisite."
            )
        if selected_kind not in SUPPORTED_POLICY_CNIS:
            raise CNIUnsupportedError(f"Unsupported CNI '{selected_kind}' on node '{node}'.")

        raw_confs = node_conflists.get(node, [])
        if not raw_confs:
            raise CNIObservabilityMissingError(
                f"Node '{node}' /etc/cni/net.d configuration evidence is missing; "
                "cannot corroborate CNI plugin identity."
            )
        cni_types = _extract_cni_types_from_configs(raw_confs)
        if not cni_types:
            raise CNIObservabilityMissingError(
                f"Node '{node}' /etc/cni/net.d yielded zero CNI plugin types."
            )

        expected_config_tokens: dict[str, tuple[str, ...]] = {
            "cilium": ("cilium-cni",),
            "calico": ("calico",),
            "antrea": ("antrea",),
            "ovn-kubernetes": ("ovn-k8s-cni-overlay",),
            "kube-router": ("kube-router", "bridge"),
            "weave": ("weave-net",),
        }
        allowed_tokens = expected_config_tokens[selected_kind]
        if not any(tok in cni_types for tok in allowed_tokens):
            raise CNIUnsupportedError(
                f"Node '{node}' CNI mismatch: agent={selected_kind} ({ns}/{pname}) "
                f"conflicts with /etc/cni/net.d types={cni_types}."
            )
        if selected_kind in {"cilium", "antrea", "ovn-kubernetes", "kube-router", "weave"} and (
            "flannel" in cni_types or "kindnet" in cni_types
        ):
            raise CNIUnsupportedError(
                f"Node '{node}' /etc/cni/net.d declares non-policy plugin {cni_types} "
                f"unexpected alongside {selected_kind}."
            )

        detected_per_node[node] = selected_kind
        agents_by_node[node] = (ns, pname)

    cluster_kinds = set(detected_per_node.values())
    if len(cluster_kinds) != 1:
        raise CNIUnsupportedError(f"Cluster nodes report inconsistent CNIs: {detected_per_node}")

    cni_kind = next(iter(cluster_kinds))
    versions = [v.strip() for v in node_agent_versions.values() if v.strip()]
    version_str = "; ".join(versions) if versions else "unknown"
    all_conf_types = tuple(
        sorted(
            {
                t
                for node in unique_nodes
                for t in _extract_cni_types_from_configs(node_conflists.get(node, []))
            }
        )
    )
    return CNIDetectionResult(
        cni_kind=cni_kind,
        version=version_str,
        agent_pods_by_node=agents_by_node,
        conflist_types=all_conf_types,
    )


def _parse_iso_or_epoch(value: Any) -> float | None:
    """Convert ISO-8601 timestamp or numeric epoch into UTC UNIX seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            pass
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)  # noqa: UP017
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _in_test_window(ts: Any, t_start: float, t_end: float, slack_seconds: float = 2.0) -> bool:
    """Require an explicit timestamp falling within the denial test interval."""
    parsed = _parse_iso_or_epoch(ts)
    if parsed is None:
        return False
    return (t_start - slack_seconds) <= parsed <= (t_end + slack_seconds)


def _normalize_ip(raw_ip: str) -> str:
    """Strip port or IPv6 scope suffix when normalizing address comparisons."""
    ip = raw_ip.strip()
    if "%" in ip:
        ip = ip.split("%", 1)[0]
    if ip.startswith("[") and "]" in ip:
        ip = ip[1 : ip.index("]")]
    return ip


def _parse_cilium_endpoints_json(raw_json: str) -> dict[str, dict[str, Any]]:
    """Map pod IPv4/IPv6 addresses to Cilium endpoint metadata."""
    try:
        items = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise CNIObservabilityMissingError(f"Invalid Cilium endpoint JSON output: {exc}") from exc
    if not isinstance(items, list) or not items:
        raise CNIObservabilityMissingError("Cilium endpoint list returned no endpoints.")

    by_ip: dict[str, dict[str, Any]] = {}
    for ep in items:
        if not isinstance(ep, dict):
            continue
        status = ep.get("status") or {}
        networking = status.get("networking") or {}
        addr_list = networking.get("addressing") or []
        policy_block = (status.get("policy") or {}).get("realized") or {}
        egress_enforced = bool(policy_block.get("policy-enabled") in {"egress", "both"})
        ep_info = {
            "id": str(ep.get("id") or ""),
            "egress_policy_enabled": egress_enforced,
            "policy_enabled": policy_block.get("policy-enabled"),
        }
        for entry in addr_list:
            if not isinstance(entry, dict):
                continue
            for key in ("ipv4", "ipv6"):
                ip_val = entry.get(key)
                if isinstance(ip_val, str) and ip_val.strip():
                    by_ip[ip_val.strip()] = ep_info
    return by_ip


def _sum_cilium_policy_denies(metrics_text: str, *, allow_uninitialized: bool = False) -> int:
    """Extract total node ``cilium_drop_count_total`` for Policy denied.

    Supports both Prometheus exposition lines (``cilium_drop_count_total{...Policy denied...} 5``)
    and ``cilium-dbg metrics list`` tabular CLI rows (``cilium_drop_count_total  labels  5.000000``).
    In fresh clusters before any policy drop occurs, Prometheus CounterVec only emits
    ``Policy denied`` lazily after the first drop; ``allow_uninitialized=True`` permits
    a zero baseline strictly when other authentic Cilium policy/drop metrics are present.
    """
    total = 0
    matched = False
    pattern = re.compile(
        r"(?im)^[^\S\r\n]*cilium_drop_count_total"
        r"(?:\{[^}\n]*Policy\s+denied[^}\n]*\}|\s+[^\n]*Policy\s+denied[^\n]*?)"
        r"\s+(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\s*$"
    )
    for match in pattern.finditer(metrics_text):
        matched = True
        total += int(float(match.group(1)))
    if not matched:
        if allow_uninitialized and re.search(
            r"(?im)^[^\S\r\n]*cilium_(?:drop_count_total|policy\w*)\b",
            metrics_text,
        ):
            return 0
        raise CNIObservabilityMissingError(
            "Cilium metrics missing 'cilium_drop_count_total{...Policy denied...}' observability."
        )
    return total


def _match_cilium_verdicts(
    verdicts: list[Any],
    *,
    source: FlowEndpointSpec,
    targets: tuple[TargetSpec, ...],
    t_start: float,
    t_end: float,
) -> list[dict[str, Any]]:
    """Filter Hubble JSON / cilium monitor drop verdicts strictly to tested endpoint, target & interval."""
    src_ips = {ip for ip in (_normalize_ip(source.ipv4), _normalize_ip(source.ipv6)) if ip}
    expected_targets = {(_normalize_ip(t.ip), t.port) for t in targets}
    matched: list[dict[str, Any]] = []

    for item in verdicts:
        if isinstance(item, dict):
            raw_flow = item.get("flow")
            flow: dict[str, Any] = raw_flow if isinstance(raw_flow, dict) else item
            verdict = str(flow.get("verdict") or flow.get("action") or "").upper()
            reason = str(
                flow.get("drop_reason_desc") or flow.get("reason") or flow.get("summary") or ""
            ).lower()
            if verdict and verdict not in {"DROPPED", "DROP"}:
                continue
            if "policy denied" not in reason and "policy_denied" not in reason:
                continue
            ts = flow.get("time") or flow.get("timestamp") or item.get("time")
            if not _in_test_window(ts, t_start, t_end):
                continue
            raw_ip = flow.get("IP") or flow.get("ip")
            ip_obj: dict[str, Any] = raw_ip if isinstance(raw_ip, dict) else {}
            src_ip = _normalize_ip(str(ip_obj.get("source") or flow.get("src_ip") or ""))
            dst_ip = _normalize_ip(str(ip_obj.get("destination") or flow.get("dst_ip") or ""))
            raw_src = flow.get("source")
            src_ep = str(
                raw_src.get("ID")
                if isinstance(raw_src, dict)
                else flow.get("src_endpoint_id") or ""
            )
            raw_l4 = flow.get("l4")
            l4: dict[str, Any] = raw_l4 if isinstance(raw_l4, dict) else {}
            raw_tcp = l4.get("TCP") or l4.get("tcp")
            tcp: dict[str, Any] = raw_tcp if isinstance(raw_tcp, dict) else {}
            dst_port = int(tcp.get("destination_port") or flow.get("dst_port") or 0)
            src_matches = (src_ip in src_ips) or (
                bool(source.endpoint_id) and src_ep == source.endpoint_id
            )
            dst_matches = (dst_ip, dst_port) in expected_targets
            if src_matches and dst_matches:
                matched.append(
                    {"src_ip": src_ip, "src_ep": src_ep, "dst_ip": dst_ip, "dst_port": dst_port}
                )
        elif isinstance(item, str):
            line = item.strip()
            if not line or "policy denied" not in line.lower():
                continue
            # Require explicit timestamp on text verdicts (`YYYY-MM-DDTHH:MM:SS...`)
            ts_m = re.search(
                r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)",
                line,
            )
            if ts_m is None or not _in_test_window(ts_m.group(1), t_start, t_end):
                continue
            ep_m = re.search(r"from endpoint (\d+)", line)
            ep_id = ep_m.group(1) if ep_m else ""
            # Match `<src> -> <dst>` where addr may be `[v6]:port` or `v4:port`
            flow_m = re.search(
                r"(\[[0-9a-fA-F:]+\]|[0-9a-fA-F:.]+):(\d+)\s*->\s*(\[[0-9a-fA-F:]+\]|[0-9a-fA-F:.]+):(\d+)",
                line,
            )
            if flow_m is None:
                continue
            src_ip = _normalize_ip(flow_m.group(1))
            dst_ip = _normalize_ip(flow_m.group(3))
            dst_port = int(flow_m.group(4))
            src_matches = (src_ip in src_ips) or (
                bool(source.endpoint_id) and ep_id == source.endpoint_id
            )
            if src_matches and (dst_ip, dst_port) in expected_targets:
                matched.append(
                    {"src_ip": src_ip, "src_ep": ep_id, "dst_ip": dst_ip, "dst_port": dst_port}
                )
    return matched


def verify_cilium_evidence(bundle: EvidenceBundle) -> dict[str, Any]:
    """Verify Cilium endpoint enforcement, per-phase counter deltas, AND attributable verdicts."""
    w_before, w_after, tw0, tw1 = _phase_slice(bundle, "worker")
    p_before, p_after, tp0, tp1 = _phase_slice(bundle, "proxy")

    b_ep_raw = str(w_before.get("endpoints_json") or bundle.before.get("endpoints_json") or "")
    a_ep_raw = str(
        p_after.get("endpoints_json")
        or w_after.get("endpoints_json")
        or bundle.after.get("endpoints_json")
        or ""
    )
    if not b_ep_raw.strip() or not a_ep_raw.strip():
        raise CNIObservabilityMissingError(
            "Cilium endpoint list JSON missing in before/after state."
        )

    ep_map = _parse_cilium_endpoints_json(a_ep_raw)
    w_ep = ep_map.get(_normalize_ip(bundle.worker.ipv4)) or ep_map.get(
        _normalize_ip(bundle.worker.ipv6)
    )
    p_ep = ep_map.get(_normalize_ip(bundle.proxy.ipv4)) or ep_map.get(
        _normalize_ip(bundle.proxy.ipv6)
    )
    if w_ep is None or not w_ep["egress_policy_enabled"]:
        raise CNIUnsupportedError(
            f"Worker pod ({bundle.worker.ipv4}) does not have Cilium Egress policy enforcement enabled."
        )
    if p_ep is None or not p_ep["egress_policy_enabled"]:
        raise CNIUnsupportedError(
            f"Proxy pod ({bundle.proxy.ipv4}) does not have Cilium Egress policy enforcement enabled."
        )

    worker_spec = FlowEndpointSpec(
        namespace=bundle.worker.namespace,
        pod_name=bundle.worker.pod_name,
        node_name=bundle.worker.node_name,
        ipv4=bundle.worker.ipv4,
        ipv6=bundle.worker.ipv6,
        endpoint_id=str(w_ep["id"]),
    )
    proxy_spec = FlowEndpointSpec(
        namespace=bundle.proxy.namespace,
        pod_name=bundle.proxy.pod_name,
        node_name=bundle.proxy.node_name,
        ipv4=bundle.proxy.ipv4,
        ipv6=bundle.proxy.ipv6,
        endpoint_id=str(p_ep["id"]),
    )

    wb_metrics = str(w_before.get("metrics_text") or "")
    wa_metrics = str(w_after.get("metrics_text") or "")
    pb_metrics = str(p_before.get("metrics_text") or "")
    pa_metrics = str(p_after.get("metrics_text") or "")
    if not all(m.strip() for m in (wb_metrics, wa_metrics, pb_metrics, pa_metrics)):
        raise CNIObservabilityMissingError(
            "Cilium policy drop metrics missing before or after test."
        )

    w_delta = _sum_cilium_policy_denies(wa_metrics) - _sum_cilium_policy_denies(
        wb_metrics, allow_uninitialized=True
    )
    p_delta = _sum_cilium_policy_denies(pa_metrics) - _sum_cilium_policy_denies(pb_metrics)
    if w_delta <= 0 or p_delta <= 0:
        raise CNIAttributionError(
            f"Cilium Policy-denied counter delta must be > 0 in each phase "
            f"(worker_delta={w_delta}, proxy_delta={p_delta})."
        )

    verdicts = p_after.get("verdicts") or w_after.get("verdicts") or bundle.after.get("verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        raise CNIObservabilityMissingError(
            "Cilium per-packet Policy-denied verdicts (monitor/Hubble) are missing; "
            "node-wide metric delta alone cannot attribute source & destination."
        )

    worker_hits = _match_cilium_verdicts(
        verdicts,
        source=worker_spec,
        targets=bundle.worker_targets,
        t_start=tw0,
        t_end=tw1,
    )
    proxy_hits = _match_cilium_verdicts(
        verdicts,
        source=proxy_spec,
        targets=bundle.proxy_targets,
        t_start=tp0,
        t_end=tp1,
    )
    if not worker_hits:
        raise CNIAttributionError(
            f"No Cilium Policy-denied verdict matched worker endpoint={worker_spec.endpoint_id} "
            f"({worker_spec.ipv4}/{worker_spec.ipv6}) and tested destinations in interval."
        )
    if not proxy_hits:
        raise CNIAttributionError(
            f"No Cilium Policy-denied verdict matched proxy endpoint={proxy_spec.endpoint_id} "
            f"({proxy_spec.ipv4}/{proxy_spec.ipv6}) and tested destinations in interval."
        )

    return {
        "cni": "cilium",
        "policy_denied_delta": w_delta + p_delta if (w_before is not p_before) else w_delta,
        "worker_policy_denied_delta": w_delta,
        "proxy_policy_denied_delta": p_delta,
        "worker_verdicts": len(worker_hits),
        "proxy_verdicts": len(proxy_hits),
    }


def _extract_iptables_chain_drop_packets(rules_text: str, chain_name: str) -> int:
    """Parse ``DROP`` packet counters strictly inside a specific iptables/ip6tables chain."""
    lines = rules_text.splitlines()
    in_chain = False
    total = 0
    found_chain = False
    for line in lines:
        hdr = re.match(r"^Chain\s+(\S+)\s+", line)
        if hdr:
            if in_chain:
                break
            if hdr.group(1) == chain_name:
                in_chain = True
                found_chain = True
            continue
        if in_chain:
            m = re.match(r"^\s*(\d+)\s+\d+\s+DROP\b", line)
            if m:
                total += int(m.group(1))
    if not found_chain:
        raise CNIObservabilityMissingError(
            f"Required pod-specific chain '{chain_name}' missing from netfilter rules."
        )
    return total


def _verify_chain_references_policy(rules_text: str, chain_name: str) -> bool:
    """Confirm pod workload chain jumps into a Calico NetworkPolicy chain (``cali-po-``)."""
    in_chain = False
    for line in rules_text.splitlines():
        hdr = re.match(r"^Chain\s+(\S+)\s+", line)
        if hdr:
            if in_chain:
                break
            in_chain = hdr.group(1) == chain_name
            continue
        if in_chain and "cali-po-" in line:
            return True
    return False


def _canonical_ip(raw_ip: str) -> str:
    """Return canonical compressed IPv4/IPv6 string or stripped normalized input."""
    ip = _normalize_ip(raw_ip)
    if not ip:
        return ""
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return ip


def _ip_version(ip_str: str) -> int | None:
    """Return 4 or 6 for a valid IPv4/IPv6 string, else None."""
    try:
        return ipaddress.ip_address(_normalize_ip(ip_str)).version
    except ValueError:
        return None


def _require_family_coverage(
    *,
    role_key: str,
    cni_label: str,
    targets: tuple[TargetSpec, ...],
    v4_hits: int,
    v6_hits: int,
) -> None:
    """Ensure every address family tested in ``targets`` has attributable drop evidence."""
    need_v4 = any(_ip_version(t.ip) == 4 for t in targets)
    need_v6 = any(_ip_version(t.ip) == 6 for t in targets)
    if need_v4 and v4_hits <= 0:
        raise CNIAttributionError(
            f"{cni_label} lacked attributable IPv4 policy-denial evidence (matching exact source IP, "
            f"destination IP, destination port, and timestamp) for {role_key} during its test phase."
        )
    if need_v6 and v6_hits <= 0:
        raise CNIAttributionError(
            f"{cni_label} lacked attributable IPv6 policy-denial evidence (matching exact source IP, "
            f"destination IP, destination port, and timestamp) for {role_key} during its test phase."
        )


def _match_flow_log_families(
    log_entries: list[Any],
    *,
    source: FlowEndpointSpec,
    targets: tuple[TargetSpec, ...],
    t_start: float,
    t_end: float,
) -> tuple[int, int]:
    """Count denial flow logs matching exact source IP, target IP, target port, & interval by IP family."""
    src_ips = {ip for ip in (_canonical_ip(source.ipv4), _canonical_ip(source.ipv6)) if ip}
    expected_v4 = {(_canonical_ip(t.ip), t.port) for t in targets if _ip_version(t.ip) == 4}
    expected_v6 = {(_canonical_ip(t.ip), t.port) for t in targets if _ip_version(t.ip) == 6}
    v4_hits = 0
    v6_hits = 0

    for entry in log_entries:
        if isinstance(entry, dict):
            verdict = str(entry.get("action") or entry.get("verdict") or "").strip().upper()
            if verdict not in {"DROP", "DROPPED", "DENY", "DENIED", "REJECT", "REJECTED"}:
                continue
            ts = entry.get("time") or entry.get("timestamp")
            if not _in_test_window(ts, t_start, t_end):
                continue
            s_ip = _canonical_ip(str(entry.get("src_ip") or entry.get("source_ip") or ""))
            d_ip = _canonical_ip(str(entry.get("dst_ip") or entry.get("destination_ip") or ""))
            d_port_raw = entry.get("dst_port") or entry.get("destination_port")
            if not s_ip or not d_ip or d_port_raw is None or s_ip not in src_ips:
                continue
            pair = (d_ip, int(d_port_raw))
            if pair in expected_v4 and _ip_version(s_ip) == 4:
                v4_hits += 1
            elif pair in expected_v6 and _ip_version(s_ip) == 6:
                v6_hits += 1
            continue

        line = str(entry).strip()
        if not line:
            continue
        # Reject ALLOW/ACCEPT records and require explicit denial/drop indicator
        has_allow = bool(re.search(r"(?i)\b(?:allow|allowed|accept|accepted)\b", line))
        has_deny = bool(re.search(r"(?i)(?:drop|dropped|deny|denied|reject|rejected)", line))
        if has_allow or not has_deny:
            continue
        ts_m = re.search(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)", line)
        if ts_m is None or not _in_test_window(ts_m.group(1), t_start, t_end):
            continue
        src_m = re.search(r"\bSRC=([0-9a-fA-F:.]+)", line)
        dst_m = re.search(r"\bDST=([0-9a-fA-F:.]+)", line)
        dpt_m = re.search(r"\bDPT=(\d+)", line)
        if not (src_m and dst_m and dpt_m):
            continue
        s_ip = _canonical_ip(src_m.group(1))
        d_ip = _canonical_ip(dst_m.group(1))
        if s_ip not in src_ips:
            continue
        pair = (d_ip, int(dpt_m.group(1)))
        if pair in expected_v4 and _ip_version(s_ip) == 4:
            v4_hits += 1
        elif pair in expected_v6 and _ip_version(s_ip) == 6:
            v6_hits += 1

    return v4_hits, v6_hits


def _match_flow_log_lines(
    log_lines: list[Any],
    *,
    source: FlowEndpointSpec,
    targets: tuple[TargetSpec, ...],
    t_start: float,
    t_end: float,
) -> int:
    """Return total attributable denial verdicts across IPv4 and IPv6 targets."""
    v4_hits, v6_hits = _match_flow_log_families(
        log_lines, source=source, targets=targets, t_start=t_start, t_end=t_end
    )
    return v4_hits + v6_hits


def verify_calico_evidence(bundle: EvidenceBundle) -> dict[str, Any]:
    """Verify Calico per-workload chain deltas AND attributable flow-log/NFLOG verdicts."""
    results: dict[str, int] = {}
    for role_key, ep, targets in (
        ("worker", bundle.worker, bundle.worker_targets),
        ("proxy", bundle.proxy, bundle.proxy_targets),
    ):
        b_snap, a_snap, t0, t1 = _phase_slice(bundle, role_key)
        if not ep.node_iface or not ep.node_iface.startswith("cali"):
            raise CNIObservabilityMissingError(
                f"Calico workload interface for {role_key} pod '{ep.pod_name}' is unresolved "
                f"(got '{ep.node_iface}')."
            )
        chain = f"cali-fw-{ep.node_iface}"
        for family, rules_key in (("v4", f"{role_key}_rules_v4"), ("v6", f"{role_key}_rules_v6")):
            b_txt = str(b_snap.get(rules_key) or "")
            a_txt = str(a_snap.get(rules_key) or "")
            if not b_txt.strip() or not a_txt.strip():
                raise CNIObservabilityMissingError(
                    f"Missing Calico {family} netfilter snapshot ({rules_key})."
                )
            if not _verify_chain_references_policy(a_txt, chain):
                raise CNIUnsupportedError(
                    f"Calico chain '{chain}' ({family}) does not reference any 'cali-po-*' NetworkPolicy chain."
                )
            before_pkts = _extract_iptables_chain_drop_packets(b_txt, chain)
            after_pkts = _extract_iptables_chain_drop_packets(a_txt, chain)
            delta = after_pkts - before_pkts
            if delta <= 0:
                raise CNIAttributionError(
                    f"Calico per-pod egress chain '{chain}' ({family}) showed zero/non-positive DROP delta "
                    f"(before={before_pkts}, after={after_pkts}); unrelated global drops rejected."
                )
            results[f"{role_key}_{family}_drop_delta"] = delta

        # P0-18: Generic per-pod DROP increase alone is insufficient without destination-attributable verdicts
        flow_logs = a_snap.get("flow_logs")
        if not isinstance(flow_logs, list) or not flow_logs:
            raise CNIObservabilityMissingError(
                f"Calico {role_key} per-pod chain '{chain}' DROP counter increased, but required "
                "attributable flow logs / NFLOG verdicts identifying (src_ip, dst_ip, dst_port, timestamp) "
                "are missing."
            )
        v4_hits, v6_hits = _match_flow_log_families(
            flow_logs, source=ep, targets=targets, t_start=t0, t_end=t1
        )
        _require_family_coverage(
            role_key=role_key,
            cni_label="Calico flow_logs",
            targets=targets,
            v4_hits=v4_hits,
            v6_hits=v6_hits,
        )
        results[f"{role_key}_v4_flow_hits"] = v4_hits
        results[f"{role_key}_v6_flow_hits"] = v6_hits
        results[f"{role_key}_flow_hits"] = v4_hits + v6_hits

    return {"cni": "calico", **results}


_NON_POLICY_OVS_TABLES = frozenset(
    {
        "0",
        "classifier",
        "spoofguard",
        "arpresponder",
        "arp",
        "l2forwardingcalc",
        "l2forwarding",
        "output",
        "conntrack",
    }
)

ANTREA_POLICY_TABLE_NAMES = frozenset(
    {
        "egressrule",
        "egressdefaultrule",
        "egressmetric",
        "antreapolicyegressrule",
    }
)

OVN_POLICY_STAGE_NAMES = frozenset(
    {
        "ls_in_acl_eval",
        "ls_out_acl_eval",
        "ls_in_acl_action",
        "ls_out_acl_action",
        "ls_in_acl",
        "ls_out_acl",
        "acl_eval",
        "acl_action",
    }
)


def _valid_policy_names_for_cni(cni_kind: str) -> frozenset[str]:
    """Return canonical policy-enforcement OpenFlow table/stage names for a CNI."""
    if cni_kind == "antrea":
        return ANTREA_POLICY_TABLE_NAMES
    if cni_kind == "ovn-kubernetes":
        return OVN_POLICY_STAGE_NAMES
    return frozenset()


def _parse_ovs_dump_tables(ovs_tables_text: str, valid_names: frozenset[str]) -> set[str]:
    """Extract verified numeric IDs and symbolic names from ``ovs-ofctl dump-tables``."""
    found: set[str] = set()
    for line in ovs_tables_text.splitlines():
        m = re.match(
            r"^\s*(?:table\s+)?(\d+)\s*(?::\s*([A-Za-z0-9_.-]+)|\(([A-Za-z0-9_.-]+)\))",
            line,
            re.IGNORECASE,
        )
        if m is None:
            continue
        tid = m.group(1).strip().lower()
        tname = (m.group(2) or m.group(3) or "").strip().lower()
        if tid in _NON_POLICY_OVS_TABLES or tname in _NON_POLICY_OVS_TABLES:
            continue
        if tname in valid_names:
            found.add(tid)
            found.add(tname)
    return found


def _parse_antctl_table_list(antctl_text: str) -> set[str]:
    """Extract verified Antrea egress policy table IDs/names from ``antctl get table-list``."""
    found: set[str] = set()
    stripped = antctl_text.strip()
    if not stripped:
        return found
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
            rows = doc if isinstance(doc, list) else doc.get("tables") or doc.get("items") or []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                lower_row = {str(k).lower(): v for k, v in row.items()}
                tname = (
                    str(lower_row.get("name") or lower_row.get("tablename") or "").strip().lower()
                )
                tid_raw = (
                    lower_row.get("id")
                    if lower_row.get("id") is not None
                    else lower_row.get("tableid")
                )
                if tname in ANTREA_POLICY_TABLE_NAMES and tname not in _NON_POLICY_OVS_TABLES:
                    found.add(tname)
                    if tid_raw is not None and str(tid_raw).isdigit():
                        tid = str(int(tid_raw))
                        if tid not in _NON_POLICY_OVS_TABLES:
                            found.add(tid)
            return found
        except json.JSONDecodeError:
            pass

    for line in stripped.splitlines():
        m1 = re.match(r"^\s*(\d+)\s+([A-Za-z0-9_.-]+)\b", line)
        m2 = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*[:=\s]+\s*(\d+)\b", line)
        if m1 is not None:
            tid, tname = m1.group(1), m1.group(2).strip().lower()
        elif m2 is not None:
            tname, tid = m2.group(1).strip().lower(), m2.group(2)
        else:
            continue
        if (
            tname in ANTREA_POLICY_TABLE_NAMES
            and tname not in _NON_POLICY_OVS_TABLES
            and tid not in _NON_POLICY_OVS_TABLES
        ):
            found.add(tid)
            found.add(tname)
    return found


def _parse_ovn_pipeline_metadata(snap: dict[str, Any], flows_text: str) -> set[str]:
    """Extract verified OVN-Kubernetes OpenFlow ACL table IDs from OVN pipeline/lflow metadata."""
    found: set[str] = set()
    meta = snap.get("ovn_pipeline_metadata")
    ingress_base: int | None = None
    egress_base: int | None = None
    if isinstance(meta, dict):
        if meta.get("ingress_base") is not None:
            ingress_base = int(meta["ingress_base"])
        if meta.get("egress_base") is not None:
            egress_base = int(meta["egress_base"])
        stages = meta.get("stages")
        if isinstance(stages, dict):
            for st_name, st_id_raw in stages.items():
                st_key = str(st_name).strip().lower()
                if st_key not in OVN_POLICY_STAGE_NAMES or st_id_raw is None:
                    continue
                st_id = int(st_id_raw)
                found.add(st_key)
                if st_key.startswith("ls_in_") and ingress_base is not None:
                    tid = str(ingress_base + st_id)
                    if tid not in _NON_POLICY_OVS_TABLES:
                        found.add(tid)
                elif st_key.startswith("ls_out_") and egress_base is not None:
                    tid = str(egress_base + st_id)
                    if tid not in _NON_POLICY_OVS_TABLES:
                        found.add(tid)

    # Correlate OVN Southbound Logical_Flow records (`_uuid`, `pipeline`, `table_id`, `stage-name`)
    lflows_text = str(snap.get("ovn_lflows_text") or "").strip()
    if lflows_text:
        acl_cookie_ints: set[int] = set()
        non_acl_cookie_ints: set[int] = set()
        non_acl_tables: set[str] = set()
        acl_tables_from_lflows: set[str] = set()

        blocks = re.split(r"\n\s*\n+", lflows_text)
        for blk in blocks:
            uuid_m = re.search(r"\b_uuid\s*:\s*([0-9a-fA-F-]{8,})", blk)
            pipe_m = re.search(r"\bpipeline\s*:\s*(ingress|egress)\b", blk, re.IGNORECASE)
            tid_m = re.search(r"\btable_id\s*:\s*(\d+)\b", blk)
            stg_m = re.search(r"stage-name=([A-Za-z0-9_.-]+)", blk)
            stage_name = stg_m.group(1).strip().lower() if stg_m else ""
            is_acl_stage = stage_name in OVN_POLICY_STAGE_NAMES

            if is_acl_stage:
                found.add(stage_name)
                if tid_m is not None and pipe_m is not None:
                    pipe = pipe_m.group(1).lower()
                    base = ingress_base if pipe == "ingress" else egress_base
                    if base is not None:
                        of_tbl = str(base + int(tid_m.group(1)))
                        if of_tbl not in _NON_POLICY_OVS_TABLES:
                            found.add(of_tbl)
                if uuid_m is not None:
                    hex8 = uuid_m.group(1).replace("-", "")[:8].lower()
                    cookie_val = int(hex8, 16)
                    if cookie_val != 0:
                        acl_cookie_ints.add(cookie_val)
            elif stage_name and uuid_m is not None:
                hex8 = uuid_m.group(1).replace("-", "")[:8].lower()
                cookie_val = int(hex8, 16)
                if cookie_val != 0:
                    non_acl_cookie_ints.add(cookie_val)

        if acl_cookie_ints and flows_text.strip():
            # Map OpenFlow table IDs via ACL Logical_Flow UUIDs, excluding tables owned by known non-ACL flows
            for line in flows_text.splitlines():
                cm = re.search(r"(?:^|[,\s])cookie=0x([0-9a-fA-F]+)\b", line)
                tm = re.search(r"(?:^|[,\s])table=([^,\s]+)", line)
                if cm is None or tm is None:
                    continue
                raw_cookie = cm.group(1).lower()
                cookie_32 = int(raw_cookie[:8] if len(raw_cookie) > 8 else raw_cookie, 16)
                cookie_full = int(raw_cookie, 16)
                if cookie_full == 0:
                    continue
                tbl_key = tm.group(1).strip().lower()
                if cookie_full in acl_cookie_ints or cookie_32 in acl_cookie_ints:
                    if tbl_key not in _NON_POLICY_OVS_TABLES:
                        acl_tables_from_lflows.add(tbl_key)
                elif cookie_full in non_acl_cookie_ints or cookie_32 in non_acl_cookie_ints:
                    non_acl_tables.add(tbl_key)
            found.update(acl_tables_from_lflows - non_acl_tables)

    return found


def resolve_verified_ovs_policy_tables(
    cni_kind: str,
    b_snap: dict[str, Any],
    a_snap: dict[str, Any],
) -> frozenset[str]:
    """Resolve and verify OpenFlow policy-table allowlist from deployment metadata."""
    valid_names = _valid_policy_names_for_cni(cni_kind)
    if not valid_names:
        return frozenset()

    def _from_single_snap(snap: dict[str, Any], flows_txt: str) -> set[str]:
        tables: set[str] = set()
        ovs_tbl_txt = str(snap.get("ovs_tables_text") or "")
        if ovs_tbl_txt.strip():
            tables.update(_parse_ovs_dump_tables(ovs_tbl_txt, valid_names))

        if cni_kind == "antrea":
            antctl_txt = str(snap.get("antctl_tables_text") or "")
            if antctl_txt.strip():
                tables.update(_parse_antctl_table_list(antctl_txt))
        elif cni_kind == "ovn-kubernetes":
            tables.update(_parse_ovn_pipeline_metadata(snap, flows_txt))

        explicit_map = snap.get("policy_tables")
        if isinstance(explicit_map, dict):
            for tid_raw, stage_raw in explicit_map.items():
                tid_key = str(tid_raw).strip().lower()
                stage_key = str(stage_raw).strip().lower()
                if (
                    stage_key in valid_names
                    and tid_key
                    and tid_key not in _NON_POLICY_OVS_TABLES
                    and stage_key not in _NON_POLICY_OVS_TABLES
                ):
                    tables.add(tid_key)
                    tables.add(stage_key)
        return tables

    b_flows = str(b_snap.get("flows_text") or "")
    a_flows = str(a_snap.get("flows_text") or "")
    b_tables = _from_single_snap(b_snap, b_flows)
    a_tables = _from_single_snap(a_snap, a_flows)

    if b_tables and a_tables and b_tables != a_tables:
        raise CNIObservabilityMissingError(
            f"{cni_kind} policy-table mapping changed between before ({sorted(b_tables)}) "
            f"and after ({sorted(a_tables)}) snapshots."
        )
    resolved = a_tables or b_tables
    if not resolved:
        raise CNIObservabilityMissingError(
            f"Cannot verify {cni_kind} OpenFlow policy-enforcement tables: no valid CNI table/pipeline "
            "metadata found (ovs_tables_text, antctl_tables_text, ovn_pipeline_metadata, or policy_tables)."
        )
    return frozenset(resolved)


def _is_ovs_policy_denial_flow(
    line: str,
    *,
    allowed_tables: frozenset[str] | set[str] = frozenset(),
) -> bool:
    """Confirm an OpenFlow entry is a drop flow in a verified policy-enforcement ``table=``."""
    if not allowed_tables:
        return False
    if not re.search(r"(?:actions=drop\b|,drop\b)", line):
        return False
    if re.search(r"actions=(?:output|normal|resubmit)\b", line):
        return False
    tbl_m = re.search(r"(?:^|[,\s])table=([^,\s]+)", line)
    if tbl_m is None:
        return False
    tbl_name = tbl_m.group(1).strip().lower()
    if tbl_name in _NON_POLICY_OVS_TABLES:
        return False
    return tbl_name in {t.strip().lower() for t in allowed_tables}


def _extract_ovs_drop_flows(
    flows_text: str,
    *,
    source: FlowEndpointSpec,
    targets: tuple[TargetSpec, ...],
    allowed_tables: frozenset[str] | set[str],
) -> dict[str, int]:
    """Parse verified policy-table ``drop`` flows requiring EXACT (src_ip AND dst_ip AND dst_port)."""
    if not flows_text.strip():
        raise CNIObservabilityMissingError("OpenFlow dump-flows output is empty.")

    src_v4 = _canonical_ip(source.ipv4)
    src_v6 = _canonical_ip(source.ipv6)
    expected_v4 = {(_canonical_ip(t.ip), t.port) for t in targets if _ip_version(t.ip) == 4}
    expected_v6 = {(_canonical_ip(t.ip), t.port) for t in targets if _ip_version(t.ip) == 6}
    matched: dict[str, int] = {}

    for line in flows_text.splitlines():
        if not _is_ovs_policy_denial_flow(line, allowed_tables=allowed_tables):
            continue
        pkt_m = re.search(r"\bn_packets=(\d+)\b", line)
        if pkt_m is None:
            continue
        port_m = re.search(r"(?<![A-Za-z0-9_])(?:tp_dst|tcp_dst|udp_dst)=(\d+)(?=[,\s]|$)", line)
        if port_m is None:
            continue
        dst_port = int(port_m.group(1))

        pkts = int(pkt_m.group(1))
        matched_family = False

        # IPv4 exact host match: (nw_src/ip_src) AND (nw_dst/ip_dst) AND (tp_dst/tcp_dst)
        m_s4 = re.search(
            r"(?<![A-Za-z0-9_])(?:nw_src|ip_src)=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:/(\d+))?(?=[,\s]|$)",
            line,
        )
        m_d4 = re.search(
            r"(?<![A-Za-z0-9_])(?:nw_dst|ip_dst)=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:/(\d+))?(?=[,\s]|$)",
            line,
        )
        if (
            m_s4 is not None
            and m_d4 is not None
            and m_s4.group(2) in (None, "32")
            and m_d4.group(2) in (None, "32")
            and bool(src_v4)
        ):
            s4_ip = _canonical_ip(m_s4.group(1))
            d4_ip = _canonical_ip(m_d4.group(1))
            if s4_ip == src_v4 and (d4_ip, dst_port) in expected_v4:
                matched_family = True

        # IPv6 exact host match: ipv6_src AND ipv6_dst AND (tp_dst/tcp_dst)
        m_s6 = re.search(
            r"(?<![A-Za-z0-9_])ipv6_src=([0-9a-fA-F:]+)(?:/(\d+))?(?=[,\s]|$)",
            line,
        )
        m_d6 = re.search(
            r"(?<![A-Za-z0-9_])ipv6_dst=([0-9a-fA-F:]+)(?:/(\d+))?(?=[,\s]|$)",
            line,
        )
        if (
            not matched_family
            and m_s6 is not None
            and m_d6 is not None
            and m_s6.group(2) in (None, "128")
            and m_d6.group(2) in (None, "128")
            and bool(src_v6)
        ):
            s6_ip = _canonical_ip(m_s6.group(1))
            d6_ip = _canonical_ip(m_d6.group(1))
            if s6_ip == src_v6 and (d6_ip, dst_port) in expected_v6:
                matched_family = True

        if not matched_family:
            continue

        key = re.sub(r"\b(duration|n_packets|n_bytes|idle_age)=[^, ]+,?\s*", "", line).strip()
        matched[key] = matched.get(key, 0) + pkts
    return matched


def verify_antrea_or_ovn_evidence(bundle: EvidenceBundle) -> dict[str, Any]:
    """Verify Antrea or OVN-Kubernetes policy-table OpenFlow deltas or ACL verdicts."""
    role_deltas: dict[str, int] = {}
    for role_key, ep, targets in (
        ("worker", bundle.worker, bundle.worker_targets),
        ("proxy", bundle.proxy, bundle.proxy_targets),
    ):
        b_snap, a_snap, t0, t1 = _phase_slice(bundle, role_key)
        b_flows = str(b_snap.get("flows_text") or "")
        a_flows = str(a_snap.get("flows_text") or "")
        if not b_flows.strip() or not a_flows.strip():
            raise CNIObservabilityMissingError(
                f"Missing before/after OpenFlow policy flow snapshot for CNI '{bundle.cni_kind}' ({role_key})."
            )
        verified_tables = resolve_verified_ovs_policy_tables(bundle.cni_kind, b_snap, a_snap)
        acl_logs = list(a_snap.get("acl_logs") or [])

        v4_targets = tuple(t for t in targets if _ip_version(t.ip) == 4)
        v6_targets = tuple(t for t in targets if _ip_version(t.ip) == 6)

        v4_delta = 0
        v6_delta = 0
        for fam_targets, is_v6 in ((v4_targets, False), (v6_targets, True)):
            if not fam_targets:
                continue
            before_map = _extract_ovs_drop_flows(
                b_flows, source=ep, targets=fam_targets, allowed_tables=verified_tables
            )
            after_map = _extract_ovs_drop_flows(
                a_flows, source=ep, targets=fam_targets, allowed_tables=verified_tables
            )
            fam_delta = sum(
                max(0, after_val - before_map.get(flow_key, 0))
                for flow_key, after_val in after_map.items()
            )
            if is_v6:
                v6_delta = fam_delta
            else:
                v4_delta = fam_delta

        v4_acl, v6_acl = (
            _match_flow_log_families(acl_logs, source=ep, targets=targets, t_start=t0, t_end=t1)
            if acl_logs
            else (0, 0)
        )

        _require_family_coverage(
            role_key=role_key,
            cni_label=f"{bundle.cni_kind} OpenFlow/ACL",
            targets=targets,
            v4_hits=v4_delta + v4_acl,
            v6_hits=v6_delta + v6_acl,
        )
        role_deltas[f"{role_key}_v4_flow_drop_delta"] = v4_delta
        role_deltas[f"{role_key}_v6_flow_drop_delta"] = v6_delta
        role_deltas[f"{role_key}_flow_drop_delta"] = v4_delta + v6_delta
        role_deltas[f"{role_key}_acl_verdicts"] = v4_acl + v6_acl

    return {"cni": bundle.cni_kind, **role_deltas}


def _find_kuberouter_pod_chain(rules_text: str, ep: FlowEndpointSpec) -> str | None:
    """Resolve kube-router's pod-specific ``KUBE-POD-FW-<hash>`` chain name."""
    target_comment = f"POD {ep.namespace}/{ep.pod_name}"
    for line in rules_text.splitlines():
        if target_comment in line:
            m = re.search(r"KUBE-POD-FW-[A-Za-z0-9]+", line)
            if m:
                return m.group(0)
        for ip in (ep.ipv4, ep.ipv6):
            if ip and re.search(
                rf"-s\s+{re.escape(ip)}(?:/(?:32|128))?\b.*?-j\s+(KUBE-POD-FW-[A-Za-z0-9]+)", line
            ):
                m = re.search(r"(KUBE-POD-FW-[A-Za-z0-9]+)", line)
                if m:
                    return m.group(1)
            if ip and f"{ip}" in line and "KUBE-POD-FW-" in line:
                m = re.search(r"(KUBE-POD-FW-[A-Za-z0-9]+)", line)
                if m:
                    return m.group(1)
    return None


def verify_kube_router_evidence(bundle: EvidenceBundle) -> dict[str, Any]:
    """Verify kube-router per-pod ``KUBE-POD-FW-<hash>`` DROP delta AND attributable flow verdicts."""
    deltas: dict[str, int] = {}
    for role_key, ep, targets in (
        ("worker", bundle.worker, bundle.worker_targets),
        ("proxy", bundle.proxy, bundle.proxy_targets),
    ):
        b_snap, a_snap, t0, t1 = _phase_slice(bundle, role_key)
        for family, key in (("v4", "rules_v4"), ("v6", "rules_v6")):
            b_txt = str(b_snap.get(key) or "")
            a_txt = str(a_snap.get(key) or "")
            if not b_txt.strip() or not a_txt.strip():
                raise CNIObservabilityMissingError(
                    f"Missing kube-router {family} netfilter rules snapshot ({key})."
                )
            chain = _find_kuberouter_pod_chain(a_txt, ep)
            if chain is None:
                raise CNIAttributionError(
                    f"Cannot resolve pod-specific kube-router chain 'KUBE-POD-FW-*' for "
                    f"{role_key} pod {ep.namespace}/{ep.pod_name} ({family}); failing rather than "
                    "accepting unrelated global DROP counters."
                )
            b_pkts = _extract_iptables_chain_drop_packets(b_txt, chain)
            a_pkts = _extract_iptables_chain_drop_packets(a_txt, chain)
            delta = a_pkts - b_pkts
            if delta <= 0:
                raise CNIAttributionError(
                    f"kube-router chain '{chain}' ({family}) showed zero DROP delta "
                    f"(before={b_pkts}, after={a_pkts})."
                )
            deltas[f"{role_key}_{family}_drop_delta"] = delta

        # P0-18: Generic per-pod DROP counter increase is insufficient without destination-attributable verdicts
        flow_logs = a_snap.get("flow_logs")
        if not isinstance(flow_logs, list) or not flow_logs:
            raise CNIObservabilityMissingError(
                f"kube-router {role_key} per-pod chain DROP counter increased, but required attributable "
                "flow logs / NFLOG verdicts identifying (src_ip, dst_ip, dst_port, timestamp) are missing."
            )
        v4_hits, v6_hits = _match_flow_log_families(
            flow_logs, source=ep, targets=targets, t_start=t0, t_end=t1
        )
        _require_family_coverage(
            role_key=role_key,
            cni_label="kube-router flow_logs",
            targets=targets,
            v4_hits=v4_hits,
            v6_hits=v6_hits,
        )
        deltas[f"{role_key}_v4_flow_hits"] = v4_hits
        deltas[f"{role_key}_v6_flow_hits"] = v6_hits
        deltas[f"{role_key}_flow_hits"] = v4_hits + v6_hits

    return {"cni": "kube-router", **deltas}


def verify_weave_evidence(bundle: EvidenceBundle) -> dict[str, Any]:
    """Weave's shared ``WEAVE-NPC-EGRESS*`` iptables counters are non-attributable; require flow verdicts."""
    verdict_counts: dict[str, int] = {}
    for role_key, ep, targets in (
        ("worker", bundle.worker, bundle.worker_targets),
        ("proxy", bundle.proxy, bundle.proxy_targets),
    ):
        _, a_snap, t0, t1 = _phase_slice(bundle, role_key)
        flow_logs = a_snap.get("flow_logs")
        if not isinstance(flow_logs, list) or not flow_logs:
            raise CNIAttributionError(
                "Weave Net shares global WEAVE-NPC-EGRESS DROP counters across pods without per-pod "
                "isolation; no attributable per-flow NFLOG/LOG drop verdicts were captured, so Weave "
                "fails explicitly rather than accepting unattributable DROP counters."
            )
        v4_hits, v6_hits = _match_flow_log_families(
            flow_logs, source=ep, targets=targets, t_start=t0, t_end=t1
        )
        _require_family_coverage(
            role_key=role_key,
            cni_label="Weave flow_logs",
            targets=targets,
            v4_hits=v4_hits,
            v6_hits=v6_hits,
        )
        verdict_counts[f"{role_key}_verdicts"] = v4_hits + v6_hits
    return {"cni": "weave", **verdict_counts}


def verify_cni_evidence(bundle: EvidenceBundle) -> dict[str, Any]:
    """Dispatch strict P0-16 attributable policy verification by identified CNI."""
    if bundle.cni_kind == "cilium":
        return verify_cilium_evidence(bundle)
    if bundle.cni_kind == "calico":
        return verify_calico_evidence(bundle)
    if bundle.cni_kind in {"antrea", "ovn-kubernetes"}:
        return verify_antrea_or_ovn_evidence(bundle)
    if bundle.cni_kind == "kube-router":
        return verify_kube_router_evidence(bundle)
    if bundle.cni_kind == "weave":
        return verify_weave_evidence(bundle)
    raise CNIUnsupportedError(f"Unsupported CNI for P0-16 verification: {bundle.cni_kind}")


def _bundle_from_dict(data: dict[str, Any]) -> EvidenceBundle:
    """Deserialize JSON evidence bundle emitted by ``verify_linux_egress_isolation.sh``."""
    w = data["worker"]
    p = data["proxy"]
    return EvidenceBundle(
        cni_kind=str(data["cni_kind"]),
        worker=FlowEndpointSpec(
            namespace=str(w["namespace"]),
            pod_name=str(w["pod_name"]),
            node_name=str(w["node_name"]),
            ipv4=str(w["ipv4"]),
            ipv6=str(w["ipv6"]),
            node_iface=str(w.get("node_iface") or ""),
            endpoint_id=str(w.get("endpoint_id") or ""),
        ),
        proxy=FlowEndpointSpec(
            namespace=str(p["namespace"]),
            pod_name=str(p["pod_name"]),
            node_name=str(p["node_name"]),
            ipv4=str(p["ipv4"]),
            ipv6=str(p["ipv6"]),
            node_iface=str(p.get("node_iface") or ""),
            endpoint_id=str(p.get("endpoint_id") or ""),
        ),
        worker_targets=tuple(
            TargetSpec(ip=str(item["ip"]), port=int(item["port"]))
            for item in data["worker_targets"]
        ),
        proxy_targets=tuple(
            TargetSpec(ip=str(item["ip"]), port=int(item["port"])) for item in data["proxy_targets"]
        ),
        t_start_epoch=float(data["t_start_epoch"]),
        t_end_epoch=float(data["t_end_epoch"]),
        before=dict(data.get("before") or {}),
        after=dict(data.get("after") or {}),
        t_worker_start=float(data["t_worker_start"])
        if data.get("t_worker_start") is not None
        else None,
        t_worker_end=float(data["t_worker_end"]) if data.get("t_worker_end") is not None else None,
        t_proxy_start=float(data["t_proxy_start"])
        if data.get("t_proxy_start") is not None
        else None,
        t_proxy_end=float(data["t_proxy_end"]) if data.get("t_proxy_end") is not None else None,
        worker_before=dict(data["worker_before"])
        if data.get("worker_before") is not None
        else None,
        worker_after=dict(data["worker_after"]) if data.get("worker_after") is not None else None,
        proxy_before=dict(data["proxy_before"]) if data.get("proxy_before") is not None else None,
        proxy_after=dict(data["proxy_after"]) if data.get("proxy_after") is not None else None,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint invoked by ``scripts/verify_linux_egress_isolation.sh``."""
    parser = argparse.ArgumentParser(description="PROOFRAIL P0-16 CNI Evidence Verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    id_p = sub.add_parser("identify-cni")
    id_p.add_argument("--input", required=True, help="JSON file with pods & node /etc/cni/net.d")

    ev_p = sub.add_parser("verify-evidence")
    ev_p.add_argument("--input", required=True, help="JSON file with before/after evidence bundle")

    args = parser.parse_args(argv)
    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))

    try:
        if args.cmd == "identify-cni":
            res = identify_cni_from_node_evidence(
                required_nodes=list(payload["required_nodes"]),
                pods=list(payload["pods"]),
                node_conflists=dict(payload["node_conflists"]),
                node_agent_versions=dict(payload.get("node_agent_versions") or {}),
            )
            print(
                json.dumps(
                    {
                        "cni_kind": res.cni_kind,
                        "version": res.version,
                        "agent_pods_by_node": {
                            k: list(v) for k, v in res.agent_pods_by_node.items()
                        },
                        "conflist_types": list(res.conflist_types),
                    }
                )
            )
            return 0

        bundle = _bundle_from_dict(payload)
        summary = verify_cni_evidence(bundle)
        print(json.dumps(summary))
        return 0
    except CNIVerificationError as exc:
        print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
