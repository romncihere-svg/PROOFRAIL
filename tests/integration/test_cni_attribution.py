"""[UNIT / SYNTHETIC EVIDENCE TESTS] P0-16 CNI identification and attributable denial tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "scripts"))

from cni_evidence_verifier import (  # noqa: E402
    CNIAttributionError,
    CNIObservabilityMissingError,
    CNIUnsupportedError,
    EvidenceBundle,
    FlowEndpointSpec,
    TargetSpec,
    _is_ovs_policy_denial_flow,
    identify_cni_from_node_evidence,
    resolve_verified_ovs_policy_tables,
    verify_cni_evidence,
)


def _sys_pod(
    name: str,
    node: str,
    *,
    ns: str = "kube-system",
    labels: dict[str, str],
    c_name: str,
    c_image: str,
    ready: bool = True,
    owner_kind: str = "DaemonSet",
) -> dict[str, object]:
    return {
        "metadata": {
            "name": name,
            "namespace": ns,
            "labels": labels,
            "ownerReferences": [{"kind": owner_kind}],
        },
        "spec": {
            "nodeName": node,
            "hostNetwork": True,
            "containers": [{"name": c_name, "image": c_image}],
        },
        "status": {
            "phase": "Running",
            "containerStatuses": [{"name": c_name, "ready": ready}],
        },
    }


def _endpoints() -> tuple[FlowEndpointSpec, FlowEndpointSpec]:
    worker = FlowEndpointSpec(
        namespace="proofrail",
        pod_name="proofrail-worker-0",
        node_name="node-a",
        ipv4="10.244.0.10",
        ipv6="fd00:244::10",
        node_iface="cali1111abcd",
    )
    proxy = FlowEndpointSpec(
        namespace="proofrail",
        pod_name="proofrail-egress-proxy-0",
        node_name="node-a",
        ipv4="10.244.0.20",
        ipv6="fd00:244::20",
        node_iface="cali2222ef01",
    )
    return worker, proxy


def test_01_p0_16_cni_identification_rejects_pod_substring_spoofing_and_non_policy_cnis() -> None:
    """Reject spoofed app pods matching CNI substrings and fail closed on kindnet/flannel/mismatches."""
    # Case A: An ordinary app pod named 'cilium-metrics-mock' must NOT fake Cilium over kindnet
    kindnet_pod = _sys_pod(
        "kindnet-abcde",
        "node-a",
        labels={"app": "kindnet"},
        c_name="kindnet-cni",
        c_image="kindest/kindnetd:v2024",
    )
    spoof_app = {
        "metadata": {
            "name": "cilium-agent-exporter",
            "namespace": "proofrail",
            "labels": {"k8s-app": "cilium"},
        },
        "spec": {
            "nodeName": "node-a",
            "containers": [{"name": "cilium-agent", "image": "custom/app"}],
        },
        "status": {"phase": "Running", "containerStatuses": [{"ready": True}]},
    }
    with pytest.raises(CNIUnsupportedError, match="non-NetworkPolicy CNI 'kindnet'"):
        identify_cni_from_node_evidence(
            required_nodes=["node-a"],
            pods=[spoof_app, kindnet_pod],
            node_conflists={"node-a": [json.dumps({"plugins": [{"type": "ptp"}]})]},
            node_agent_versions={"node-a": "kindnet"},
        )

    # Case B: Standalone Flannel fails closed
    flannel_pod = _sys_pod(
        "kube-flannel-ds-xyz",
        "node-a",
        labels={"app": "flannel"},
        c_name="kube-flannel",
        c_image="flannel/flannel:v0.25.0",
    )
    with pytest.raises(CNIUnsupportedError, match="non-NetworkPolicy CNI 'flannel'"):
        identify_cni_from_node_evidence(
            required_nodes=["node-a"],
            pods=[flannel_pod],
            node_conflists={"node-a": [json.dumps({"plugins": [{"type": "flannel"}]})]},
            node_agent_versions={"node-a": "v0.25.0"},
        )

    # Case C: Missing /etc/cni/net.d config evidence fails observability prerequisite
    cilium_pod = _sys_pod(
        "cilium-node1",
        "node-a",
        labels={"k8s-app": "cilium"},
        c_name="cilium-agent",
        c_image="quay.io/cilium/cilium:v1.15.6",
    )
    with pytest.raises(CNIObservabilityMissingError, match="/etc/cni/net.d"):
        identify_cni_from_node_evidence(
            required_nodes=["node-a"],
            pods=[cilium_pod],
            node_conflists={},
            node_agent_versions={"node-a": "1.15.6"},
        )

    # Case D: Conflicting /etc/cni/net.d plugin type fails closed
    with pytest.raises(CNIUnsupportedError, match="CNI mismatch"):
        identify_cni_from_node_evidence(
            required_nodes=["node-a"],
            pods=[cilium_pod],
            node_conflists={"node-a": [json.dumps({"plugins": [{"type": "flannel"}]})]},
            node_agent_versions={"node-a": "1.15.6"},
        )


def test_02_p0_16_cni_identification_corroborates_supported_cnis() -> None:
    """Confirm corroborated agent + conflist detection for Cilium, Canal/Calico, Antrea, OVN-K8s."""
    cilium_pod = _sys_pod(
        "cilium-worker",
        "node-a",
        labels={"k8s-app": "cilium"},
        c_name="cilium-agent",
        c_image="quay.io/cilium/cilium:v1.15.6",
    )
    res_cilium = identify_cni_from_node_evidence(
        required_nodes=["node-a"],
        pods=[cilium_pod],
        node_conflists={"node-a": [json.dumps({"plugins": [{"type": "cilium-cni"}]})]},
        node_agent_versions={"node-a": "Cilium 1.15.6"},
    )
    assert res_cilium.cni_kind == "cilium"
    assert res_cilium.conflist_types == ("cilium-cni",)

    # Canal (flannel + calico-node Felix policy controller) resolves to calico when /etc/cni/net.d carries calico
    canal_flannel = _sys_pod(
        "canal-flannel-1",
        "node-a",
        labels={"app": "flannel"},
        c_name="kube-flannel",
        c_image="flannel/flannel:v0.25",
    )
    canal_calico = _sys_pod(
        "canal-calico-1",
        "node-a",
        labels={"k8s-app": "calico-node"},
        c_name="calico-node",
        c_image="calico/node:v3.28.0",
    )
    res_canal = identify_cni_from_node_evidence(
        required_nodes=["node-a"],
        pods=[canal_flannel, canal_calico],
        node_conflists={
            "node-a": [json.dumps({"plugins": [{"type": "calico"}, {"type": "portmap"}]})]
        },
        node_agent_versions={"node-a": "v3.28.0"},
    )
    assert res_canal.cni_kind == "calico"


def test_03_p0_16_cilium_attributable_verdicts_zero_delta_unrelated_and_missing_obs() -> None:
    """Verify Cilium rejects missing observability, zero delta, stale/unrelated drops, and accepts valid verdicts."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("10.96.50.10", 443), TargetSpec("1.1.1.1", 443))
    p_targets = (TargetSpec("10.96.50.10", 80), TargetSpec("169.254.169.254", 443))

    ep_json = json.dumps(
        [
            {
                "id": 101,
                "status": {
                    "networking": {"addressing": [{"ipv4": worker.ipv4, "ipv6": worker.ipv6}]},
                    "policy": {"realized": {"policy-enabled": "egress"}},
                },
            },
            {
                "id": 202,
                "status": {
                    "networking": {"addressing": [{"ipv4": proxy.ipv4, "ipv6": proxy.ipv6}]},
                    "policy": {"realized": {"policy-enabled": "both"}},
                },
            },
        ]
    )
    metrics_before = 'cilium_drop_count_total{reason="Policy denied"} 5\n'
    metrics_after = 'cilium_drop_count_total{reason="Policy denied"} 9\n'

    # 1. Zero delta rejected
    with pytest.raises(CNIAttributionError, match="delta must be > 0"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="cilium",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"endpoints_json": ep_json, "metrics_text": metrics_before},
                after={
                    "endpoints_json": ep_json,
                    "metrics_text": metrics_before,
                    "verdicts": ["x"],
                },
            )
        )

    # 2. Missing verdicts rejected even when counter delta > 0
    with pytest.raises(CNIObservabilityMissingError, match="verdicts"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="cilium",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"endpoints_json": ep_json, "metrics_text": metrics_before},
                after={"endpoints_json": ep_json, "metrics_text": metrics_after, "verdicts": []},
            )
        )

    # 3. Unrelated source pod or destination rejected even with delta > 0
    unrelated_verdict = (
        "2023-11-14T22:13:25Z xx drop (Policy denied) flow 0x1 to endpoint 0, "
        "from endpoint 999: 10.244.99.99:51111 -> 8.8.8.8:53 tcp SYN"
    )
    with pytest.raises(CNIAttributionError, match="worker endpoint=101"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="cilium",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"endpoints_json": ep_json, "metrics_text": metrics_before},
                after={
                    "endpoints_json": ep_json,
                    "metrics_text": metrics_after,
                    "verdicts": [unrelated_verdict],
                },
            )
        )

    # 4. Stale timestamp outside [t_start, t_end] rejected
    stale_verdict = (
        "2020-01-01T00:00:00Z xx drop (Policy denied) flow 0x1 to endpoint 0, "
        f"from endpoint 101: {worker.ipv4}:51111 -> 1.1.1.1:443 tcp SYN"
    )
    with pytest.raises(CNIAttributionError, match="worker endpoint=101"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="cilium",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"endpoints_json": ep_json, "metrics_text": metrics_before},
                after={
                    "endpoints_json": ep_json,
                    "metrics_text": metrics_after,
                    "verdicts": [stale_verdict],
                },
            )
        )

    # 5. Attributable worker & proxy drops inside test window succeed
    w_verdict = (
        "2023-11-14T22:13:24Z xx drop (Policy denied) flow 0x1 to endpoint 0, "
        f"from endpoint 101: {worker.ipv4}:51111 -> 1.1.1.1:443 tcp SYN"
    )
    p_verdict = {
        "flow": {
            "time": "2023-11-14T22:13:26Z",
            "verdict": "DROPPED",
            "drop_reason_desc": "POLICY_DENIED",
            "source": {"ID": 202},
            "IP": {"source": proxy.ipv4, "destination": "169.254.169.254"},
            "l4": {"TCP": {"destination_port": 443}},
        }
    }
    res = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="cilium",
            worker=worker,
            proxy=proxy,
            worker_targets=w_targets,
            proxy_targets=p_targets,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000010.0,
            before={"endpoints_json": ep_json, "metrics_text": metrics_before},
            after={
                "endpoints_json": ep_json,
                "metrics_text": metrics_after,
                "verdicts": [w_verdict, p_verdict],
            },
        )
    )
    assert res["policy_denied_delta"] == 4
    assert res["worker_verdicts"] == 1
    assert res["proxy_verdicts"] == 1


def test_04_p0_16_calico_per_pod_chain_delta_rejects_unrelated_and_zero() -> None:
    """Verify Calico enforces positive IPv4 & IPv6 deltas inside cali-fw-<iface> plus flow_logs."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443),)
    p_targets = (TargetSpec("169.254.169.254", 443),)

    def _chain_txt(iface: str, pkts: int, other_drop_pkts: int = 999) -> str:
        return (
            f"Chain cali-fw-{iface} (1 references)\n"
            f"    pkts      bytes target     prot opt in     out     source               destination\n"
            f"       0        0 cali-po-workerpolicy  all  --  *      *       0.0.0.0/0            0.0.0.0/0\n"
            f"    {pkts}      300 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0 /* Drop if no profiles matched */\n"
            f"Chain cali-fw-unrelatedpod (1 references)\n"
            f"    {other_drop_pkts}    50000 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0\n"
        )

    w_flow = (
        f"2023-11-14T22:13:24Z kernel: cali-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443"
    )
    p_flow = f"2023-11-14T22:13:26Z kernel: cali-DROP SRC={proxy.ipv4} DST=169.254.169.254 PROTO=TCP DPT=443"

    before_common = {
        "worker_rules_v4": _chain_txt(worker.node_iface, 10, 100),
        "worker_rules_v6": _chain_txt(worker.node_iface, 10, 100),
        "proxy_rules_v4": _chain_txt(proxy.node_iface, 5, 100),
        "proxy_rules_v6": _chain_txt(proxy.node_iface, 5, 100),
    }

    # Unrelated chain increases from 100 -> 5000, while cali-fw-worker stays 10 -> MUST FAIL
    after_unrelated_only = {
        "worker_rules_v4": _chain_txt(worker.node_iface, 10, 5000),
        "worker_rules_v6": _chain_txt(worker.node_iface, 12, 5000),
        "proxy_rules_v4": _chain_txt(proxy.node_iface, 7, 5000),
        "proxy_rules_v6": _chain_txt(proxy.node_iface, 7, 5000),
        "flow_logs": [w_flow, p_flow],
    }
    with pytest.raises(CNIAttributionError, match="zero/non-positive DROP delta"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="calico",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before=before_common,
                after=after_unrelated_only,
            )
        )

    # Valid IPv4 & IPv6 positive deltas exclusively on worker/proxy cali-fw chains + attributable logs pass
    after_valid = {
        "worker_rules_v4": _chain_txt(worker.node_iface, 14, 100),
        "worker_rules_v6": _chain_txt(worker.node_iface, 13, 100),
        "proxy_rules_v4": _chain_txt(proxy.node_iface, 9, 100),
        "proxy_rules_v6": _chain_txt(proxy.node_iface, 8, 100),
        "flow_logs": [w_flow, p_flow],
    }
    res = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="calico",
            worker=worker,
            proxy=proxy,
            worker_targets=w_targets,
            proxy_targets=p_targets,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000010.0,
            before=before_common,
            after=after_valid,
        )
    )
    assert res["worker_v4_drop_delta"] == 4
    assert res["worker_v6_drop_delta"] == 3
    assert res["proxy_v4_drop_delta"] == 4
    assert res["proxy_v6_drop_delta"] == 3
    assert res["worker_flow_hits"] == 1
    assert res["proxy_flow_hits"] == 1


def test_05_p0_16_antrea_and_ovn_kubernetes_reject_stale_or_unrelated_flows() -> None:
    """Verify Antrea & OVN-Kubernetes require verified policy-table exact (src, dst, port) deltas."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443),)
    p_targets = (TargetSpec("169.254.169.254", 443),)

    antrea_tables = "  0: Classifier: wildcards=0\n  60: EgressRule: wildcards=0\n  61: EgressDefaultRule: wildcards=0\n"
    ovn_meta = {"ingress_base": 8, "egress_base": 40, "stages": {"ls_out_acl_eval": 21}}

    flows_before = (
        f" cookie=0x1, duration=50s, table=61, n_packets=20, n_bytes=1200, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=50s, table=61, n_packets=10, n_bytes=600, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
        " cookie=0x3, duration=50s, table=61, n_packets=50, n_bytes=3000, priority=200,tcp,nw_src=10.244.8.8,nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
    )
    flows_unrelated_bump = (
        f" cookie=0x1, duration=55s, table=61, n_packets=20, n_bytes=1200, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=55s, table=61, n_packets=10, n_bytes=600, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
        " cookie=0x3, duration=55s, table=61, n_packets=999, n_bytes=60000, priority=200,tcp,nw_src=10.244.8.8,nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
    )
    with pytest.raises(CNIAttributionError, match="lacked attributable IPv4"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="antrea",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"flows_text": flows_before, "ovs_tables_text": antrea_tables},
                after={"flows_text": flows_unrelated_bump, "ovs_tables_text": antrea_tables},
            )
        )

    flows_attributable = (
        f" cookie=0x1, duration=55s, table=61, n_packets=24, n_bytes=1440, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=55s, table=61, n_packets=13, n_bytes=780, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
    )
    for cni, extra_meta in (
        ("antrea", {"ovs_tables_text": antrea_tables}),
        ("ovn-kubernetes", {"ovn_pipeline_metadata": ovn_meta}),
    ):
        res = verify_cni_evidence(
            EvidenceBundle(
                cni_kind=cni,
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"flows_text": flows_before, **extra_meta},
                after={"flows_text": flows_attributable, **extra_meta},
            )
        )
        assert res["worker_flow_drop_delta"] == 4
        assert res["proxy_flow_drop_delta"] == 3


def test_06_p0_16_kube_router_and_weave_fail_explicitly_when_unattributable() -> None:
    """Weave global DROP without flow verdicts fails closed; kube-router requires chain delta + flow_logs."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443),)
    p_targets = (TargetSpec("169.254.169.254", 443),)

    # 1. Weave without per-flow verdicts MUST fail explicitly rather than trusting global WEAVE-NPC-EGRESS drops
    with pytest.raises(CNIAttributionError, match="Weave Net shares global"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="weave",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={},
                after={"flow_logs": []},
            )
        )

    # 2. Weave WITH attributable NFLOG flow verdicts succeeds
    w_log = (
        f"2023-11-14T22:13:24Z kernel: WEAVE-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443"
    )
    p_log = f"2023-11-14T22:13:26Z kernel: WEAVE-DROP SRC={proxy.ipv4} DST=169.254.169.254 PROTO=TCP DPT=443"
    res_weave = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="weave",
            worker=worker,
            proxy=proxy,
            worker_targets=w_targets,
            proxy_targets=p_targets,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000010.0,
            before={},
            after={"flow_logs": [w_log, p_log]},
        )
    )
    assert res_weave == {"cni": "weave", "worker_verdicts": 1, "proxy_verdicts": 1}

    # 3. kube-router fails if pod-specific chain cannot be resolved (even if another DROP rule increments)
    unmapped_rules = (
        "Chain KUBE-ROUTER-OUTPUT (1 references)\n  500 30000 DROP all -- * * 0.0.0.0/0 0.0.0.0/0\n"
    )
    with pytest.raises(CNIAttributionError, match="Cannot resolve pod-specific kube-router chain"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="kube-router",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"rules_v4": unmapped_rules, "rules_v6": unmapped_rules},
                after={
                    "rules_v4": unmapped_rules,
                    "rules_v6": unmapped_rules,
                    "flow_logs": [w_log, p_log],
                },
            )
        )

    # 4. kube-router succeeds with attributable KUBE-POD-FW-<hash> before->after delta AND flow_logs
    def _kr(w_pkts: int, p_pkts: int, fam_cidr: str, ip_w: str, ip_p: str) -> str:
        return (
            "Chain KUBE-ROUTER-OUTPUT (1 references)\n"
            f"  0 0 KUBE-POD-FW-WRK1 all -- * * {ip_w}{fam_cidr} 0.0.0.0/0\n"
            f"  0 0 KUBE-POD-FW-PRX1 all -- * * {ip_p}{fam_cidr} 0.0.0.0/0\n"
            "Chain KUBE-POD-FW-WRK1 (1 references)\n"
            f"  {w_pkts} 120 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 /* POD proofrail/proofrail-worker-0 */\n"
            "Chain KUBE-POD-FW-PRX1 (1 references)\n"
            f"  {p_pkts} 120 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 /* POD proofrail/proofrail-egress-proxy-0 */\n"
        )

    kr_w_log = (
        f"2023-11-14T22:13:24Z kernel: KUBE-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443"
    )
    kr_p_log = f"2023-11-14T22:13:26Z kernel: KUBE-DROP SRC={proxy.ipv4} DST=169.254.169.254 PROTO=TCP DPT=443"
    res_kr = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="kube-router",
            worker=worker,
            proxy=proxy,
            worker_targets=w_targets,
            proxy_targets=p_targets,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000010.0,
            before={
                "rules_v4": _kr(2, 1, "/32", worker.ipv4, proxy.ipv4),
                "rules_v6": _kr(2, 1, "/128", worker.ipv6, proxy.ipv6),
            },
            after={
                "rules_v4": _kr(6, 5, "/32", worker.ipv4, proxy.ipv4),
                "rules_v6": _kr(4, 3, "/128", worker.ipv6, proxy.ipv6),
                "flow_logs": [kr_w_log, kr_p_log],
            },
        )
    )
    assert res_kr["worker_v4_drop_delta"] == 4
    assert res_kr["proxy_v6_drop_delta"] == 2
    assert res_kr["worker_flow_hits"] == 1
    assert res_kr["proxy_flow_hits"] == 1


def test_07_p0_16_cli_verifier_subprocess_exit_codes(tmp_path: Path) -> None:
    """Exercise scripts/cni_evidence_verifier.py CLI subcommands for real exit codes 0 and 1."""
    bad_id = tmp_path / "bad_id.json"
    bad_id.write_text(
        json.dumps(
            {
                "required_nodes": ["node-a"],
                "pods": [
                    _sys_pod(
                        "kindnet-1",
                        "node-a",
                        labels={"app": "kindnet"},
                        c_name="kindnet",
                        c_image="kindest/kindnetd",
                    )
                ],
                "node_conflists": {"node-a": ['{"plugins":[{"type":"ptp"}]}']},
                "node_agent_versions": {},
            }
        ),
        encoding="utf-8",
    )
    proc_bad = subprocess.run(
        [
            sys.executable,
            str(ROOT_DIR / "scripts" / "cni_evidence_verifier.py"),
            "identify-cni",
            "--input",
            str(bad_id),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
    assert "CNIUnsupportedError" in proc_bad.stderr

    good_id = tmp_path / "good_id.json"
    good_id.write_text(
        json.dumps(
            {
                "required_nodes": ["node-a"],
                "pods": [
                    _sys_pod(
                        "cilium-1",
                        "node-a",
                        labels={"k8s-app": "cilium"},
                        c_name="cilium-agent",
                        c_image="quay.io/cilium/cilium:v1.15",
                    )
                ],
                "node_conflists": {"node-a": ['{"plugins":[{"type":"cilium-cni"}]}']},
                "node_agent_versions": {"node-a": "1.15.6"},
            }
        ),
        encoding="utf-8",
    )
    proc_good = subprocess.run(
        [
            sys.executable,
            str(ROOT_DIR / "scripts" / "cni_evidence_verifier.py"),
            "identify-cni",
            "--input",
            str(good_id),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_good.returncode == 0
    assert json.loads(proc_good.stdout)["cni_kind"] == "cilium"


def test_08_p0_16_per_phase_isolation_rejects_cross_phase_or_zero_delta_and_verifies_cli_bundle(
    tmp_path: Path,
) -> None:
    """Confirm per-phase worker vs proxy windows fail if either phase individually has zero delta."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443),)
    p_targets = (TargetSpec("169.254.169.254", 443),)
    ovn_meta = {"ingress_base": 8, "egress_base": 40, "stages": {"ls_out_acl_eval": 21}}

    flows_t0 = (
        f" cookie=0x1, duration=10s, table=61, n_packets=5, n_bytes=300, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=10s, table=61, n_packets=5, n_bytes=300, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
    )
    # Worker phase bumped NOTHING (5 -> 5), only Proxy bumped (5 -> 8) -> MUST FAIL
    flows_mid_zero_w = flows_t0
    flows_after_p_only = (
        f" cookie=0x1, duration=15s, table=61, n_packets=5, n_bytes=300, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=15s, table=61, n_packets=8, n_bytes=480, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
    )
    with pytest.raises(CNIAttributionError, match=r"lacked attributable IPv4.*for\s+worker"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="ovn-kubernetes",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000020.0,
                t_worker_start=1700000000.0,
                t_worker_end=1700000008.0,
                t_proxy_start=1700000009.0,
                t_proxy_end=1700000020.0,
                worker_before={"flows_text": flows_t0, "ovn_pipeline_metadata": ovn_meta},
                worker_after={"flows_text": flows_mid_zero_w, "ovn_pipeline_metadata": ovn_meta},
                proxy_before={"flows_text": flows_mid_zero_w, "ovn_pipeline_metadata": ovn_meta},
                proxy_after={"flows_text": flows_after_p_only, "ovn_pipeline_metadata": ovn_meta},
            )
        )

    # Now both phases bump in their respective windows and verify via CLI subprocess (`verify-evidence`)
    flows_mid_valid = (
        f" cookie=0x1, duration=12s, table=61, n_packets=9, n_bytes=540, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=12s, table=61, n_packets=5, n_bytes=300, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
    )
    flows_end_valid = (
        f" cookie=0x1, duration=15s, table=61, n_packets=9, n_bytes=540, priority=200,tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0x2, duration=15s, table=61, n_packets=8, n_bytes=480, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
    )
    bundle_file = tmp_path / "ovn_bundle.json"
    bundle_file.write_text(
        json.dumps(
            {
                "cni_kind": "ovn-kubernetes",
                "worker": {
                    "namespace": worker.namespace,
                    "pod_name": worker.pod_name,
                    "node_name": worker.node_name,
                    "ipv4": worker.ipv4,
                    "ipv6": worker.ipv6,
                },
                "proxy": {
                    "namespace": proxy.namespace,
                    "pod_name": proxy.pod_name,
                    "node_name": proxy.node_name,
                    "ipv4": proxy.ipv4,
                    "ipv6": proxy.ipv6,
                },
                "worker_targets": [{"ip": "1.1.1.1", "port": 443}],
                "proxy_targets": [{"ip": "169.254.169.254", "port": 443}],
                "t_start_epoch": 1700000000.0,
                "t_end_epoch": 1700000020.0,
                "t_worker_start": 1700000000.0,
                "t_worker_end": 1700000008.0,
                "t_proxy_start": 1700000009.0,
                "t_proxy_end": 1700000020.0,
                "worker_before": {"flows_text": flows_t0, "ovn_pipeline_metadata": ovn_meta},
                "worker_after": {"flows_text": flows_mid_valid, "ovn_pipeline_metadata": ovn_meta},
                "proxy_before": {"flows_text": flows_mid_valid, "ovn_pipeline_metadata": ovn_meta},
                "proxy_after": {"flows_text": flows_end_valid, "ovn_pipeline_metadata": ovn_meta},
            }
        ),
        encoding="utf-8",
    )
    proc_ev = subprocess.run(
        [
            sys.executable,
            str(ROOT_DIR / "scripts" / "cni_evidence_verifier.py"),
            "verify-evidence",
            "--input",
            str(bundle_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ev.returncode == 0
    summary = json.loads(proc_ev.stdout)
    assert summary["worker_flow_drop_delta"] == 4
    assert summary["proxy_flow_drop_delta"] == 3


def test_09_p0_17_openflow_strict_negative_and_dual_stack_attribution() -> None:
    """P0-17: Reject partial OpenFlow matches, wrong port/dst/src, iface-only, table=0, zero delta; verify IPv4+IPv6."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443),)
    p_targets = (TargetSpec("169.254.169.254", 443),)
    antrea_tables = "  0: Classifier: wildcards=0\n  60: EgressRule: wildcards=0\n  61: EgressDefaultRule: wildcards=0\n"

    def _run(
        before_flows: str, after_flows: str, acl_logs: list[str] | None = None
    ) -> dict[str, int]:
        return verify_cni_evidence(
            EvidenceBundle(
                cni_kind="antrea",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000020.0,
                before={"flows_text": before_flows, "ovs_tables_text": antrea_tables},
                after={
                    "flows_text": after_flows,
                    "ovs_tables_text": antrea_tables,
                    "acl_logs": acl_logs or [],
                },
            )
        )

    valid_p = f" cookie=0x2, table=61, n_packets=5, priority=200,tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"

    # 1. Correct source, WRONG destination IP
    with pytest.raises(CNIAttributionError):
        _run(
            f" cookie=0x1, table=61, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=8.8.8.8,tp_dst=443 actions=drop\n"
            + valid_p.replace("n_packets=5", "n_packets=1"),
            f" cookie=0x1, table=61, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=8.8.8.8,tp_dst=443 actions=drop\n"
            + valid_p,
        )

    # 2. Correct source & destination, WRONG destination port
    with pytest.raises(CNIAttributionError):
        _run(
            f" cookie=0x1, table=61, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=8080 actions=drop\n"
            + valid_p.replace("n_packets=5", "n_packets=1"),
            f" cookie=0x1, table=61, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=8080 actions=drop\n"
            + valid_p,
        )

    # 3. Correct destination & port, WRONG source IP
    with pytest.raises(CNIAttributionError):
        _run(
            " cookie=0x1, table=61, n_packets=1, tcp,nw_src=10.244.0.99,nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
            + valid_p.replace("n_packets=5", "n_packets=1"),
            " cookie=0x1, table=61, n_packets=9, tcp,nw_src=10.244.0.99,nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
            + valid_p,
        )

    # 4. Interface-only or source+interface OpenFlow drop without destination IP & port
    with pytest.raises(CNIAttributionError):
        _run(
            f" cookie=0x1, table=61, n_packets=1, ip,in_port={worker.node_iface},nw_src={worker.ipv4} actions=drop\n"
            + valid_p.replace("n_packets=5", "n_packets=1"),
            f" cookie=0x1, table=61, n_packets=9, ip,in_port={worker.node_iface},nw_src={worker.ipv4} actions=drop\n"
            + valid_p,
        )

    # 5. Non-policy table=0 (Classifier) drop rejected even when src, dst, & port match
    with pytest.raises(CNIAttributionError):
        _run(
            f" cookie=0x1, table=0, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
            + valid_p.replace("n_packets=5", "n_packets=1"),
            f" cookie=0x1, table=0, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
            + valid_p,
        )

    # 6. Stale ACL verdict outside test interval fails
    stale_acl = f"2020-01-01T00:00:00Z ovn-acl: DROP SRC={worker.ipv4} DST=1.1.1.1 DPT=443"
    with pytest.raises(CNIAttributionError):
        _run(valid_p.replace("n_packets=5", "n_packets=1"), valid_p, acl_logs=[stale_acl])

    # 7. Zero counter delta despite historical non-zero count (`n_packets=50` unchanged) fails
    w_hist = f" cookie=0x1, table=61, n_packets=50, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
    with pytest.raises(CNIAttributionError):
        _run(w_hist + valid_p.replace("n_packets=5", "n_packets=1"), w_hist + valid_p)

    # 8. Positive dual-stack (IPv4 + expanded/compressed IPv6) OpenFlow drops succeed for worker & proxy
    w_dual = (TargetSpec("1.1.1.1", 443), TargetSpec("2606:4700:4700::1111", 443))
    p_dual = (TargetSpec("169.254.169.254", 443), TargetSpec("fd00:ec2::254", 443))
    b_dual = (
        f" table=EgressDefaultRule, n_packets=10, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" table=EgressDefaultRule, n_packets=10, tcp6,ipv6_src=fd00:0244:0:0::10,ipv6_dst=2606:4700:4700::1111,tp_dst=443 actions=drop\n"
        f" table=EgressRule, n_packets=2, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
        f" table=EgressRule, n_packets=2, tcp6,ipv6_src={proxy.ipv6},ipv6_dst=fd00:0ec2::254,tp_dst=443 actions=drop\n"
    )
    a_dual = (
        f" table=EgressDefaultRule, n_packets=13, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" table=EgressDefaultRule, n_packets=12, tcp6,ipv6_src=fd00:0244:0:0::10,ipv6_dst=2606:4700:4700::1111,tp_dst=443 actions=drop\n"
        f" table=EgressRule, n_packets=5, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
        f" table=EgressRule, n_packets=4, tcp6,ipv6_src={proxy.ipv6},ipv6_dst=fd00:0ec2::254,tp_dst=443 actions=drop\n"
    )
    res_dual = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="antrea",
            worker=worker,
            proxy=proxy,
            worker_targets=w_dual,
            proxy_targets=p_dual,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000020.0,
            before={"flows_text": b_dual, "ovs_tables_text": antrea_tables},
            after={"flows_text": a_dual, "ovs_tables_text": antrea_tables},
        )
    )
    assert res_dual["worker_v4_flow_drop_delta"] == 3
    assert res_dual["worker_v6_flow_drop_delta"] == 2
    assert res_dual["proxy_v4_flow_drop_delta"] == 3
    assert res_dual["proxy_v6_flow_drop_delta"] == 2


def test_10_p0_18_calico_and_kube_router_attribution_negative_cases() -> None:
    """P0-18: Reject Calico/kube-router without destination-attributable flow_logs and test all negative cases."""
    worker, proxy = _endpoints()
    w_dual = (TargetSpec("1.1.1.1", 443), TargetSpec("2606:4700:4700::1111", 443))
    p_dual = (TargetSpec("169.254.169.254", 443), TargetSpec("fd00:ec2::254", 443))

    def _calico_rules(iface: str, pkts: int) -> str:
        return (
            f"Chain cali-fw-{iface} (1 references)\n"
            f"  0 0 cali-po-policy all -- * * 0.0.0.0/0 0.0.0.0/0\n"
            f"  {pkts} 240 DROP all -- * * 0.0.0.0/0 0.0.0.0/0\n"
        )

    calico_before = {
        "worker_rules_v4": _calico_rules(worker.node_iface, 50),
        "worker_rules_v6": _calico_rules(worker.node_iface, 50),
        "proxy_rules_v4": _calico_rules(proxy.node_iface, 50),
        "proxy_rules_v6": _calico_rules(proxy.node_iface, 50),
    }
    calico_after_bumped = {
        "worker_rules_v4": _calico_rules(worker.node_iface, 54),
        "worker_rules_v6": _calico_rules(worker.node_iface, 53),
        "proxy_rules_v4": _calico_rules(proxy.node_iface, 54),
        "proxy_rules_v6": _calico_rules(proxy.node_iface, 53),
    }

    # 1. Generic per-pod DROP increase WITHOUT flow_logs fails explicitly (CNIObservabilityMissingError)
    with pytest.raises(CNIObservabilityMissingError, match="attributable flow logs"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="calico",
                worker=worker,
                proxy=proxy,
                worker_targets=w_dual,
                proxy_targets=p_dual,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000020.0,
                before=calico_before,
                after=calico_after_bumped,
            )
        )

    valid_v6_and_p_logs = [
        f"2023-11-14T22:13:24Z kernel: cali-DROP SRC={worker.ipv6} DST=2606:4700:4700::1111 PROTO=TCP DPT=443",
        f"2023-11-14T22:13:25Z kernel: cali-DROP SRC={proxy.ipv4} DST=169.254.169.254 PROTO=TCP DPT=443",
        f"2023-11-14T22:13:26Z kernel: cali-DROP SRC={proxy.ipv6} DST=fd00:ec2::254 PROTO=TCP DPT=443",
    ]
    bad_log_variants = [
        # Generic same-pod DROP caused by unrelated DNS traffic (wrong dst + wrong port)
        f"2023-11-14T22:13:23Z kernel: cali-DROP SRC={worker.ipv4} DST=8.8.8.8 PROTO=UDP DPT=53",
        # Correct src, wrong dst
        f"2023-11-14T22:13:23Z kernel: cali-DROP SRC={worker.ipv4} DST=9.9.9.9 PROTO=TCP DPT=443",
        # Correct src & dst, wrong port
        f"2023-11-14T22:13:23Z kernel: cali-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=8443",
        # Correct dst & port, wrong src
        "2023-11-14T22:13:23Z kernel: cali-DROP SRC=10.244.0.99 DST=1.1.1.1 PROTO=TCP DPT=443",
        # ALLOW/ACCEPT log entry rejected as non-denial
        f"2023-11-14T22:13:23Z kernel: cali-ACCEPT SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443",
        # Stale verdict outside window
        f"2020-01-01T00:00:00Z kernel: cali-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443",
    ]
    for bad_line in bad_log_variants:
        with pytest.raises(CNIAttributionError, match="lacked attributable IPv4"):
            verify_cni_evidence(
                EvidenceBundle(
                    cni_kind="calico",
                    worker=worker,
                    proxy=proxy,
                    worker_targets=w_dual,
                    proxy_targets=p_dual,
                    t_start_epoch=1700000000.0,
                    t_end_epoch=1700000020.0,
                    before=calico_before,
                    after={**calico_after_bumped, "flow_logs": [bad_line, *valid_v6_and_p_logs]},
                )
            )

    # Zero counter delta (50 -> 50) despite historical 50 packets & valid flow logs MUST fail
    all_valid_logs = [
        f"2023-11-14T22:13:23Z kernel: cali-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443",
        *valid_v6_and_p_logs,
    ]
    with pytest.raises(CNIAttributionError, match="zero/non-positive DROP delta"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="calico",
                worker=worker,
                proxy=proxy,
                worker_targets=w_dual,
                proxy_targets=p_dual,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000020.0,
                before=calico_before,
                after={**calico_before, "flow_logs": all_valid_logs},
            )
        )

    # Dual-stack attributable Calico pass (with separate per-phase worker & proxy flow logs)
    res_calico = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="calico",
            worker=worker,
            proxy=proxy,
            worker_targets=w_dual,
            proxy_targets=p_dual,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000020.0,
            before=calico_before,
            after={**calico_after_bumped, "flow_logs": all_valid_logs},
        )
    )
    assert res_calico["worker_v4_flow_hits"] == 1
    assert res_calico["worker_v6_flow_hits"] == 1
    assert res_calico["proxy_v4_flow_hits"] == 1
    assert res_calico["proxy_v6_flow_hits"] == 1

    # kube-router with bumped KUBE-POD-FW-* delta but missing flow_logs fails closed (CNIObservabilityMissingError)
    def _kr_rules(w_pkts: int, p_pkts: int, cidr: str, iw: str, ip: str) -> str:
        return (
            "Chain KUBE-ROUTER-OUTPUT (1 references)\n"
            f"  0 0 KUBE-POD-FW-WRK1 all -- * * {iw}{cidr} 0.0.0.0/0\n"
            f"  0 0 KUBE-POD-FW-PRX1 all -- * * {ip}{cidr} 0.0.0.0/0\n"
            "Chain KUBE-POD-FW-WRK1 (1 references)\n"
            f"  {w_pkts} 120 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 /* POD proofrail/proofrail-worker-0 */\n"
            "Chain KUBE-POD-FW-PRX1 (1 references)\n"
            f"  {p_pkts} 120 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 /* POD proofrail/proofrail-egress-proxy-0 */\n"
        )

    with pytest.raises(CNIObservabilityMissingError, match="attributable flow logs"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="kube-router",
                worker=worker,
                proxy=proxy,
                worker_targets=w_dual,
                proxy_targets=p_dual,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000020.0,
                before={
                    "rules_v4": _kr_rules(10, 10, "/32", worker.ipv4, proxy.ipv4),
                    "rules_v6": _kr_rules(10, 10, "/128", worker.ipv6, proxy.ipv6),
                },
                after={
                    "rules_v4": _kr_rules(14, 14, "/32", worker.ipv4, proxy.ipv4),
                    "rules_v6": _kr_rules(14, 14, "/128", worker.ipv6, proxy.ipv6),
                },
            )
        )

    # kube-router dual-stack attributable positive case (with compressed/expanded IPv6 matching)
    res_kr_dual = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="kube-router",
            worker=worker,
            proxy=proxy,
            worker_targets=w_dual,
            proxy_targets=p_dual,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000020.0,
            before={
                "rules_v4": _kr_rules(10, 10, "/32", worker.ipv4, proxy.ipv4),
                "rules_v6": _kr_rules(10, 10, "/128", worker.ipv6, proxy.ipv6),
            },
            after={
                "rules_v4": _kr_rules(14, 14, "/32", worker.ipv4, proxy.ipv4),
                "rules_v6": _kr_rules(14, 14, "/128", worker.ipv6, proxy.ipv6),
                "flow_logs": [
                    f"2023-11-14T22:13:23Z kernel: KUBE-DROP SRC={worker.ipv4} DST=1.1.1.1 PROTO=TCP DPT=443",
                    "2023-11-14T22:13:24Z kernel: KUBE-DROP SRC=fd00:0244::10 DST=2606:4700:4700:0::1111 PROTO=TCP DPT=443",
                    f"2023-11-14T22:13:25Z kernel: KUBE-DROP SRC={proxy.ipv4} DST=169.254.169.254 PROTO=TCP DPT=443",
                    f"2023-11-14T22:13:26Z kernel: KUBE-DROP SRC={proxy.ipv6} DST=fd00:0ec2::254 PROTO=TCP DPT=443",
                ],
            },
        )
    )
    assert res_kr_dual["worker_v4_flow_hits"] == 1
    assert res_kr_dual["worker_v6_flow_hits"] == 1
    assert res_kr_dual["proxy_v4_flow_hits"] == 1
    assert res_kr_dual["proxy_v6_flow_hits"] == 1


def test_11_p0_19_verifiable_policy_table_identity_validation() -> None:
    """P0-19: Enforce explicit verified policy table= identity; reject missing, unknown, and non-policy tables."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443),)
    p_targets = (TargetSpec("169.254.169.254", 443),)

    # 1. Direct _is_ovs_policy_denial_flow assertions
    assert not _is_ovs_policy_denial_flow(
        f"cookie=0x1, n_packets=5, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop",
        allowed_tables={"61", "egressdefaultrule"},
    ), "Missing table= identifier must be rejected"
    assert not _is_ovs_policy_denial_flow(
        f"cookie=0x1, table=61, n_packets=5, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop",
        allowed_tables=frozenset(),
    ), "Unverified empty allowed_tables must reject numeric table="
    for bad_tbl in ("0", "Classifier", "SpoofGuard", "L2Forwarding", "UnknownCustom99", "99"):
        assert not _is_ovs_policy_denial_flow(
            f"cookie=0x1, table={bad_tbl}, n_packets=5, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop",
            allowed_tables={"60", "61", "egressrule", "egressdefaultrule", "classifier"},
        ), f"Non-policy or unverified table={bad_tbl} must be rejected"
    assert _is_ovs_policy_denial_flow(
        f"cookie=0x1, table=EgressDefaultRule, n_packets=5, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop",
        allowed_tables={"61", "egressdefaultrule"},
    )

    antrea_dump_tables = (
        "OFPST_TABLE reply (OF1.3) (xid=0x2):\n"
        "  0: Classifier: wildcards=0\n"
        "  10: SpoofGuard: wildcards=0\n"
        "  59: AntreaPolicyEgressRule: wildcards=0\n"
        "  60: EgressRule: wildcards=0\n"
        "  61: EgressDefaultRule: wildcards=0\n"
        "  70: L2ForwardingCalc: wildcards=0\n"
    )
    resolved_antrea = resolve_verified_ovs_policy_tables(
        "antrea",
        {"ovs_tables_text": antrea_dump_tables},
        {"ovs_tables_text": antrea_dump_tables},
    )
    assert resolved_antrea == {
        "59",
        "60",
        "61",
        "antreapolicyegressrule",
        "egressrule",
        "egressdefaultrule",
    }

    valid_p_b = f" cookie=0x2, table=61, n_packets=1, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
    valid_p_a = f" cookie=0x2, table=61, n_packets=5, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"

    # 2. Numeric table= without verified CNI deployment metadata fails with CNIObservabilityMissingError
    with pytest.raises(
        CNIObservabilityMissingError,
        match="Cannot verify antrea OpenFlow policy-enforcement tables",
    ):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="antrea",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000020.0,
                before={
                    "flows_text": (
                        f" table=61, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
                        + valid_p_b
                    ),
                },
                after={
                    "flows_text": (
                        f" table=61, n_packets=5, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
                        + valid_p_a
                    ),
                },
            )
        )

    # 3. Rejection matrix when table= is missing, unknown, known non-policy, or unattributed
    negative_worker_cases = [
        # Missing table=
        (
            f" n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
            f" n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
        ),
        # Unknown numeric table=99
        (
            f" table=99, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
            f" table=99, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
        ),
        # Unknown symbolic table=UnknownCustomPolicy
        (
            f" table=UnknownCustomPolicy, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
            f" table=UnknownCustomPolicy, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
        ),
        # Exact src/dst/port in verified non-policy table=10 (SpoofGuard) & table=L2ForwardingCalc
        (
            f" table=10, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
            f" table=10, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
        ),
        (
            f" table=L2ForwardingCalc, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
            f" table=L2ForwardingCalc, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
        ),
        # Spoofed field names containing table= substring must not satisfy table= requirement
        (
            f" x-table=61, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
            f" x-table=61, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n",
        ),
        # Valid policy table=61, but drop action has no exact endpoint match
        (
            f" table=61, n_packets=1, ip,in_port={worker.node_iface} actions=drop\n",
            f" table=61, n_packets=9, ip,in_port={worker.node_iface} actions=drop\n",
        ),
    ]
    for w_b, w_a in negative_worker_cases:
        with pytest.raises(CNIAttributionError):
            verify_cni_evidence(
                EvidenceBundle(
                    cni_kind="antrea",
                    worker=worker,
                    proxy=proxy,
                    worker_targets=w_targets,
                    proxy_targets=p_targets,
                    t_start_epoch=1700000000.0,
                    t_end_epoch=1700000020.0,
                    before={"flows_text": w_b + valid_p_b, "ovs_tables_text": antrea_dump_tables},
                    after={"flows_text": w_a + valid_p_a, "ovs_tables_text": antrea_dump_tables},
                )
            )

    # 4. Positive Antrea verification using antctl table-list JSON (realistic dynamic table ID 49/50, PascalCase keys)
    antctl_json = json.dumps(
        [
            {"ID": 0, "Name": "Classifier"},
            {"ID": 49, "Name": "EgressRule"},
            {"ID": 50, "Name": "EgressDefaultRule"},
        ]
    )
    res_antrea = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="antrea",
            worker=worker,
            proxy=proxy,
            worker_targets=w_targets,
            proxy_targets=p_targets,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000020.0,
            before={
                "antctl_tables_text": antctl_json,
                "flows_text": (
                    f" table=50, n_packets=3, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
                    f" table=49, n_packets=1, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
                ),
            },
            after={
                "antctl_tables_text": antctl_json,
                "flows_text": (
                    f" table=50, n_packets=8, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
                    f" table=49, n_packets=6, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
                ),
            },
        )
    )
    assert res_antrea["worker_flow_drop_delta"] == 5
    assert res_antrea["proxy_flow_drop_delta"] == 5

    # 5. Positive OVN-Kubernetes verification using Southbound Logical_Flow UUID/cookie correlation (table=46)
    # Includes default cookie=0x0 fallthrough rule in table=46 and a separate non-ACL stage table=42 flow
    ovn_lflows = (
        "_uuid               : 0000aaaa-1111-2222-3333-444455556666\n"
        "pipeline            : egress\n"
        "table_id            : 2\n"
        'external_ids        : {stage-name=ls_out_post_acl, source="system"}\n\n'
        "_uuid               : deadbeef-1111-2222-3333-444455556666\n"
        "pipeline            : egress\n"
        "table_id            : 6\n"
        'external_ids        : {stage-name=ls_out_acl_eval, source="proofrail-worker-egress-boundary"}\n\n'
        "_uuid               : cafebabe-1111-2222-3333-444455556666\n"
        "pipeline            : egress\n"
        "table_id            : 6\n"
        'external_ids        : {stage-name=ls_out_acl_eval, source="proofrail-proxy-boundary-policy"}\n'
    )
    w_dual = (TargetSpec("1.1.1.1", 443), TargetSpec("2606:4700:4700::1111", 443))
    p_dual = (TargetSpec("169.254.169.254", 443), TargetSpec("fd00:ec2::254", 443))
    ovn_non_acl_and_default = (
        f" cookie=0x0, table=46, priority=0 actions=resubmit(,47)\n"
        f" cookie=0xaaaa, table=42, n_packets=99, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
    )
    ovn_flows_b = ovn_non_acl_and_default + (
        f" cookie=0xdeadbeef, table=46, n_packets=2, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0xdeadbeef, table=46, n_packets=2, tcp6,ipv6_src={worker.ipv6},ipv6_dst=2606:4700:4700::1111,tp_dst=443 actions=drop\n"
        f" cookie=0xcafebabe, table=46, n_packets=1, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
        f" cookie=0xcafebabe, table=46, n_packets=1, tcp6,ipv6_src={proxy.ipv6},ipv6_dst=fd00:ec2::254,tp_dst=443 actions=drop\n"
    )
    ovn_flows_a = ovn_non_acl_and_default + (
        f" cookie=0xdeadbeef, table=46, n_packets=5, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
        f" cookie=0xdeadbeef, table=46, n_packets=4, tcp6,ipv6_src={worker.ipv6},ipv6_dst=2606:4700:4700::1111,tp_dst=443 actions=drop\n"
        f" cookie=0xcafebabe, table=46, n_packets=4, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
        f" cookie=0xcafebabe, table=46, n_packets=3, tcp6,ipv6_src={proxy.ipv6},ipv6_dst=fd00:ec2::254,tp_dst=443 actions=drop\n"
    )
    res_ovn = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="ovn-kubernetes",
            worker=worker,
            proxy=proxy,
            worker_targets=w_dual,
            proxy_targets=p_dual,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000020.0,
            before={"ovn_lflows_text": ovn_lflows, "flows_text": ovn_flows_b},
            after={"ovn_lflows_text": ovn_lflows, "flows_text": ovn_flows_a},
        )
    )
    assert res_ovn["worker_v4_flow_drop_delta"] == 3
    assert res_ovn["worker_v6_flow_drop_delta"] == 2
    assert res_ovn["proxy_v4_flow_drop_delta"] == 3
    assert res_ovn["proxy_v6_flow_drop_delta"] == 2

    # 6. OVN-Kubernetes rejects exact match solely in non-ACL table=42 or unverified table=47
    for bad_ovn_tbl in ("42", "47"):
        with pytest.raises(CNIAttributionError):
            verify_cni_evidence(
                EvidenceBundle(
                    cni_kind="ovn-kubernetes",
                    worker=worker,
                    proxy=proxy,
                    worker_targets=w_targets,
                    proxy_targets=p_targets,
                    t_start_epoch=1700000000.0,
                    t_end_epoch=1700000020.0,
                    before={
                        "ovn_lflows_text": ovn_lflows,
                        "flows_text": (
                            f" cookie=0x0, table=46, priority=0 actions=resubmit(,47)\n"
                            f" cookie=0xdeadbeef, table=46, priority=2000, reg0=1 actions=drop\n"
                            f" cookie=0xaaaa, table={bad_ovn_tbl}, n_packets=1, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
                            f" cookie=0xcafebabe, table=46, n_packets=1, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
                        ),
                    },
                    after={
                        "ovn_lflows_text": ovn_lflows,
                        "flows_text": (
                            f" cookie=0x0, table=46, priority=0 actions=resubmit(,47)\n"
                            f" cookie=0xdeadbeef, table=46, priority=2000, reg0=1 actions=drop\n"
                            f" cookie=0xaaaa, table={bad_ovn_tbl}, n_packets=9, tcp,nw_src={worker.ipv4},nw_dst=1.1.1.1,tp_dst=443 actions=drop\n"
                            f" cookie=0xcafebabe, table=46, n_packets=4, tcp,nw_src={proxy.ipv4},nw_dst=169.254.169.254,tp_dst=443 actions=drop\n"
                        ),
                    },
                )
            )


def test_11_p0_16_cilium_dbg_table_metrics_and_fresh_baseline() -> None:
    """Verify Cilium parser accepts cilium-dbg tabular rows and uninitialized Policy-denied baseline."""
    worker, proxy = _endpoints()
    w_targets = (TargetSpec("1.1.1.1", 443), TargetSpec("2620:fe::fe", 443))
    p_targets = (TargetSpec("169.254.169.254", 443), TargetSpec("fd00:ec2::254", 443))

    ep_json = json.dumps(
        [
            {
                "id": 101,
                "status": {
                    "networking": {"addressing": [{"ipv4": worker.ipv4, "ipv6": worker.ipv6}]},
                    "policy": {"realized": {"policy-enabled": "egress"}},
                },
            },
            {
                "id": 202,
                "status": {
                    "networking": {"addressing": [{"ipv4": proxy.ipv4, "ipv6": proxy.ipv6}]},
                    "policy": {"realized": {"policy-enabled": "both"}},
                },
            },
        ]
    )

    # 1. Fresh cluster before any policy drop: cilium-dbg metrics list only shows non-denied/policy metrics
    table_before = (
        'cilium_drop_count_total        reason="Unsupported L3 protocol"   1.000000\n'
        "cilium_policy_l7_total                                         0.000000\n"
    )
    table_mid = (
        'cilium_drop_count_total        direction="EGRESS" reason="Policy denied"   6.000000\n'
        "cilium_policy_l7_total                                                     0.000000\n"
    )
    table_after = (
        'cilium_drop_count_total        direction="EGRESS" reason="Policy denied"   19.000000\n'
        "cilium_policy_l7_total                                                     0.000000\n"
    )

    w_verdict = (
        "2023-11-14T22:13:22.100000+00:00 xx drop (Policy denied) flow 0x1 to endpoint 0, "
        f"identity 100->world-ipv6: [{worker.ipv6}]:49208 -> [2620:fe::fe]:443 tcp SYN"
    )
    p_verdict = (
        "2023-11-14T22:13:26.200000+00:00 xx drop (Policy denied) flow 0x2 to endpoint 0, "
        f"identity 200->world-ipv4: {proxy.ipv4}:41000 -> 169.254.169.254:443 tcp SYN"
    )

    res = verify_cni_evidence(
        EvidenceBundle(
            cni_kind="cilium",
            worker=worker,
            proxy=proxy,
            worker_targets=w_targets,
            proxy_targets=p_targets,
            t_start_epoch=1700000000.0,
            t_end_epoch=1700000010.0,
            t_worker_start=1700000000.0,
            t_worker_end=1700000004.0,
            t_proxy_start=1700000005.0,
            t_proxy_end=1700000010.0,
            before={"endpoints_json": ep_json, "metrics_text": table_before},
            after={
                "endpoints_json": ep_json,
                "metrics_text": table_after,
                "verdicts": [w_verdict, p_verdict],
            },
            worker_before={"endpoints_json": ep_json, "metrics_text": table_before},
            worker_after={
                "endpoints_json": ep_json,
                "metrics_text": table_mid,
                "verdicts": [w_verdict, p_verdict],
            },
            proxy_before={"endpoints_json": ep_json, "metrics_text": table_mid},
            proxy_after={
                "endpoints_json": ep_json,
                "metrics_text": table_after,
                "verdicts": [w_verdict, p_verdict],
            },
        )
    )
    assert res["worker_policy_denied_delta"] == 6
    assert res["proxy_policy_denied_delta"] == 13

    # 2. Missing Policy-denied counter AFTER test drops MUST still fail closed
    with pytest.raises(CNIObservabilityMissingError, match="cilium_drop_count_total"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="cilium",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"endpoints_json": ep_json, "metrics_text": table_before},
                after={
                    "endpoints_json": ep_json,
                    "metrics_text": table_before,
                    "verdicts": [w_verdict, p_verdict],
                },
            )
        )

    # 3. Arbitrary non-Cilium text in baseline MUST fail closed
    with pytest.raises(CNIObservabilityMissingError, match="cilium_drop_count_total"):
        verify_cni_evidence(
            EvidenceBundle(
                cni_kind="cilium",
                worker=worker,
                proxy=proxy,
                worker_targets=w_targets,
                proxy_targets=p_targets,
                t_start_epoch=1700000000.0,
                t_end_epoch=1700000010.0,
                before={"endpoints_json": ep_json, "metrics_text": "arbitrary unrelated text"},
                after={
                    "endpoints_json": ep_json,
                    "metrics_text": table_after,
                    "verdicts": [w_verdict, p_verdict],
                },
            )
        )
