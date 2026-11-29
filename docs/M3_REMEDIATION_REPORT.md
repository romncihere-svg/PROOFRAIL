# PROOFRAIL M3-01 — Controlled Egress Proxy & P0-19 Final Remediation Report

**Date:** 2026-11-27  
**Scope:** Milestone 3-01 (`proofrail-egress-proxy` Physical Dispatch Boundary + `P0-01` through `P0-19`, with `P0-14B` & live external service deployments explicitly documented)  
**Host Validation Environment:** Microsoft Windows 10 Pro x64 (`win32`, Build 19045), Python `3.12.10`, PostgreSQL `16.6`, Redis `5.0.14.1`

> **Production-Readiness & Blocked Infrastructure Notice:**  
> Passing unit and local Windows integration tests does **not** certify production readiness. Local validation verifies Python/SQL/TLS protocol mechanics, Ed25519 cryptography, strict configuration safeguards, durable PostgreSQL `16.6` persistence/RLS/roles (`0022` + `0023`), fail-closed startup validation, CNI attribution logic against synthetic inputs, and static/syntax checks.  
> - **P0-14B is BLOCKED on this Windows host:** No Linux kernel, WSL Linux distro, Docker/Podman daemon, Kubernetes cluster, or CNI plugin (`vault`, `docker`, `podman`, `kubectl`, `helm`, `cilium`, `calicoctl` not installed; `wsl` has no Linux distro) exists locally. Live Linux `netns`/`iptables`/`ip6tables`, Docker Compose isolation, and Kubernetes CNI NetworkPolicy enforcement have **NOT** been executed.  
> - **P0-07 / P0-08 External Services Are Not Deployed Locally:** No live HashiCorp Vault or external Ed25519 signer daemons (host daemon, Cilium agent, BMC/STONITH, probe verifier, operator hardware keys) run on this host; integration tests exercise PostgreSQL and cryptography against test doubles and `httpx.MockTransport`.

---

## 1. Remediated Defects (`P0-01` through `P0-19`)

### `P0-01` through `P0-06` — Core Egress Proxy Security Boundary
- **P0-01 ([`src/proofrail/egress/proxy.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/egress/proxy.py)):** Agent-only authenticated `/egress/v1/dispatch`, rejecting dev fallbacks (`401`), human users (`403`), cross-tenant callers (`403`), spoofing headers (`X-Tenant-ID`, conflicting `X-Worker-Instance-ID`), cross-environment credentials (`403`), and non-lease-owning workers (`403`).
- **P0-02 ([`src/proofrail/egress/reconciliation.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/egress/reconciliation.py), [`migrations/versions/0022_m3_egress_proxy_role.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/migrations/versions/0022_m3_egress_proxy_role.py)):** Human `admin`/`security_lead` `/egress/v1/reconcile-gate` requiring mandatory 4-part signed evidence bundle, DB persistence of verified audit trail + `evidence.pending_events`, and DB trigger enforcement allowing `UNKNOWN -> QUEUED` solely for `proofrail_proxy`/`proofrail_migrator` when `gate_state = 'IDLE'` and `journal.status = 'RECONCILED'`.
- **P0-03 ([`src/proofrail/egress/service.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/egress/service.py), [`src/proofrail/egress/protocol.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/egress/protocol.py)):** Retained TCP/TLS socket ownership across the 5-step protocol (`TX_AUTHORIZE_GATE`, `CONNECTING` with 0 HTTP bytes, atomic `TX_START_TRANSMISSION` re-lock, HTTP/1.1 write over retained socket, `TX_COMPLETE_DISPATCH`).
- **P0-04:** Explicit `TargetOutcomeClass` (`SUCCESS` -> `DISPATCHED`, `DEFINITIVE_REJECTION`/`REDIRECT` -> `FAILED`, Class-1 retryable -> `QUEUED`, `AMBIGUOUS_FAILURE` -> `UNKNOWN` + gate quarantine `TRANSMITTED_AMBIGUOUS`); never marks `Action.status = "SUCCEEDED"` from HTTP egress.
- **P0-05:** Header allowlisting (`filter_outbound_headers`), prohibited/CRLF header blocking, response secret scrubbing (`sanitize_response_headers`), and original-declaration redirect constraint (`validate_redirect`).
- **P0-06:** `AuthorizationEvidence` presence/digest verification, eligible states, `SELECT ... FOR SHARE` fence check, `FOR UPDATE` row ownership, and compact canonical JSON `wire_payload_digest` parity.

### `P0-07` through `P0-13` — Independent Evidence Authority, External CA, & Identity Provisioning
- **P0-07 ([`src/proofrail/egress/authority.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/egress/authority.py), [`migrations/versions/0023_m3_authority_persistence.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/migrations/versions/0023_m3_authority_persistence.py)):** Asymmetric Ed25519 verification binding `(tenant_id, action_id, journal_id, fencing_token, proxy_id, adapter_identity, event_type, timestamp, nonce, claims)` + single-use `evidence.consumed_receipts`. Test private keys remain isolated in [`tests/integration/evidence_test_doubles.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/tests/integration/evidence_test_doubles.py).
- **P0-08 & P0-12 ([`src/proofrail/core/config.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/core/config.py), [`src/proofrail/egress/capabilities.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/egress/capabilities.py)):** Prohibits `postgres` CA and synthetic `pr-egress-*` outside dev/testing; requires HTTPS `vault_http`/`composite` with startup `/v1/sys/health` + `/v1/auth/token/lookup-self` check and Ed25519-signed `cred-rev-v2` revocation.
- **P0-13:** PostgreSQL `evidence.adapter_identities` sole identity source in staging/production with mandatory readiness and atomic `rotate_identity_in_db`.
- **P0-09 & P0-11 ([`src/proofrail/main.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/main.py), [`deploy/k8s/network-policy-proxy.yaml`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/network-policy-proxy.yaml)):** Production SSRF hardening (incl. `192.88.99.0/24`, `2002::/16`) and strict `PROVIDER_MANIFEST_PATH` validation.

### `P0-14A` through `P0-19` — Netns, Kubernetes CNI, Strict Per-Flow Attribution, & Verifiable OpenFlow Policy Table Identity ([`scripts/verify_linux_egress_isolation.sh`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/verify_linux_egress_isolation.sh), [`scripts/cni_evidence_verifier.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/cni_evidence_verifier.py))
- **P0-14A Netns IPv6 Verification:** Requires `ip6tables` and `/proc/net/if_inet6`, zero `|| true` fallbacks, explicit `ip6tables -P OUTPUT DROP` + NDP rules, verified `ip -6 route get 2001:db8:100::2`, dual-stack SAN TLS listeners, firewall-drop error checks, non-zero `iptables`/`ip6tables` `OUTPUT DROP` counters, and dual-stack live quarantine blocking existing (`existing_tls_v4`, `existing_tls_v6`) and new sockets.
- **P0-15 K8s False-Positive Fixes:** Strict `assert_policy_drop` rejecting `ENETUNREACH`, `EHOSTUNREACH`, `ECONNREFUSED`, `EAFNOSUPPORT`, `EADDRNOTAVAIL`, `ECONNRESET`, `EINVAL`, and `socket.gaierror`; controlled dual-stack pod/service (`pr-p015-target-$$`, `pr-p015-target-svc-$$`) & control pod (`pr-p015-control-$$`) positive controls; consistent manifest & command `-n "$NAMESPACE"`.
- **P0-16 Node-Level CNI Identification & Per-Phase Capture:** Corroborates Ready system DaemonSet CNI pods + node `/etc/cni/net.d/*.conf*` + agent binary versions (`identify-cni`); captures per-phase snapshots (`before_worker` -> `mid` -> `after_proxy`); fails closed on missing Cilium verdicts, `kindnet`, bare `flannel`, or Weave without per-flow verdicts.
- **P0-17 Strict OpenFlow Attribution (`_extract_ovs_drop_flows`, `verify_antrea_or_ovn_evidence`):**
  - Requires exact canonical tested `src_ip` (`nw_src`/`ip_src` or `ipv6_src` with `/32`/`/128` host specificity) **AND** exact tested `dst_ip` (`nw_dst`/`ip_dst` or `ipv6_dst`) **AND** exact tested `dst_port` (`tp_dst`/`tcp_dst`/`udp_dst`) on the same policy-table `actions=drop` flow rule.
  - Enforces separate worker & proxy phase snapshots, positive packet counter deltas, and per-family coverage for both IPv4 and IPv6 OpenFlow fields (`test_09`).
- **P0-18 Calico & kube-router Destination-Attributable Verdicts (`verify_calico_evidence`, `verify_kube_router_evidence`, `capture_cni_phase`):**
  - Retains per-pod chain identification (`cali-fw-<iface>` + `cali-po-*` for Calico; `KUBE-POD-FW-<hash>` for kube-router) and positive IPv4 + IPv6 `DROP` deltas per phase, while rejecting generic per-pod `DROP` increases alone without attributable `flow_logs`/NFLOG verdicts matching exact canonical `(src_ip, dst_ip, dst_port, timestamp)` per address family (`test_10`).
- **P0-19 Verifiable OpenFlow Policy-Table Identity (`resolve_verified_ovs_policy_tables`, `_is_ovs_policy_denial_flow`):**
  - Replaces blacklist-only handling with positive deployment-metadata table verification across `before` and `after` snapshots (raising `CNIObservabilityMissingError` when CNI table metadata is missing or changes across phases).
  - Resolves verified policy table IDs/names from `ovs-ofctl dump-tables` (`_parse_ovs_dump_tables`), `antctl get table-list` (`_parse_antctl_table_list` with case-insensitive JSON keys against `ANTREA_POLICY_TABLE_NAMES`: `egressrule`, `egressdefaultrule`, `egressmetric`, `antreapolicyegressrule`), OVN pipeline metadata and Southbound `Logical_Flow` `_uuid`/cookie correlation (`_parse_ovn_pipeline_metadata` against `OVN_POLICY_STAGE_NAMES`, ignoring `cookie=0x0` default fallthrough flows while excluding known non-ACL stage tables), or explicit `policy_tables` stage mappings.
  - `_is_ovs_policy_denial_flow()` requires a token-bounded `table=` field (rejecting missing `table=` and spoofed `x-table=` prefixes), rejects empty `allowed_tables`, rejects `_NON_POLICY_OVS_TABLES` (`0`, `classifier`, `spoofguard`, `arpresponder`, `arp`, `l2forwardingcalc`, `l2forwarding`, `output`, `conntrack`), and rejects unknown/unverified table identifiers while preserving exact `src_ip` + `dst_ip` + `dst_port` matching (`test_11`).
  - `capture_cni_phase` in [`scripts/verify_linux_egress_isolation.sh`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/verify_linux_egress_isolation.sh) captures `ovs_tables_text`, `ovs-ofctl --names dump-flows br-int`, `antctl_tables_text`, and `ovn_lflows_text`.

---

## 2. Explicit Separation of Verification Types

| Verification Basis | Covered Checks | What Was Actually Executed |
| :--- | :--- | :--- |
| **Live PostgreSQL `16.6` (DB, RLS, FKs, Roles, Concurrency)** | `test_01`–`test_43`, `test_45`, `test_46`, `test_49`–`test_51`, `test_rls_inventory.py`, `test_real_postgres.py` | Real PostgreSQL `16.6` `adapter_identities`, `consumed_receipts`, `egress_credentials`, `FORCE ROW LEVEL SECURITY`, `proofrail_proxy` (`0022`+`0023`) role isolation, Alembic `0023 <-> 0022` downgrade/upgrade roundtrip, and multi-connection lock contention. |
| **Local Loopback TCP & TLS Sockets** | `test_07`, `test_26`, `test_27`, `test_36`–`test_39` | Live `asyncio` TCP and `ssl.SSLContext` TLS sockets on `127.0.0.1` verifying 0-byte `CONNECTING` pause cancellation, retained socket writes, and mid-stream drops. |
| **Synthetic CNI / Mocked HTTP / Patched DNS / Test Doubles** | `test_cni_attribution.py` (`11/11`), `test_01`, `test_06`, `test_13`–`test_15`, `test_40`, `test_41`, `test_45`–`test_47`, `test_50`–`test_52` | Synthetic CNI agent JSON, netfilter chains, OpenFlow `dump-tables`/`antctl`/`Logical_Flow` metadata, and NFLOG/monitor/ACL verdict bundles in [`tests/integration/test_cni_attribution.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/tests/integration/test_cni_attribution.py); private Ed25519 keys in [`tests/integration/evidence_test_doubles.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/tests/integration/evidence_test_doubles.py); `VaultHttpCredentialAuthorityAdapter` tested against `httpx.MockTransport`; patched `socket.getaddrinfo`. |
| **Simulated Worker Network Block** | `test_02` | Mocked Python `PermissionError` on direct socket connect; not kernel packet filtering. |
| **Static YAML & Script Syntax Audits** | `test_44`, `test_48`, `test_52`, Git Bash `bash.exe -n` | Static inspection of K8s NetworkPolicy YAMLs, Docker Compose YAML, [`scripts/verify_linux_egress_isolation.sh`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/verify_linux_egress_isolation.sh), and Git Bash syntax check (`bash.exe -n`). **Does NOT test Linux/Kubernetes runtime execution.** |
| **Linux Kernel & Kubernetes CNI Execution (`P0-14B`)** | **NOT EXECUTED (BLOCKED ON WINDOWS HOST)** | Actual Linux netns/`iptables`/`ip6tables`, Docker bridge isolation, and live Kubernetes CNI enforcement have **NOT** run locally. |
| **External Vault & Independent Signer Deployment (`P0-07`/`P0-08`)** | **NOT EXECUTED (NOT DEPLOYED ON WINDOWS HOST)** | Live external Vault and external Ed25519 signer services have **NOT** run against this host. |

---

## 3. Suite Results (`527 passed, 1 skipped` out of `528` collected)

- **mypy --strict:** `.venv\Scripts\mypy.exe --strict src/proofrail scripts/cni_evidence_verifier.py` -> `Success: no issues found in 47 source files` (exit `0`)
- **ruff:** `.venv\Scripts\ruff.exe format --check src/proofrail tests scripts/cni_evidence_verifier.py` (`98 files already formatted`, exit `0`) and `.venv\Scripts\ruff.exe check src/proofrail tests scripts/cni_evidence_verifier.py` (`All checks passed!`, exit `0`)
- **Windows Git Bash syntax check (syntax only):** `"C:\Program Files\Git\bin\bash.exe" -n scripts/verify_linux_egress_isolation.sh` (LF line endings verified, `50,310` bytes, `has_cr: False`) -> exit `0`
- **Alembic `0023` roundtrip (`-x test_db=true`):** `downgrade 0022_m3_egress_proxy_role` -> `upgrade head` (`0023_m3_authority_persistence`) -> exit `0` (`ALEMBIC_ROUNDTRIP:0`)
- **Full pytest suite (`ENVIRONMENT=testing DATABASE_NAME=proofrail_test`):**
  - `.venv\Scripts\python.exe -m pytest -v` -> **`527 passed, 1 skipped in 171.99s (0:02:51)`** (collected `528`, exit `0`).
  - **Skipped (`1`):** `tests/integration/test_worker_instance_identity.py::test_06_fork_children_receive_unique_identities` (`os.fork()` is POSIX-only; unavailable on `win32`).
  - [`tests/integration/test_egress_proxy.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/tests/integration/test_egress_proxy.py): **`52/52` PASSED** (`test_01` through `test_52`).
  - [`tests/integration/test_cni_attribution.py`](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/tests/integration/test_cni_attribution.py): **`11/11` PASSED** (`test_01` through `test_11`, covering P0-16, P0-17, P0-18, and P0-19).

---

## 4. Unavailable Infrastructure Dependencies (Outstanding Live Integration Work)

1. **Linux Kernel, Docker & Kubernetes CNI Execution (`P0-14B`):** Requires a real Linux host (`root`/`CAP_NET_ADMIN`, `iptables`, `ip6tables`, kernel IPv6, Docker) and a dual-stack Kubernetes cluster with a policy-enforcing CNI (e.g., Cilium / Calico with flow logging / Antrea / OVN-K8s):
   ```bash
   sudo ./scripts/verify_linux_egress_isolation.sh --mode netns
   ./scripts/verify_linux_egress_isolation.sh --mode docker
   ./scripts/verify_linux_egress_isolation.sh --mode k8s proofrail
   ```
2. **External HashiCorp Vault / Credential Authority Service (`P0-08` / `P0-12`):** Live HTTPS Vault deployment issuing provider-scoped short-lived credentials, responding on `/v1/sys/health` and `/v1/auth/token/lookup-self`, and signing `cred-rev-v2` revocation receipts using its own external Ed25519 signing key.
3. **External Adapter Signing Daemons & Hardware Operator Keys (`P0-07` / `P0-13`):** Out-of-band deployment of independent Ed25519 signers (host termination daemon, Cilium eBPF agent, BMC/STONITH controller, Phase-2 probe verifier, operator hardware keys) with public keys provisioned into `evidence.adapter_identities` by `proofrail_migrator`.
4. **Synchronous Multi-AZ PostgreSQL & WORM Audit Anchoring:** `synchronous_commit = remote_apply` + STONITH and external S3 Object Lock Compliance Mode compliance anchoring.
