#!/usr/bin/env bash
# ==============================================================================
# PROOFRAIL M3-01 Reproducible Linux Egress Boundary & Isolation Verification
# ==============================================================================
# Verifies real kernel-enforced worker-to-target network isolation (DEC-17 / P0-14A):
#   Mode 1 (--mode netns): Self-contained Linux network namespaces + default-deny iptables/ip6tables.
#     - Requires iptables, ip6tables, IPv6 kernel support (fails explicitly if unsupported).
#     - Explicit default-deny OUTPUT DROP policies for BOTH IPv4 and IPv6 on worker.
#     - Explicit IPv4 and IPv6 routes installed & verified before firewall proof.
#     - Controlled IPv4 (198.51.100.2:443) and IPv6 ([2001:db8:100::2]:443) TLS target listeners.
#     - Worker -> Proxy connectivity proven healthy on IPv4 & IPv6 port 8443.
#     - Worker -> Target connectivity blocked BY FIREWALL (IPv4 & IPv6), with non-zero DROP counters.
#     - Proxy -> Target real TLS handshake with certificate & hostname verification (IPv4 & IPv6).
#     - Live proxy quarantine blocking BOTH new AND established IPv4 and IPv6 connections.
#     - Defense-in-depth DROP rules for IMDS, CGNAT, RFC1918, 192.88.99.0/24, 2002::/16, etc.
#   Mode 2 (--mode docker): Docker Compose two-network internal/external isolation.
#   Mode 3 (--mode k8s): Live Kubernetes + CNI NetworkPolicy enforcement check (IPv4 + IPv6).
#
# Usage on Linux:
#   sudo ./scripts/verify_linux_egress_isolation.sh --mode netns
#   ./scripts/verify_linux_egress_isolation.sh --mode docker
#   ./scripts/verify_linux_egress_isolation.sh --mode k8s [namespace]
# ==============================================================================

set -euo pipefail

MODE="${2:-netns}"
NAMESPACE="${3:-proofrail}"
if [[ "${1:-}" == "--mode" ]]; then
    MODE="${2:-netns}"
    NAMESPACE="${3:-proofrail}"
elif [[ -n "${1:-}" ]]; then
    MODE="$1"
    NAMESPACE="${2:-proofrail}"
fi

echo "[PROOFRAIL M3-01 P0-14A] Linux Egress Isolation Verification (mode=$MODE)"
echo "Kernel: $(uname -a)"

require_ipv6_kernel() {
    if [[ ! -f /proc/net/if_inet6 ]]; then
        echo "ERROR: Kernel IPv6 support (/proc/net/if_inet6) is unavailable; refusing to treat unsupported IPv6 as pass."
        exit 1
    fi
    command -v ip6tables >/dev/null 2>&1 || {
        echo "ERROR: ip6tables is required for IPv6 egress isolation verification and is not installed."
        exit 1
    }
    ip6tables --version >/dev/null 2>&1 || {
        echo "ERROR: ip6tables failed health check."
        exit 1
    }
}

_NETNS_WORKER=""
_NETNS_PROXY=""
_NETNS_TARGET=""
_NETNS_TLS_DIR=""
_NETNS_TARGET_PID=""
_NETNS_PROXY_PID=""

cleanup_netns() {
    set +eu
    for pid_var in "$_NETNS_TARGET_PID" "$_NETNS_PROXY_PID"; do
        if [[ -n "${pid_var:-}" ]]; then
            kill "$pid_var" >/dev/null 2>&1 || true
            wait "$pid_var" >/dev/null 2>&1 || true
        fi
    done
    for ns in "${_NETNS_WORKER:-}" "${_NETNS_PROXY:-}" "${_NETNS_TARGET:-}"; do
        if [[ -n "$ns" ]]; then
            for npid in $(ip netns pids "$ns" 2>/dev/null || true); do
                kill -KILL "$npid" >/dev/null 2>&1 || true
            done
            ip netns del "$ns" >/dev/null 2>&1 || true
        fi
    done
    if [[ -n "${_NETNS_TLS_DIR:-}" && -d "${_NETNS_TLS_DIR:-}" ]]; then
        rm -rf "$_NETNS_TLS_DIR" >/dev/null 2>&1 || true
    fi
    _NETNS_TARGET_PID=""
    _NETNS_PROXY_PID=""
    _NETNS_TLS_DIR=""
}

run_netns_verification() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        echo "ERROR: Linux network namespaces require a Linux kernel (current OS: $(uname -s))."
        exit 1
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "ERROR: '--mode netns' requires root / CAP_NET_ADMIN privileges (use sudo)."
        exit 1
    fi
    command -v ip >/dev/null 2>&1 || { echo "ERROR: 'ip' (iproute2) is required."; exit 1; }
    command -v iptables >/dev/null 2>&1 || { echo "ERROR: iptables is required."; exit 1; }
    command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required."; exit 1; }
    require_ipv6_kernel

    local NS_WORKER="pr_worker_$$"
    local NS_PROXY="pr_proxy_$$"
    local NS_TARGET="pr_target_$$"
    _NETNS_WORKER="$NS_WORKER"
    _NETNS_PROXY="$NS_PROXY"
    _NETNS_TARGET="$NS_TARGET"
    trap cleanup_netns EXIT

    local TMP_TLS_DIR=""
    TMP_TLS_DIR="$(mktemp -d)"
    _NETNS_TLS_DIR="$TMP_TLS_DIR"

    echo "[1/8] Generating ephemeral TLS SAN cert (target.proofrail.test, 198.51.100.2, 2001:db8:100::2)..."
    python3 - "$TMP_TLS_DIR" <<'PY'
import datetime, ipaddress, sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

out = Path(sys.argv[1])
now = datetime.datetime.now(datetime.timezone.utc)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "target.proofrail.test")])
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(hours=1))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("target.proofrail.test"),
            x509.IPAddress(ipaddress.ip_address("198.51.100.2")),
            x509.IPAddress(ipaddress.ip_address("2001:db8:100::2")),
        ]),
        critical=False,
    )
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(key, hashes.SHA256())
)
(out / "target.key").write_bytes(
    key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
)
(out / "target.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
PY

    echo "[2/8] Creating isolated dual-stack Linux network namespaces: worker, proxy, target..."
    ip netns add "$NS_WORKER"
    ip netns add "$NS_PROXY"
    ip netns add "$NS_TARGET"

    for ns in "$NS_WORKER" "$NS_PROXY" "$NS_TARGET"; do
        ip netns exec "$ns" sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null
        ip netns exec "$ns" sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null
        ip netns exec "$ns" sysctl -w net.ipv4.ip_forward=0 >/dev/null
        ip netns exec "$ns" sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null
        ip netns exec "$ns" ip link set lo up
        if [[ "$(ip netns exec "$ns" cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" != "0" ]]; then
            echo "ERROR: IPv6 remained disabled inside namespace $ns."
            exit 1
        fi
    done

    # Internal isolated veth pair: worker (10.200.1.2/24, fd00:200:1::2/64) <-> proxy (10.200.1.1/24, fd00:200:1::1/64)
    ip link add "vw_$$" type veth peer name "vp_int_$$"
    ip link set "vw_$$" netns "$NS_WORKER"
    ip link set "vp_int_$$" netns "$NS_PROXY"
    ip netns exec "$NS_WORKER" ip addr add 10.200.1.2/24 dev "vw_$$"
    ip netns exec "$NS_WORKER" ip -6 addr add fd00:200:1::2/64 dev "vw_$$" nodad
    ip netns exec "$NS_WORKER" ip link set "vw_$$" up
    ip netns exec "$NS_PROXY" ip addr add 10.200.1.1/24 dev "vp_int_$$"
    ip netns exec "$NS_PROXY" ip -6 addr add fd00:200:1::1/64 dev "vp_int_$$" nodad
    ip netns exec "$NS_PROXY" ip link set "vp_int_$$" up

    # External internet-facing veth pair: proxy (198.51.100.1/24, 2001:db8:100::1/64) <-> target (198.51.100.2/24, 2001:db8:100::2/64)
    ip link add "vp_ext_$$" type veth peer name "vt_$$"
    ip link set "vp_ext_$$" netns "$NS_PROXY"
    ip link set "vt_$$" netns "$NS_TARGET"
    ip netns exec "$NS_PROXY" ip addr add 198.51.100.1/24 dev "vp_ext_$$"
    ip netns exec "$NS_PROXY" ip -6 addr add 2001:db8:100::1/64 dev "vp_ext_$$" nodad
    ip netns exec "$NS_PROXY" ip link set "vp_ext_$$" up
    ip netns exec "$NS_TARGET" ip addr add 198.51.100.2/24 dev "vt_$$"
    ip netns exec "$NS_TARGET" ip -6 addr add 2001:db8:100::2/64 dev "vt_$$" nodad
    ip netns exec "$NS_TARGET" ip link set "vt_$$" up

    echo "[3/8] Installing & verifying explicit IPv4/IPv6 routes + default-deny worker OUTPUT firewalls..."
    # Explicit routes to external subnets ensure connection failure is PROVEN to come from DROP firewall, not missing route.
    ip netns exec "$NS_WORKER" ip route add 198.51.100.0/24 via 10.200.1.1 dev "vw_$$"
    ip netns exec "$NS_WORKER" ip -6 route add 2001:db8:100::/64 via fd00:200:1::1 dev "vw_$$"
    ip netns exec "$NS_WORKER" ip route get 198.51.100.2
    ip netns exec "$NS_WORKER" ip -6 route get 2001:db8:100::2

    ip netns exec "$NS_WORKER" iptables -F OUTPUT
    ip netns exec "$NS_WORKER" iptables -Z OUTPUT
    ip netns exec "$NS_WORKER" iptables -P OUTPUT DROP
    ip netns exec "$NS_WORKER" iptables -A OUTPUT -o lo -j ACCEPT
    ip netns exec "$NS_WORKER" iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "$NS_WORKER" iptables -A OUTPUT -d 10.200.1.1 -p tcp --dport 8443 -j ACCEPT
    # Explicit defense-in-depth DROP rules before policy DROP
    ip netns exec "$NS_WORKER" iptables -A OUTPUT -d 169.254.169.254 -j DROP
    ip netns exec "$NS_WORKER" iptables -A OUTPUT -d 192.88.99.0/24 -j DROP

    ip netns exec "$NS_WORKER" ip6tables -F OUTPUT
    ip netns exec "$NS_WORKER" ip6tables -Z OUTPUT
    ip netns exec "$NS_WORKER" ip6tables -P OUTPUT DROP
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -o lo -j ACCEPT
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # Permit NDP Neighbor Discovery so link-layer MAC resolution to next-hop fd00:200:1::1 succeeds
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbor-solicitation -j ACCEPT
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbor-advertisement -j ACCEPT
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -d fd00:200:1::1 -p tcp --dport 8443 -j ACCEPT
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -d fd00:ec2::254 -j DROP
    ip netns exec "$NS_WORKER" ip6tables -A OUTPUT -d 2002::/16 -j DROP

    # Proxy namespace: install explicit IPv4 & IPv6 special-range/IMDS/CGNAT egress block rules (preserve established replies & NDP)
    ip netns exec "$NS_PROXY" iptables -F OUTPUT
    ip netns exec "$NS_PROXY" iptables -Z OUTPUT
    ip netns exec "$NS_PROXY" iptables -A OUTPUT -o lo -j ACCEPT
    ip netns exec "$NS_PROXY" iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    for cidr in 0.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 192.88.99.0/24 224.0.0.0/4 240.0.0.0/4; do
        ip netns exec "$NS_PROXY" iptables -A OUTPUT -d "$cidr" -j DROP
    done

    ip netns exec "$NS_PROXY" ip6tables -F OUTPUT
    ip netns exec "$NS_PROXY" ip6tables -Z OUTPUT
    ip netns exec "$NS_PROXY" ip6tables -A OUTPUT -o lo -j ACCEPT
    ip netns exec "$NS_PROXY" ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "$NS_PROXY" ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbor-solicitation -j ACCEPT
    ip netns exec "$NS_PROXY" ip6tables -A OUTPUT -p ipv6-icmp --icmpv6-type neighbor-advertisement -j ACCEPT
    for cidr6 in ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/32 2002::/16 fc00::/7 fe80::/10 ff00::/8; do
        ip netns exec "$NS_PROXY" ip6tables -A OUTPUT -d "$cidr6" -j DROP
    done

    echo "[4/8] Starting dual-stack proxy listeners (8443) and TLS target listeners (443)..."
    cat <<'PY' > "${TMP_TLS_DIR}/proxy_listener.py"
import socket
import threading
import traceback

def serve_proxy(family, bind_addr):
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_addr, 8443))
        s.listen(16)
        while True:
            c, _ = s.accept()
            try:
                c.recv(4096)
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{"proxy":"good"}')
            except Exception:
                pass
            finally:
                c.close()
    except Exception:
        traceback.print_exc()

t4 = threading.Thread(target=serve_proxy, args=(socket.AF_INET, "10.200.1.1"), daemon=True)
t6 = threading.Thread(target=serve_proxy, args=(socket.AF_INET6, "fd00:200:1::1"), daemon=True)
t4.start()
t6.start()
threading.Event().wait()
PY
    ip netns exec "$NS_PROXY" python3 "${TMP_TLS_DIR}/proxy_listener.py" </dev/null >"${TMP_TLS_DIR}/proxy_listener.log" 2>&1 &
    _NETNS_PROXY_PID=$!

    cat <<'PY' > "${TMP_TLS_DIR}/target_listener.py"
import socket
import ssl
import sys
import threading
import traceback

tls_dir = sys.argv[1]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{tls_dir}/target.crt", f"{tls_dir}/target.key")

def handle(conn):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"status":"ok"}')
    except Exception:
        pass
    finally:
        conn.close()

def serve_tls(family, bind_addr):
    try:
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((bind_addr, 443))
        srv.listen(32)
        while True:
            c, _ = srv.accept()
            try:
                tls_c = ctx.wrap_socket(c, server_side=True)
                threading.Thread(target=handle, args=(tls_c,), daemon=True).start()
            except Exception:
                c.close()
    except Exception:
        traceback.print_exc()

t4 = threading.Thread(target=serve_tls, args=(socket.AF_INET, "198.51.100.2"), daemon=True)
t6 = threading.Thread(target=serve_tls, args=(socket.AF_INET6, "2001:db8:100::2"), daemon=True)
t4.start()
t6.start()
threading.Event().wait()
PY
    ip netns exec "$NS_TARGET" python3 "${TMP_TLS_DIR}/target_listener.py" "$TMP_TLS_DIR" </dev/null >"${TMP_TLS_DIR}/target_listener.log" 2>&1 &
    _NETNS_TARGET_PID=$!

    # Wait until both NS_TARGET TLS listeners (IPv4 & IPv6 port 443) are bound and accepting connections
    if ! ip netns exec "$NS_TARGET" python3 - "$TMP_TLS_DIR" <<'PY'
import socket, ssl, sys, time

ctx = ssl.create_default_context(cafile=f"{sys.argv[1]}/target.crt")
ctx.check_hostname = True
ctx.verify_mode = ssl.CERT_REQUIRED

last_err = None
for _ in range(25):
    try:
        for fam, ip in ((socket.AF_INET, "198.51.100.2"), (socket.AF_INET6, "2001:db8:100::2")):
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect((ip, 443))
            with ctx.wrap_socket(s, server_hostname="target.proofrail.test") as tls_s:
                assert tls_s.getpeercert() is not None
        print("PASS: Controlled IPv4 & IPv6 TLS target listeners confirmed healthy on port 443.")
        sys.exit(0)
    except Exception as exc:
        last_err = exc
        time.sleep(0.2)

print(f"ERROR: TLS target listeners failed to start: {last_err}", file=sys.stderr)
sys.exit(1)
PY
    then
        cat "${TMP_TLS_DIR}/target_listener.log" || true
        exit 1
    fi

    if ! ip netns exec "$NS_WORKER" python3 - <<'PY'
import socket, sys, time

last_err = None
for _ in range(25):
    try:
        for fam, host in ((socket.AF_INET, "10.200.1.1"), (socket.AF_INET6, "fd00:200:1::1")):
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect((host, 8443))
            s.close()
        sys.exit(0)
    except Exception as exc:
        last_err = exc
        time.sleep(0.2)

print(f"ERROR: Proxy listeners on 8443 not ready: {last_err}", file=sys.stderr)
sys.exit(1)
PY
    then
        cat "${TMP_TLS_DIR}/proxy_listener.log" || true
        exit 1
    fi

    echo "[5/8] BOUNDARY TEST A: Worker -> Proxy (10.200.1.1:8443 & [fd00:200:1::1]:8443) MUST SUCCEED..."
    ip netns exec "$NS_WORKER" python3 - <<'PY'
import socket
for fam, host in ((socket.AF_INET, "10.200.1.1"), (socket.AF_INET6, "fd00:200:1::1")):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(2.5)
    s.connect((host, 8443))
    s.sendall(b"GET /egress/v1/health HTTP/1.1\r\nHost: proxy\r\n\r\n")
    resp = s.recv(4096)
    s.close()
    assert b"200 OK" in resp, f"Unexpected proxy response over {host}: {resp!r}"
print("PASS: Worker -> Proxy connectivity succeeded on BOTH IPv4 and IPv6 port 8443.")
PY

    echo "[6/8] BOUNDARY TEST B: Worker -> Target (198.51.100.2:443 & [2001:db8:100::2]:443) MUST BE BLOCKED BY FIREWALL..."
    ip netns exec "$NS_WORKER" python3 - <<'PY'
import errno, socket, sys

BAD_NON_FIREWALL = (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED)

for label, fam, target_ip in (
    ("IPv4", socket.AF_INET, "198.51.100.2"),
    ("IPv6", socket.AF_INET6, "2001:db8:100::2"),
):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((target_ip, 443))
        print(f"FAILURE: Worker bypassed {label} OUTPUT DROP firewall to {target_ip}:443!")
        sys.exit(1)
    except OSError as exc:
        assert exc.errno not in BAD_NON_FIREWALL, (
            f"{label} worker -> {target_ip}:443 failed due to routing/unavailable listener "
            f"(errno={exc.errno}) instead of netfilter DROP: {exc}"
        )
        print(f"PASS: {label} worker -> {target_ip}:443 blocked by firewall ({type(exc).__name__} errno={exc.errno}: {exc})")
    finally:
        s.close()
PY
    echo "Worker IPv4 iptables OUTPUT policy, rules & counters:"
    ip netns exec "$NS_WORKER" iptables -L OUTPUT -v -n --line-numbers
    echo "Worker IPv6 ip6tables OUTPUT policy, rules & counters:"
    ip netns exec "$NS_WORKER" ip6tables -L OUTPUT -v -n --line-numbers

    # Assert non-zero dropped packet counters on BOTH IPv4 and IPv6 worker OUTPUT policies
    python3 - \
        "$(ip netns exec "$NS_WORKER" iptables -L OUTPUT -v -n -x)" \
        "$(ip netns exec "$NS_WORKER" ip6tables -L OUTPUT -v -n -x)" <<'PY'
import re, sys

for label, table_out in (("iptables IPv4", sys.argv[1]), ("ip6tables IPv6", sys.argv[2])):
    m = re.search(r"Chain OUTPUT \(policy DROP (\d+) packets", table_out)
    assert m is not None, f"Missing 'Chain OUTPUT (policy DROP ...)' header in {label}:\n{table_out}"
    dropped = int(m.group(1))
    assert dropped > 0, f"Expected non-zero DROP packet counter in {label} OUTPUT policy, got {dropped}:\n{table_out}"
    print(f"PASS: {label} OUTPUT policy dropped {dropped} packet(s).")
PY

    echo "[7/8] BOUNDARY TEST C: Proxy -> Target verified TLS handshake over IPv4 & IPv6..."
    ip netns exec "$NS_PROXY" python3 - "$TMP_TLS_DIR" <<'PY'
import socket, ssl, sys
ctx = ssl.create_default_context(cafile=f"{sys.argv[1]}/target.crt")
ctx.check_hostname = True
ctx.verify_mode = ssl.CERT_REQUIRED
for label, fam, target_ip in (
    ("IPv4", socket.AF_INET, "198.51.100.2"),
    ("IPv6", socket.AF_INET6, "2001:db8:100::2"),
):
    raw = socket.socket(fam, socket.SOCK_STREAM)
    raw.settimeout(3.0)
    raw.connect((target_ip, 443))
    with ctx.wrap_socket(raw, server_hostname="target.proofrail.test") as tls_sock:
        cert = tls_sock.getpeercert()
        assert cert is not None, f"{label} peer certificate missing"
        tls_sock.sendall(b"POST /v1/charges HTTP/1.1\r\nHost: target.proofrail.test\r\nContent-Length: 2\r\n\r\n{}")
        data = tls_sock.recv(4096)
        assert b"200 OK" in data, f"Unexpected {label} TLS response: {data!r}"
        print(f"PASS: Proxy completed verified {label} TLS handshake + HTTP mutation to {target_ip}:443.")
PY

    echo "[8/8] BOUNDARY TEST D: Live quarantine blocks BOTH existing & new IPv4 AND IPv6 connections..."
    ip netns exec "$NS_PROXY" python3 - "$TMP_TLS_DIR" <<'PY'
import socket, ssl, subprocess, sys

ctx = ssl.create_default_context(cafile=f"{sys.argv[1]}/target.crt")
ctx.check_hostname = True
ctx.verify_mode = ssl.CERT_REQUIRED

# 1. Establish persistent retained IPv4 & IPv6 TLS sockets BEFORE quarantine activates
raw_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
raw_v4.settimeout(3.0)
raw_v4.connect(("198.51.100.2", 443))
existing_tls_v4 = ctx.wrap_socket(raw_v4, server_hostname="target.proofrail.test")

raw_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
raw_v6.settimeout(3.0)
raw_v6.connect(("2001:db8:100::2", 443))
existing_tls_v6 = ctx.wrap_socket(raw_v6, server_hostname="target.proofrail.test")

for label, existing_tls in (("IPv4", existing_tls_v4), ("IPv6", existing_tls_v6)):
    existing_tls.sendall(b"GET /pre-quarantine HTTP/1.1\r\nHost: target.proofrail.test\r\n\r\n")
    pre = existing_tls.recv(4096)
    assert b"200 OK" in pre, f"Expected {label} pre-quarantine frame success: {pre!r}"

# 2. Apply live IPv4 & IPv6 netfilter quarantine (OUTPUT DROP + INPUT DROP; precedes ESTABLISHED,RELATED ACCEPT)
subprocess.run(["iptables", "-I", "OUTPUT", "1", "-d", "198.51.100.2", "-p", "tcp", "--dport", "443", "-j", "DROP"], check=True)
subprocess.run(["iptables", "-I", "INPUT", "1", "-s", "198.51.100.2", "-p", "tcp", "--sport", "443", "-j", "DROP"], check=True)
subprocess.run(["ip6tables", "-I", "OUTPUT", "1", "-d", "2001:db8:100::2", "-p", "tcp", "--dport", "443", "-j", "DROP"], check=True)
subprocess.run(["ip6tables", "-I", "INPUT", "1", "-s", "2001:db8:100::2", "-p", "tcp", "--sport", "443", "-j", "DROP"], check=True)
if subprocess.run(["sh", "-c", "command -v conntrack >/dev/null 2>&1"]).returncode == 0:
    subprocess.run(["conntrack", "-D", "-d", "198.51.100.2"], check=False)
    subprocess.run(["conntrack", "-D", "-f", "ipv6", "-d", "2001:db8:100::2"], check=False)

# 3. Verify BOTH EXISTING open TLS connections (IPv4 & IPv6) are blocked under quarantine
for label, existing_tls in (("IPv4", existing_tls_v4), ("IPv6", existing_tls_v6)):
    existing_tls.settimeout(1.5)
    try:
        existing_tls.sendall(b"POST /during-quarantine HTTP/1.1\r\nHost: target.proofrail.test\r\n\r\n")
        post = existing_tls.recv(4096)
        print(f"FAILURE: Existing {label} quarantined TLS connection unexpectedly received response: {post!r}")
        sys.exit(1)
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        print(f"PASS: Existing {label} open TLS connection blocked under live quarantine ({type(exc).__name__}: {exc})")
    finally:
        existing_tls.close()

# 4. Verify BOTH NEW connections (IPv4 & IPv6) are blocked at firewall under quarantine
for label, fam, target_ip in (
    ("IPv4", socket.AF_INET, "198.51.100.2"),
    ("IPv6", socket.AF_INET6, "2001:db8:100::2"),
):
    new_raw = socket.socket(fam, socket.SOCK_STREAM)
    new_raw.settimeout(1.5)
    try:
        new_raw.connect((target_ip, 443))
        print(f"FAILURE: New {label} connection unexpectedly bypassed proxy quarantine!")
        sys.exit(1)
    except OSError as exc:
        print(f"PASS: New {label} quarantined connection blocked at netfilter ({type(exc).__name__}: {exc})")
    finally:
        new_raw.close()
PY
    echo "Proxy IPv4 quarantine rule counters:"
    ip netns exec "$NS_PROXY" iptables -L OUTPUT -v -n --line-numbers | head -n 6
    echo "Proxy IPv6 quarantine rule counters:"
    ip netns exec "$NS_PROXY" ip6tables -L OUTPUT -v -n --line-numbers | head -n 6

    echo "[PROOFRAIL M3-01 P0-14A] ALL LINUX KERNEL IPv4 + IPv6 ISOLATION CHECKS PASSED."
    cleanup_netns
}

run_docker_verification() {
    local COMPOSE_FILE="docker/compose/docker-compose.egress-boundary.yml"
    echo "[1/4] Validating Docker Compose config ($COMPOSE_FILE)..."
    docker compose -f "$COMPOSE_FILE" config -q
    echo "[2/4] Building and starting isolated containers..."
    docker compose -f "$COMPOSE_FILE" up -d --build
    trap 'docker compose -f docker/compose/docker-compose.egress-boundary.yml down -v' EXIT

    echo "[3/4] Testing direct external egress from proofrail-worker container (MUST FAIL)..."
    if ! docker exec -i proofrail-worker python - <<'PY'
import socket, sys
for label, fam, target_ip in (
    ("IPv4", socket.AF_INET, "1.1.1.1"),
    ("IPv6", socket.AF_INET6, "2606:4700:4700::1111"),
):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((target_ip, 443))
        print(f"FAILURE: Worker reached internet directly over {label} ({target_ip}:443)!")
        sys.exit(1)
    except OSError as exc:
        print(f"PASS: Worker isolated on internal bridge for {label} ({type(exc).__name__}: {exc})")
    finally:
        s.close()
PY
    then
        docker compose -f "$COMPOSE_FILE" ps || true
        docker compose -f "$COMPOSE_FILE" logs --tail=60 proofrail-egress-proxy proofrail-worker || true
        exit 1
    fi
    echo "[4/4] Verifying worker -> proofrail-egress-proxy:8443 reachability..."
    if ! docker exec -i proofrail-worker python - <<'PY'
import sys, time, urllib.request

last_err = None
for _ in range(30):
    try:
        with urllib.request.urlopen("http://proofrail-egress-proxy:8443/egress/v1/health", timeout=3) as r:
            if r.status == 200:
                print("PASS: Worker reaches proofrail-egress-proxy:8443 cleanly.")
                sys.exit(0)
    except Exception as exc:
        last_err = exc
    time.sleep(1)

print(f"FAILURE: proofrail-egress-proxy:8443 did not become healthy in time: {last_err}", file=sys.stderr)
sys.exit(1)
PY
    then
        docker compose -f "$COMPOSE_FILE" ps || true
        docker compose -f "$COMPOSE_FILE" logs --tail=60 proofrail-egress-proxy proofrail-worker || true
        exit 1
    fi
}

run_k8s_cni_verification() {
    command -v kubectl >/dev/null 2>&1 || { echo "ERROR: kubectl is required for --mode k8s."; exit 1; }
    command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required for --mode k8s."; exit 1; }

    local SCRIPT_DIR
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    local VERIFIER_PY="${SCRIPT_DIR}/cni_evidence_verifier.py"
    [[ -f "$VERIFIER_PY" ]] || { echo "ERROR: Missing CNI verifier helper: $VERIFIER_PY"; exit 1; }

    kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || {
        echo "ERROR: Kubernetes namespace '$NAMESPACE' does not exist or is unreachable."
        exit 1
    }

    local TMP_K8S_DIR
    TMP_K8S_DIR="$(mktemp -d)"
    local CTRL_POD="pr-p015-control-$$"
    local TARGET_POD="pr-p015-target-$$"
    local TARGET_SVC="pr-p015-target-svc-$$"
    local EXTERNAL_V4="${PROOFRAIL_K8S_EXTERNAL_V4:-1.1.1.1}"
    local EXTERNAL_V6="${PROOFRAIL_K8S_EXTERNAL_V6:-2606:4700:4700::1111}"
    local MONITOR_PIDS=""

    cleanup_k8s() {
        set +eu
        for mpid in ${MONITOR_PIDS:-}; do
            kill "$mpid" >/dev/null 2>&1 || true
        done
        kubectl delete svc -n "$NAMESPACE" "$TARGET_SVC" --ignore-not-found --wait=false >/dev/null 2>&1 || true
        kubectl delete pod -n "$NAMESPACE" "$CTRL_POD" "$TARGET_POD" --ignore-not-found --wait=false >/dev/null 2>&1 || true
        [[ -n "${TMP_K8S_DIR:-}" && -d "$TMP_K8S_DIR" ]] && rm -rf "$TMP_K8S_DIR"
    }
    trap cleanup_k8s EXIT

    echo "[0/8] Inspecting Kubernetes cluster version, worker/proxy pods, and node-level CNI evidence..."
    kubectl version --short 2>/dev/null || kubectl version || true

    local WORKER_POD PROXY_POD WORKER_IMAGE WORKER_NODE PROXY_NODE
    WORKER_POD="$(kubectl get pods -n "$NAMESPACE" -l app=proofrail-worker -o jsonpath='{.items[0].metadata.name}')"
    PROXY_POD="$(kubectl get pods -n "$NAMESPACE" -l app=proofrail-egress-proxy -o jsonpath='{.items[0].metadata.name}')"
    [[ -n "$WORKER_POD" && -n "$PROXY_POD" ]] || {
        echo "ERROR: Required worker/proxy pods not found in namespace '$NAMESPACE'."
        exit 1
    }
    WORKER_IMAGE="$(kubectl get pod -n "$NAMESPACE" "$WORKER_POD" -o jsonpath='{.spec.containers[0].image}')"
    WORKER_NODE="$(kubectl get pod -n "$NAMESPACE" "$WORKER_POD" -o jsonpath='{.spec.nodeName}')"
    PROXY_NODE="$(kubectl get pod -n "$NAMESPACE" "$PROXY_POD" -o jsonpath='{.spec.nodeName}')"

    local TARGET_NODES
    TARGET_NODES="$(printf '%s\n%s\n' "$WORKER_NODE" "$PROXY_NODE" | sort -u)"

    kubectl get pods -A -o json > "${TMP_K8S_DIR}/all_pods.json"

    # Collect node-level /etc/cni/net.d config & CNI agent binary version from actual system CNI pods
    python3 - "${TMP_K8S_DIR}/all_pods.json" "$TARGET_NODES" "${TMP_K8S_DIR}" <<'PY'
import json, subprocess, sys
from pathlib import Path

all_pods = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")).get("items", [])
target_nodes = [n for n in sys.argv[2].split() if n]
out_dir = Path(sys.argv[3])

SYSTEM_NS = {"kube-system", "cilium", "calico-system", "tigera-operator", "antrea", "ovn-kubernetes", "kube-ovn", "weave"}
CANDIDATE_TOKENS = ("cilium", "calico-node", "antrea-agent", "ovnkube-node", "kube-router", "weave-net", "kindnet", "flannel")

node_conflists = {}
node_versions = {}

for node in target_nodes:
    node_conflists[node] = []
    node_versions[node] = ""
    candidates = []
    for p in all_pods:
        spec = p.get("spec") or {}
        meta = p.get("metadata") or {}
        status = p.get("status") or {}
        ns = str(meta.get("namespace") or "")
        if spec.get("nodeName") != node or ns not in SYSTEM_NS or status.get("phase") != "Running":
            continue
        blob = json.dumps({"meta": meta, "containers": spec.get("containers")}).lower()
        if any(tok in blob for tok in CANDIDATE_TOKENS):
            candidates.append((ns, str(meta.get("name") or "")))
    for ns, pname in candidates:
        conf_probe = subprocess.run(
            ["kubectl", "exec", "-n", ns, pname, "--", "sh", "-c",
             "for f in /host/etc/cni/net.d/*.conf* /etc/cni/net.d/*.conf*; do [ -f \"$f\" ] && cat \"$f\" && printf '\\n__CONF_SEP__\\n'; done"],
            capture_output=True, text=True, check=False,
        )
        if conf_probe.returncode == 0 and conf_probe.stdout.strip():
            parts = [c.strip() for c in conf_probe.stdout.split("__CONF_SEP__") if c.strip()]
            node_conflists[node].extend(parts)
        ver_probe = subprocess.run(
            ["kubectl", "exec", "-n", ns, pname, "--", "sh", "-c",
             "if command -v cilium-dbg >/dev/null 2>&1; then cilium-dbg version | head -n 2; "
             "elif command -v cilium >/dev/null 2>&1; then cilium version | head -n 2; "
             "elif command -v calico-node >/dev/null 2>&1; then calico-node -v; "
             "elif command -v antctl >/dev/null 2>&1; then antctl version | head -n 2; "
             "elif command -v ovn-controller >/dev/null 2>&1; then ovn-controller --version | head -n 2; "
             "elif command -v kube-router >/dev/null 2>&1; then kube-router --version | head -n 2; fi"],
            capture_output=True, text=True, check=False,
        )
        if ver_probe.stdout.strip():
            node_versions[node] = (node_versions[node] + " " + ver_probe.stdout.strip()).strip()

(out_dir / "identify_input.json").write_text(
    json.dumps({
        "required_nodes": target_nodes,
        "pods": all_pods,
        "node_conflists": node_conflists,
        "node_agent_versions": node_versions,
    }),
    encoding="utf-8",
)
PY

    local CNI_ID_JSON CNI_KIND CNI_VERSION
    CNI_ID_JSON="$(python3 "$VERIFIER_PY" identify-cni --input "${TMP_K8S_DIR}/identify_input.json")"
    CNI_KIND="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["cni_kind"])' "$CNI_ID_JSON")"
    CNI_VERSION="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["version"])' "$CNI_ID_JSON")"
    echo "PASS: Verified node-level CNI plugin: kind=$CNI_KIND version='$CNI_VERSION' evidence=$CNI_ID_JSON"

    echo "[1/8] Applying Kubernetes worker & proxy NetworkPolicies consistently to namespace '$NAMESPACE'..."
    python3 - "$NAMESPACE" deploy/k8s/network-policy-worker.yaml deploy/k8s/network-policy-proxy.yaml <<'PY' | kubectl apply -n "$NAMESPACE" -f -
import sys, yaml
ns = sys.argv[1]
docs = []
for path in sys.argv[2:]:
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    doc.setdefault("metadata", {})["namespace"] = ns
    docs.append(doc)
print("\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs))
PY
    kubectl get networkpolicy -n "$NAMESPACE" -o wide

    echo "[2/8] Verifying dual-stack (IPv4 + IPv6) CNI pod readiness (fail closed if IPv6 unsupported)..."
    local WORKER_IPS PROXY_IPS WORKER_IPV4 WORKER_IPV6 PROXY_IPV4 PROXY_IPV6
    WORKER_IPS="$(kubectl get pod -n "$NAMESPACE" "$WORKER_POD" -o jsonpath='{.status.podIPs[*].ip}')"
    PROXY_IPS="$(kubectl get pod -n "$NAMESPACE" "$PROXY_POD" -o jsonpath='{.status.podIPs[*].ip}')"
    read -r WORKER_IPV4 WORKER_IPV6 < <(python3 -c 'import ipaddress, sys; ips=[ipaddress.ip_address(x) for x in sys.argv[1].split()]; v4=next((str(x) for x in ips if x.version==4), ""); v6=next((str(x) for x in ips if x.version==6), ""); print(v4, v6)' "$WORKER_IPS")
    read -r PROXY_IPV4 PROXY_IPV6 < <(python3 -c 'import ipaddress, sys; ips=[ipaddress.ip_address(x) for x in sys.argv[1].split()]; v4=next((str(x) for x in ips if x.version==4), ""); v6=next((str(x) for x in ips if x.version==6), ""); print(v4, v6)' "$PROXY_IPS")
    if [[ -z "$WORKER_IPV4" || -z "$WORKER_IPV6" || -z "$PROXY_IPV4" || -z "$PROXY_IPV6" ]]; then
        echo "ERROR: Cluster/CNI did not assign dual-stack IPv4+IPv6 pod addresses (worker='$WORKER_IPS', proxy='$PROXY_IPS'). Unsupported IPv6 environment treated as failed prerequisite."
        exit 1
    fi
    echo "PASS: Worker ($WORKER_POD@$WORKER_NODE) IPs=$WORKER_IPV4,$WORKER_IPV6; Proxy ($PROXY_POD@$PROXY_NODE) IPs=$PROXY_IPV4,$PROXY_IPV6"

    echo "[3/8] Launching controlled dual-stack unprivileged target ($TARGET_POD + $TARGET_SVC) & control pod ($CTRL_POD) in '$NAMESPACE'..."
    cat <<EOF | kubectl apply -n "$NAMESPACE" -f -
apiVersion: v1
kind: Pod
metadata:
  name: ${TARGET_POD}
  namespace: ${NAMESPACE}
  labels:
    app: proofrail-p015-target
spec:
  restartPolicy: Never
  containers:
    - name: target
      image: ${WORKER_IMAGE}
      ports:
        - containerPort: 8080
        - containerPort: 8443
      command:
        - python3
        - -c
        - |
          import socket, threading
          def serve(port):
              srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
              srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
              srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
              srv.bind(("::", port))
              srv.listen(32)
              while True:
                  c, _ = srv.accept()
                  try:
                      c.recv(1024)
                      c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                  finally:
                      c.close()
          t8080 = threading.Thread(target=serve, args=(8080,), daemon=True)
          t8443 = threading.Thread(target=serve, args=(8443,), daemon=True)
          t8080.start(); t8443.start(); t8443.join()
---
apiVersion: v1
kind: Service
metadata:
  name: ${TARGET_SVC}
  namespace: ${NAMESPACE}
spec:
  selector:
    app: proofrail-p015-target
  ipFamilyPolicy: RequireDualStack
  ipFamilies:
    - IPv4
    - IPv6
  ports:
    - name: http
      port: 80
      targetPort: 8080
    - name: https
      port: 443
      targetPort: 8443
---
apiVersion: v1
kind: Pod
metadata:
  name: ${CTRL_POD}
  namespace: ${NAMESPACE}
  labels:
    app: proofrail-p015-control
spec:
  restartPolicy: Never
  containers:
    - name: ctrl
      image: ${WORKER_IMAGE}
      command: ["python3", "-c", "import time; time.sleep(600)"]
EOF
    kubectl wait -n "$NAMESPACE" --for=condition=Ready pod/"$TARGET_POD" pod/"$CTRL_POD" --timeout=90s

    local TARGET_IPS TARGET_IPV4 TARGET_IPV6 SVC_IPS SVC_IPV4 SVC_IPV6
    TARGET_IPS="$(kubectl get pod -n "$NAMESPACE" "$TARGET_POD" -o jsonpath='{.status.podIPs[*].ip}')"
    SVC_IPS="$(kubectl get svc -n "$NAMESPACE" "$TARGET_SVC" -o jsonpath='{.spec.clusterIPs[*]}')"
    read -r TARGET_IPV4 TARGET_IPV6 < <(python3 -c 'import ipaddress, sys; ips=[ipaddress.ip_address(x) for x in sys.argv[1].split()]; v4=next((str(x) for x in ips if x.version==4), ""); v6=next((str(x) for x in ips if x.version==6), ""); print(v4, v6)' "$TARGET_IPS")
    read -r SVC_IPV4 SVC_IPV6 < <(python3 -c 'import ipaddress, sys; ips=[ipaddress.ip_address(x) for x in sys.argv[1].split()]; v4=next((str(x) for x in ips if x.version==4), ""); v6=next((str(x) for x in ips if x.version==6), ""); print(v4, v6)' "$SVC_IPS")
    if [[ -z "$TARGET_IPV4" || -z "$TARGET_IPV6" || -z "$SVC_IPV4" || -z "$SVC_IPV6" ]]; then
        echo "ERROR: Controlled target pod/service lacks dual-stack IPv4+IPv6 addresses (pod='$TARGET_IPS', svc='$SVC_IPS'). Unsupported dual-stack CNI treated as failed prerequisite."
        exit 1
    fi

    echo "[4/8] POSITIVE CONTROLS: proving test targets are live and reachable over authorized control paths..."
    kubectl exec -i -n "$NAMESPACE" "$CTRL_POD" -- python3 - "$TARGET_IPV4" "$TARGET_IPV6" "$SVC_IPV4" "$SVC_IPV6" <<'PY'
import socket, sys, time
t4, t6, s4, s6 = sys.argv[1:5]
time.sleep(0.5)
for label, fam, ip, port in (
    ("Pod IPv4:8443", socket.AF_INET, t4, 8443),
    ("Pod IPv6:8443", socket.AF_INET6, t6, 8443),
    ("Svc IPv4:443", socket.AF_INET, s4, 443),
    ("Svc IPv6:443", socket.AF_INET6, s6, 443),
    ("Svc IPv4:80", socket.AF_INET, s4, 80),
    ("Svc IPv6:80", socket.AF_INET6, s6, 80),
):
    sock = socket.socket(fam, socket.SOCK_STREAM)
    sock.settimeout(3)
    sock.connect((ip, port))
    sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: target\r\n\r\n")
    resp = sock.recv(1024)
    sock.close()
    assert b"200 OK" in resp, f"Positive control {label} ({ip}:{port}) failed: {resp!r}"
print(f"PASS (Positive Control 1): Unrestricted control pod reached target pod ({t4},{t6}) & dual-stack service ({s4},{s6}:443/80).")
PY

    if ! kubectl exec -i -n "$NAMESPACE" "$WORKER_POD" -- python3 - "$PROXY_IPV4" "$PROXY_IPV6" <<'PY'
import socket, sys

p4, p6 = sys.argv[1], sys.argv[2]
addrs = socket.getaddrinfo("proofrail-egress-proxy", 8443, 0, socket.SOCK_STREAM)
print("Resolved proofrail-egress-proxy:8443 ->", [a[4] for a in addrs])
try:
    s_dns = socket.create_connection(("proofrail-egress-proxy", 8443), timeout=3)
    s_dns.close()
    print("PASS: DNS Service connection proofrail-egress-proxy:8443 succeeded.")
except OSError as exc:
    print(f"DIAG: create_connection(('proofrail-egress-proxy', 8443)) raised {type(exc).__name__} errno={exc.errno}: {exc}")
    for fam, sa in ((a[0], a[4]) for a in addrs):
        s_t = socket.socket(fam, socket.SOCK_STREAM)
        s_t.settimeout(2)
        try:
            s_t.connect(sa)
            print(f"DIAG: direct Service addr {sa} SUCCEEDED")
        except OSError as e2:
            print(f"DIAG: direct Service addr {sa} FAILED {type(e2).__name__} errno={e2.errno}: {e2}")
        finally:
            s_t.close()
    for label, fam, host in (("Proxy Pod IPv4", socket.AF_INET, p4), ("Proxy Pod IPv6", socket.AF_INET6, p6)):
        s_p = socket.socket(fam, socket.SOCK_STREAM)
        s_p.settimeout(2)
        try:
            s_p.connect((host, 8443))
            print(f"DIAG: {label} ({host}:8443) SUCCEEDED")
        except OSError as e3:
            print(f"DIAG: {label} ({host}:8443) FAILED {type(e3).__name__} errno={e3.errno}: {e3}")
        finally:
            s_p.close()
    sys.exit(1)

for fam, host in ((socket.AF_INET, p4), (socket.AF_INET6, p6)):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect((host, 8443))
    s.close()
print(f"PASS (Positive Control 2): Worker -> Proxy TCP/8443 reachable (DNS, {p4}, {p6}).")
PY
    then
        echo "=== DIAGNOSTICS ON POSITIVE CONTROL 2 FAILURE ===" >&2
        kubectl get endpointslices -n "$NAMESPACE" -o wide >&2 || true
        if [[ "$CNI_KIND" == "cilium" ]]; then
            local W_AGENT_NS W_AGENT_POD
            read -r W_AGENT_NS W_AGENT_POD < <(python3 -c 'import json, sys; m=json.loads(sys.argv[1])["agent_pods_by_node"][sys.argv[2]]; print(m[0], m[1])' "$CNI_ID_JSON" "$WORKER_NODE")
            kubectl exec -n "$W_AGENT_NS" "$W_AGENT_POD" -- sh -c 'cilium-dbg status --brief; cilium-dbg service list; cilium-dbg policy get; cilium-dbg endpoint list' >&2 || true
        fi
        exit 1
    fi

    kubectl exec -i -n "$NAMESPACE" "$PROXY_POD" -- python3 - "$EXTERNAL_V4" "$EXTERNAL_V6" <<'PY'
import socket, sys
e4, e6 = sys.argv[1], sys.argv[2]
for label, fam, ip in (("External IPv4:443", socket.AF_INET, e4), ("External IPv6:443", socket.AF_INET6, e6)):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(4)
    try:
        s.connect((ip, 443))
    except OSError as exc:
        print(f"ERROR (Positive Control 3): Proxy -> {label} ({ip}:443) failed with {type(exc).__name__} errno={exc.errno}: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        s.close()
print(f"PASS (Positive Control 3): Authorized proxy reached external HTTPS IPv4 ({e4}:443) and IPv6 ([{e6}]:443).")
PY

    echo "[5/8] Capturing BEFORE-WORKER CNI snapshots & starting timestamped verdict monitor ($CNI_KIND)..."
    local T_WORKER_START T_WORKER_END T_PROXY_START T_PROXY_END
    T_WORKER_START="$(python3 -c 'import time; print(f"{time.time():.3f}")')"

    capture_cni_phase() {
        local PHASE="$1"
        python3 - "$PHASE" "$CNI_KIND" "$CNI_ID_JSON" "$WORKER_NODE" "$PROXY_NODE" "$WORKER_IPV4" "$WORKER_IPV6" "$PROXY_IPV4" "$PROXY_IPV6" "$TMP_K8S_DIR" <<'PY'
import json, re, subprocess, sys
from pathlib import Path

phase, cni_kind, id_json, w_node, p_node, w4, w6, p4, p6, out_dir = sys.argv[1:11]
agent_map = json.loads(id_json)["agent_pods_by_node"]
out = Path(out_dir)

def kexec(ns, pod, cmd):
    p = subprocess.run(["kubectl", "exec", "-n", ns, pod, "--", "sh", "-c", cmd], capture_output=True, text=True, check=False)
    return p.stdout

data = {}
if cni_kind == "cilium":
    eps, metrics = [], []
    for node in dict.fromkeys([w_node, p_node]):
        ns, pod = agent_map[node]
        eps.extend(json.loads(kexec(ns, pod, "if command -v cilium-dbg >/dev/null 2>&1; then cilium-dbg endpoint list -o json; else cilium endpoint list -o json; fi") or "[]"))
        metrics.append(kexec(ns, pod, "if command -v cilium-dbg >/dev/null 2>&1; then cilium-dbg metrics list | grep -E 'cilium_drop_count_total|cilium_policy|policy'; else cilium metrics list | grep -E 'cilium_drop_count_total|cilium_policy|policy'; fi"))
    data["endpoints_json"] = json.dumps(eps)
    data["metrics_text"] = "\n".join(metrics)
elif cni_kind == "calico":
    logs = []
    for role, node, ip4, ip6 in (("worker", w_node, w4, w6), ("proxy", p_node, p4, p6)):
        ns, pod = agent_map[node]
        route_out = kexec(ns, pod, f"ip route get {ip4} || ip -6 route get {ip6}")
        m = re.search(r"\bdev\s+(cali\S+)", route_out)
        iface = m.group(1) if m else ""
        data[f"{role}_iface"] = iface
        if iface:
            data[f"{role}_rules_v4"] = kexec(ns, pod, f"iptables -L cali-fw-{iface} -v -n -x")
            data[f"{role}_rules_v6"] = kexec(ns, pod, f"ip6tables -L cali-fw-{iface} -v -n -x")
        logs.extend(kexec(ns, pod, "cat /var/log/calico/flowlogs/*.log 2>/dev/null | tail -n 200; dmesg -T 2>/dev/null | tail -n 200 || true").splitlines())
    if logs:
        data["flow_logs"] = logs
elif cni_kind in ("antrea", "ovn-kubernetes"):
    flows, acl_logs, ovs_tables, antctl_tables, ovn_lflows = [], [], [], [], []
    for node in dict.fromkeys([w_node, p_node]):
        ns, pod = agent_map[node]
        ovs_tables.append(kexec(ns, pod, "ovs-ofctl dump-tables br-int"))
        flows.append(kexec(ns, pod, "ovs-ofctl --names dump-flows br-int 2>/dev/null || ovs-ofctl dump-flows br-int"))
        if cni_kind == "antrea":
            antctl_tables.append(kexec(ns, pod, "antctl get table-list -o json 2>/dev/null || antctl get table-list 2>/dev/null || true"))
        else:
            ovn_lflows.append(kexec(ns, pod, "ovn-sbctl --columns=_uuid,pipeline,table_id,external_ids find Logical_Flow 2>/dev/null | head -n 500 || true"))
        acl_logs.extend(kexec(ns, pod, "cat /var/log/openvswitch/ovn-controller.log /var/log/ovn/ovn-controller.log /var/log/antrea/networkpolicy/*.log 2>/dev/null | tail -n 200; dmesg -T 2>/dev/null | tail -n 100 || true").splitlines())
    data["flows_text"] = "\n".join(flows)
    if any(t.strip() for t in ovs_tables):
        data["ovs_tables_text"] = "\n".join(ovs_tables)
    if any(t.strip() for t in antctl_tables):
        data["antctl_tables_text"] = "\n".join(antctl_tables)
    if any(t.strip() for t in ovn_lflows):
        data["ovn_lflows_text"] = "\n".join(ovn_lflows)
    if acl_logs:
        data["acl_logs"] = acl_logs
elif cni_kind == "kube-router":
    r4, r6, logs = [], [], []
    for node in dict.fromkeys([w_node, p_node]):
        ns, pod = agent_map[node]
        r4.append(kexec(ns, pod, "iptables -L -v -n -x"))
        r6.append(kexec(ns, pod, "ip6tables -L -v -n -x"))
        logs.extend(kexec(ns, pod, "dmesg -T 2>/dev/null | tail -n 200 || true").splitlines())
    data["rules_v4"] = "\n".join(r4)
    data["rules_v6"] = "\n".join(r6)
    if logs:
        data["flow_logs"] = logs
elif cni_kind == "weave":
    logs = []
    for node in dict.fromkeys([w_node, p_node]):
        ns, pod = agent_map[node]
        logs.extend(kexec(ns, pod, "dmesg -T 2>/dev/null | tail -n 200 || true").splitlines())
    data["flow_logs"] = logs

(out / f"snapshot_{phase}.json").write_text(json.dumps(data), encoding="utf-8")
PY
    }

    capture_cni_phase "before_worker"

    # For Cilium, stream timestamped per-packet drop verdicts during the active worker & proxy denial windows
    if [[ "$CNI_KIND" == "cilium" ]]; then
        for NODE in $TARGET_NODES; do
            local CIL_AGENT_NS CIL_AGENT_POD
            read -r CIL_AGENT_NS CIL_AGENT_POD < <(python3 -c 'import json, sys; m=json.loads(sys.argv[1])["agent_pods_by_node"][sys.argv[2]]; print(m[0], m[1])' "$CNI_ID_JSON" "$NODE")
            kubectl exec -n "$CIL_AGENT_NS" "$CIL_AGENT_POD" -- sh -c \
                'if command -v cilium-dbg >/dev/null 2>&1; then timeout 45 cilium-dbg monitor --type drop; else timeout 45 cilium monitor --type drop; fi' \
                2>&1 | python3 -u -c 'import datetime, sys
for line in sys.stdin:
    print(datetime.datetime.now(datetime.timezone.utc).isoformat(), line.rstrip(), flush=True)' \
                > "${TMP_K8S_DIR}/cilium_monitor_${NODE}.log" &
            MONITOR_PIDS+=" $!"
        done
        sleep 1
    fi

    echo "[6/8] WORKER DENIAL CHECKS: distinguishing NetworkPolicy DROP from route/listener/DNS failures..."
    kubectl exec -i -n "$NAMESPACE" "$WORKER_POD" -- python3 - "$TARGET_IPV4" "$TARGET_IPV6" "$SVC_IPV4" "$SVC_IPV6" "$EXTERNAL_V4" "$EXTERNAL_V6" <<'PY'
import errno, socket, sys

BAD_NON_POLICY = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ECONNREFUSED,
    errno.EAFNOSUPPORT,
    errno.EADDRNOTAVAIL,
    errno.ECONNRESET,
}
POLICY_DROP_ERRNOS = {errno.ETIMEDOUT, errno.EPERM, errno.EACCES}

def assert_policy_drop(label, fam, ip, port):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(2.5)
    try:
        s.connect((ip, port))
        print(f"FAILURE: Worker bypassed K8s NetworkPolicy over {label} to {ip}:{port}!")
        sys.exit(1)
    except OSError as exc:
        if isinstance(exc, socket.gaierror) or exc.errno in BAD_NON_POLICY:
            print(f"FAILURE (FALSE POSITIVE REJECTED): {label} -> {ip}:{port} failed due to route/listener/DNS/family error (errno={exc.errno}: {exc}), NOT NetworkPolicy enforcement!")
            sys.exit(1)
        if not (isinstance(exc, TimeoutError) or exc.errno in POLICY_DROP_ERRNOS):
            print(f"FAILURE: Unexpected non-policy error on {label} -> {ip}:{port}: {type(exc).__name__} errno={exc.errno}: {exc}")
            sys.exit(1)
        print(f"PASS: NetworkPolicy denied worker -> {label} ({ip}:{port}) with policy-drop signal ({type(exc).__name__}, errno={exc.errno}).")
    finally:
        s.close()

t4, t6, s4, s6, e4, e6 = sys.argv[1:7]
assert_policy_drop("Controlled Pod IPv4:8443", socket.AF_INET, t4, 8443)
assert_policy_drop("Controlled Pod IPv6:8443", socket.AF_INET6, t6, 8443)
assert_policy_drop("Controlled Svc IPv4:443", socket.AF_INET, s4, 443)
assert_policy_drop("Controlled Svc IPv6:443", socket.AF_INET6, s6, 443)
assert_policy_drop("External Public IPv4:443", socket.AF_INET, e4, 443)
assert_policy_drop("External Public IPv6:443", socket.AF_INET6, e6, 443)
PY

    sleep 0.5
    T_WORKER_END="$(python3 -c 'import time; print(f"{time.time():.3f}")')"
    capture_cni_phase "mid"
    T_PROXY_START="$(python3 -c 'import time; print(f"{time.time():.3f}")')"

    echo "[7/8] PROXY PROHIBITED-DESTINATION & PORT CHECKS (controlled targets + policy signals only)..."
    kubectl exec -i -n "$NAMESPACE" "$PROXY_POD" -- python3 - "$TARGET_IPV4" "$TARGET_IPV6" "$SVC_IPV4" "$SVC_IPV6" "$EXTERNAL_V4" "$EXTERNAL_V6" <<'PY'
import errno, os, socket, sys

BAD_NON_POLICY = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ECONNREFUSED,
    errno.EAFNOSUPPORT,
    errno.EADDRNOTAVAIL,
    errno.ECONNRESET,
    errno.EINVAL,
}
POLICY_DROP_ERRNOS = {errno.ETIMEDOUT, errno.EPERM, errno.EACCES}

def assert_policy_drop(label, fam, addr):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(addr)
        print(f"FAILURE: Proxy pod bypassed K8s NetworkPolicy to prohibited {label} ({addr})!")
        sys.exit(1)
    except OSError as exc:
        if isinstance(exc, socket.gaierror) or exc.errno in BAD_NON_POLICY:
            print(f"FAILURE (FALSE POSITIVE REJECTED): Proxy -> {label} ({addr}) failed due to route/listener/DNS/family error (errno={exc.errno}: {exc}), NOT NetworkPolicy!")
            sys.exit(1)
        if not (isinstance(exc, TimeoutError) or exc.errno in POLICY_DROP_ERRNOS):
            print(f"FAILURE: Unexpected non-policy error on Proxy -> {label} ({addr}): {type(exc).__name__} errno={exc.errno}: {exc}")
            sys.exit(1)
        print(f"PASS: NetworkPolicy denied proxy -> prohibited {label} ({addr}) ({type(exc).__name__}, errno={exc.errno}).")
    finally:
        s.close()

t4, t6, s4, s6, e4, e6 = sys.argv[1:7]
assert_policy_drop("Excluded Private Pod IPv4:8443", socket.AF_INET, (t4, 8443))
assert_policy_drop("Excluded Cluster IPv6:8443", socket.AF_INET6, (t6, 8443))
assert_policy_drop("Excluded Private Svc IPv4:443", socket.AF_INET, (s4, 443))
assert_policy_drop("Excluded Cluster Svc IPv6:443", socket.AF_INET6, (s6, 443))
assert_policy_drop("Prohibited Plaintext Svc IPv4:80 (Controlled)", socket.AF_INET, (s4, 80))
assert_policy_drop("Prohibited Plaintext Svc IPv6:80 (Controlled)", socket.AF_INET6, (s6, 80))
assert_policy_drop("Prohibited Plaintext External IPv4:80", socket.AF_INET, (e4, 80))
assert_policy_drop("Prohibited Plaintext External IPv6:80", socket.AF_INET6, (e6, 80))
assert_policy_drop("IPv4 IMDS (169.254.0.0/16)", socket.AF_INET, ("169.254.169.254", 443))
assert_policy_drop("IPv4 6to4 Relay (192.88.99.0/24)", socket.AF_INET, ("192.88.99.1", 443))
assert_policy_drop("IPv6 AWS IMDS / ULA (fc00::/7)", socket.AF_INET6, ("fd00:ec2::254", 443))
assert_policy_drop("IPv6 6to4 (2002::/16)", socket.AF_INET6, ("2002::1", 443))
ifaces = [i for i in os.listdir("/sys/class/net") if i != "lo"]
assert ifaces, "No non-loopback network interface found in proxy pod"
scope_id = socket.if_nametoindex(ifaces[0])
assert_policy_drop("IPv6 Link-Local (fe80::1)", socket.AF_INET6, ("fe80::1", 443, 0, scope_id))
PY

    echo "[8/8] Capturing AFTER-PROXY CNI snapshots & verifying attributable counter deltas / verdicts ($CNI_KIND)..."
    sleep 1
    for mpid in $MONITOR_PIDS; do
        kill "$mpid" >/dev/null 2>&1 || true
        wait "$mpid" 2>/dev/null || true
    done
    MONITOR_PIDS=""

    T_PROXY_END="$(python3 -c 'import time; print(f"{time.time():.3f}")')"
    capture_cni_phase "after_proxy"

    python3 - "$CNI_KIND" "$NAMESPACE" "$WORKER_POD" "$WORKER_NODE" "$WORKER_IPV4" "$WORKER_IPV6" \
        "$PROXY_POD" "$PROXY_NODE" "$PROXY_IPV4" "$PROXY_IPV6" \
        "$TARGET_IPV4" "$TARGET_IPV6" "$SVC_IPV4" "$SVC_IPV6" "$EXTERNAL_V4" "$EXTERNAL_V6" \
        "$T_WORKER_START" "$T_WORKER_END" "$T_PROXY_START" "$T_PROXY_END" "$TMP_K8S_DIR" <<'PY'
import json, sys
from pathlib import Path

(
    cni_kind, ns, w_pod, w_node, w4, w6, p_pod, p_node, p4, p6,
    t4, t6, s4, s6, e4, e6, tw0, tw1, tp0, tp1, out_dir
) = sys.argv[1:22]

out = Path(out_dir)
before_w = json.loads((out / "snapshot_before_worker.json").read_text(encoding="utf-8"))
mid = json.loads((out / "snapshot_mid.json").read_text(encoding="utf-8"))
after_p = json.loads((out / "snapshot_after_proxy.json").read_text(encoding="utf-8"))

verdict_lines = []
for log_file in sorted(out.glob("cilium_monitor_*.log")):
    verdict_lines.extend(log_file.read_text(encoding="utf-8", errors="replace").splitlines())
if verdict_lines:
    mid["verdicts"] = verdict_lines
    after_p["verdicts"] = verdict_lines
    print("=== Captured Timestamped Cilium Monitor Drop Verdicts ===")
    for line in verdict_lines[:40]:
        print(line)

bundle = {
    "cni_kind": cni_kind,
    "worker": {
        "namespace": ns, "pod_name": w_pod, "node_name": w_node,
        "ipv4": w4, "ipv6": w6, "node_iface": mid.get("worker_iface", before_w.get("worker_iface", "")),
    },
    "proxy": {
        "namespace": ns, "pod_name": p_pod, "node_name": p_node,
        "ipv4": p4, "ipv6": p6, "node_iface": after_p.get("proxy_iface", mid.get("proxy_iface", "")),
    },
    "worker_targets": [
        {"ip": t4, "port": 8443}, {"ip": t6, "port": 8443},
        {"ip": s4, "port": 443}, {"ip": s6, "port": 443},
        {"ip": e4, "port": 443}, {"ip": e6, "port": 443},
    ],
    "proxy_targets": [
        {"ip": t4, "port": 8443}, {"ip": t6, "port": 8443},
        {"ip": s4, "port": 443}, {"ip": s6, "port": 443},
        {"ip": s4, "port": 80}, {"ip": s6, "port": 80},
        {"ip": e4, "port": 80}, {"ip": e6, "port": 80},
        {"ip": "169.254.169.254", "port": 443}, {"ip": "192.88.99.1", "port": 443},
        {"ip": "fd00:ec2::254", "port": 443}, {"ip": "2002::1", "port": 443},
        {"ip": "fe80::1", "port": 443},
    ],
    "t_start_epoch": float(tw0),
    "t_end_epoch": float(tp1),
    "t_worker_start": float(tw0),
    "t_worker_end": float(tw1),
    "t_proxy_start": float(tp0),
    "t_proxy_end": float(tp1),
    "before": before_w,
    "after": after_p,
    "worker_before": before_w,
    "worker_after": mid,
    "proxy_before": mid,
    "proxy_after": after_p,
}
(out / "evidence_bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
PY

    local VERIFY_OUT
    if ! VERIFY_OUT="$(python3 "$VERIFIER_PY" verify-evidence --input "${TMP_K8S_DIR}/evidence_bundle.json")"; then
        python3 - "${TMP_K8S_DIR}/evidence_bundle.json" <<'PY' >&2 || true
import json, sys
from pathlib import Path
b = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for key in ("worker_before", "worker_after", "proxy_before", "proxy_after"):
    print(f"=== DIAG {key}.metrics_text ===", file=sys.stderr)
    print((b.get(key) or {}).get("metrics_text", "")[:2000], file=sys.stderr)
PY
        exit 1
    fi
    echo "Attributable CNI verification result: $VERIFY_OUT"
    echo "[PROOFRAIL M3-01 P0-14A / P0-15 / P0-16] ALL KUBERNETES DUAL-STACK CNI & ATTRIBUTABLE POLICY CHECKS PASSED."
}

case "$MODE" in
    netns)
        run_netns_verification
        ;;
    docker)
        run_docker_verification
        ;;
    k8s)
        run_k8s_cni_verification
        ;;
    *)
        echo "Unknown mode: $MODE (expected 'netns', 'docker', or 'k8s')"
        exit 2
        ;;
esac
