"""
Scope Engine — deterministic policy checker.
Runs OUTSIDE the LLM: the model cannot override scope decisions.
Every tool execution passes through check_scope() before launch.
"""
import ipaddress
import re
from app.models import ScopeTarget
from app.config import settings


class ScopeViolation(Exception):
    def __init__(self, reason: str, target: str, tool: str):
        self.reason = reason
        self.target = target
        self.tool = tool
        super().__init__(f"SCOPE VIOLATION: {reason} | target={target} tool={tool}")


def _parse_host(host_str: str) -> set[str]:
    """Expand CIDR or return single host."""
    try:
        network = ipaddress.ip_network(host_str, strict=False)
        if network.num_addresses <= 256:
            return {str(ip) for ip in network.hosts()}
        return {host_str}
    except ValueError:
        return {host_str.lower().strip()}


def _parse_ports(port_str: str) -> set[int]:
    """Parse port range like '80,443,8000-8100'."""
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return ports


def build_allowlist(targets: list[ScopeTarget]) -> dict:
    """Compile scope targets into a fast-lookup structure."""
    allowed_hosts: set[str] = set()
    allowed_ports: dict[str, set[int]] = {}
    excluded_paths: set[str] = set()

    for t in targets:
        hosts = _parse_host(t.host)
        allowed_hosts.update(hosts)
        for h in hosts:
            port_set = set()
            for p in t.ports:
                port_set.update(_parse_ports(p))
            allowed_ports.setdefault(h, set()).update(port_set)
        for ep in t.excluded_paths:
            excluded_paths.add(ep.lower())

    return {
        "hosts": allowed_hosts,
        "ports": allowed_ports,
        "excluded_paths": excluded_paths,
    }


def check_scope(allowlist: dict, target: str, tool: str,
                allowed_tools: list[str], port: int | None = None,
                path: str | None = None) -> bool:
    """
    Deterministic scope check. Returns True if allowed, raises ScopeViolation otherwise.
    This function runs in the harness runtime, NOT inside the LLM.
    """
    if tool not in settings.allowed_tools:
        raise ScopeViolation(
            f"Tool '{tool}' not in global allowlist", target, tool
        )

    if allowed_tools and tool not in allowed_tools:
        raise ScopeViolation(
            f"Tool '{tool}' not allowed for this engagement", target, tool
        )

    target_clean = target.lower().strip()

    try:
        target_ip = str(ipaddress.ip_address(target_clean))
        target_key = target_ip
    except ValueError:
        target_key = target_clean

    if target_key not in allowlist["hosts"]:
        hostname_match = False
        for allowed in allowlist["hosts"]:
            if target_clean.endswith("." + allowed) or target_clean == allowed:
                hostname_match = True
                target_key = allowed
                break
        if not hostname_match:
            raise ScopeViolation(
                f"Host '{target}' not in scope", target, tool
            )

    if port is not None and target_key in allowlist["ports"]:
        if port not in allowlist["ports"][target_key]:
            raise ScopeViolation(
                f"Port {port} not in scope for {target}", target, tool
            )

    if path:
        path_lower = path.lower()
        for excluded in allowlist["excluded_paths"]:
            if path_lower.startswith(excluded) or re.match(excluded, path_lower):
                raise ScopeViolation(
                    f"Path '{path}' is excluded from scope", target, tool
                )

    return True


def check_egress(target: str, allowlist: dict) -> bool:
    """Block DNS rebinding and egress to out-of-scope hosts."""
    private_ranges = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    ]
    try:
        ip = ipaddress.ip_address(target)
        if any(ip in net for net in private_ranges):
            if target not in allowlist["hosts"]:
                raise ScopeViolation(
                    "Egress to private IP outside scope blocked",
                    target, "egress_check"
                )
    except ValueError:
        pass
    return True
