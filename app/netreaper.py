"""
NetReaper — Internal Network Attack Engine.
AI-driven network reconnaissance, service exploitation, and lateral movement analysis.

Integrates with: nmap, masscan, responder, crackmapexec, impacket, testssl.sh.
Uses heuristic analysis to discover attack surfaces on internal networks.

Architecture ref: Extends Chain Engine with internal network phases.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from app.parsers import ParsedOutput, VulnFinding, ServiceInfo, TechInfo


@dataclass
class NetworkSegment:
    cidr: str
    hosts_up: int = 0
    services_found: int = 0
    os_distribution: dict = field(default_factory=dict)


@dataclass
class NetKnowledge:
    segments: list[NetworkSegment] = field(default_factory=list)
    live_hosts: set[str] = field(default_factory=set)
    services_map: dict[str, list[dict]] = field(default_factory=dict)
    ssl_issues: list[dict] = field(default_factory=list)
    default_creds_found: list[dict] = field(default_factory=list)
    snmp_communities: list[dict] = field(default_factory=list)
    rdp_hosts: list[str] = field(default_factory=list)
    ssh_hosts: list[str] = field(default_factory=list)
    vnc_hosts: list[str] = field(default_factory=list)
    web_interfaces: list[dict] = field(default_factory=list)
    critical_services: list[dict] = field(default_factory=list)
    lateral_paths: list[dict] = field(default_factory=list)
    host_info: dict[str, dict] = field(default_factory=dict)


NET_PHASES = [
    {
        "name": "net_sweep",
        "description": "Network sweep — host discovery and alive detection",
        "tools": ["nmap", "masscan"],
        "auto_approve": True,
        "condition": None,
    },
    {
        "name": "net_portscan",
        "description": "Service enumeration — detailed port scanning of live hosts",
        "tools": ["nmap"],
        "auto_approve": True,
        "condition": "has_live_hosts",
    },
    {
        "name": "net_vuln",
        "description": "Network vulnerability scan — CVEs and misconfigurations",
        "tools": ["nmap", "nuclei"],
        "auto_approve": True,
        "condition": "has_services",
    },
    {
        "name": "net_ssl",
        "description": "SSL/TLS analysis — certificate and cipher weaknesses",
        "tools": ["testssl", "nmap"],
        "auto_approve": True,
        "condition": "has_ssl",
    },
    {
        "name": "net_web",
        "description": "Web technology discovery — HTTP headers, missing security headers, server info",
        "tools": ["nmap"],
        "auto_approve": True,
        "condition": "has_web",
    },
    {
        "name": "net_udp",
        "description": "UDP service discovery — DNS, SNMP, NTP, TFTP, SSDP",
        "tools": ["nmap"],
        "auto_approve": True,
        "condition": "has_live_hosts",
    },
    {
        "name": "net_smb_enum",
        "description": "SMB enumeration — shares, signing, null sessions, users",
        "tools": ["nmap"],
        "auto_approve": True,
        "condition": "has_smb",
    },
    {
        "name": "net_dns",
        "description": "DNS reconnaissance — zone transfer, reverse lookup",
        "tools": ["nmap"],
        "auto_approve": True,
        "condition": "has_dns",
    },
    {
        "name": "net_auth",
        "description": "Authentication testing — default credentials and weak configs",
        "tools": ["crackmapexec", "nmap"],
        "auto_approve": False,
        "condition": "has_auth_services",
    },
    {
        "name": "net_lateral",
        "description": "Lateral movement analysis — attack path mapping",
        "tools": ["crackmapexec"],
        "auto_approve": False,
        "condition": "has_creds",
    },
]


def build_net_tool_args(tool: str, target: str, net_kb: NetKnowledge,
                        phase: str) -> list[str]:
    import sys

    if phase == "net_sweep":
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sn", "-T4", "--min-hostgroup", "64", target]
            return ["-sn", "-PE", "-PP", "-PS21,22,25,80,443,445,3389",
                    "-T4", "--min-hostgroup", "64", target]
        if tool == "masscan":
            return ["-p", "21,22,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5432,5900,8080,8443",
                    "--rate", "500", target]

    if phase == "net_portscan":
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sT", "-sV", "-Pn",
                        "-p", "21,22,25,53,80,88,110,135,139,143,389,443,445,464,"
                              "636,993,995,1433,3268,3269,3306,3389,5432,5900,"
                              "5985,5986,8080,8443,9200",
                        "-T4", "--open", "--host-timeout", "120s", target]
            return ["-sV", "-sC", "--top-ports", "1000", "-T4", "--open",
                    "-O", target]

    if phase == "net_vuln":
        if tool == "nmap":
            known_ports = set()
            for svc_list in net_kb.services_map.values():
                for s in svc_list:
                    known_ports.add(str(s.get("port", 80)))
            ports_str = ",".join(sorted(known_ports, key=int)) if known_ports else "80,443,445,22"
            vuln_scripts = (
                "vuln,exploit,"
                "smb-vuln-ms17-010,smb-vuln-ms08-067,"
                "smb-vuln-cve-2017-7494,smb-vuln-conficker,"
                "http-vuln-cve2017-5638,http-shellshock,"
                "http-vuln-cve2021-41773,"
                "ssl-heartbleed,ssl-poodle,ssl-ccs-injection,"
                "ssh-auth-methods"
            )
            if sys.platform == "win32":
                return ["-sT", "-Pn", "--script", vuln_scripts,
                        "-p", ports_str, "--host-timeout", "180s", target]
            return ["--script", vuln_scripts,
                    "-p", ports_str, target]
        if tool == "nuclei":
            return ["-u", target, "-severity", "critical,high,medium",
                    "-tags", "network,misconfig", "-silent", "-nc"]

    if phase == "net_ssl":
        ssl_ports = {"443", "8443", "636", "993", "995", "3269"}
        for svc_list in net_kb.services_map.values():
            for s in svc_list:
                svc_name = s.get("service", "")
                if svc_name in ("https", "ssl", "imaps", "pop3s", "ldaps"):
                    ssl_ports.add(str(s.get("port", 443)))
                elif s.get("port") in (443, 8443, 636, 993, 995):
                    ssl_ports.add(str(s["port"]))
        ssl_ports_str = ",".join(sorted(ssl_ports, key=int))
        ssl_scripts = (
            "ssl-enum-ciphers,ssl-cert,ssl-heartbleed,"
            "ssl-poodle,ssl-ccs-injection,ssl-dh-params,"
            "ssl-known-key,tls-ticketbleed"
        )
        if tool == "testssl":
            return ["--severity", "HIGH", "--sneaky", "--color", "0",
                    "--quiet", target]
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sT", "-Pn", "--script", ssl_scripts,
                        "-p", ssl_ports_str, "--host-timeout", "120s", target]
            return ["--script", ssl_scripts,
                    "-p", ssl_ports_str, target]

    if phase == "net_web":
        web_ports = set()
        for svc_list in net_kb.services_map.values():
            for s in svc_list:
                if s.get("service", "") in ("http", "https", "http-proxy") or \
                   s.get("port") in (80, 443, 8080, 8443, 8000, 8888, 9200):
                    web_ports.add(str(s.get("port", 80)))
        web_ports_str = ",".join(sorted(web_ports, key=int)) if web_ports else "80,443,8080"
        web_scripts = (
            "http-headers,http-title,http-server-header,"
            "http-security-headers,http-methods,"
            "http-enum,http-robots.txt,http-config-backup,"
            "http-default-accounts,http-php-version,"
            "http-wordpress-enum,http-git"
        )
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sT", "-Pn", "--script", web_scripts,
                        "-p", web_ports_str, "--host-timeout", "180s", target]
            return ["--script", web_scripts,
                    "-p", web_ports_str, target]

    if phase == "net_udp":
        if tool == "nmap":
            udp_ports = "53,67,68,69,123,137,138,161,162,500,514,520,1900,4500,5353"
            if sys.platform == "win32":
                return ["-sT", "-Pn", "-sU",
                        "-p", udp_ports,
                        "--host-timeout", "120s", "-T4", target]
            return ["-sU", "-p", udp_ports, "-T4", "--host-timeout", "120s", target]

    if phase == "net_smb_enum":
        smb_scripts = (
            "smb-enum-shares,smb-enum-users,smb-enum-sessions,"
            "smb-os-discovery,smb-security-mode,smb-protocols,"
            "smb2-security-mode,smb2-capabilities"
        )
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sT", "-Pn", "--script", smb_scripts,
                        "-p", "139,445", "--host-timeout", "120s", target]
            return ["--script", smb_scripts, "-p", "139,445", target]

    if phase == "net_dns":
        dns_scripts = (
            "dns-zone-transfer,dns-brute,dns-cache-snoop,"
            "dns-service-discovery,dns-nsid"
        )
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sT", "-Pn", "--script", dns_scripts,
                        "-p", "53", "--host-timeout", "60s", target]
            return ["--script", dns_scripts, "-p", "53", target]

    if phase == "net_auth":
        if tool == "crackmapexec" or tool == "nxc":
            return ["smb", target, "--gen-relay-list", "/dev/null"]
        if tool == "nmap":
            if sys.platform == "win32":
                return ["-sT", "--script",
                        "ssh-auth-methods,rdp-enum-encryption,vnc-info",
                        "-p", "22,3389,5900", target]
            return ["--script",
                    "ssh-auth-methods,rdp-enum-encryption,vnc-info",
                    "-p", "22,3389,5900", target]

    if phase == "net_lateral":
        if tool == "crackmapexec":
            return ["smb", target, "--shares", "--sessions", "--pass-pol"]

    return []


def check_net_condition(condition: str | None, net_kb: NetKnowledge,
                        services: list[dict]) -> bool:
    if condition is None:
        return True
    if condition == "has_live_hosts":
        return bool(net_kb.live_hosts)
    if condition == "has_services":
        return bool(net_kb.services_map)
    if condition == "has_ssl":
        ssl_ports = {443, 636, 993, 995, 8443, 3269}
        ssl_svc_names = {"https", "ssl", "imaps", "pop3s", "ldaps"}
        return any(
            s.get("port") in ssl_ports or s.get("service", "") in ssl_svc_names
            for s in services
        )
    if condition == "has_web":
        web_svc = {"http", "https", "http-proxy"}
        web_ports = {80, 443, 8080, 8443, 8000, 8888, 9200}
        return any(
            s.get("service", "") in web_svc or s.get("port") in web_ports
            for s in services
        )
    if condition == "has_smb":
        return any(
            s.get("port") in (139, 445) or s.get("service", "") in ("microsoft-ds", "netbios-ssn")
            for s in services
        )
    if condition == "has_dns":
        return any(s.get("port") == 53 or s.get("service", "") == "domain" for s in services)
    if condition == "has_auth_services":
        auth_ports = {22, 445, 3389, 5900, 5985}
        return any(s.get("port") in auth_ports for s in services)
    if condition == "has_creds":
        return bool(net_kb.default_creds_found)
    return True


def extract_host_info(raw: str) -> dict[str, dict]:
    """Extract hostname, FQDN, NetBIOS from nmap output for each host."""
    info: dict[str, dict] = {}
    for m in re.finditer(
        r"Nmap scan report for (?:(\S+)\s+\()?(\d+\.\d+\.\d+\.\d+)\)?",
        raw
    ):
        hostname = m.group(1) or ""
        ip = m.group(2)
        entry = info.setdefault(ip, {"ip": ip, "hostname": "", "fqdn": "", "netbios": "", "domain": "", "os": ""})
        if hostname:
            entry["hostname"] = hostname
            if "." in hostname:
                entry["fqdn"] = hostname
                parts = hostname.split(".")
                if len(parts) >= 2:
                    entry["domain"] = ".".join(parts[1:])

    for m in re.finditer(r"NetBIOS.*?name:\s*(\S+)", raw, re.IGNORECASE):
        for ip in info:
            info[ip]["netbios"] = m.group(1)

    for m in re.finditer(r"OS details?:\s*(.+?)(?:\n|$)", raw):
        for ip in info:
            if not info[ip]["os"]:
                info[ip]["os"] = m.group(1).strip()

    for m in re.finditer(r"rDNS record for (\d+\.\d+\.\d+\.\d+):\s*(\S+)", raw):
        ip = m.group(1)
        if ip in info:
            rdns = m.group(2)
            if not info[ip]["hostname"]:
                info[ip]["hostname"] = rdns
            if not info[ip]["fqdn"] and "." in rdns:
                info[ip]["fqdn"] = rdns

    return info


def parse_nmap_sweep(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="nmap", target=target)
    hosts = re.findall(r"Nmap scan report for (\S+)", raw)
    up_hosts = re.findall(
        r"Nmap scan report for (\S+).*?Host is up", raw, re.DOTALL
    )
    result.hosts_discovered = up_hosts or hosts
    result.raw_summary = f"{len(result.hosts_discovered)} live host(s) found"
    return result


def parse_nmap_vulns(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="nmap", target=target)

    vuln_matches = re.finditer(
        r"(CVE-\d{4}-\d+).*?(VULNERABLE|LIKELY)", raw, re.IGNORECASE
    )
    for m in vuln_matches:
        cve = m.group(1)
        result.findings.append(VulnFinding(
            title=f"NSE Vulnerability: {cve}",
            severity="high",
            description=f"Nmap scripting engine detected {cve}",
            evidence=raw[max(0, m.start() - 100):m.end() + 200],
            target=target,
            tool_used="nmap",
            cve=cve,
            cvss=7.5,
            recommendation="Apply vendor patch for the identified CVE",
            confidence="confirmed",
        ))

    if re.search(r"smb-vuln-ms17-010.*VULNERABLE", raw, re.DOTALL | re.IGNORECASE):
        result.findings.append(VulnFinding(
            title="MS17-010 EternalBlue — Remote Code Execution",
            severity="critical",
            description="Host is vulnerable to EternalBlue (MS17-010), allowing remote code execution",
            evidence="smb-vuln-ms17-010: VULNERABLE",
            target=target,
            tool_used="nmap",
            cve="CVE-2017-0144",
            cvss=9.8,
            cwe="CWE-120",
            recommendation="Apply MS17-010 patch immediately; disable SMBv1",
            confidence="confirmed",
            owasp_category="A06:2021",
        ))

    if re.search(r"ssl-heartbleed.*VULNERABLE", raw, re.DOTALL | re.IGNORECASE):
        result.findings.append(VulnFinding(
            title="Heartbleed — OpenSSL memory disclosure",
            severity="critical",
            description="Host is vulnerable to Heartbleed (CVE-2014-0160)",
            evidence="ssl-heartbleed: VULNERABLE",
            target=target,
            tool_used="nmap",
            cve="CVE-2014-0160",
            cvss=9.1,
            cwe="CWE-126",
            recommendation="Upgrade OpenSSL, regenerate certificates and keys",
            confidence="confirmed",
        ))

    return result


def parse_nmap_ssl(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="nmap", target=target)

    if re.search(r"TLSv1\.0", raw):
        result.findings.append(VulnFinding(
            title="TLSv1.0 enabled",
            severity="medium",
            description="Server supports deprecated TLS 1.0 protocol",
            evidence="TLSv1.0 detected in ssl-enum-ciphers",
            target=target,
            tool_used="nmap",
            cvss=5.3,
            cwe="CWE-326",
            recommendation="Disable TLS 1.0, enforce TLS 1.2+",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    if re.search(r"SSLv3", raw):
        result.findings.append(VulnFinding(
            title="SSLv3 enabled — POODLE vulnerability",
            severity="high",
            description="Server supports SSLv3, vulnerable to POODLE attack",
            evidence="SSLv3 detected",
            target=target,
            tool_used="nmap",
            cve="CVE-2014-3566",
            cvss=7.5,
            cwe="CWE-310",
            recommendation="Disable SSLv3 immediately",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    weak_ciphers = re.findall(r"(RC4|DES|NULL|EXPORT|anon)\S*", raw)
    if weak_ciphers:
        result.findings.append(VulnFinding(
            title=f"Weak ciphers: {', '.join(set(weak_ciphers)[:5])}",
            severity="medium",
            description="Server supports weak or deprecated cipher suites",
            evidence=f"Weak ciphers found: {', '.join(set(weak_ciphers))}",
            target=target,
            tool_used="nmap",
            cvss=5.3,
            cwe="CWE-327",
            recommendation="Disable weak cipher suites, use AES-GCM or ChaCha20",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    expired = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", raw)
    if expired:
        from datetime import datetime
        try:
            exp_date = datetime.strptime(expired.group(1), "%Y-%m-%d")
            if exp_date < datetime.now():
                result.findings.append(VulnFinding(
                    title="Expired SSL certificate",
                    severity="medium",
                    description=f"Certificate expired on {expired.group(1)}",
                    evidence=f"Not valid after: {expired.group(1)}",
                    target=target,
                    tool_used="nmap",
                    cvss=4.3,
                    cwe="CWE-295",
                    recommendation="Renew the SSL certificate",
                    confidence="confirmed",
                    owasp_category="A02:2021",
                ))
        except ValueError:
            pass

    self_signed = re.search(r"self-signed", raw, re.IGNORECASE)
    if self_signed:
        result.findings.append(VulnFinding(
            title="Self-signed SSL certificate",
            severity="low",
            description="Certificate is self-signed, not issued by a trusted CA",
            evidence="Self-signed certificate detected",
            target=target,
            tool_used="nmap",
            cvss=3.7,
            cwe="CWE-295",
            recommendation="Use a certificate from a trusted CA",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    return result


def parse_testssl(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="testssl", target=target)

    high_findings = re.findall(r"HIGH\s+(.+)", raw)
    for hf in high_findings:
        result.findings.append(VulnFinding(
            title=f"testssl HIGH: {hf.strip()[:80]}",
            severity="high",
            description=hf.strip(),
            evidence=hf,
            target=target,
            tool_used="testssl",
            cvss=7.5,
            recommendation="Upgrade TLS configuration per testssl.sh recommendations",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    crit_findings = re.findall(r"CRITICAL\s+(.+)", raw)
    for cf in crit_findings:
        result.findings.append(VulnFinding(
            title=f"testssl CRITICAL: {cf.strip()[:80]}",
            severity="critical",
            description=cf.strip(),
            evidence=cf,
            target=target,
            tool_used="testssl",
            cvss=9.0,
            recommendation="Immediate TLS remediation required",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    return result


def classify_service_risk(services: list[dict]) -> list[dict]:
    critical = []
    high_risk_services = {
        "telnet": ("critical", "Unencrypted remote access"),
        "ftp": ("high", "Often allows anonymous access"),
        "snmp": ("high", "Community strings often default"),
        "vnc": ("medium", "Remote desktop, often weak auth"),
        "rdp": ("medium", "Remote desktop, check NLA"),
        "ms-wbt-server": ("medium", "RDP service"),
        "mysql": ("medium", "Database, check remote access"),
        "ms-sql-s": ("medium", "MSSQL, check auth"),
        "postgresql": ("medium", "PostgreSQL, check pg_hba.conf"),
        "redis": ("high", "Often no authentication"),
        "mongodb": ("high", "Often no authentication"),
        "elasticsearch": ("high", "Often exposed without auth"),
        "memcached": ("high", "No authentication by default"),
    }

    for svc in services:
        svc_name = svc.get("service", "").lower()
        for risky, (severity, desc) in high_risk_services.items():
            if risky in svc_name:
                critical.append({
                    "host": svc.get("host"),
                    "port": svc.get("port"),
                    "service": svc_name,
                    "severity": severity,
                    "description": desc,
                })

    return sorted(critical, key=lambda x: {"critical": 0, "high": 1, "medium": 2}.get(
        x["severity"], 3
    ))


NET_MITRE_MAP = {
    "nmap": [
        {"tid": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
        {"tid": "T1018", "name": "Remote System Discovery", "tactic": "Discovery"},
        {"tid": "T1595.001", "name": "Scanning IP Blocks", "tactic": "Reconnaissance"},
    ],
    "masscan": [
        {"tid": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
        {"tid": "T1595.001", "name": "Scanning IP Blocks", "tactic": "Reconnaissance"},
    ],
    "testssl": [
        {"tid": "T1557", "name": "Adversary-in-the-Middle", "tactic": "Credential Access"},
        {"tid": "T1040", "name": "Network Sniffing", "tactic": "Credential Access"},
    ],
    "nuclei": [
        {"tid": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
        {"tid": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
}
