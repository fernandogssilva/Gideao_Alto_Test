"""
Perceptor Layer — Output Parser Engine.
Transforms raw tool output into structured intelligence.
Each parser returns a standardized ParsedOutput that feeds the Chain Engine.

Architecture ref: Blueprint Layer 7 (Validation) + Perceptor pattern.
"""
from __future__ import annotations
import re
import json
import hashlib
from dataclasses import dataclass, field


@dataclass
class ServiceInfo:
    host: str
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    version: str = ""
    banner: str = ""


@dataclass
class TechInfo:
    name: str
    version: str = ""
    category: str = ""
    source_tool: str = ""


@dataclass
class PathInfo:
    url: str
    path: str
    status_code: int = 0
    content_length: int = 0
    redirect: str = ""


@dataclass
class VulnFinding:
    title: str
    severity: str  # critical, high, medium, low, info
    description: str
    evidence: str
    target: str
    tool_used: str
    cve: str = ""
    cvss: float = 0.0
    cwe: str = ""
    recommendation: str = ""
    confidence: str = "confirmed"  # confirmed, likely, possible
    owasp_category: str = ""
    template_id: str = ""


@dataclass
class ParsedOutput:
    tool: str
    target: str
    success: bool = True
    hosts_discovered: list[str] = field(default_factory=list)
    services: list[ServiceInfo] = field(default_factory=list)
    technologies: list[TechInfo] = field(default_factory=list)
    paths: list[PathInfo] = field(default_factory=list)
    findings: list[VulnFinding] = field(default_factory=list)
    os_detected: str = ""
    raw_summary: str = ""


SEVERITY_CVSS = {
    "critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0,
}


def parse_tool_output(tool: str, target: str, raw: str) -> ParsedOutput:
    parsers = {
        "nmap": _parse_nmap,
        "nuclei": _parse_nuclei,
        "httpx": _parse_httpx,
        "ffuf": _parse_ffuf,
        "gobuster": _parse_gobuster,
        "feroxbuster": _parse_feroxbuster,
        "nikto": _parse_nikto,
        "sqlmap": _parse_sqlmap,
        "whatweb": _parse_whatweb,
        "wpscan": _parse_wpscan,
    }
    parser = parsers.get(tool)
    if not parser:
        return ParsedOutput(tool=tool, target=target, success=False,
                            raw_summary=f"No parser for tool: {tool}")
    try:
        return parser(target, raw)
    except Exception as e:
        return ParsedOutput(tool=tool, target=target, success=False,
                            raw_summary=f"Parse error: {e}")


def _parse_nmap(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="nmap", target=target)
    current_host = target

    for line in raw.splitlines():
        line = line.strip()

        host_match = re.match(r"Nmap scan report for\s+(\S+)", line)
        if host_match:
            current_host = host_match.group(1)
            ip_in_parens = re.search(r"\(([^)]+)\)", line)
            if ip_in_parens:
                current_host = ip_in_parens.group(1)
            if current_host != target and current_host not in result.hosts_discovered:
                result.hosts_discovered.append(current_host)

        port_match = re.match(
            r"(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)\s*(.*)", line
        )
        if port_match:
            port_num = int(port_match.group(1))
            proto = port_match.group(2)
            state = port_match.group(3)
            service = port_match.group(4)
            version = port_match.group(5).strip()
            if state in ("open", "filtered"):
                result.services.append(ServiceInfo(
                    host=current_host, port=port_num, protocol=proto,
                    state=state, service=service, version=version,
                ))
                if service in ("http", "https", "http-proxy"):
                    result.technologies.append(TechInfo(
                        name=service, version=version,
                        category="web_server", source_tool="nmap",
                    ))
                if service == "mysql":
                    result.technologies.append(TechInfo(
                        name="MySQL", version=version,
                        category="database", source_tool="nmap",
                    ))
                if service in ("ms-sql-s", "ms-sql"):
                    result.technologies.append(TechInfo(
                        name="MSSQL", version=version,
                        category="database", source_tool="nmap",
                    ))
                if service == "postgresql":
                    result.technologies.append(TechInfo(
                        name="PostgreSQL", version=version,
                        category="database", source_tool="nmap",
                    ))

        os_match = re.match(r"OS details:\s+(.+)", line)
        if os_match:
            result.os_detected = os_match.group(1).strip()

        if re.match(r"Running:\s+", line):
            result.os_detected = result.os_detected or line.split(":", 1)[1].strip()

    http_ports = [s for s in result.services if s.service in ("http", "https", "http-proxy")]
    for svc in http_ports:
        scheme = "https" if svc.service == "https" or svc.port == 443 else "http"
        url = f"{scheme}://{svc.host}:{svc.port}"
        result.paths.append(PathInfo(url=url, path="/", status_code=0))

    if not result.services:
        result.findings.append(VulnFinding(
            title="No open ports detected",
            severity="info",
            description=f"Nmap scan of {target} found no open ports.",
            evidence=raw[:500],
            target=target,
            tool_used="nmap",
            recommendation="Verify firewall rules and host availability.",
        ))
    else:
        dangerous = [s for s in result.services if s.service in (
            "telnet", "ftp", "rlogin", "rexec", "finger",
        )]
        for svc in dangerous:
            result.findings.append(VulnFinding(
                title=f"Insecure service: {svc.service} on port {svc.port}",
                severity="high",
                description=f"{svc.service} on {svc.host}:{svc.port} transmits data in cleartext.",
                evidence=f"PORT {svc.port}/{svc.protocol} open {svc.service} {svc.version}",
                target=svc.host,
                tool_used="nmap",
                cwe="CWE-319",
                cvss=7.5,
                recommendation=f"Replace {svc.service} with encrypted alternative (SSH/SFTP).",
                owasp_category="A02:2021-Cryptographic Failures",
            ))

        outdated_sigs = {
            "Apache/2.2": ("Apache 2.2 EOL", "high", 7.0),
            "Apache/2.4.49": ("Apache 2.4.49 Path Traversal CVE-2021-41773", "critical", 9.8),
            "OpenSSH_7": ("OpenSSH 7.x has known vulnerabilities", "medium", 5.5),
            "nginx/1.14": ("nginx 1.14 EOL", "medium", 5.0),
            "Microsoft-IIS/6": ("IIS 6.0 EOL", "critical", 9.0),
            "Microsoft-IIS/7": ("IIS 7.x EOL", "high", 7.0),
            "vsftpd 2.3.4": ("vsftpd 2.3.4 backdoor CVE-2011-2523", "critical", 10.0),
            "ProFTPD 1.3.3": ("ProFTPD 1.3.3c Telnet IAC CVE-2011-4130", "critical", 9.0),
        }
        for svc in result.services:
            for sig, (title, sev, cvss) in outdated_sigs.items():
                if sig.lower() in svc.version.lower() or sig.lower() in svc.banner.lower():
                    result.findings.append(VulnFinding(
                        title=title, severity=sev,
                        description=f"Detected {svc.version} on {svc.host}:{svc.port}.",
                        evidence=f"{svc.port}/{svc.protocol} {svc.service} {svc.version}",
                        target=svc.host, tool_used="nmap", cvss=cvss,
                        recommendation="Upgrade to latest stable version.",
                        confidence="likely",
                    ))

    total = len(result.services)
    result.raw_summary = (
        f"{total} open port(s) on {target}. "
        f"OS: {result.os_detected or 'unknown'}. "
        f"{len(result.findings)} finding(s)."
    )
    return result


def _parse_nuclei(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="nuclei", target=target)

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        try:
            obj = json.loads(line)
            sev = obj.get("info", {}).get("severity", "info").lower()
            template = obj.get("template-id", obj.get("templateID", ""))
            matched = obj.get("matched-at", obj.get("matched", target))
            name = obj.get("info", {}).get("name", template)
            desc = obj.get("info", {}).get("description", "")
            cve_ref = ""
            cvss_val = SEVERITY_CVSS.get(sev, 0.0)
            refs = obj.get("info", {}).get("reference", [])
            classification = obj.get("info", {}).get("classification", {})
            if classification:
                cve_list = classification.get("cve-id", [])
                if cve_list:
                    cve_ref = cve_list[0] if isinstance(cve_list, list) else str(cve_list)
                if classification.get("cvss-score"):
                    cvss_val = float(classification["cvss-score"])
                cwe_list = classification.get("cwe-id", [])
                cwe_ref = cwe_list[0] if isinstance(cwe_list, list) and cwe_list else ""
            else:
                cwe_ref = ""

            extract = obj.get("extracted-results", obj.get("matcher-name", ""))
            evidence = str(extract)[:1000] if extract else f"Matched: {matched}"

            result.findings.append(VulnFinding(
                title=name, severity=sev, description=desc or name,
                evidence=evidence, target=matched, tool_used="nuclei",
                cve=cve_ref, cvss=cvss_val, cwe=cwe_ref,
                template_id=template,
                recommendation=_nuclei_recommendation(sev, name),
                confidence="confirmed",
            ))
            continue
        except (json.JSONDecodeError, ValueError):
            pass

        bracket = re.match(
            r"\[([^\]]+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*(.*)", line
        )
        if bracket:
            timestamp_or_id = bracket.group(1)
            template_id = bracket.group(2)
            sev = bracket.group(3).lower()
            matched = bracket.group(4).strip()
            if sev not in SEVERITY_CVSS:
                template_id, sev = timestamp_or_id, template_id.lower()
                matched = bracket.group(3) + " " + bracket.group(4)
            result.findings.append(VulnFinding(
                title=template_id, severity=sev if sev in SEVERITY_CVSS else "info",
                description=f"Nuclei detection: {template_id}",
                evidence=matched[:1000], target=matched or target,
                tool_used="nuclei", cvss=SEVERITY_CVSS.get(sev, 0.0),
                template_id=template_id,
                recommendation=_nuclei_recommendation(sev, template_id),
                confidence="confirmed",
            ))

    result.raw_summary = f"{len(result.findings)} finding(s) from nuclei scan."
    return result


def _nuclei_recommendation(severity: str, name: str) -> str:
    if severity == "critical":
        return "IMMEDIATE ACTION: Patch or mitigate this critical vulnerability within 24 hours."
    if severity == "high":
        return "HIGH PRIORITY: Schedule remediation within 48 hours."
    if severity == "medium":
        return "Plan remediation within 7 days."
    if severity == "low":
        return "Track for next maintenance cycle."
    return "Informational — no action required."


def _parse_httpx(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="httpx", target=target)

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        try:
            obj = json.loads(line)
            url = obj.get("url", obj.get("input", target))
            status = obj.get("status_code", obj.get("status-code", 0))
            title = obj.get("title", "")
            tech = obj.get("tech", obj.get("technologies", []))
            webserver = obj.get("webserver", "")
            content_length = obj.get("content_length", obj.get("content-length", 0))

            result.paths.append(PathInfo(
                url=url, path="/", status_code=status,
                content_length=content_length,
            ))
            if webserver:
                result.technologies.append(TechInfo(
                    name=webserver, category="web_server", source_tool="httpx",
                ))
            if isinstance(tech, list):
                for t in tech:
                    result.technologies.append(TechInfo(
                        name=t, category="technology", source_tool="httpx",
                    ))
            elif isinstance(tech, str) and tech:
                result.technologies.append(TechInfo(
                    name=tech, category="technology", source_tool="httpx",
                ))
            continue
        except (json.JSONDecodeError, ValueError):
            pass

        parts = re.match(r"(\S+)\s+\[(\d+)\](?:\s+\[([^\]]*)\])?(?:\s+\[([^\]]*)\])?", line)
        if parts:
            url = parts.group(1)
            status = int(parts.group(2))
            server = parts.group(3) or ""
            title = parts.group(4) or ""
            result.paths.append(PathInfo(url=url, path="/", status_code=status))
            if server:
                result.technologies.append(TechInfo(
                    name=server, category="web_server", source_tool="httpx",
                ))

    result.raw_summary = f"{len(result.paths)} URL(s), {len(result.technologies)} tech(s) detected."
    return result


def _parse_ffuf(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="ffuf", target=target)
    _parse_directory_output(result, target, raw, "ffuf")
    return result


def _parse_gobuster(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="gobuster", target=target)
    _parse_directory_output(result, target, raw, "gobuster")
    return result


def _parse_feroxbuster(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="feroxbuster", target=target)
    _parse_directory_output(result, target, raw, "feroxbuster")
    return result


def _parse_directory_output(result: ParsedOutput, target: str, raw: str, tool: str):
    sensitive_paths = {
        "/.env": ("Environment file exposed", "critical", 9.0, "A01:2021-Broken Access Control"),
        "/.git": ("Git repository exposed", "critical", 9.0, "A01:2021-Broken Access Control"),
        "/.git/config": ("Git config exposed", "critical", 9.0, "A01:2021-Broken Access Control"),
        "/wp-config.php": ("WordPress config exposed", "critical", 9.5, "A01:2021-Broken Access Control"),
        "/config.php": ("Config file exposed", "high", 8.0, "A01:2021-Broken Access Control"),
        "/backup": ("Backup directory accessible", "high", 7.5, "A01:2021-Broken Access Control"),
        "/admin": ("Admin panel found", "medium", 5.0, "A01:2021-Broken Access Control"),
        "/phpmyadmin": ("phpMyAdmin exposed", "high", 7.0, "A01:2021-Broken Access Control"),
        "/server-status": ("Apache server-status exposed", "medium", 5.5, "A05:2021-Security Misconfiguration"),
        "/server-info": ("Apache server-info exposed", "medium", 5.5, "A05:2021-Security Misconfiguration"),
        "/debug": ("Debug endpoint exposed", "high", 7.0, "A05:2021-Security Misconfiguration"),
        "/api/swagger": ("API documentation exposed", "low", 3.0, "A01:2021-Broken Access Control"),
        "/robots.txt": ("Robots.txt found", "info", 0.0, ""),
        "/sitemap.xml": ("Sitemap found", "info", 0.0, ""),
        "/.htaccess": ("htaccess file exposed", "medium", 5.5, "A05:2021-Security Misconfiguration"),
        "/.htpasswd": ("htpasswd file exposed", "critical", 9.0, "A01:2021-Broken Access Control"),
        "/wp-login.php": ("WordPress login", "info", 0.0, ""),
        "/xmlrpc.php": ("WordPress XML-RPC enabled", "medium", 5.0, "A05:2021-Security Misconfiguration"),
        "/console": ("Debug console exposed", "critical", 9.0, "A05:2021-Security Misconfiguration"),
        "/actuator": ("Spring Actuator exposed", "high", 7.5, "A05:2021-Security Misconfiguration"),
        "/actuator/env": ("Spring env endpoint", "critical", 9.0, "A05:2021-Security Misconfiguration"),
        "/graphql": ("GraphQL endpoint found", "low", 3.0, ""),
        "/api/v1": ("API endpoint found", "info", 0.0, ""),
    }

    try:
        json_data = json.loads(raw)
        results = json_data.get("results", [])
        for item in results:
            path = item.get("input", {}).get("FUZZ", item.get("url", ""))
            status = item.get("status", 0)
            length = item.get("length", item.get("content-length", 0))
            url = item.get("url", f"{target}/{path}")
            if status in (200, 201, 301, 302, 403):
                result.paths.append(PathInfo(
                    url=url, path=f"/{path}", status_code=status,
                    content_length=length,
                ))
        result.raw_summary = f"{len(result.paths)} path(s) discovered by {tool}."
        _check_sensitive_paths(result, target, tool, sensitive_paths)
        return
    except (json.JSONDecodeError, ValueError):
        pass

    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("="):
            continue

        m = re.search(r"(/\S+)\s+.*(?:\[Status:\s*(\d+).*Size:\s*(\d+))?", line)
        if not m:
            m = re.match(r"(\S+)\s+\(Status:\s*(\d+)\)", line)
        if not m:
            m = re.match(r"(\d+)\s+\d+\w?\s+\d+\w?\s+(/\S+)", line)
            if m:
                status = int(m.group(1))
                path = m.group(2)
                result.paths.append(PathInfo(
                    url=f"{target}{path}", path=path, status_code=status,
                ))
                continue

        if m:
            path = m.group(1)
            status = int(m.group(2)) if m.group(2) else 200
            size = int(m.group(3)) if m.lastindex and m.lastindex >= 3 and m.group(3) else 0
            if status in (200, 201, 301, 302, 403):
                result.paths.append(PathInfo(
                    url=f"{target}{path}", path=path,
                    status_code=status, content_length=size,
                ))

    _check_sensitive_paths(result, target, tool, sensitive_paths)
    result.raw_summary = f"{len(result.paths)} path(s) discovered by {tool}."


def _check_sensitive_paths(result: ParsedOutput, target: str, tool: str,
                           sensitive: dict):
    for p in result.paths:
        path_lower = p.path.lower().rstrip("/")
        for sens_path, (title, sev, cvss, owasp) in sensitive.items():
            if path_lower == sens_path or path_lower.startswith(sens_path + "/"):
                if p.status_code in (200, 301, 302):
                    result.findings.append(VulnFinding(
                        title=title, severity=sev,
                        description=f"Sensitive path {p.path} accessible (HTTP {p.status_code}).",
                        evidence=f"GET {p.url} -> {p.status_code}",
                        target=target, tool_used=tool, cvss=cvss,
                        recommendation=f"Restrict access to {p.path} or remove from production.",
                        confidence="confirmed", owasp_category=owasp,
                    ))
                break


def _parse_nikto(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="nikto", target=target)
    osvdb_severity = {"high": 7.0, "medium": 5.0}

    for line in raw.splitlines():
        line = line.strip()

        server_match = re.match(r"\+\s+Server:\s+(.*)", line)
        if server_match:
            result.technologies.append(TechInfo(
                name=server_match.group(1), category="web_server", source_tool="nikto",
            ))
            continue

        osvdb = re.match(r"\+\s+OSVDB-(\d+):\s+(.*)", line)
        if osvdb:
            osvdb_id = osvdb.group(1)
            desc = osvdb.group(2).strip()
            sev = "medium"
            cvss = 5.0
            if any(w in desc.lower() for w in ("remote code", "command injection", "rce", "backdoor")):
                sev, cvss = "critical", 9.5
            elif any(w in desc.lower() for w in ("sql injection", "file inclusion", "traversal", "xss")):
                sev, cvss = "high", 7.5
            elif any(w in desc.lower() for w in ("directory index", "listing", "disclosure")):
                sev, cvss = "medium", 5.0
            elif any(w in desc.lower() for w in ("header", "cookie", "x-frame")):
                sev, cvss = "low", 3.0
            result.findings.append(VulnFinding(
                title=f"OSVDB-{osvdb_id}: {desc[:80]}",
                severity=sev, description=desc, evidence=line,
                target=target, tool_used="nikto", cvss=cvss,
                recommendation="Review and remediate per OSVDB guidance.",
                confidence="likely",
            ))
            continue

        vuln_line = re.match(r"\+\s+(/\S+):\s+(.*)", line)
        if vuln_line:
            path = vuln_line.group(1)
            desc = vuln_line.group(2).strip()
            sev = "low"
            if any(w in desc.lower() for w in ("not present", "missing", "not set")):
                sev = "low"
            elif any(w in desc.lower() for w in ("found", "enabled", "default")):
                sev = "medium"
            result.findings.append(VulnFinding(
                title=desc[:100], severity=sev, description=desc,
                evidence=line, target=target, tool_used="nikto",
                recommendation="Review security headers and configuration.",
                confidence="likely",
            ))

    result.raw_summary = f"{len(result.findings)} finding(s) from nikto."
    return result


def _parse_sqlmap(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="sqlmap", target=target)

    injectable = False
    current_param = ""
    current_type = ""
    db_type = ""

    for line in raw.splitlines():
        line = line.strip()

        param_match = re.search(r"Parameter:\s+(\S+)\s+\((\w+)\)", line)
        if param_match:
            current_param = param_match.group(1)
            current_type = param_match.group(2)

        if "is vulnerable" in line.lower() or "injectable" in line.lower():
            injectable = True

        type_match = re.search(r"Type:\s+(.*)", line)
        if type_match and current_param:
            injection_type = type_match.group(1).strip()
            sev = "critical" if "UNION" in injection_type or "stacked" in injection_type else "high"
            result.findings.append(VulnFinding(
                title=f"SQL Injection ({injection_type}) in {current_param}",
                severity=sev,
                description=f"Parameter '{current_param}' ({current_type}) is vulnerable to {injection_type}.",
                evidence=line,
                target=target, tool_used="sqlmap",
                cwe="CWE-89", cvss=9.8 if sev == "critical" else 8.5,
                recommendation="Use parameterized queries/prepared statements. Never concatenate user input into SQL.",
                confidence="confirmed",
                owasp_category="A03:2021-Injection",
            ))

        db_match = re.search(r"back-end DBMS:\s+(.*)", line)
        if db_match:
            db_type = db_match.group(1).strip()
            result.technologies.append(TechInfo(
                name=db_type, category="database", source_tool="sqlmap",
            ))

        tables_match = re.search(r"Database:\s+(\S+)", line)
        if tables_match and injectable:
            result.findings.append(VulnFinding(
                title=f"Database accessible: {tables_match.group(1)}",
                severity="critical",
                description=f"SQL injection allows access to database '{tables_match.group(1)}'.",
                evidence=line, target=target, tool_used="sqlmap",
                cwe="CWE-89", cvss=9.8,
                recommendation="Immediate remediation required.",
                confidence="confirmed",
                owasp_category="A03:2021-Injection",
            ))

    if not result.findings and injectable:
        result.findings.append(VulnFinding(
            title="SQL Injection detected",
            severity="critical",
            description=f"sqlmap confirmed SQL injection on {target}.",
            evidence=raw[:500], target=target, tool_used="sqlmap",
            cwe="CWE-89", cvss=9.0,
            recommendation="Use parameterized queries.",
            confidence="confirmed",
            owasp_category="A03:2021-Injection",
        ))

    result.raw_summary = f"{'Vulnerable' if injectable else 'Not vulnerable'}. {len(result.findings)} finding(s)."
    return result


def _parse_whatweb(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="whatweb", target=target)

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        try:
            obj = json.loads(line)
            if isinstance(obj, list):
                for item in obj:
                    _extract_whatweb_item(result, item, target)
            elif isinstance(obj, dict):
                _extract_whatweb_item(result, obj, target)
            continue
        except (json.JSONDecodeError, ValueError):
            pass

        techs = re.findall(r"(\w[\w\s.-]+?)\[([^\]]*)\]", line)
        for tech_name, tech_detail in techs:
            name = tech_name.strip()
            if name.lower() in ("http", "status", "ip", "country", "title"):
                continue
            result.technologies.append(TechInfo(
                name=name, version=tech_detail, category="technology",
                source_tool="whatweb",
            ))

    result.raw_summary = f"{len(result.technologies)} technology(ies) detected."
    return result


def _extract_whatweb_item(result: ParsedOutput, item: dict, target: str):
    plugins = item.get("plugins", {})
    for name, data in plugins.items():
        if name.lower() in ("http-status", "ip", "country", "title", "uncommonheaders"):
            continue
        version = ""
        if isinstance(data, dict):
            ver_list = data.get("version", [])
            version = ver_list[0] if ver_list else ""
        result.technologies.append(TechInfo(
            name=name, version=version, category="technology",
            source_tool="whatweb",
        ))


def _parse_wpscan(target: str, raw: str) -> ParsedOutput:
    result = ParsedOutput(tool="wpscan", target=target)
    result.technologies.append(TechInfo(
        name="WordPress", category="cms", source_tool="wpscan",
    ))

    for line in raw.splitlines():
        line = line.strip()

        wp_ver = re.search(r"WordPress version\s+([\d.]+)", line)
        if wp_ver:
            result.technologies.append(TechInfo(
                name="WordPress", version=wp_ver.group(1),
                category="cms", source_tool="wpscan",
            ))

        theme_match = re.search(r"WordPress theme in use:\s+(\S+)", line)
        if theme_match:
            result.technologies.append(TechInfo(
                name=f"WP-Theme-{theme_match.group(1)}", category="cms_theme",
                source_tool="wpscan",
            ))

        vuln_match = re.search(r"\|\s+Title:\s+(.*)", line)
        if vuln_match:
            title = vuln_match.group(1).strip()
            cve_match = re.search(r"CVE-\d{4}-\d+", title)
            result.findings.append(VulnFinding(
                title=title, severity="high",
                description=f"WordPress vulnerability: {title}",
                evidence=line, target=target, tool_used="wpscan",
                cve=cve_match.group(0) if cve_match else "",
                cvss=7.5,
                recommendation="Update WordPress core, themes, and plugins to latest versions.",
                confidence="confirmed",
                owasp_category="A06:2021-Vulnerable and Outdated Components",
            ))

        user_match = re.search(r"\|\s+Username:\s+(\S+)", line)
        if user_match:
            result.findings.append(VulnFinding(
                title=f"WordPress user enumerated: {user_match.group(1)}",
                severity="medium",
                description=f"Username '{user_match.group(1)}' discovered via enumeration.",
                evidence=line, target=target, tool_used="wpscan",
                cvss=5.0,
                recommendation="Disable user enumeration in WordPress.",
                confidence="confirmed",
                owasp_category="A01:2021-Broken Access Control",
            ))

        xmlrpc = re.search(r"XML-RPC.*enabled", line, re.IGNORECASE)
        if xmlrpc:
            result.findings.append(VulnFinding(
                title="WordPress XML-RPC enabled",
                severity="medium",
                description="XML-RPC is enabled, allowing brute force and DDoS amplification.",
                evidence=line, target=target, tool_used="wpscan",
                cvss=5.5,
                recommendation="Disable XML-RPC if not needed.",
                confidence="confirmed",
                owasp_category="A05:2021-Security Misconfiguration",
            ))

    result.raw_summary = f"{len(result.findings)} WordPress finding(s)."
    return result


def evidence_hash(evidence: str) -> str:
    return hashlib.sha256(evidence.encode("utf-8", errors="replace")).hexdigest()
