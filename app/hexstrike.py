"""
HexStrike — Active Directory Attack Path Engine.
AI-driven AD enumeration, attack path analysis, and privilege escalation detection.

Integrates with: ldapsearch, kerbrute, enum4linux-ng, crackmapexec/nxc, impacket tools.
Uses heuristic scoring to prioritize attack paths toward Domain Admin.

Architecture ref: Extends Chain Engine with AD-specific phases.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from app.parsers import ParsedOutput, VulnFinding, ServiceInfo, TechInfo


@dataclass
class ADObject:
    dn: str
    name: str
    obj_type: str  # user, group, computer, gpo, ou
    attributes: dict = field(default_factory=dict)


@dataclass
class ADKnowledge:
    domain: str = ""
    domain_controllers: list[str] = field(default_factory=list)
    users: list[ADObject] = field(default_factory=list)
    groups: list[ADObject] = field(default_factory=list)
    computers: list[ADObject] = field(default_factory=list)
    spn_accounts: list[str] = field(default_factory=list)
    asrep_accounts: list[str] = field(default_factory=list)
    admin_accounts: list[str] = field(default_factory=list)
    password_policy: dict = field(default_factory=dict)
    trusts: list[dict] = field(default_factory=list)
    gpos: list[ADObject] = field(default_factory=list)
    shares: list[dict] = field(default_factory=list)
    attack_paths: list[dict] = field(default_factory=list)
    kerberoastable: list[str] = field(default_factory=list)


AD_PHASES = [
    {
        "name": "ad_discovery",
        "description": "AD Discovery — domain controller and service enumeration",
        "tools": ["nmap", "enum4linux-ng"],
        "auto_approve": True,
        "condition": None,
    },
    {
        "name": "ad_enum",
        "description": "AD Enumeration — users, groups, SPNs, password policy",
        "tools": ["ldapsearch", "enum4linux-ng", "crackmapexec"],
        "auto_approve": True,
        "condition": "has_dc",
    },
    {
        "name": "ad_kerberos",
        "description": "Kerberos attacks — AS-REP roasting, Kerberoasting",
        "tools": ["kerbrute", "impacket-GetNPUsers", "impacket-GetUserSPNs"],
        "auto_approve": False,
        "condition": "has_dc",
    },
    {
        "name": "ad_shares",
        "description": "Share enumeration — SMB shares and sensitive files",
        "tools": ["crackmapexec", "smbclient"],
        "auto_approve": True,
        "condition": "has_smb",
    },
    {
        "name": "ad_privesc",
        "description": "Privilege escalation — attack path analysis",
        "tools": ["crackmapexec", "impacket-secretsdump"],
        "auto_approve": False,
        "condition": "has_creds",
    },
]


def build_ad_tool_args(tool: str, target: str, ad_kb: ADKnowledge) -> list[str]:
    import sys
    if tool == "enum4linux-ng":
        args = ["-A", target]
        if ad_kb.domain:
            args.extend(["-d", ad_kb.domain])
        return args

    if tool == "ldapsearch":
        base_dn = ""
        if ad_kb.domain:
            base_dn = ",".join(f"DC={p}" for p in ad_kb.domain.split("."))
        return ["-x", "-H", f"ldap://{target}", "-b", base_dn,
                "-s", "sub", "(objectClass=*)"]

    if tool == "kerbrute":
        return ["userenum", "--dc", target, "-d", ad_kb.domain or "DOMAIN",
                "--safe", "-t", "10"]

    if tool == "crackmapexec" or tool == "nxc":
        return ["smb", target, "--shares", "--sessions", "--disks",
                "--loggedon-users", "--users", "--groups"]

    if tool == "impacket-GetNPUsers":
        domain = ad_kb.domain or "DOMAIN"
        return [f"{domain}/", "-dc-ip", target, "-no-pass",
                "-request", "-format", "hashcat"]

    if tool == "impacket-GetUserSPNs":
        domain = ad_kb.domain or "DOMAIN"
        return [f"{domain}/", "-dc-ip", target, "-no-pass",
                "-request", "-outputfile", "/dev/null"]

    if tool == "impacket-secretsdump":
        return ["-just-dc-ntlm", f"LOCAL@{target}"]

    if tool == "smbclient":
        return [f"//{target}/", "-N", "-L", target]

    if tool == "nmap":
        # SMB/LDAP NSE enumeration — works on Windows without admin (TCP connect).
        # Reveals domain, DC role, SMB signing, shares, users, groups (incl. admins).
        ad_scripts = (
            "smb-os-discovery,smb-security-mode,smb2-security-mode,"
            "smb-protocols,smb2-capabilities,smb-enum-shares,smb-enum-users,"
            "smb-enum-domains,smb-enum-groups,smb-enum-sessions,"
            "ldap-rootdse,krb5-enum-users"
        )
        if sys.platform == "win32":
            return ["-sT", "-Pn", "-p",
                    "53,88,135,139,389,445,464,636,3268,3269,5985,5986",
                    "-sV", "--open", "--script", ad_scripts, target]
        return ["-sV", "-p",
                "53,88,135,139,389,445,464,636,3268,3269,5985,5986",
                "--open", "--script", ad_scripts, target]

    return []


def update_ad_knowledge(ad_kb: ADKnowledge, parsed: "ParsedOutput",
                        raw: str, target: str) -> None:
    """Fold parsed AD data into the accumulated knowledge base."""
    # Domain / forest
    m = re.search(r"Domain name:\s*([^\s;,]+)", raw, re.IGNORECASE)
    if not m:
        m = re.search(r"(?:Forest|FQDN|DNS Domain Name|Domain):\s*([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", raw)
    if m and not ad_kb.domain:
        dom = m.group(1).strip().rstrip(".")
        if dom and dom.lower() not in ("workgroup", "-"):
            ad_kb.domain = dom

    # Domain controller detection: Kerberos/LDAP/GC ports or DC role
    if re.search(r"88/tcp\s+open", raw) or re.search(r"389/tcp\s+open", raw) \
            or re.search(r"rootDomainNamingContext|domainControllerFunctionality", raw, re.IGNORECASE):
        if target not in ad_kb.domain_controllers:
            ad_kb.domain_controllers.append(target)

    # SMB signing status
    sign = re.search(r"Message signing enabled but not required", raw, re.IGNORECASE)
    sign2 = re.search(r"signing:\s*(disabled|not required|False)", raw, re.IGNORECASE)
    if sign or sign2:
        ad_kb.password_policy["smb_signing"] = "not_required"

    # SMBv1 protocol
    if re.search(r"SMBv1|NT LM 0\.12", raw):
        ad_kb.password_policy["smbv1"] = "enabled"

    # Shares (smb-enum-shares)
    for sm in re.finditer(r"\\\\[^\\]+\\([^\s:]+):\s*\n(?:.*\n)*?\s*Anonymous access:\s*(READ[^\n]*|<none>)",
                          raw, re.IGNORECASE):
        share = sm.group(1).strip()
        access = sm.group(2).strip()
        readable = "READ" in access.upper()
        if share and not any(s.get("name") == share for s in ad_kb.shares):
            ad_kb.shares.append({"name": share, "readable": readable, "host": target})

    # Users (smb-enum-users / krb5-enum-users)
    for um in re.finditer(r"(?:[\w.\-]+\\([\w.$\-]+)|^\s{4}([\w.$\-]+@[\w.\-]+))",
                          raw, re.MULTILINE):
        user = (um.group(1) or um.group(2) or "").split("@")[0].strip()
        if user and user.lower() not in ("administrator", "guest", "krbtgt") \
                and not any(u.name == user for u in ad_kb.users):
            ad_kb.users.append(ADObject(dn="", name=user, obj_type="user"))
        low = user.lower()
        if any(x in low for x in ("admin", "adm_", "da_", "ladmin")):
            if user not in ad_kb.admin_accounts:
                ad_kb.admin_accounts.append(user)

    # Admin group membership (smb-enum-groups: "Domain Admins")
    for gm in re.finditer(r"Domain Admins[^\n]*\n((?:\s+[\w.$\-\\]+\n)+)", raw, re.IGNORECASE):
        for member in re.findall(r"[\\]?([\w.$\-]+)", gm.group(1)):
            member = member.strip()
            if member and member not in ad_kb.admin_accounts and len(member) > 1:
                ad_kb.admin_accounts.append(member)


def check_ad_condition(condition: str | None, ad_kb: ADKnowledge,
                       services: list[dict]) -> bool:
    if condition is None:
        return True
    if condition == "has_dc":
        return bool(ad_kb.domain_controllers) or _has_dc_ports(services)
    if condition == "has_smb":
        return any(s.get("port") == 445 for s in services)
    if condition == "has_creds":
        return bool(ad_kb.spn_accounts) or bool(ad_kb.asrep_accounts)
    return True


def _has_dc_ports(services: list[dict]) -> bool:
    dc_ports = {88, 389, 636, 3268}
    svc_ports = {s.get("port") for s in services}
    return bool(dc_ports & svc_ports)


def parse_enum4linux(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="enum4linux-ng", target=target)
    domain_match = re.search(r"Domain Name:\s*(\S+)", raw)
    if domain_match:
        result.raw_summary += f"Domain: {domain_match.group(1)}. "

    users_found = re.findall(
        r"user:\[([^\]]+)\]\s+rid:\[0x[0-9a-fA-F]+\]", raw
    )
    if users_found:
        result.raw_summary += f"{len(users_found)} users enumerated. "

    shares_found = re.findall(r"(\S+)\s+Disk\s+", raw)
    if shares_found:
        result.raw_summary += f"Shares: {', '.join(shares_found)}. "

    for user in users_found:
        lower = user.lower()
        if any(x in lower for x in ("admin", "svc", "service", "sql", "backup")):
            result.findings.append(VulnFinding(
                title=f"Privileged/Service account found: {user}",
                severity="medium",
                description=f"Account '{user}' appears to be a privileged or service account",
                evidence=f"Enumerated via enum4linux-ng on {target}",
                target=target,
                tool_used="enum4linux-ng",
                cwe="CWE-200",
                recommendation="Review service account permissions and ensure least privilege",
                confidence="confirmed",
                owasp_category="A01:2021",
            ))

    if re.search(r"password\s+complexity.*disabled", raw, re.IGNORECASE):
        result.findings.append(VulnFinding(
            title="Password complexity disabled",
            severity="high",
            description="Domain password policy does not require complex passwords",
            evidence="Password complexity: Disabled",
            target=target,
            tool_used="enum4linux-ng",
            cvss=7.5,
            cwe="CWE-521",
            recommendation="Enable password complexity requirements in Group Policy",
            confidence="confirmed",
            owasp_category="A07:2021",
        ))

    if re.search(r"minimum password length:\s*0", raw, re.IGNORECASE):
        result.findings.append(VulnFinding(
            title="No minimum password length",
            severity="high",
            description="Domain password policy allows empty passwords",
            evidence="Minimum password length: 0",
            target=target,
            tool_used="enum4linux-ng",
            cvss=8.0,
            cwe="CWE-521",
            recommendation="Set minimum password length to at least 12 characters",
            confidence="confirmed",
            owasp_category="A07:2021",
        ))

    anon_shares = re.findall(r"(\S+)\s+READ", raw)
    if anon_shares:
        result.findings.append(VulnFinding(
            title=f"Anonymous readable shares: {', '.join(anon_shares)}",
            severity="medium",
            description="SMB shares accessible without authentication",
            evidence=f"Shares with READ access: {anon_shares}",
            target=target,
            tool_used="enum4linux-ng",
            cvss=5.3,
            cwe="CWE-284",
            recommendation="Restrict share permissions, disable anonymous access",
            confidence="confirmed",
            owasp_category="A01:2021",
        ))

    return result


def parse_crackmapexec(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="crackmapexec", target=target)

    pwned = re.findall(r"\(Pwn3d!\)", raw)
    if pwned:
        result.findings.append(VulnFinding(
            title="Admin access confirmed via CrackMapExec",
            severity="critical",
            description="CrackMapExec confirmed administrative access to target",
            evidence=raw[:500],
            target=target,
            tool_used="crackmapexec",
            cvss=9.8,
            cwe="CWE-269",
            recommendation="Review and restrict administrative privileges",
            confidence="confirmed",
            owasp_category="A01:2021",
        ))

    signing = re.search(r"signing:\s*(False|not required)", raw, re.IGNORECASE)
    if signing:
        result.findings.append(VulnFinding(
            title="SMB Signing not required",
            severity="medium",
            description="SMB signing is not enforced, enabling relay attacks",
            evidence=f"SMB Signing: {signing.group(1)}",
            target=target,
            tool_used="crackmapexec",
            cvss=5.9,
            cwe="CWE-924",
            recommendation="Enable and enforce SMB signing via Group Policy",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    users = re.findall(r"(\S+)\s+\(.*?User\)", raw)
    if users:
        result.raw_summary += f"{len(users)} users found. "
        result.hosts_discovered.append(target)

    return result


def parse_kerbrute(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="kerbrute", target=target)

    valid_users = re.findall(r"VALID USERNAME:\s*(\S+@\S+)", raw)
    if valid_users:
        result.raw_summary = f"{len(valid_users)} valid usernames found"
        result.findings.append(VulnFinding(
            title=f"Username enumeration: {len(valid_users)} valid accounts",
            severity="low",
            description="Kerberos pre-authentication allows username enumeration",
            evidence="\n".join(valid_users[:20]),
            target=target,
            tool_used="kerbrute",
            cvss=3.7,
            cwe="CWE-204",
            recommendation="Cannot be fully mitigated in AD; monitor for enumeration attempts",
            confidence="confirmed",
            owasp_category="A07:2021",
        ))

    return result


def parse_impacket_npusers(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="impacket-GetNPUsers", target=target)

    hashes = re.findall(r"\$krb5asrep\$\d+\$([^@]+)@", raw)
    if hashes:
        result.findings.append(VulnFinding(
            title=f"AS-REP Roastable accounts: {', '.join(hashes)}",
            severity="high",
            description="Accounts with Kerberos pre-authentication disabled (AS-REP roasting)",
            evidence=raw[:800],
            target=target,
            tool_used="impacket-GetNPUsers",
            cvss=7.5,
            cwe="CWE-287",
            recommendation="Enable Kerberos pre-authentication for all accounts",
            confidence="confirmed",
            owasp_category="A07:2021",
        ))

    return result


def parse_impacket_spns(raw: str, target: str) -> ParsedOutput:
    result = ParsedOutput(tool="impacket-GetUserSPNs", target=target)

    hashes = re.findall(r"\$krb5tgs\$\d+\$\*([^*]+)\*", raw)
    if hashes:
        result.findings.append(VulnFinding(
            title=f"Kerberoastable accounts: {', '.join(hashes)}",
            severity="high",
            description="Service accounts with SPNs vulnerable to Kerberoasting",
            evidence=raw[:800],
            target=target,
            tool_used="impacket-GetUserSPNs",
            cvss=7.5,
            cwe="CWE-916",
            recommendation="Use managed service accounts (gMSA), rotate SPN passwords",
            confidence="confirmed",
            owasp_category="A02:2021",
        ))

    return result


def parse_nmap_ad(raw: str, target: str) -> ParsedOutput:
    """Parse nmap SMB/LDAP NSE output into AD findings."""
    result = ParsedOutput(tool="nmap", target=target)
    summary = []

    # OS / computer / domain
    os_m = re.search(r"OS:\s*([^\n]+)", raw)
    comp_m = re.search(r"Computer name:\s*([^\n]+)", raw)
    dom_m = re.search(r"Domain name:\s*([^\n]+)", raw)
    if dom_m:
        summary.append(f"Domain: {dom_m.group(1).strip()}")
    if comp_m:
        summary.append(f"Host: {comp_m.group(1).strip()}")

    # Domain controller role
    is_dc = bool(re.search(r"88/tcp\s+open", raw) or re.search(r"389/tcp\s+open", raw))
    if is_dc:
        summary.append("Domain Controller (Kerberos/LDAP exposed)")
        result.findings.append(VulnFinding(
            title="Domain Controller exposto na rede",
            severity="info",
            description="Host expõe serviços de Domain Controller (Kerberos 88, LDAP 389). "
                        "É o alvo central para ataques de credencial e escalonamento até Domain Admin.",
            evidence=(os_m.group(0) if os_m else "") + " | Kerberos/LDAP abertos",
            target=target, tool_used="nmap", cwe="CWE-200",
            recommendation="Restringir acesso aos serviços do DC a redes administrativas; "
                           "monitorar autenticações Kerberos anômalas.",
            confidence="confirmed", owasp_category="A05:2021",
        ))

    # SMBv1 / EternalBlue surface
    if re.search(r"SMBv1|NT LM 0\.12|smb-protocols[\s\S]*?1\.0", raw, re.IGNORECASE):
        result.findings.append(VulnFinding(
            title="SMBv1 habilitado (superfície EternalBlue/MS17-010)",
            severity="high",
            description="O protocolo SMBv1 está ativo. SMBv1 é obsoleto e associado a exploits de "
                        "execução remota (MS17-010/EternalBlue) usados para comprometimento e "
                        "movimentação lateral.",
            evidence="smb-protocols: SMBv1 detectado",
            target=target, tool_used="nmap", cvss=8.1, cwe="CWE-477",
            recommendation="Desabilitar SMBv1 em todos os hosts via Group Policy.",
            confidence="confirmed", owasp_category="A06:2021",
        ))

    # SMB signing not required → relay / lateral movement
    if re.search(r"Message signing enabled but not required|signing:\s*(disabled|not required|False)",
                 raw, re.IGNORECASE):
        result.findings.append(VulnFinding(
            title="SMB signing não obrigatório (NTLM relay / lateral)",
            severity="high",
            description="A assinatura SMB não é exigida. Um atacante na rede pode realizar NTLM relay, "
                        "autenticando-se em outros hosts como a vítima e obtendo movimentação lateral — "
                        "potencialmente até contas administrativas.",
            evidence="smb-security-mode: message_signing: not required",
            target=target, tool_used="nmap", cvss=8.1, cwe="CWE-924",
            recommendation="Habilitar e exigir SMB signing via GPO em todos os hosts e DCs.",
            confidence="confirmed", owasp_category="A05:2021",
        ))

    # Anonymous / null session shares
    for sm in re.finditer(r"\\\\[^\n]*\\([^\s:]+)[\s\S]*?Anonymous access:\s*(READ[^\n]*)",
                          raw, re.IGNORECASE):
        result.findings.append(VulnFinding(
            title=f"Compartilhamento acessível anonimamente: {sm.group(1)}",
            severity="medium",
            description="Share SMB acessível sem autenticação (null session). Pode expor credenciais, "
                        "scripts e configs que viabilizam escalonamento e lateral.",
            evidence=sm.group(0)[:300],
            target=target, tool_used="nmap", cvss=5.3, cwe="CWE-284",
            recommendation="Remover acesso anônimo; aplicar permissões mínimas.",
            confidence="confirmed", owasp_category="A01:2021",
        ))

    # Null-session user enumeration
    users = re.findall(r"[\w.\-]+\\([\w.$\-]+)\s*\(RID", raw)
    if users:
        result.findings.append(VulnFinding(
            title=f"Enumeração de usuários via null session ({len(users)} contas)",
            severity="medium",
            description="Foi possível enumerar contas de domínio sem autenticação, habilitando "
                        "password spraying e identificação de contas privilegiadas.",
            evidence="Usuários: " + ", ".join(users[:25]),
            target=target, tool_used="nmap", cvss=5.3, cwe="CWE-200",
            recommendation="Restringir acesso anônimo (RestrictAnonymous); monitorar enumeração.",
            confidence="confirmed", owasp_category="A01:2021",
        ))

    result.raw_summary = " | ".join(summary) if summary else "SMB/LDAP enum concluído"
    return result


def score_attack_paths(ad_kb: ADKnowledge) -> list[dict]:
    paths = []

    # NTLM relay → lateral movement (SMB signing not required)
    if ad_kb.password_policy.get("smb_signing") == "not_required":
        paths.append({
            "name": "NTLM Relay → Movimentação Lateral → Domain Admin",
            "risk": "high",
            "score": 8.5,
            "steps": [
                "SMB signing não obrigatório detectado no(s) host(s)",
                "Capturar/forçar autenticação (responder/mitm6)",
                "Relay NTLM para host sem signing → execução como a vítima",
                "Dumping de credenciais locais (SAM/LSASS) → reuso em outros hosts",
                "Repetir até alcançar conta de Domain Admin",
            ],
            "mitre": ["T1557.001", "T1021.002", "T1550.002", "T1078.002"],
        })

    # SMBv1 / EternalBlue → SYSTEM → lateral
    if ad_kb.password_policy.get("smbv1") == "enabled":
        paths.append({
            "name": "EternalBlue (MS17-010) → SYSTEM → Movimentação Lateral",
            "risk": "critical",
            "score": 9.3,
            "steps": [
                "SMBv1 habilitado — superfície MS17-010",
                "Exploração remota → execução como NT AUTHORITY\\SYSTEM",
                "Dump de credenciais em memória (mimikatz)",
                "Pass-the-Hash / reuso para lateral e escalonamento a DA",
            ],
            "mitre": ["T1210", "T1068", "T1003.001", "T1550.002"],
        })

    if ad_kb.asrep_accounts:
        paths.append({
            "name": "AS-REP Roasting → Quebra de Credencial → Lateral",
            "risk": "high",
            "score": 8.0,
            "steps": [
                f"Hash AS-REP obtido para: {', '.join(ad_kb.asrep_accounts)}",
                "Quebra offline de senha (hashcat/john)",
                "Autenticação e movimentação lateral",
            ],
            "mitre": ["T1558.004", "T1110.002"],
        })

    if ad_kb.kerberoastable:
        paths.append({
            "name": "Kerberoasting → Comprometimento de Conta de Serviço",
            "risk": "high",
            "score": 8.5,
            "steps": [
                f"Hash TGS obtido para: {', '.join(ad_kb.kerberoastable)}",
                "Quebra offline da senha da conta de serviço",
                "Conta de serviço pode ter privilégios elevados (→ DA)",
            ],
            "mitre": ["T1558.003", "T1110.002"],
        })

    if ad_kb.shares:
        readable = [s["name"] for s in ad_kb.shares if s.get("readable")]
        if readable:
            paths.append({
                "name": "Acesso Anônimo a Shares → Coleta de Credenciais → Lateral",
                "risk": "medium",
                "score": 5.5,
                "steps": [
                    f"Shares legíveis: {', '.join(readable)}",
                    "Busca por credenciais, configs e dados sensíveis",
                    "Reuso de credenciais para movimentação lateral",
                ],
                "mitre": ["T1135", "T1083", "T1078"],
            })

    if ad_kb.admin_accounts:
        paths.append({
            "name": "Contas Administrativas Conhecidas → Comprometimento Direto",
            "risk": "critical",
            "score": 9.5,
            "steps": [
                f"Contas administrativas identificadas: {', '.join(ad_kb.admin_accounts)}",
                "Password spray / credential stuffing",
                "Comprometimento total do domínio (Domain Admin)",
            ],
            "mitre": ["T1078.002", "T1110.003"],
        })

    # Methodology path to DA whenever a DC is reachable
    if ad_kb.domain_controllers and not any("Domain Admin" in p["name"] for p in paths):
        paths.append({
            "name": "DC Exposto → Enumeração → Caminho até Domain Admin",
            "risk": "high",
            "score": 7.5,
            "steps": [
                f"Domain Controller(s): {', '.join(ad_kb.domain_controllers)}",
                "Enumeração de usuários/SPNs/políticas",
                "AS-REP/Kerberoast ou password spray",
                "Escalonamento via ACLs/delegação até Domain Admin",
            ],
            "mitre": ["T1087.002", "T1558", "T1110.003", "T1078.002"],
        })

    ad_kb.attack_paths = sorted(paths, key=lambda p: p["score"], reverse=True)
    return ad_kb.attack_paths
    if ad_kb.asrep_accounts:
        paths.append({
            "name": "AS-REP Roasting → Credential Crack → Lateral Movement",
            "risk": "high",
            "score": 8.0,
            "steps": [
                f"AS-REP hash obtained for: {', '.join(ad_kb.asrep_accounts)}",
                "Offline password cracking (hashcat/john)",
                "Authenticate and move laterally",
            ],
            "mitre": ["T1558.004", "T1110.002"],
        })

    if ad_kb.kerberoastable:
        paths.append({
            "name": "Kerberoasting → Service Account Takeover",
            "risk": "high",
            "score": 8.5,
            "steps": [
                f"TGS hash obtained for: {', '.join(ad_kb.kerberoastable)}",
                "Offline cracking of service account password",
                "Service account may have elevated privileges",
            ],
            "mitre": ["T1558.003", "T1110.002"],
        })

    if ad_kb.shares:
        readable = [s["name"] for s in ad_kb.shares if s.get("readable")]
        if readable:
            paths.append({
                "name": "Anonymous Share Access → Data Exfiltration",
                "risk": "medium",
                "score": 5.5,
                "steps": [
                    f"Readable shares: {', '.join(readable)}",
                    "Search for credentials, configs, sensitive data",
                ],
                "mitre": ["T1135", "T1083"],
            })

    if ad_kb.admin_accounts:
        paths.append({
            "name": "Known Admin Accounts → Direct Compromise",
            "risk": "critical",
            "score": 9.5,
            "steps": [
                f"Admin accounts identified: {', '.join(ad_kb.admin_accounts)}",
                "Password spray or credential stuffing",
                "Full domain compromise",
            ],
            "mitre": ["T1078.002", "T1110.003"],
        })

    ad_kb.attack_paths = sorted(paths, key=lambda p: p["score"], reverse=True)
    return ad_kb.attack_paths


AD_MITRE_MAP = {
    "enum4linux-ng": [
        {"tid": "T1087.002", "name": "Domain Account Discovery", "tactic": "Discovery"},
        {"tid": "T1069.002", "name": "Domain Groups Discovery", "tactic": "Discovery"},
        {"tid": "T1135", "name": "Network Share Discovery", "tactic": "Discovery"},
    ],
    "ldapsearch": [
        {"tid": "T1087.002", "name": "Domain Account Discovery", "tactic": "Discovery"},
        {"tid": "T1018", "name": "Remote System Discovery", "tactic": "Discovery"},
    ],
    "kerbrute": [
        {"tid": "T1087.002", "name": "Domain Account Discovery", "tactic": "Discovery"},
        {"tid": "T1110.003", "name": "Password Spraying", "tactic": "Credential Access"},
    ],
    "crackmapexec": [
        {"tid": "T1021.002", "name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
        {"tid": "T1135", "name": "Network Share Discovery", "tactic": "Discovery"},
        {"tid": "T1087.002", "name": "Domain Account Discovery", "tactic": "Discovery"},
    ],
    "nxc": [
        {"tid": "T1021.002", "name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
        {"tid": "T1135", "name": "Network Share Discovery", "tactic": "Discovery"},
    ],
    "impacket-GetNPUsers": [
        {"tid": "T1558.004", "name": "AS-REP Roasting", "tactic": "Credential Access"},
    ],
    "impacket-GetUserSPNs": [
        {"tid": "T1558.003", "name": "Kerberoasting", "tactic": "Credential Access"},
    ],
    "impacket-secretsdump": [
        {"tid": "T1003.003", "name": "NTDS", "tactic": "Credential Access"},
        {"tid": "T1003.002", "name": "Security Account Manager", "tactic": "Credential Access"},
    ],
    "smbclient": [
        {"tid": "T1135", "name": "Network Share Discovery", "tactic": "Discovery"},
        {"tid": "T1039", "name": "Data from Network Shared Drive", "tactic": "Collection"},
    ],
}
