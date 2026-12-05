"""
Advanced Vulnerability Analyzer — Version correlation and exploitation engine.

Takes discovered services/versions and:
1. Correlates against known CVE database for common services
2. Identifies exploitation potential and attack chains
3. Discovers misconfigurations from service behavior
4. Generates prioritized findings with P0-P3 ranking

Architecture ref: oh-my-pi advisor pattern — second analysis pass validates exploitability.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from app.parsers import ParsedOutput, VulnFinding, ServiceInfo


# ── Known CVE database for common service versions ──────────────────

VERSION_CVE_DB: list[dict] = [
    # OpenSSH
    {"service": "ssh", "product": "openssh", "version_max": "8.3",
     "cve": "CVE-2020-15778", "cvss": 7.8, "severity": "high",
     "title": "OpenSSH ≤8.3 — Command injection via scp",
     "description": "OpenSSH anterior a 8.4 permite injeção de comando via scp quando nomes de arquivo contêm metacaracteres de shell. Atacante com acesso SSH pode escalar para RCE.",
     "exploitation": "scp com payload em filename; requer acesso SSH parcial",
     "cwe": "CWE-78", "mitre": "T1059.004"},
    {"service": "ssh", "product": "openssh", "version_max": "8.7",
     "cve": "CVE-2021-41617", "cvss": 7.0, "severity": "high",
     "title": "OpenSSH ≤8.7 — Privilege escalation via AuthorizedKeysCommand",
     "description": "Escalonamento de privilégio quando AuthorizedKeysCommand ou AuthorizedPrincipalsCommand está configurado. Permite que usuário não privilegiado execute como root.",
     "exploitation": "Requer AuthorizedKeysCommand configurado; exploração local",
     "cwe": "CWE-269", "mitre": "T1548.001"},
    {"service": "ssh", "product": "openssh", "version_max": "9.3",
     "cve": "CVE-2023-38408", "cvss": 9.8, "severity": "critical",
     "title": "OpenSSH ≤9.3p1 — RCE via ssh-agent forwarding (PKCS#11)",
     "description": "Execução remota de código ao conectar a um servidor SSH malicioso com agent forwarding habilitado. Atacante no servidor compromete o cliente via carregamento de bibliotecas PKCS#11.",
     "exploitation": "ssh-agent forwarding + servidor controlado pelo atacante → RCE no cliente",
     "cwe": "CWE-426", "mitre": "T1563.001"},
    {"service": "ssh", "product": "openssh", "version_max": "9.7",
     "cve": "CVE-2024-6387", "cvss": 8.1, "severity": "high",
     "title": "OpenSSH ≤9.7 — regreSSHion: RCE não autenticado (race condition)",
     "description": "Race condition no handler SIGALRM do sshd permite RCE não autenticado em sistemas glibc. Requer ~10k tentativas em média (6-8h). Versões 8.5p1-9.7p1 afetadas.",
     "exploitation": "Ataque remoto sem autenticação; requer glibc + paciência; PoC público",
     "cwe": "CWE-362", "mitre": "T1190"},

    # Apache httpd
    {"service": "http", "product": "apache", "version_max": "2.4.49",
     "cve": "CVE-2021-41773", "cvss": 7.5, "severity": "high",
     "title": "Apache ≤2.4.49 — Path traversal e RCE",
     "description": "Path traversal no Apache 2.4.49 permite leitura de arquivos fora do document root. Com mod_cgi habilitado, permite RCE.",
     "exploitation": "curl 'http://target/cgi-bin/.%%32%65/.%%32%65/etc/passwd' — PoC trivial",
     "cwe": "CWE-22", "mitre": "T1190"},
    {"service": "http", "product": "apache", "version_max": "2.4.50",
     "cve": "CVE-2021-42013", "cvss": 9.8, "severity": "critical",
     "title": "Apache ≤2.4.50 — RCE via path traversal (bypass do fix 41773)",
     "description": "O patch do CVE-2021-41773 foi insuficiente. Double-encoding permite bypass e RCE em Apache 2.4.49-2.4.50.",
     "exploitation": "curl com double-encoded traversal → RCE se mod_cgi ativo",
     "cwe": "CWE-22", "mitre": "T1190"},
    {"service": "http", "product": "apache", "version_max": "2.4.51",
     "cve": "CVE-2022-22720", "cvss": 9.8, "severity": "critical",
     "title": "Apache ≤2.4.51 — HTTP Request Smuggling",
     "description": "Apache falha em fechar conexão após erro de parsing de body inválido, permitindo request smuggling.",
     "exploitation": "Malformed HTTP body → smuggling → bypass de WAF/auth",
     "cwe": "CWE-444", "mitre": "T1190"},
    {"service": "http", "product": "apache", "version_max": "2.4.55",
     "cve": "CVE-2023-25690", "cvss": 9.8, "severity": "critical",
     "title": "Apache ≤2.4.55 — HTTP Request Smuggling via mod_proxy",
     "description": "Quando mod_proxy + mod_rewrite estão habilitados, RewriteRule com padrões específicos permitem request smuggling via manipulação de HTTP.",
     "exploitation": "Requer mod_proxy + RewriteRule; smuggling para bypass de controles",
     "cwe": "CWE-444", "mitre": "T1190"},

    # MySQL
    {"service": "mysql", "product": "mysql", "version_max": "99.0",
     "cve": None, "cvss": 6.5, "severity": "medium",
     "title": "MySQL exposto na rede — risco de acesso não autorizado",
     "description": "Serviço MySQL acessível na rede. Mesmo bloqueado por excesso de conexões, a exposição indica falta de segmentação. Permite tentativas de brute-force e enumeração de versão.",
     "exploitation": "mysql -h target -u root --password='' | hydra mysql com wordlist",
     "cwe": "CWE-284", "mitre": "T1110.001"},

    # Windows RPC/SMB
    {"service": "msrpc", "product": "windows_rpc", "version_max": "99.0",
     "cve": None, "cvss": 5.3, "severity": "medium",
     "title": "Microsoft RPC (135/tcp) exposto — enumeração de interfaces",
     "description": "MSRPC exposto permite enumeração de interfaces RPC, que revela serviços internos, versões do Windows e potenciais vetores de ataque. Atacante pode mapear superfície de ataque interna.",
     "exploitation": "rpcclient -U '' target; impacket-rpcdump; nmap --script msrpc-enum",
     "cwe": "CWE-200", "mitre": "T1046"},
    {"service": "microsoft-ds", "product": "smb", "version_max": "99.0",
     "cve": None, "cvss": 7.5, "severity": "high",
     "title": "SMB (445/tcp) exposto — vetor para movimentação lateral",
     "description": "SMB exposto é o principal vetor de movimentação lateral em ambientes Windows. Permite relay de NTLM, enumeração de shares, pass-the-hash, e exploração de EternalBlue se SMBv1 ativo.",
     "exploitation": "smbclient -L //target -N; responder + ntlmrelayx; crackmapexec",
     "cwe": "CWE-284", "mitre": "T1021.002"},

    # Apache httpd (additional CVEs for older versions like 2.4.37)
    {"service": "http", "product": "apache", "version_max": "2.4.43",
     "cve": "CVE-2020-1927", "cvss": 6.1, "severity": "medium",
     "title": "Apache ≤2.4.43 — Open redirect via mod_rewrite",
     "description": "mod_rewrite com configuração inadequada permite open redirect. Atacante pode redirecionar usuários para sites maliciosos via URL manipulada.",
     "exploitation": "URL crafted com \\n em redirect; requer mod_rewrite ativo",
     "cwe": "CWE-601", "mitre": "T1566.002"},
    {"service": "http", "product": "apache", "version_max": "2.4.43",
     "cve": "CVE-2020-1934", "cvss": 5.3, "severity": "medium",
     "title": "Apache ≤2.4.43 — Memory read via mod_proxy_ftp",
     "description": "mod_proxy_ftp usa memória não inicializada ao fazer proxy de URLs FTP maliciosas, potencialmente vazando informações sensíveis da memória do servidor.",
     "exploitation": "FTP URL crafted via mod_proxy_ftp → information disclosure",
     "cwe": "CWE-908", "mitre": "T1005"},
    {"service": "http", "product": "apache", "version_max": "2.4.46",
     "cve": "CVE-2020-11984", "cvss": 9.8, "severity": "critical",
     "title": "Apache ≤2.4.46 — Buffer overflow em mod_proxy_uwsgi",
     "description": "Buffer overflow em mod_proxy_uwsgi pode levar a information disclosure ou RCE. Requer que mod_proxy_uwsgi esteja habilitado.",
     "exploitation": "Request crafted via proxy uwsgi → RCE potencial",
     "cwe": "CWE-120", "mitre": "T1190"},
    {"service": "http", "product": "apache", "version_max": "2.4.48",
     "cve": "CVE-2021-26691", "cvss": 9.8, "severity": "critical",
     "title": "Apache ≤2.4.48 — Heap overflow em mod_session",
     "description": "Heap overflow quando SessionHeader está habilitado e um backend retorna header crafted. Pode levar a crash ou RCE.",
     "exploitation": "Backend controlado → header malicioso → heap overflow no httpd",
     "cwe": "CWE-122", "mitre": "T1190"},

    # OpenSSH (additional for 8.0)
    {"service": "ssh", "product": "openssh", "version_max": "8.0",
     "cve": "CVE-2019-6111", "cvss": 5.9, "severity": "medium",
     "title": "OpenSSH ≤8.0 — SCP client spoofing via filename injection",
     "description": "Servidor SCP malicioso pode sobrescrever arquivos arbitrários no diretório do cliente. O scp do cliente não valida nomes de arquivo retornados pelo servidor.",
     "exploitation": "Servidor SSH controlado → scp substitui arquivo local",
     "cwe": "CWE-20", "mitre": "T1105"},
    {"service": "ssh", "product": "openssh", "version_max": "8.1",
     "cve": "CVE-2019-16905", "cvss": 7.8, "severity": "high",
     "title": "OpenSSH ≤8.1 — Integer overflow em XMSS key parsing",
     "description": "Integer overflow ao processar chaves XMSS permite potencial RCE. Requer compilação com suporte experimental a XMSS.",
     "exploitation": "Chave XMSS crafted → integer overflow → potencial RCE",
     "cwe": "CWE-190", "mitre": "T1190"},
]


@dataclass
class ExploitChain:
    name: str
    entry_point: str
    steps: list[str]
    target: str
    score: float
    risk: str
    prerequisites: list[str]
    mitre_techniques: list[str]
    impact: str


def compute_confidence(entry: dict, version: str, svc_name: str) -> str:
    """P0=confirmed, P1=high, P2=medium, P3=low based on evidence quality."""
    has_cve = bool(entry.get("cve"))
    version_parsed = _parse_version(version)
    version_max_parsed = _parse_version(entry.get("version_max", ""))
    exact_match = version_parsed and version_max_parsed and version_parsed <= version_max_parsed
    if has_cve and exact_match:
        return "confirmed"
    if has_cve and version_parsed:
        return "high"
    if has_cve:
        return "medium"
    if exact_match:
        return "high"
    return "medium"


def compute_priority(entry: dict, confidence: str) -> str:
    """P0=critical exploit, P1=high risk, P2=medium, P3=info."""
    cvss = entry.get("cvss", 0)
    if cvss >= 9.0 and confidence in ("confirmed", "high"):
        return "P0"
    if cvss >= 7.0 and confidence in ("confirmed", "high"):
        return "P1"
    if cvss >= 4.0:
        return "P2"
    return "P3"


def _parse_version(version_str: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+(?:\.\d+)+)", version_str)
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _version_lte(detected: str, max_version: str) -> bool:
    d = _parse_version(detected)
    m = _parse_version(max_version)
    if not d or not m:
        return True
    return d <= m


def analyze_service_versions(services: list[dict]) -> list[VulnFinding]:
    """Correlate discovered service versions against known CVE database."""
    findings = []
    seen = set()

    for svc in services:
        svc_name = svc.get("service", "").lower()
        version = svc.get("version", "")
        host = svc.get("host", "")
        port = svc.get("port", 0)

        for entry in VERSION_CVE_DB:
            if entry["service"] not in svc_name and \
               not (entry["service"] == "http" and "http" in svc_name) and \
               not (entry["service"] == "ssh" and "ssh" in svc_name):
                continue

            if not _version_lte(version, entry["version_max"]):
                continue

            key = f"{entry.get('cve', entry['title'])}:{host}:{port}"
            if key in seen:
                continue
            seen.add(key)

            product_info = ""
            if version:
                product_info = f" (detectado: {version})"

            findings.append(VulnFinding(
                title=f"{entry['title']}{product_info}",
                severity=entry["severity"],
                description=(
                    f"{entry['description']}\n\n"
                    f"**Exploração:** {entry['exploitation']}\n"
                    f"**Alvo:** {host}:{port}\n"
                    f"**MITRE ATT&CK:** {entry.get('mitre', 'N/A')}"
                ),
                evidence=(
                    f"Serviço: {svc_name} {version} em {host}:{port}\n"
                    f"CVE: {entry.get('cve', 'Misconfiguration')}\n"
                    f"CVSS: {entry['cvss']}\n"
                    f"Exploitation path: {entry['exploitation']}"
                ),
                target=host,
                tool_used="vuln-analyzer",
                cve=entry.get("cve"),
                cvss=entry["cvss"],
                cwe=entry.get("cwe"),
                recommendation=_build_recommendation(entry),
                confidence=compute_confidence(entry, version, svc_name),
                owasp_category="A06:2021",
            ))

    return findings


def _build_recommendation(entry: dict) -> str:
    product = entry.get("product", "")
    recs = {
        "openssh": "Atualizar OpenSSH para a versão mais recente (≥9.8). Desabilitar agent forwarding se não necessário. Implementar fail2ban.",
        "apache": "Atualizar Apache httpd para ≥2.4.58. Desabilitar mod_cgi se não necessário. Revisar RewriteRules com mod_proxy.",
        "mysql": "Restringir acesso MySQL por firewall (allow-list de IPs). Usar autenticação forte. Desabilitar acesso remoto se não necessário.",
        "windows_rpc": "Filtrar porta 135/tcp com firewall. Desabilitar RPC desnecessário via GPO. Segmentar rede.",
        "smb": "Exigir SMB signing. Desabilitar SMBv1. Implementar segmentação de rede. Usar LAPS para senhas locais.",
    }
    return recs.get(product, f"Atualizar {product} para a versão mais recente e revisar configuração de segurança.")


def build_exploit_chains(services: list[dict], findings: list[VulnFinding]) -> list[ExploitChain]:
    """Build exploitation chains from discovered services and vulnerabilities."""
    chains = []
    hosts = {}
    for svc in services:
        h = svc.get("host", "")
        hosts.setdefault(h, []).append(svc)

    for host, svcs in hosts.items():
        svc_names = {s.get("service", "").lower() for s in svcs}
        svc_versions = {s.get("service", "").lower(): s.get("version", "") for s in svcs}
        host_findings = [f for f in findings if f.target == host]
        has_critical = any(f.severity in ("critical", "high") for f in host_findings)

        # Chain: SSH → pivot → lateral movement
        if "ssh" in svc_names:
            ssh_ver = svc_versions.get("ssh", "")
            steps = [
                f"1. Enumerar usuários SSH ({host}:22)",
                "2. Testar credenciais padrão e brute-force direcionado",
            ]
            if "8.0" in ssh_ver or _version_lte(ssh_ver, "9.7"):
                steps.append("3. Explorar regreSSHion (CVE-2024-6387) para RCE sem autenticação")
                steps.append("4. Obter shell como root via race condition no sshd")
            else:
                steps.append("3. Se credencial obtida, escalar via sudo/SUID")
            steps.append("5. Usar host comprometido como pivot para rede interna")

            chains.append(ExploitChain(
                name=f"SSH Exploitation → Pivot ({host})",
                entry_point=f"{host}:22 (OpenSSH {ssh_ver})",
                steps=steps,
                target=host,
                score=8.5 if "CVE-2024-6387" in str(host_findings) else 6.5,
                risk="high" if _version_lte(ssh_ver, "9.7") else "medium",
                prerequisites=["Acesso de rede à porta 22"],
                mitre_techniques=["T1190", "T1021.004", "T1563.001"],
                impact="Comprometimento do host + pivot para rede interna",
            ))

        # Chain: Apache → RCE → data exfiltration
        if any("http" in s or "apache" in s for s in svc_names):
            apache_ver = ""
            for s in svcs:
                if "http" in s.get("service", "").lower():
                    apache_ver = s.get("version", "")
                    break
            if apache_ver and _version_lte(apache_ver, "2.4.55"):
                chains.append(ExploitChain(
                    name=f"Apache RCE → Data Exfiltration ({host})",
                    entry_point=f"{host}:8080 (Apache {apache_ver})",
                    steps=[
                        f"1. Confirmar versão Apache {apache_ver} vulnerável",
                        "2. Testar path traversal (CVE-2021-41773/42013)",
                        "3. Se mod_cgi ativo: RCE via traversal + CGI execution",
                        "4. Se mod_proxy: request smuggling (CVE-2023-25690)",
                        "5. Exfiltrar configurações, credenciais e dados do banco",
                        "6. Pivotar para MySQL local (3306) com credenciais obtidas",
                    ],
                    target=host,
                    score=9.0,
                    risk="critical",
                    prerequisites=["Acesso HTTP à porta 8080"],
                    mitre_techniques=["T1190", "T1005", "T1021.002"],
                    impact="RCE + acesso ao banco de dados + exfiltração de dados",
                ))

        # Chain: SMB → NTLM relay → domain admin
        if "microsoft-ds" in svc_names or "445" in str([s.get("port") for s in svcs]):
            chains.append(ExploitChain(
                name=f"SMB → NTLM Relay → Domain Compromise ({host})",
                entry_point=f"{host}:445 (SMB)",
                steps=[
                    "1. Verificar SMB signing (nmap smb-security-mode)",
                    "2. Enumerar shares anônimos (smbclient -L -N)",
                    "3. Se signing não obrigatório: configurar responder + ntlmrelayx",
                    "4. Capturar hash NTLM de usuário autenticado",
                    "5. Relay para LDAP do DC → criar conta machine/modificar ACL",
                    "6. DCSync via conta privilegiada → dump de todos os hashes",
                ],
                target=host,
                score=9.5,
                risk="critical",
                prerequisites=["Acesso à porta 445", "Posição na rede para relay"],
                mitre_techniques=["T1557.001", "T1003.006", "T1021.002"],
                impact="Comprometimento total do domínio Active Directory",
            ))

        # Chain: MySQL exposed → credential theft → lateral
        if "mysql" in svc_names:
            chains.append(ExploitChain(
                name=f"MySQL Exposto → Credential Theft ({host})",
                entry_point=f"{host}:3306 (MySQL)",
                steps=[
                    "1. Testar autenticação anônima e credenciais padrão",
                    "2. Enumerar bancos de dados e tabelas de usuários",
                    "3. Extrair hashes de senha (SELECT * FROM mysql.user)",
                    "4. Quebrar hashes offline (hashcat/john)",
                    "5. Reutilizar credenciais em SSH/outros serviços (password reuse)",
                ],
                target=host,
                score=7.5,
                risk="high",
                prerequisites=["Acesso à porta 3306"],
                mitre_techniques=["T1110.001", "T1078", "T1552.001"],
                impact="Acesso a dados sensíveis + credenciais para movimentação lateral",
            ))

    return chains


def generate_advanced_findings(raw_tasks: list[dict]) -> tuple[list[VulnFinding], list[ExploitChain]]:
    """
    Main entry point: analyze all task outputs and generate advanced findings.
    Returns (findings, exploit_chains).
    """
    services = []
    for task in raw_tasks:
        stdout = task.get("stdout", "")
        target = task.get("target", "")
        if not stdout:
            continue
        for line in stdout.splitlines():
            m = re.match(
                r"(\d+)/(tcp|udp)\s+(open|filtered)\s+(\S+)\s*(.*)", line.strip()
            )
            if m and m.group(3) == "open":
                services.append({
                    "host": target,
                    "port": int(m.group(1)),
                    "protocol": m.group(2),
                    "service": m.group(4),
                    "version": m.group(5).strip(),
                })

    vuln_findings = analyze_service_versions(services)
    exploit_chains = build_exploit_chains(services, vuln_findings)

    for chain in exploit_chains:
        steps_txt = "\n".join(chain.steps)
        mitre_txt = ", ".join(chain.mitre_techniques)
        vuln_findings.append(VulnFinding(
            title=f"[EXPLOIT CHAIN] {chain.name}",
            severity=chain.risk,
            description=(
                f"**Cadeia de exploração identificada (score {chain.score}/10)**\n\n"
                f"Ponto de entrada: {chain.entry_point}\n"
                f"Impacto: {chain.impact}\n\n"
                f"**Passos de exploração:**\n{steps_txt}\n\n"
                f"**Pré-requisitos:** {', '.join(chain.prerequisites)}\n"
                f"**MITRE ATT&CK:** {mitre_txt}"
            ),
            evidence=f"Entry: {chain.entry_point} | Score: {chain.score} | MITRE: {mitre_txt}",
            target=chain.target,
            tool_used="exploit-analyzer",
            cve=None,
            cvss=chain.score,
            cwe="CWE-284",
            recommendation=(
                "Interromper a cadeia no passo mais inicial: "
                "segmentar rede, atualizar serviços, impor autenticação forte, "
                "monitorar tentativas de exploração."
            ),
            confidence="analysis",
            owasp_category="A05:2021",
        ))

    return vuln_findings, exploit_chains
