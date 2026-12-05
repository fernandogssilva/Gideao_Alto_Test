"""
Red Team Engine — Análise ofensiva avançada para pentest.

Gera árvores de ataque, mapeamento kill chain, caminhos de movimentação lateral,
escalação de privilégios, avaliação de exfiltração, impacto de negócio,
mapeamento MITRE ATT&CK e narrativa de ataque.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from datetime import datetime


# ── MITRE ATT&CK ─────────────────────────────────────────────────────

MITRE_TECHNIQUES: dict[str, dict] = {
    "T1190": {
        "tactic": "Initial Access",
        "technique": "Exploit Public-Facing Application",
        "description": "Exploração de aplicação exposta à internet",
        "keywords": ["rce", "path traversal", "injection", "exploit", "apache", "http", "web"],
    },
    "T1021.002": {
        "tactic": "Lateral Movement",
        "technique": "Remote Services: SMB/Windows Admin Shares",
        "description": "Movimentação lateral via compartilhamentos SMB",
        "keywords": ["smb", "445", "microsoft-ds", "share", "ntlm"],
    },
    "T1046": {
        "tactic": "Discovery",
        "technique": "Network Service Discovery",
        "description": "Descoberta de serviços de rede via varredura de portas",
        "keywords": ["scan", "discovery", "port", "nmap", "enumera"],
    },
    "T1059.004": {
        "tactic": "Execution",
        "technique": "Command and Scripting Interpreter: Unix Shell",
        "description": "Execução de comandos via shell Unix",
        "keywords": ["command injection", "shell", "bash", "ssh", "scp"],
    },
    "T1110.001": {
        "tactic": "Credential Access",
        "technique": "Brute Force: Password Guessing",
        "description": "Adivinhação de senhas via força bruta",
        "keywords": ["brute", "password", "credential", "default", "hydra", "login"],
    },
    "T1105": {
        "tactic": "Command and Control",
        "technique": "Ingress Tool Transfer",
        "description": "Transferência de ferramentas para o alvo comprometido",
        "keywords": ["transfer", "download", "upload", "scp", "curl", "wget"],
    },
    "T1548.001": {
        "tactic": "Privilege Escalation",
        "technique": "Abuse Elevation Control Mechanism: Setuid and Setgid",
        "description": "Abuso de binários SUID/SGID para escalar privilégios",
        "keywords": ["suid", "setuid", "privilege", "escalation", "root"],
    },
    "T1563.001": {
        "tactic": "Lateral Movement",
        "technique": "Remote Service Session Hijacking: SSH Hijacking",
        "description": "Sequestro de sessão SSH via agent forwarding",
        "keywords": ["ssh", "agent", "forwarding", "hijack", "pkcs"],
    },
    "T1557.001": {
        "tactic": "Credential Access",
        "technique": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning",
        "description": "Envenenamento LLMNR/NBT-NS para captura de hashes NTLM",
        "keywords": ["ntlm", "relay", "responder", "poisoning", "llmnr"],
    },
    "T1078": {
        "tactic": "Defense Evasion",
        "technique": "Valid Accounts",
        "description": "Uso de contas válidas para acesso não autorizado",
        "keywords": ["valid account", "credential", "login", "default account"],
    },
    "T1070": {
        "tactic": "Defense Evasion",
        "technique": "Indicator Removal",
        "description": "Remoção de indicadores para evasão de detecção",
        "keywords": ["log", "clear", "indicator", "evasion", "cleanup"],
    },
    "T1003": {
        "tactic": "Credential Access",
        "technique": "OS Credential Dumping",
        "description": "Extração de credenciais do sistema operacional",
        "keywords": ["credential dump", "hash", "sam", "lsass", "secretsdump", "mimikatz"],
    },
    "T1566.002": {
        "tactic": "Initial Access",
        "technique": "Phishing: Spearphishing Link",
        "description": "Phishing direcionado via link malicioso",
        "keywords": ["phishing", "redirect", "open redirect", "spearphish", "link"],
    },
    "T1071.001": {
        "tactic": "Command and Control",
        "technique": "Application Layer Protocol: Web Protocols",
        "description": "Comunicação C2 via protocolos web (HTTP/HTTPS)",
        "keywords": ["c2", "http", "web", "beacon", "callback", "reverse"],
    },
    "T1133": {
        "tactic": "Initial Access",
        "technique": "External Remote Services",
        "description": "Acesso via serviços remotos expostos (SSH, RDP, VPN)",
        "keywords": ["ssh", "rdp", "vpn", "remote", "external"],
    },
    "T1210": {
        "tactic": "Lateral Movement",
        "technique": "Exploitation of Remote Services",
        "description": "Exploração de serviços remotos para movimentação lateral",
        "keywords": ["exploit", "remote", "service", "lateral"],
    },
    "T1040": {
        "tactic": "Credential Access",
        "technique": "Network Sniffing",
        "description": "Captura de tráfego de rede para obter credenciais",
        "keywords": ["sniff", "capture", "traffic", "pcap", "wireshark"],
    },
    "T1486": {
        "tactic": "Impact",
        "technique": "Data Encrypted for Impact",
        "description": "Criptografia de dados para impacto (ransomware)",
        "keywords": ["encrypt", "ransom", "impact", "destroy"],
    },
    "T1530": {
        "tactic": "Collection",
        "technique": "Data from Cloud Storage",
        "description": "Coleta de dados de armazenamento em nuvem",
        "keywords": ["cloud", "s3", "storage", "bucket", "blob"],
    },
    "T1041": {
        "tactic": "Exfiltration",
        "technique": "Exfiltration Over C2 Channel",
        "description": "Exfiltração de dados pelo canal de comando e controle",
        "keywords": ["exfiltration", "data", "steal", "extract"],
    },
}

SEVERITY_WEIGHT = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}


# ── Dataclasses ───────────────────────────────────────────────────────

@dataclass
class AttackNode:
    id: str
    label: str
    severity: str
    technique: str
    children: list[AttackNode] = field(default_factory=list)
    finding_idx: int | None = None


@dataclass
class AttackTree:
    root: AttackNode
    total_nodes: int
    max_depth: int
    critical_paths: list[list[str]]


@dataclass
class KillChainStep:
    phase: str
    phase_number: int
    description: str
    techniques: list[str]
    findings: list[int]
    tools: list[str]


@dataclass
class LateralPath:
    source_host: str
    target_host: str
    method: str
    protocol: str
    port: int
    risk: str
    prerequisites: list[str]
    mitre_technique: str


@dataclass
class PrivescPath:
    host: str
    current_level: str
    target_level: str
    method: str
    service: str
    cve: str | None
    probability: str
    mitre_technique: str


@dataclass
class ExfilRisk:
    host: str
    service: str
    port: int
    channel: str
    bandwidth: str
    detection_risk: str
    data_types: list[str]


@dataclass
class BusinessImpact:
    financial: float
    reputational: float
    operational: float
    regulatory: float
    overall: float
    grade: str
    summary: str
    top_risks: list[str]


@dataclass
class RemediationItem:
    finding_title: str
    severity: str
    action: str
    effort_hours: float
    complexity: str
    priority: int
    dependencies: list[str]


# ── 1. Árvore de Ataque ──────────────────────────────────────────────

def build_attack_tree(
    findings: list[dict],
    services: list[dict],
    host_info: dict | None = None,
) -> AttackTree:
    if host_info is None:
        host_info = {}

    hosts = {}
    for f in findings:
        tgt = f.get("target", "unknown")
        hosts.setdefault(tgt, []).append(f)

    root = AttackNode(
        id="root",
        label="Comprometimento da Rede",
        severity="critical",
        technique="TA0001",
    )

    total = 1
    max_depth = 1
    critical_paths: list[list[str]] = []

    for host, host_findings in hosts.items():
        hi = host_info.get(host, {})
        host_label = hi.get("fqdn") or hi.get("hostname") or host

        host_node = AttackNode(
            id=f"host_{host}",
            label=f"Alvo: {host_label} ({host})",
            severity="high",
            technique="T1046",
        )
        total += 1

        recon_findings = [f for f in host_findings if f.get("severity") == "info"]
        vuln_findings = [
            f for f in host_findings
            if f.get("severity") in ("critical", "high", "medium")
        ]
        chain_findings = [
            f for f in host_findings if "EXPLOIT CHAIN" in f.get("title", "")
        ]

        if recon_findings:
            recon_node = AttackNode(
                id=f"recon_{host}",
                label=f"Reconhecimento ({len(recon_findings)} descobertas)",
                severity="info",
                technique="T1046",
            )
            host_node.children.append(recon_node)
            total += 1

        for i, vf in enumerate(vuln_findings):
            sev = vf.get("severity", "medium")
            cve = vf.get("cve", "")
            title = vf.get("title", "")[:60]
            tech = _match_mitre(vf)

            vuln_node = AttackNode(
                id=f"vuln_{host}_{i}",
                label=f"{title}",
                severity=sev,
                technique=tech,
                finding_idx=findings.index(vf) if vf in findings else None,
            )
            host_node.children.append(vuln_node)
            total += 1

            if sev == "critical":
                exploit_node = AttackNode(
                    id=f"exploit_{host}_{i}",
                    label=f"Exploração: {cve or title[:30]}",
                    severity="critical",
                    technique=tech,
                )
                vuln_node.children.append(exploit_node)
                total += 1
                max_depth = max(max_depth, 4)
                critical_paths.append([
                    root.label, host_node.label, vuln_node.label, exploit_node.label,
                ])

        for i, cf in enumerate(chain_findings):
            chain_node = AttackNode(
                id=f"chain_{host}_{i}",
                label=cf.get("title", "")[:60],
                severity=cf.get("severity", "high"),
                technique="T1210",
            )
            host_node.children.append(chain_node)
            total += 1

        root.children.append(host_node)
        if not critical_paths and vuln_findings:
            max_depth = max(max_depth, 3)

    return AttackTree(
        root=root,
        total_nodes=total,
        max_depth=max_depth,
        critical_paths=critical_paths,
    )


# ── 2. Kill Chain Mapping ────────────────────────────────────────────

KILL_CHAIN_PHASES = [
    ("Reconhecimento", 1, "Coleta de informações sobre o alvo"),
    ("Armamento", 2, "Preparação de exploits e payloads"),
    ("Entrega", 3, "Transmissão do vetor de ataque ao alvo"),
    ("Exploração", 4, "Execução da vulnerabilidade no alvo"),
    ("Instalação", 5, "Implantação de backdoor/persistência"),
    ("Comando e Controle", 6, "Canal de comunicação com o atacante"),
    ("Ações sobre Objetivos", 7, "Exfiltração, destruição ou impacto"),
]


def map_kill_chain(exploit_chains: list[dict]) -> list[KillChainStep]:
    steps: list[KillChainStep] = []

    steps.append(KillChainStep(
        phase="Reconhecimento",
        phase_number=1,
        description="Varredura de portas e enumeração de serviços via nmap",
        techniques=["T1046", "T1592"],
        findings=[],
        tools=["nmap", "masscan"],
    ))

    has_web = any("apache" in str(c).lower() or "http" in str(c).lower() for c in exploit_chains)
    has_ssh = any("ssh" in str(c).lower() for c in exploit_chains)
    has_smb = any("smb" in str(c).lower() or "ntlm" in str(c).lower() for c in exploit_chains)

    weaponize_techs = []
    if has_web:
        weaponize_techs.append("T1190")
    if has_ssh:
        weaponize_techs.append("T1059.004")
    if has_smb:
        weaponize_techs.append("T1557.001")

    steps.append(KillChainStep(
        phase="Armamento",
        phase_number=2,
        description="Seleção de exploits para vulnerabilidades identificadas",
        techniques=weaponize_techs or ["T1587.001"],
        findings=[],
        tools=["metasploit", "searchsploit"],
    ))

    deliver_desc = []
    if has_web:
        deliver_desc.append("exploração direta de aplicação web exposta")
    if has_ssh:
        deliver_desc.append("conexão SSH com credenciais ou exploit")
    if has_smb:
        deliver_desc.append("relay NTLM via SMB")
    steps.append(KillChainStep(
        phase="Entrega",
        phase_number=3,
        description="; ".join(deliver_desc) if deliver_desc else "Vetor de entrega via serviço exposto",
        techniques=["T1190", "T1133"],
        findings=[],
        tools=["curl", "ssh", "responder"],
    ))

    steps.append(KillChainStep(
        phase="Exploração",
        phase_number=4,
        description="Execução de código remoto via vulnerabilidades CVE identificadas",
        techniques=["T1190", "T1059.004"],
        findings=list(range(len(exploit_chains))),
        tools=["exploit-db", "metasploit"],
    ))

    steps.append(KillChainStep(
        phase="Instalação",
        phase_number=5,
        description="Implantação de acesso persistente (web shell, chave SSH, scheduled task)",
        techniques=["T1505.003", "T1098.004"],
        findings=[],
        tools=["msfvenom", "ssh-keygen"],
    ))

    steps.append(KillChainStep(
        phase="Comando e Controle",
        phase_number=6,
        description="Estabelecimento de canal C2 via HTTP/HTTPS ou SSH reverso",
        techniques=["T1071.001", "T1105"],
        findings=[],
        tools=["socat", "chisel"],
    ))

    steps.append(KillChainStep(
        phase="Ações sobre Objetivos",
        phase_number=7,
        description="Movimentação lateral, escalação de privilégios e exfiltração de dados",
        techniques=["T1021.002", "T1041", "T1486"],
        findings=[],
        tools=["crackmapexec", "impacket"],
    ))

    return steps


# ── 3. Movimentação Lateral ──────────────────────────────────────────

def analyze_lateral_paths(
    services_map: dict[str, list[dict]],
    host_info: dict | None = None,
) -> list[LateralPath]:
    if host_info is None:
        host_info = {}
    paths: list[LateralPath] = []
    hosts = list(services_map.keys())

    for src in hosts:
        for dst in hosts:
            if src == dst:
                continue
            dst_svcs = services_map.get(dst, [])
            for svc in dst_svcs:
                svc_name = svc.get("service", "")
                port = svc.get("port", 0)

                if svc_name in ("microsoft-ds",) or port == 445:
                    paths.append(LateralPath(
                        source_host=src, target_host=dst,
                        method="SMB — Pass-the-Hash / NTLM Relay",
                        protocol="SMB", port=445, risk="critical",
                        prerequisites=["Hash NTLM ou credencial válida"],
                        mitre_technique="T1021.002",
                    ))
                elif svc_name in ("ssh",) or port == 22:
                    paths.append(LateralPath(
                        source_host=src, target_host=dst,
                        method="SSH — Chave capturada ou agent forwarding",
                        protocol="SSH", port=22, risk="high",
                        prerequisites=["Chave privada ou credencial SSH"],
                        mitre_technique="T1563.001",
                    ))
                elif svc_name in ("ms-wbt-server", "rdp") or port == 3389:
                    paths.append(LateralPath(
                        source_host=src, target_host=dst,
                        method="RDP — Credencial válida ou pass-the-hash",
                        protocol="RDP", port=3389, risk="high",
                        prerequisites=["Credencial de domínio ou hash NTLM"],
                        mitre_technique="T1021.001",
                    ))
                elif svc_name in ("http", "https", "http-proxy") or port in (80, 443, 8080, 8443):
                    paths.append(LateralPath(
                        source_host=src, target_host=dst,
                        method="HTTP — Exploração de aplicação web interna",
                        protocol="HTTP", port=port, risk="medium",
                        prerequisites=["Acesso à rede interna"],
                        mitre_technique="T1210",
                    ))

    return paths


# ── 4. Escalação de Privilégios ──────────────────────────────────────

def assess_privesc_paths(
    services: list[dict],
    findings: list[dict],
) -> list[PrivescPath]:
    paths: list[PrivescPath] = []

    for f in findings:
        title = f.get("title", "").lower()
        sev = f.get("severity", "")
        cve = f.get("cve")
        target = f.get("target", "")

        if "privilege escalation" in title or "privesc" in title:
            paths.append(PrivescPath(
                host=target, current_level="user",
                target_level="root/SYSTEM", method=f.get("title", ""),
                service="ssh", cve=cve, probability="alta",
                mitre_technique="T1548.001",
            ))
        elif "rce" in title or "remote code execution" in title or "command injection" in title:
            paths.append(PrivescPath(
                host=target, current_level="network",
                target_level="service_user", method=f"RCE via {cve or title[:40]}",
                service="http", cve=cve,
                probability="alta" if sev == "critical" else "média",
                mitre_technique="T1190",
            ))
        elif "ssh" in title and cve:
            paths.append(PrivescPath(
                host=target, current_level="network",
                target_level="user",
                method=f"Acesso SSH via {cve}",
                service="ssh", cve=cve, probability="média",
                mitre_technique="T1133",
            ))

    for svc in services:
        svc_name = svc.get("service", "")
        host = svc.get("host", "")
        port = svc.get("port", 0)

        if svc_name in ("microsoft-ds",) or port == 445:
            paths.append(PrivescPath(
                host=host, current_level="user",
                target_level="SYSTEM/Domain Admin",
                method="NTLM Relay para escalação via SMB",
                service="smb", cve=None, probability="alta",
                mitre_technique="T1557.001",
            ))
        elif port == 3306:
            paths.append(PrivescPath(
                host=host, current_level="network",
                target_level="db_admin",
                method="Acesso MySQL com credencial padrão ou brute-force",
                service="mysql", cve=None, probability="média",
                mitre_technique="T1110.001",
            ))

    return paths


# ── 5. Risco de Exfiltração ──────────────────────────────────────────

def assess_exfil_risk(services: list[dict]) -> list[ExfilRisk]:
    risks: list[ExfilRisk] = []

    for svc in services:
        svc_name = svc.get("service", "")
        host = svc.get("host", "")
        port = svc.get("port", 0)

        if svc_name in ("http", "https", "http-proxy") or port in (80, 443, 8080, 8443):
            risks.append(ExfilRisk(
                host=host, service=svc_name, port=port,
                channel="HTTP/HTTPS (tráfego web normal)",
                bandwidth="alta",
                detection_risk="baixo — tráfego se mistura com navegação",
                data_types=["documentos", "credenciais", "dumps de banco"],
            ))
        elif svc_name == "ssh" or port == 22:
            risks.append(ExfilRisk(
                host=host, service="ssh", port=22,
                channel="SCP/SFTP via SSH (criptografado)",
                bandwidth="alta",
                detection_risk="médio — conexão SSH é visível, mas conteúdo é cifrado",
                data_types=["arquivos", "dumps", "backups"],
            ))
        elif port == 3306:
            risks.append(ExfilRisk(
                host=host, service="mysql", port=3306,
                channel="Dump de banco de dados MySQL",
                bandwidth="alta",
                detection_risk="alto — queries grandes geram alerta",
                data_types=["registros de banco", "PII", "credenciais"],
            ))
        elif svc_name in ("microsoft-ds",) or port == 445:
            risks.append(ExfilRisk(
                host=host, service="smb", port=445,
                channel="SMB file share (cópia de arquivos)",
                bandwidth="alta",
                detection_risk="médio — tráfego SMB pode ser monitorado",
                data_types=["documentos", "planilhas", "backups"],
            ))
        elif port == 53:
            risks.append(ExfilRisk(
                host=host, service="dns", port=53,
                channel="DNS tunneling (exfiltração via queries DNS)",
                bandwidth="baixa",
                detection_risk="baixo — DNS é raramente inspecionado",
                data_types=["credenciais", "tokens", "dados pequenos"],
            ))

    return risks


# ── 6. Impacto de Negócio ────────────────────────────────────────────

def compute_business_impact(findings: list[dict]) -> BusinessImpact:
    if not findings:
        return BusinessImpact(0, 0, 0, 0, 0, "N/A", "Sem dados", [])

    total_weight = sum(SEVERITY_WEIGHT.get(f.get("severity", "info"), 0) for f in findings)
    critical_count = sum(1 for f in findings if f.get("severity") == "critical")
    high_count = sum(1 for f in findings if f.get("severity") == "high")

    has_rce = any("rce" in f.get("title", "").lower() or
                   "remote code" in f.get("title", "").lower() for f in findings)
    has_data = any("mysql" in f.get("title", "").lower() or
                   "credential" in f.get("title", "").lower() or
                   "exfil" in f.get("title", "").lower() for f in findings)
    has_lateral = any("smb" in f.get("title", "").lower() or
                      "lateral" in f.get("title", "").lower() or
                      "ntlm" in f.get("title", "").lower() for f in findings)

    max_score = max(len(findings) * 10, 1)
    base = min(total_weight / max_score * 100, 100)

    financial = min(base * (1.5 if has_data else 1.0), 100)
    reputational = min(base * (1.3 if has_rce else 1.0), 100)
    operational = min(base * (1.4 if has_lateral else 1.0), 100)
    regulatory = min(base * (1.2 if has_data else 0.8), 100)

    overall = (financial * 0.3 + reputational * 0.25 +
               operational * 0.25 + regulatory * 0.2)

    if overall >= 80:
        grade = "CRÍTICO"
    elif overall >= 60:
        grade = "ALTO"
    elif overall >= 40:
        grade = "MODERADO"
    elif overall >= 20:
        grade = "BAIXO"
    else:
        grade = "MÍNIMO"

    top_risks = []
    if has_rce:
        top_risks.append("Execução remota de código permite comprometimento total do servidor")
    if has_data:
        top_risks.append("Risco de vazamento de dados sensíveis (banco de dados exposto)")
    if has_lateral:
        top_risks.append("Possibilidade de movimentação lateral na rede interna")
    if critical_count >= 3:
        top_risks.append(f"{critical_count} vulnerabilidades críticas com exploits públicos")
    if high_count >= 5:
        top_risks.append(f"{high_count} vulnerabilidades de alto risco aumentam a superfície de ataque")

    summary = (
        f"Impacto geral classificado como {grade} ({overall:.0f}/100). "
        f"Encontradas {critical_count} vulnerabilidades críticas e {high_count} de alto risco. "
        f"{'Risco imediato de comprometimento via RCE. ' if has_rce else ''}"
        f"{'Dados sensíveis expostos via banco de dados. ' if has_data else ''}"
        f"{'Movimentação lateral possível na rede. ' if has_lateral else ''}"
    )

    return BusinessImpact(
        financial=round(financial, 1),
        reputational=round(reputational, 1),
        operational=round(operational, 1),
        regulatory=round(regulatory, 1),
        overall=round(overall, 1),
        grade=grade,
        summary=summary.strip(),
        top_risks=top_risks,
    )


# ── 7. Estimativa de Remediação ──────────────────────────────────────

REMEDIATION_TEMPLATES = {
    "critical": {
        "effort_hours": 8,
        "complexity": "alta",
        "priority": 1,
    },
    "high": {
        "effort_hours": 4,
        "complexity": "média",
        "priority": 2,
    },
    "medium": {
        "effort_hours": 2,
        "complexity": "baixa",
        "priority": 3,
    },
    "low": {
        "effort_hours": 1,
        "complexity": "mínima",
        "priority": 4,
    },
}


def estimate_remediation(findings: list[dict]) -> list[RemediationItem]:
    items: list[RemediationItem] = []

    for f in findings:
        sev = f.get("severity", "info")
        if sev == "info":
            continue

        template = REMEDIATION_TEMPLATES.get(sev, REMEDIATION_TEMPLATES["medium"])
        title = f.get("title", "")
        rec = f.get("recommendation", "")
        cve = f.get("cve")

        effort = template["effort_hours"]
        deps: list[str] = []

        title_lower = title.lower()
        if "apache" in title_lower or "httpd" in title_lower:
            action = rec or "Atualizar Apache httpd para versão mais recente"
            deps.append("Janela de manutenção para reiniciar serviço web")
        elif "openssh" in title_lower or "ssh" in title_lower:
            action = rec or "Atualizar OpenSSH para versão mais recente"
            deps.append("Janela de manutenção para reiniciar serviço SSH")
            deps.append("Verificar impacto em scripts automatizados")
        elif "smb" in title_lower or "microsoft-ds" in title_lower:
            action = rec or "Implementar SMB signing e segmentação de rede"
            deps.append("Configuração de GPO no Active Directory")
        elif "mysql" in title_lower:
            action = rec or "Restringir acesso MySQL por firewall"
            deps.append("Revisar aplicações que conectam ao banco")
        elif "rpc" in title_lower or "msrpc" in title_lower:
            action = rec or "Filtrar porta 135/tcp e desabilitar RPC desnecessário"
            deps.append("Mapeamento de serviços dependentes de RPC")
        elif "exploit chain" in title_lower:
            action = "Corrigir vulnerabilidades componentes desta cadeia de exploração"
            effort = effort * 2
            deps.append("Requer correção de múltiplas vulnerabilidades")
        else:
            action = rec or f"Corrigir vulnerabilidade: {title[:60]}"

        items.append(RemediationItem(
            finding_title=title[:80],
            severity=sev,
            action=action,
            effort_hours=effort,
            complexity=template["complexity"],
            priority=template["priority"],
            dependencies=deps,
        ))

    items.sort(key=lambda x: (x.priority, -x.effort_hours))
    return items


# ── 8. Mapeamento MITRE ATT&CK ──────────────────────────────────────

def map_mitre_techniques(findings: list[dict]) -> dict[str, list[int]]:
    mapping: dict[str, list[int]] = {}

    for idx, f in enumerate(findings):
        matched = set()
        text = " ".join([
            f.get("title", ""), f.get("description", ""),
            f.get("evidence", ""), f.get("cve", "") or "",
        ]).lower()

        for tech_id, tech_data in MITRE_TECHNIQUES.items():
            for kw in tech_data["keywords"]:
                if kw in text:
                    matched.add(tech_id)
                    break

        for tech_id in matched:
            mapping.setdefault(tech_id, []).append(idx)

    return mapping


# ── 9. Narrativa de Ataque ───────────────────────────────────────────

def generate_attack_narrative(
    findings: list[dict],
    services: list[dict],
    host_info: dict | None = None,
) -> str:
    if host_info is None:
        host_info = {}

    hosts = {}
    for f in findings:
        tgt = f.get("target", "unknown")
        hosts.setdefault(tgt, []).append(f)

    sections: list[str] = []

    sections.append("## Narrativa de Ataque\n")
    sections.append(
        "A seguir, descrevemos o cenário de ataque mais provável com base nas "
        "vulnerabilidades e serviços identificados durante o teste de intrusão. "
        "Esta narrativa representa o caminho que um atacante motivado seguiria "
        "para comprometer o ambiente.\n"
    )

    step = 1

    sections.append(f"### Fase {step} — Reconhecimento Inicial\n")
    host_descs = []
    for host, hfindings in hosts.items():
        hi = host_info.get(host, {})
        name = hi.get("fqdn") or hi.get("hostname") or host
        os_info = hi.get("os", "")
        svcs = [s for s in services if s.get("host") == host]
        svc_list = ", ".join(
            f"{s.get('service', '?')}:{s.get('port', '?')}"
            for s in svcs
        )
        host_descs.append(
            f"- **{name}** ({host})"
            + (f" — {os_info}" if os_info else "")
            + (f"\n  Serviços: {svc_list}" if svc_list else "")
        )
    sections.append(
        "O atacante inicia com uma varredura de portas (nmap) identificando "
        f"{len(hosts)} host(s) ativos com os seguintes serviços:\n\n"
        + "\n".join(host_descs) + "\n"
    )
    step += 1

    critical_findings = [f for f in findings if f.get("severity") == "critical"]
    high_findings = [f for f in findings if f.get("severity") == "high"]

    if critical_findings:
        sections.append(f"### Fase {step} — Exploração de Vulnerabilidades Críticas\n")
        for cf in critical_findings[:5]:
            cve = cf.get("cve", "")
            title = cf.get("title", "")
            target = cf.get("target", "")
            hi = host_info.get(target, {})
            name = hi.get("fqdn") or hi.get("hostname") or target

            if "apache" in title.lower():
                sections.append(
                    f"O atacante identifica que o Apache httpd em **{name}** é vulnerável "
                    f"a **{cve}** ({title[:60]}). "
                    "Utilizando exploit público, executa path traversal com double-encoding "
                    "para obter leitura de arquivos do sistema (/etc/passwd, /etc/shadow). "
                    "Com mod_cgi habilitado, a exploração escala para execução remota de código (RCE), "
                    "permitindo ao atacante obter shell como usuário do serviço web.\n"
                )
            elif "openssh" in title.lower() and "rce" in title.lower():
                sections.append(
                    f"O serviço SSH em **{name}** executa versão vulnerável a **{cve}**. "
                    "O atacante pode explorar via agent forwarding malicioso ou race condition "
                    "para obter execução de código no servidor.\n"
                )
            elif "smuggling" in title.lower():
                sections.append(
                    f"O Apache em **{name}** é vulnerável a HTTP Request Smuggling ({cve}). "
                    "O atacante manipula requisições HTTP para contornar controles de autenticação "
                    "e acessar endpoints administrativos internos.\n"
                )
            elif "exploit chain" in title.lower():
                sections.append(
                    f"A cadeia de exploração **{title[:60]}** permite ao atacante combinar "
                    f"vulnerabilidades em **{name}** para alcançar comprometimento completo.\n"
                )
            else:
                sections.append(
                    f"A vulnerabilidade **{cve or title[:40]}** em **{name}** "
                    f"permite exploração com impacto {cf.get('severity', 'alto')}.\n"
                )
        step += 1

    if high_findings:
        sections.append(f"### Fase {step} — Escalação e Movimentação Lateral\n")

        ssh_findings = [f for f in high_findings if "ssh" in f.get("title", "").lower()]
        smb_findings = [f for f in high_findings if "smb" in f.get("title", "").lower()]

        if ssh_findings:
            sections.append(
                "Com acesso ao servidor Linux comprometido, o atacante utiliza as "
                "vulnerabilidades SSH identificadas para:\n"
                "1. Capturar chaves SSH armazenadas no servidor\n"
                "2. Utilizar agent forwarding para acessar outros hosts confiáveis\n"
                "3. Escalar privilégios via CVEs identificados no OpenSSH\n"
            )

        if smb_findings:
            for sf in smb_findings:
                target = sf.get("target", "")
                hi = host_info.get(target, {})
                name = hi.get("fqdn") or hi.get("hostname") or target
                sections.append(
                    f"O serviço SMB exposto em **{name}** permite ao atacante:\n"
                    "1. Executar NTLM relay para capturar hashes de autenticação\n"
                    "2. Enumerar compartilhamentos de rede (shares) para dados sensíveis\n"
                    "3. Realizar pass-the-hash para acessar outros sistemas Windows\n"
                )
        step += 1

    sections.append(f"### Fase {step} — Impacto e Exfiltração\n")
    sections.append(
        "Com acesso privilegiado ao(s) servidor(es), o atacante pode:\n\n"
        "- **Exfiltrar dados**: dumps de banco MySQL, arquivos de configuração, "
        "credenciais armazenadas, chaves SSH\n"
        "- **Persistência**: instalar backdoor via web shell no Apache ou chave SSH autorizada\n"
        "- **Impacto operacional**: modificar configurações, derrubar serviços, "
        "criptografar dados (ransomware)\n"
        "- **Movimentação lateral**: pivotar para outros segmentos da rede usando "
        "credenciais obtidas\n"
    )
    step += 1

    sections.append(f"### Fase {step} — Conclusão e Recomendações Prioritárias\n")
    sections.append(
        f"Este cenário demonstra que um atacante com acesso à rede interna pode "
        f"comprometer {len(hosts)} host(s) explorando {len(critical_findings)} "
        f"vulnerabilidades críticas e {len(high_findings)} de alto risco. "
        f"O tempo estimado para o ataque completo, desde o reconhecimento até a "
        f"exfiltração de dados, é de **2 a 6 horas** dependendo da habilidade do atacante.\n\n"
        "**Ações imediatas recomendadas:**\n"
        "1. Atualizar Apache httpd e OpenSSH para versões mais recentes\n"
        "2. Implementar segmentação de rede e firewall entre segmentos\n"
        "3. Habilitar SMB signing e desabilitar SMBv1\n"
        "4. Restringir acesso a serviços administrativos (MySQL, RPC)\n"
        "5. Implementar monitoração de tráfego lateral (IDS/IPS)\n"
    )

    return "\n".join(sections)


# ── Helpers ───────────────────────────────────────────────────────────

def _match_mitre(finding: dict) -> str:
    text = " ".join([
        finding.get("title", ""), finding.get("description", ""),
    ]).lower()

    for tech_id, tech_data in MITRE_TECHNIQUES.items():
        for kw in tech_data["keywords"]:
            if kw in text:
                return tech_id
    return "T1190"
