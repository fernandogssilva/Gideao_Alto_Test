"""
AI Analysis Engine — local heuristic + pattern-based analysis.
No external API required. Provides:
  - Risk score computation
  - MITRE ATT&CK technique mapping
  - Finding categorisation & remediation priorities
  - Executive summary generation
"""
from __future__ import annotations

TOOL_MITRE_MAP: dict[str, list[dict]] = {
    "nmap": [
        {"tid": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
        {"tid": "T1595.001", "name": "Scanning IP Blocks", "tactic": "Reconnaissance"},
    ],
    "nuclei": [
        {"tid": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        {"tid": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
    ],
    "httpx": [
        {"tid": "T1595", "name": "Active Scanning", "tactic": "Reconnaissance"},
        {"tid": "T1592", "name": "Gather Victim Host Information", "tactic": "Reconnaissance"},
    ],
    "ffuf": [
        {"tid": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
        {"tid": "T1595.003", "name": "Wordlist Scanning", "tactic": "Reconnaissance"},
    ],
    "gobuster": [
        {"tid": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
        {"tid": "T1595.003", "name": "Wordlist Scanning", "tactic": "Reconnaissance"},
    ],
    "feroxbuster": [
        {"tid": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"},
        {"tid": "T1595.003", "name": "Wordlist Scanning", "tactic": "Reconnaissance"},
    ],
    "nikto": [
        {"tid": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
        {"tid": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
    "sqlmap": [
        {"tid": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        {"tid": "T1059.009", "name": "Cloud API", "tactic": "Execution"},
    ],
    "wpscan": [
        {"tid": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
        {"tid": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
    "whatweb": [
        {"tid": "T1592.002", "name": "Software", "tactic": "Reconnaissance"},
        {"tid": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
    ],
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
    "masscan": [
        {"tid": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
        {"tid": "T1595.001", "name": "Scanning IP Blocks", "tactic": "Reconnaissance"},
    ],
    "testssl": [
        {"tid": "T1557", "name": "Adversary-in-the-Middle", "tactic": "Credential Access"},
        {"tid": "T1040", "name": "Network Sniffing", "tactic": "Credential Access"},
    ],
}

MITRE_TACTICS = [
    {"id": "TA0043", "name": "Reconnaissance", "short": "Recon"},
    {"id": "TA0042", "name": "Resource Development", "short": "Res Dev"},
    {"id": "TA0001", "name": "Initial Access", "short": "Init Access"},
    {"id": "TA0002", "name": "Execution", "short": "Execution"},
    {"id": "TA0003", "name": "Persistence", "short": "Persistence"},
    {"id": "TA0004", "name": "Privilege Escalation", "short": "Priv Esc"},
    {"id": "TA0005", "name": "Defense Evasion", "short": "Def Evasion"},
    {"id": "TA0006", "name": "Credential Access", "short": "Cred Access"},
    {"id": "TA0007", "name": "Discovery", "short": "Discovery"},
    {"id": "TA0008", "name": "Lateral Movement", "short": "Lat Move"},
    {"id": "TA0009", "name": "Collection", "short": "Collection"},
    {"id": "TA0011", "name": "Command and Control", "short": "C2"},
    {"id": "TA0010", "name": "Exfiltration", "short": "Exfil"},
    {"id": "TA0040", "name": "Impact", "short": "Impact"},
]

SEVERITY_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}


def compute_risk_score(findings: list[dict]) -> dict:
    if not findings:
        return {"score": 0, "grade": "A+", "color": "#10b981", "label": "Excelente"}
    total = sum(SEVERITY_WEIGHTS.get(f.get("severity", "info"), 0) for f in findings)
    max_possible = len(findings) * 10 if findings else 1
    pct = min(100, int((total / max_possible) * 100))
    if pct >= 80:
        return {"score": pct, "grade": "F", "color": "#ef4444", "label": "Critico"}
    if pct >= 60:
        return {"score": pct, "grade": "D", "color": "#f59e0b", "label": "Alto"}
    if pct >= 40:
        return {"score": pct, "grade": "C", "color": "#f59e0b", "label": "Medio"}
    if pct >= 20:
        return {"score": pct, "grade": "B", "color": "#3b82f6", "label": "Baixo"}
    return {"score": pct, "grade": "A", "color": "#10b981", "label": "Baixo"}


def get_mitre_coverage(tools_used: list[str]) -> dict:
    techniques: dict[str, dict] = {}
    tactics_hit: set[str] = set()
    for tool in tools_used:
        for mapping in TOOL_MITRE_MAP.get(tool, []):
            tid = mapping["tid"]
            if tid not in techniques:
                techniques[tid] = {
                    "tid": tid,
                    "name": mapping["name"],
                    "tactic": mapping["tactic"],
                    "tools": [],
                }
            if tool not in techniques[tid]["tools"]:
                techniques[tid]["tools"].append(tool)
            tactics_hit.add(mapping["tactic"])
    coverage_pct = int((len(tactics_hit) / len(MITRE_TACTICS)) * 100)
    return {
        "techniques": list(techniques.values()),
        "tactics_covered": list(tactics_hit),
        "total_tactics": len(MITRE_TACTICS),
        "coverage_pct": coverage_pct,
        "tactics": MITRE_TACTICS,
    }


def analyze_engagement(
    findings: list[dict],
    tasks: list[dict],
    engagement: dict,
) -> dict:
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    tools_used = list({t.get("tool", "") for t in tasks if t.get("status") == "completed"})
    mitre = get_mitre_coverage(tools_used)
    risk = compute_risk_score(findings)
    tasks_ok = sum(1 for t in tasks if t.get("status") == "completed")
    tasks_fail = sum(1 for t in tasks if t.get("status") == "failed")

    top_findings = sorted(
        findings,
        key=lambda f: SEVERITY_WEIGHTS.get(f.get("severity", "info"), 0),
        reverse=True,
    )[:5]

    recommendations = _generate_recommendations(findings, mitre, tools_used)

    summary_lines = [
        f"Engagement: {engagement.get('name', 'N/A')}",
        f"Cliente: {engagement.get('client', 'N/A')}",
        f"Risk Score: {risk['score']}/100 ({risk['label']})",
        f"Total de findings: {len(findings)} "
        f"({sev_counts['critical']}C / {sev_counts['high']}H / "
        f"{sev_counts['medium']}M / {sev_counts['low']}L)",
        f"Tasks executadas: {tasks_ok} OK, {tasks_fail} falhas",
        f"Cobertura MITRE: {mitre['coverage_pct']}% das taticas",
        f"Ferramentas utilizadas: {', '.join(tools_used) if tools_used else 'Nenhuma'}",
    ]

    return {
        "risk": risk,
        "severity_distribution": sev_counts,
        "mitre_coverage": mitre,
        "tools_used": tools_used,
        "top_findings": [
            {"title": f.get("title"), "severity": f.get("severity"), "target": f.get("target")}
            for f in top_findings
        ],
        "recommendations": recommendations,
        "executive_summary": "\n".join(summary_lines),
        "tasks_completed": tasks_ok,
        "tasks_failed": tasks_fail,
    }


def _generate_recommendations(
    findings: list[dict],
    mitre: dict,
    tools_used: list[str],
) -> list[dict]:
    recs: list[dict] = []
    sev = {}
    for f in findings:
        s = f.get("severity", "info")
        sev[s] = sev.get(s, 0) + 1

    if sev.get("critical", 0) > 0:
        recs.append({
            "priority": "URGENTE",
            "icon": "critical",
            "text": f"{sev['critical']} vulnerabilidade(s) critica(s) detectada(s). "
                    "Iniciar remediacao imediata.",
        })
    if sev.get("high", 0) > 0:
        recs.append({
            "priority": "ALTA",
            "icon": "high",
            "text": f"{sev['high']} vulnerabilidade(s) de alta severidade. "
                    "Planejar correcao em ate 48h.",
        })

    gaps = set(t["name"] for t in MITRE_TACTICS) - set(mitre.get("tactics_covered", []))
    if gaps:
        missing = ", ".join(list(gaps)[:3])
        recs.append({
            "priority": "MEDIA",
            "icon": "coverage",
            "text": f"Cobertura MITRE incompleta. Taticas nao testadas: {missing}. "
                    "Considerar ferramentas adicionais.",
        })

    all_tools = set(TOOL_MITRE_MAP.keys())
    unused = all_tools - set(tools_used)
    if unused:
        recs.append({
            "priority": "BAIXA",
            "icon": "tools",
            "text": f"Ferramentas disponiveis nao utilizadas: {', '.join(list(unused)[:4])}. "
                    "Executar para ampliar cobertura.",
        })

    if not recs:
        recs.append({
            "priority": "INFO",
            "icon": "ok",
            "text": "Nenhuma recomendacao critica. Manter monitoramento continuo.",
        })

    return recs
