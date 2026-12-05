"""
MCP Server — Gestão de Vulnerabilidades.

Servidor especialista para priorização, correlação de CVEs,
cálculo de risco residual e plano de remediação.

Integra com dados do vuln_analyzer.py e resultados de scan
para produzir análise executiva de vulnerabilidades.

AVISO: Uso exclusivo em contexto de teste de intrusão autorizado.
"""
from __future__ import annotations
import json
import sys
import os
import re
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mcp_servers.base import MCPServer

DISCLAIMER = (
    "⚠ Resultado analítico para pentest autorizado. "
    "Nenhuma ação ofensiva foi executada."
)

CVSS_WEIGHTS = {
    "critical": {"base": 9.0, "mult": 1.0},
    "high":     {"base": 7.0, "mult": 0.8},
    "medium":   {"base": 5.0, "mult": 0.5},
    "low":      {"base": 2.5, "mult": 0.3},
    "info":     {"base": 0.0, "mult": 0.0},
}

EXPLOIT_MATURITY = {
    "weaponized":  1.0,
    "poc_public":  0.85,
    "poc_private": 0.6,
    "theoretical": 0.3,
    "none":        0.1,
}

CVE_ENRICHMENT = {
    "CVE-2024-6387": {
        "descricao": "regreSSHion — Race condition no sshd permite RCE como root",
        "cvss": 8.1,
        "epss": 0.42,
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "afeta": "OpenSSH < 9.8p1 (com glibc)",
        "remediacao": "Atualizar OpenSSH para >= 9.8p1 ou aplicar patch do vendor",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
    },
    "CVE-2021-41773": {
        "descricao": "Path traversal no Apache permite leitura de arquivos e RCE",
        "cvss": 7.5,
        "epss": 0.97,
        "exploit_maturity": "weaponized",
        "cisa_kev": True,
        "afeta": "Apache 2.4.49",
        "remediacao": "Atualizar Apache para >= 2.4.51",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
    },
    "CVE-2021-42013": {
        "descricao": "Bypass do fix de CVE-2021-41773 via double-encoding",
        "cvss": 9.8,
        "epss": 0.97,
        "exploit_maturity": "weaponized",
        "cisa_kev": True,
        "afeta": "Apache 2.4.49 – 2.4.50",
        "remediacao": "Atualizar Apache para >= 2.4.51",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
    },
    "CVE-2022-22720": {
        "descricao": "HTTP Request Smuggling no Apache httpd",
        "cvss": 9.8,
        "epss": 0.15,
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "afeta": "Apache < 2.4.53",
        "remediacao": "Atualizar Apache para >= 2.4.53",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2022-22720",
    },
    "CVE-2023-25690": {
        "descricao": "HTTP Request Smuggling via mod_proxy",
        "cvss": 9.8,
        "epss": 0.08,
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "afeta": "Apache < 2.4.56",
        "remediacao": "Atualizar Apache para >= 2.4.56 ou desabilitar mod_proxy",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2023-25690",
    },
    "CVE-2020-15778": {
        "descricao": "Command injection via scp no OpenSSH",
        "cvss": 7.8,
        "epss": 0.03,
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "afeta": "OpenSSH <= 8.3p1",
        "remediacao": "Atualizar OpenSSH; usar sftp em vez de scp",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2020-15778",
    },
    "CVE-2021-41617": {
        "descricao": "Privesc via AuthorizedKeysCommand no sshd",
        "cvss": 7.0,
        "epss": 0.01,
        "exploit_maturity": "theoretical",
        "cisa_kev": False,
        "afeta": "OpenSSH 6.2 – 8.7",
        "remediacao": "Atualizar OpenSSH para >= 8.8; revisar AuthorizedKeysCommand",
        "referencia": "https://nvd.nist.gov/vuln/detail/CVE-2021-41617",
    },
}


def _extract_cves(text: str) -> list[str]:
    return re.findall(r"CVE-\d{4}-\d{4,}", text)


def priorizar_vulnerabilidades(args: dict) -> dict:
    """Prioriza vulnerabilidades por risco real de exploração."""
    findings = args.get("findings", [])
    if isinstance(findings, str):
        findings = json.loads(findings)

    priorizadas = []
    for f in findings:
        severity = f.get("severity", "medium").lower()
        title = f.get("title", "")
        host = f.get("host", "")
        port = f.get("port", 0)
        cves = _extract_cves(title + " " + f.get("description", ""))

        w = CVSS_WEIGHTS.get(severity, CVSS_WEIGHTS["medium"])
        base_score = w["base"]

        exploit_boost = 0.0
        cisa_kev = False
        max_epss = 0.0
        for cve in cves:
            enrich = CVE_ENRICHMENT.get(cve, {})
            mat = enrich.get("exploit_maturity", "none")
            exploit_boost = max(exploit_boost, EXPLOIT_MATURITY.get(mat, 0.1))
            if enrich.get("cisa_kev"):
                cisa_kev = True
            max_epss = max(max_epss, enrich.get("epss", 0.0))

        if not cves:
            exploit_boost = EXPLOIT_MATURITY.get("theoretical", 0.3)

        risk_score = round(base_score * (0.5 + 0.5 * exploit_boost), 1)
        if cisa_kev:
            risk_score = min(10.0, risk_score + 1.5)

        priorizadas.append({
            "titulo": title,
            "host": host,
            "porta": port,
            "severidade_original": severity,
            "cves": cves,
            "epss_max": max_epss,
            "cisa_kev": cisa_kev,
            "exploit_maturity": "weaponized" if exploit_boost >= 1.0 else
                               "poc_public" if exploit_boost >= 0.8 else
                               "theoretical",
            "risk_score": risk_score,
        })

    priorizadas.sort(key=lambda x: x["risk_score"], reverse=True)
    for i, p in enumerate(priorizadas, 1):
        p["rank"] = i
        if p["risk_score"] >= 8.0:
            p["prioridade"] = "P0 — Correção imediata"
        elif p["risk_score"] >= 6.0:
            p["prioridade"] = "P1 — Correção em 7 dias"
        elif p["risk_score"] >= 4.0:
            p["prioridade"] = "P2 — Correção em 30 dias"
        else:
            p["prioridade"] = "P3 — Aceitar risco ou correção planejada"

    return {
        "disclaimer": DISCLAIMER,
        "total": len(priorizadas),
        "p0": sum(1 for p in priorizadas if "P0" in p["prioridade"]),
        "p1": sum(1 for p in priorizadas if "P1" in p["prioridade"]),
        "p2": sum(1 for p in priorizadas if "P2" in p["prioridade"]),
        "p3": sum(1 for p in priorizadas if "P3" in p["prioridade"]),
        "ranking": priorizadas,
    }


def correlacionar_cves(args: dict) -> dict:
    """Correlaciona CVEs descobertos com inteligência de ameaças."""
    cves = args.get("cves", [])
    if isinstance(cves, str):
        cves = json.loads(cves)

    resultado = []
    nao_encontrados = []
    for cve_id in cves:
        enrich = CVE_ENRICHMENT.get(cve_id)
        if enrich:
            resultado.append({
                "cve": cve_id,
                "descricao": enrich["descricao"],
                "cvss": enrich["cvss"],
                "epss": enrich["epss"],
                "exploit_maturity": enrich["exploit_maturity"],
                "cisa_kev": enrich["cisa_kev"],
                "afeta": enrich["afeta"],
                "remediacao": enrich["remediacao"],
                "referencia": enrich["referencia"],
            })
        else:
            nao_encontrados.append(cve_id)

    cadeias = []
    weaponized = [r for r in resultado if r["exploit_maturity"] == "weaponized"]
    if len(weaponized) >= 2:
        cadeias.append({
            "nome": "Cadeia de exploração composta",
            "descricao": f"{len(weaponized)} CVEs com exploits armados podem ser encadeados",
            "cves": [w["cve"] for w in weaponized],
            "risco": "critical",
        })

    rce_cves = [r for r in resultado if "RCE" in r["descricao"] or "remote" in r["descricao"].lower()]
    privesc_cves = [r for r in resultado if "privesc" in r["descricao"].lower() or "escalat" in r["descricao"].lower()]
    if rce_cves and privesc_cves:
        cadeias.append({
            "nome": "RCE → Escalação de Privilégios",
            "descricao": "Acesso inicial via RCE seguido de escalação local",
            "cves_rce": [r["cve"] for r in rce_cves],
            "cves_privesc": [r["cve"] for r in privesc_cves],
            "risco": "critical",
        })

    return {
        "disclaimer": DISCLAIMER,
        "total_correlacionados": len(resultado),
        "nao_encontrados": nao_encontrados,
        "correlacoes": resultado,
        "cadeias_exploits": cadeias,
        "resumo_risco": {
            "cisa_kev_count": sum(1 for r in resultado if r["cisa_kev"]),
            "weaponized_count": sum(1 for r in resultado if r["exploit_maturity"] == "weaponized"),
            "cvss_media": round(sum(r["cvss"] for r in resultado) / max(len(resultado), 1), 1),
            "epss_media": round(sum(r["epss"] for r in resultado) / max(len(resultado), 1), 3),
        },
    }


def calcular_risco_residual(args: dict) -> dict:
    """Calcula risco residual após aplicação de controles compensatórios."""
    findings = args.get("findings", [])
    if isinstance(findings, str):
        findings = json.loads(findings)
    controles = args.get("controles", [])
    if isinstance(controles, str):
        controles = json.loads(controles)

    controle_map = {
        "firewall":     {"reducao": 0.3, "descricao": "Firewall restringindo acesso à porta"},
        "waf":          {"reducao": 0.4, "descricao": "WAF filtrando payloads maliciosos"},
        "ids_ips":      {"reducao": 0.25, "descricao": "IDS/IPS detectando tentativas de exploit"},
        "segmentacao":  {"reducao": 0.35, "descricao": "Segmentação de rede limitando movimento lateral"},
        "mfa":          {"reducao": 0.3, "descricao": "MFA reduzindo risco de credenciais comprometidas"},
        "patching":     {"reducao": 0.9, "descricao": "Patch aplicado eliminando a vulnerabilidade"},
        "hardening":    {"reducao": 0.5, "descricao": "Hardening do serviço reduzindo superfície"},
        "monitoracao":  {"reducao": 0.15, "descricao": "Monitoração detectando atividade suspeita"},
    }

    resultado = []
    for f in findings:
        severity = f.get("severity", "medium").lower()
        w = CVSS_WEIGHTS.get(severity, CVSS_WEIGHTS["medium"])
        risco_inerente = w["base"]

        reducao_total = 0.0
        controles_aplicados = []
        for c in controles:
            c_nome = c if isinstance(c, str) else c.get("tipo", "")
            info = controle_map.get(c_nome.lower())
            if info:
                reducao_total += info["reducao"]
                controles_aplicados.append({
                    "controle": c_nome,
                    "reducao": f"{info['reducao']*100:.0f}%",
                    "descricao": info["descricao"],
                })

        reducao_total = min(reducao_total, 0.95)
        risco_residual = round(risco_inerente * (1 - reducao_total), 1)

        resultado.append({
            "titulo": f.get("title", ""),
            "host": f.get("host", ""),
            "severidade": severity,
            "risco_inerente": risco_inerente,
            "controles_aplicados": controles_aplicados,
            "reducao_total": f"{reducao_total*100:.0f}%",
            "risco_residual": risco_residual,
            "aceitavel": risco_residual <= 3.0,
        })

    risco_medio = round(
        sum(r["risco_residual"] for r in resultado) / max(len(resultado), 1), 1
    )

    return {
        "disclaimer": DISCLAIMER,
        "total_findings": len(resultado),
        "risco_residual_medio": risco_medio,
        "aceitaveis": sum(1 for r in resultado if r["aceitavel"]),
        "nao_aceitaveis": sum(1 for r in resultado if not r["aceitavel"]),
        "detalhes": resultado,
    }


def gerar_plano_remediacao(args: dict) -> dict:
    """Gera plano de remediação priorizado com timeline."""
    findings = args.get("findings", [])
    if isinstance(findings, str):
        findings = json.loads(findings)

    plano = []
    for f in findings:
        severity = f.get("severity", "medium").lower()
        title = f.get("title", "")
        host = f.get("host", "")
        cves = _extract_cves(title + " " + f.get("description", ""))

        remediacao_especifica = []
        for cve in cves:
            enrich = CVE_ENRICHMENT.get(cve)
            if enrich:
                remediacao_especifica.append({
                    "cve": cve,
                    "acao": enrich["remediacao"],
                })

        if severity == "critical":
            sla = "24 horas"
            fase = "Fase 1 — Emergencial"
        elif severity == "high":
            sla = "7 dias"
            fase = "Fase 2 — Urgente"
        elif severity == "medium":
            sla = "30 dias"
            fase = "Fase 3 — Planejado"
        else:
            sla = "90 dias"
            fase = "Fase 4 — Melhoria contínua"

        acao_generica = "Atualizar o serviço para a versão mais recente estável"
        if "header" in title.lower() or "security header" in title.lower():
            acao_generica = "Configurar headers de segurança no servidor web"
        elif "ssl" in title.lower() or "tls" in title.lower():
            acao_generica = "Atualizar configuração TLS: desabilitar protocolos/cifras fracas"
        elif "default" in title.lower() or "credential" in title.lower():
            acao_generica = "Alterar credenciais padrão e implementar política de senhas"

        plano.append({
            "titulo": title,
            "host": host,
            "severidade": severity,
            "fase": fase,
            "sla": sla,
            "remediacao_cve": remediacao_especifica if remediacao_especifica else None,
            "acao_generica": acao_generica,
            "verificacao": f"Rescan do host {host} após correção para confirmar remediação",
            "responsavel": "(a definir)",
        })

    fase_order = {"Fase 1": 0, "Fase 2": 1, "Fase 3": 2, "Fase 4": 3}
    plano.sort(key=lambda x: fase_order.get(x["fase"][:6], 9))

    fases = {}
    for item in plano:
        fase = item["fase"]
        fases.setdefault(fase, []).append(item)

    return {
        "disclaimer": DISCLAIMER,
        "data_geracao": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "total_acoes": len(plano),
        "resumo_por_fase": {k: len(v) for k, v in fases.items()},
        "plano": plano,
        "proximos_passos": [
            "Atribuir responsáveis para cada ação",
            "Agendar janela de manutenção para Fase 1",
            "Executar rescan após cada correção",
            "Atualizar controles compensatórios enquanto patch não aplicado",
        ],
    }


def main():
    server = MCPServer(
        "datasec-vuln-management",
        "1.0.0",
        "Gestão de vulnerabilidades para pentest autorizado",
    )

    server.register_tool(
        "priorizar_vulnerabilidades",
        "Prioriza vulnerabilidades por risco real de exploração (EPSS, CISA KEV, exploit maturity)",
        {
            "properties": {
                "findings": {
                    "type": "array",
                    "description": "Lista de findings [{title, host, port, severity, description}]",
                },
            },
            "required": ["findings"],
        },
        priorizar_vulnerabilidades,
    )

    server.register_tool(
        "correlacionar_cves",
        "Correlaciona CVEs com inteligência de ameaças (CVSS, EPSS, CISA KEV, exploits)",
        {
            "properties": {
                "cves": {
                    "type": "array",
                    "description": "Lista de IDs de CVE ['CVE-2024-6387', ...]",
                    "items": {"type": "string"},
                },
            },
            "required": ["cves"],
        },
        correlacionar_cves,
    )

    server.register_tool(
        "calcular_risco_residual",
        "Calcula risco residual após controles compensatórios",
        {
            "properties": {
                "findings": {
                    "type": "array",
                    "description": "Lista de findings [{title, host, severity}]",
                },
                "controles": {
                    "type": "array",
                    "description": "Controles aplicados: firewall, waf, ids_ips, segmentacao, mfa, patching, hardening, monitoracao",
                    "items": {"type": "string"},
                },
            },
            "required": ["findings", "controles"],
        },
        calcular_risco_residual,
    )

    server.register_tool(
        "gerar_plano_remediacao",
        "Gera plano de remediação priorizado com SLA e timeline",
        {
            "properties": {
                "findings": {
                    "type": "array",
                    "description": "Lista de findings [{title, host, port, severity, description}]",
                },
            },
            "required": ["findings"],
        },
        gerar_plano_remediacao,
    )

    server.run()


if __name__ == "__main__":
    main()
