"""
MCP Server — Gestão de Vulnerabilidades
Análise, priorização, mapeamento CVE, risco residual e comparação de scans.
Protocolo: stdio (sem rede, sem HTTP).
"""
from __future__ import annotations
try:
    from mcp.server.fastmcp import FastMCP
except (ImportError, ModuleNotFoundError):
    from mcp.server.mcpserver import MCPServer as FastMCP
from app.red_team_engine import (
    compute_business_impact, estimate_remediation,
    map_mitre_techniques, MITRE_TECHNIQUES, SEVERITY_WEIGHT,
)
from app.vuln_analyzer import VERSION_CVE_DB

server = FastMCP("datasec-vuln-management")


@server.tool()
def analisar_vulnerabilidades(findings: list[dict]) -> dict:
    """Analisa vulnerabilidades com impacto de negócio, prioridade de remediação e maturidade de exploit."""
    impact = compute_business_impact(findings)
    remediation = estimate_remediation(findings)
    mitre = map_mitre_techniques(findings)

    por_severidade = {}
    for f in findings:
        sev = f.get("severity", "info")
        por_severidade[sev] = por_severidade.get(sev, 0) + 1

    com_cve = [f for f in findings if f.get("cve")]
    com_exploit = [f for f in findings if "exploit" in f.get("title", "").lower() or
                   f.get("severity") == "critical"]

    return {
        "total_vulnerabilidades": len(findings),
        "por_severidade": por_severidade,
        "com_cve": len(com_cve),
        "com_exploit_publico": len(com_exploit),
        "impacto_negocio": {
            "score": impact.overall,
            "classificacao": impact.grade,
            "financeiro": impact.financial,
            "reputacional": impact.reputational,
            "operacional": impact.operational,
            "regulatorio": impact.regulatory,
            "resumo": impact.summary,
            "riscos_principais": impact.top_risks,
        },
        "tecnicas_mitre": len(mitre),
        "acoes_remediacoes": len(remediation),
        "esforco_total_horas": sum(r.effort_hours for r in remediation),
    }


@server.tool()
def priorizar_remediacoes(findings: list[dict]) -> list[dict]:
    """Retorna roadmap de remediação priorizado com esforço, complexidade e dependências."""
    items = estimate_remediation(findings)
    return [
        {
            "posicao": idx,
            "titulo": item.finding_title,
            "severidade": item.severity,
            "acao": item.action,
            "esforco_horas": item.effort_hours,
            "complexidade": item.complexity,
            "prioridade": f"P{item.priority}",
            "dependencias": item.dependencies,
        }
        for idx, item in enumerate(items, 1)
    ]


@server.tool()
def mapear_cves(cve_ids: list[str] | None = None) -> list[dict]:
    """Mapeia CVEs para scores CVSS, produtos afetados e maturidade de exploit. Sem argumento, lista todo o banco."""
    resultados = []

    for entry in VERSION_CVE_DB:
        if cve_ids and entry.get("cve") not in cve_ids:
            continue
        resultados.append({
            "cve": entry.get("cve", ""),
            "servico": entry.get("service", ""),
            "versao_afetada": entry.get("affected_versions", ""),
            "cvss": entry.get("cvss", 0),
            "severidade": entry.get("severity", ""),
            "descricao": entry.get("description", ""),
            "recomendacao": entry.get("recommendation", ""),
            "exploit_disponivel": entry.get("cvss", 0) >= 7.0,
        })

    return resultados


@server.tool()
def calcular_risco_residual(
    findings: list[dict],
    cves_corrigidos: list[str],
) -> dict:
    """Calcula risco residual após correção de CVEs específicos."""
    findings_originais = findings[:]
    findings_residuais = [
        f for f in findings
        if f.get("cve") not in cves_corrigidos and f.get("severity") != "info"
    ]
    findings_removidos = [
        f for f in findings
        if f.get("cve") in cves_corrigidos
    ]

    impacto_original = compute_business_impact(findings_originais)
    impacto_residual = compute_business_impact(findings_residuais)

    reducao = impacto_original.overall - impacto_residual.overall if impacto_original.overall > 0 else 0

    return {
        "risco_original": {
            "score": impacto_original.overall,
            "classificacao": impacto_original.grade,
        },
        "risco_residual": {
            "score": impacto_residual.overall,
            "classificacao": impacto_residual.grade,
        },
        "reducao_score": round(reducao, 1),
        "reducao_percentual": round(reducao / max(impacto_original.overall, 1) * 100, 1),
        "vulnerabilidades_corrigidas": len(findings_removidos),
        "vulnerabilidades_restantes": len(findings_residuais),
        "cves_corrigidos": cves_corrigidos,
        "cves_nao_encontrados": [
            c for c in cves_corrigidos
            if not any(f.get("cve") == c for f in findings)
        ],
    }


@server.tool()
def gerar_relatorio_vulnerabilidades(findings: list[dict]) -> dict:
    """Gera relatório resumido de gestão de vulnerabilidades."""
    impact = compute_business_impact(findings)
    remediation = estimate_remediation(findings)
    mitre = map_mitre_techniques(findings)

    por_host: dict[str, list] = {}
    for f in findings:
        tgt = f.get("target", "unknown")
        por_host.setdefault(tgt, []).append(f)

    hosts_resumo = []
    for host, hfindings in sorted(por_host.items()):
        sev_counts = {}
        for hf in hfindings:
            s = hf.get("severity", "info")
            sev_counts[s] = sev_counts.get(s, 0) + 1
        hosts_resumo.append({
            "host": host,
            "total": len(hfindings),
            "por_severidade": sev_counts,
        })

    p1_items = [r for r in remediation if r.priority == 1]
    p2_items = [r for r in remediation if r.priority == 2]

    return {
        "data_geracao": __import__("datetime").datetime.now().isoformat(),
        "resumo_executivo": impact.summary,
        "score_geral": impact.overall,
        "classificacao": impact.grade,
        "total_vulnerabilidades": len(findings),
        "hosts_afetados": len(por_host),
        "hosts": hosts_resumo,
        "acoes_prioritarias": {
            "P1_criticas": len(p1_items),
            "P2_altas": len(p2_items),
            "esforco_p1_horas": sum(r.effort_hours for r in p1_items),
            "esforco_total_horas": sum(r.effort_hours for r in remediation),
        },
        "cobertura_mitre": {
            "tecnicas_mapeadas": len(mitre),
            "taticas_cobertas": len(set(
                MITRE_TECHNIQUES.get(tid, {}).get("tactic", "")
                for tid in mitre
            )),
        },
    }


@server.tool()
def comparar_scans(
    findings_antes: list[dict],
    findings_depois: list[dict],
) -> dict:
    """Compara achados entre dois scans para medir progresso de remediação."""
    cves_antes = {f.get("cve") for f in findings_antes if f.get("cve")}
    cves_depois = {f.get("cve") for f in findings_depois if f.get("cve")}

    titles_antes = {f.get("title") for f in findings_antes}
    titles_depois = {f.get("title") for f in findings_depois}

    corrigidas = cves_antes - cves_depois
    novas = cves_depois - cves_antes
    persistentes = cves_antes & cves_depois

    titles_corrigidas = titles_antes - titles_depois
    titles_novas = titles_depois - titles_antes

    impact_antes = compute_business_impact(findings_antes)
    impact_depois = compute_business_impact(findings_depois)

    sev_antes = {}
    sev_depois = {}
    for f in findings_antes:
        s = f.get("severity", "info")
        sev_antes[s] = sev_antes.get(s, 0) + 1
    for f in findings_depois:
        s = f.get("severity", "info")
        sev_depois[s] = sev_depois.get(s, 0) + 1

    return {
        "scan_anterior": {
            "total": len(findings_antes),
            "por_severidade": sev_antes,
            "score": impact_antes.overall,
            "classificacao": impact_antes.grade,
        },
        "scan_atual": {
            "total": len(findings_depois),
            "por_severidade": sev_depois,
            "score": impact_depois.overall,
            "classificacao": impact_depois.grade,
        },
        "progresso": {
            "cves_corrigidas": sorted(corrigidas),
            "cves_novas": sorted(novas),
            "cves_persistentes": sorted(persistentes),
            "vulnerabilidades_corrigidas": len(titles_corrigidas),
            "vulnerabilidades_novas": len(titles_novas),
            "reducao_score": round(impact_antes.overall - impact_depois.overall, 1),
            "melhorou": impact_depois.overall < impact_antes.overall,
        },
    }


if __name__ == "__main__":
    server.run(transport="stdio")
