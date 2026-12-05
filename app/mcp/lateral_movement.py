"""
MCP Server — Movimentação Lateral
Análise de caminhos laterais, grafo de rede, pivoting e segmentação.
Protocolo: stdio (sem rede, sem HTTP).
"""
from __future__ import annotations
try:
    from mcp.server.fastmcp import FastMCP
except (ImportError, ModuleNotFoundError):
    from mcp.server.mcpserver import MCPServer as FastMCP
from app.red_team_engine import (
    analyze_lateral_paths, LateralPath, MITRE_TECHNIQUES,
)

server = FastMCP("datasec-lateral-movement")


@server.tool()
def analisar_caminhos_laterais(
    services_map: dict[str, list[dict]],
    host_info: dict | None = None,
) -> list[dict]:
    """Analisa caminhos de movimentação lateral entre hosts com base nos serviços descobertos."""
    paths = analyze_lateral_paths(services_map, host_info)
    return [
        {
            "origem": p.source_host,
            "destino": p.target_host,
            "metodo": p.method,
            "protocolo": p.protocol,
            "porta": p.port,
            "risco": p.risk,
            "pre_requisitos": p.prerequisites,
            "mitre": p.mitre_technique,
            "descricao_mitre": MITRE_TECHNIQUES.get(p.mitre_technique, {}).get("description", ""),
        }
        for p in paths
    ]


@server.tool()
def gerar_grafo_rede(
    services_map: dict[str, list[dict]],
    host_info: dict | None = None,
) -> dict:
    """Gera representação de grafo da rede mostrando conexões entre hosts e superfície de ataque."""
    if host_info is None:
        host_info = {}

    nodes = []
    for host, svcs in services_map.items():
        hi = host_info.get(host, {})
        node = {
            "id": host,
            "label": hi.get("fqdn") or hi.get("hostname") or host,
            "ip": host,
            "os": hi.get("os", ""),
            "servicos": len(svcs),
            "portas_abertas": [s.get("port") for s in svcs],
            "servicos_criticos": [
                s.get("service") for s in svcs
                if s.get("port") in (22, 445, 3389, 3306, 5432, 1433)
            ],
        }
        nodes.append(node)

    edges = []
    paths = analyze_lateral_paths(services_map, host_info)
    seen = set()
    for p in paths:
        key = (p.source_host, p.target_host, p.protocol)
        if key not in seen:
            seen.add(key)
            edges.append({
                "origem": p.source_host,
                "destino": p.target_host,
                "protocolo": p.protocol,
                "porta": p.port,
                "risco": p.risk,
            })

    return {"nodes": nodes, "edges": edges, "total_caminhos": len(edges)}


@server.tool()
def simular_pivoting(
    host_comprometido: str,
    services_map: dict[str, list[dict]],
    host_info: dict | None = None,
) -> dict:
    """Simula pivoting a partir de um host comprometido: quais hosts podem ser alcançados e por qual protocolo."""
    if host_info is None:
        host_info = {}

    alcancaveis = []
    paths = analyze_lateral_paths(services_map, host_info)

    for p in paths:
        if p.source_host == host_comprometido:
            hi = host_info.get(p.target_host, {})
            alcancaveis.append({
                "host": p.target_host,
                "nome": hi.get("fqdn") or hi.get("hostname") or p.target_host,
                "metodo": p.method,
                "protocolo": p.protocol,
                "porta": p.port,
                "risco": p.risk,
                "pre_requisitos": p.prerequisites,
            })

    svcs_comprometido = services_map.get(host_comprometido, [])
    hi_comp = host_info.get(host_comprometido, {})

    return {
        "host_comprometido": host_comprometido,
        "nome": hi_comp.get("fqdn") or hi_comp.get("hostname") or host_comprometido,
        "servicos_no_host": [s.get("service") for s in svcs_comprometido],
        "hosts_alcancaveis": alcancaveis,
        "total_alcancaveis": len(alcancaveis),
        "risco_maximo": max((a["risco"] for a in alcancaveis), default="nenhum",
                           key=lambda r: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(r, 0)),
    }


@server.tool()
def avaliar_segmentacao(
    services_map: dict[str, list[dict]],
    host_info: dict | None = None,
) -> dict:
    """Avalia a qualidade da segmentação de rede com base nos serviços descobertos."""
    if host_info is None:
        host_info = {}

    paths = analyze_lateral_paths(services_map, host_info)
    total_hosts = len(services_map)
    total_paths = len(paths)
    critical_paths = [p for p in paths if p.risk == "critical"]
    high_paths = [p for p in paths if p.risk == "high"]

    if total_hosts <= 1:
        score = 100
        nivel = "N/A — Host único"
    elif total_paths == 0:
        score = 95
        nivel = "Excelente — Sem caminhos laterais identificados"
    elif len(critical_paths) > 0:
        score = max(0, 30 - len(critical_paths) * 10)
        nivel = "Crítico — Caminhos críticos de movimentação lateral"
    elif len(high_paths) > 0:
        score = max(20, 50 - len(high_paths) * 10)
        nivel = "Insuficiente — Caminhos de alto risco detectados"
    else:
        score = max(40, 70 - total_paths * 5)
        nivel = "Regular — Segmentação parcial"

    recomendacoes = []
    protocolos_expostos = set()
    for p in paths:
        protocolos_expostos.add(p.protocol)

    if "SMB" in protocolos_expostos:
        recomendacoes.append("Implementar segmentação para tráfego SMB (porta 445)")
        recomendacoes.append("Habilitar SMB signing obrigatório via GPO")
    if "SSH" in protocolos_expostos:
        recomendacoes.append("Restringir acesso SSH por firewall e bastion host")
        recomendacoes.append("Desabilitar agent forwarding onde não necessário")
    if "RDP" in protocolos_expostos:
        recomendacoes.append("Implementar jump server para acesso RDP")
        recomendacoes.append("Habilitar NLA (Network Level Authentication) para RDP")
    if "HTTP" in protocolos_expostos:
        recomendacoes.append("Segmentar aplicações web internas com WAF interno")

    return {
        "score_segmentacao": score,
        "nivel": nivel,
        "total_hosts": total_hosts,
        "total_caminhos_laterais": total_paths,
        "caminhos_criticos": len(critical_paths),
        "caminhos_alto_risco": len(high_paths),
        "protocolos_expostos": sorted(protocolos_expostos),
        "recomendacoes": recomendacoes,
    }


@server.tool()
def recomendar_isolamento(
    services_map: dict[str, list[dict]],
    host_info: dict | None = None,
) -> list[dict]:
    """Recomenda medidas de isolamento de rede com base na análise de movimentação lateral."""
    if host_info is None:
        host_info = {}

    paths = analyze_lateral_paths(services_map, host_info)
    recomendacoes = []
    hosts_com_risco = {}

    for p in paths:
        risco_num = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(p.risk, 0)
        if p.target_host not in hosts_com_risco or risco_num > hosts_com_risco[p.target_host]["risco_num"]:
            hosts_com_risco[p.target_host] = {
                "risco_num": risco_num,
                "risco": p.risk,
                "protocolos": set(),
            }
        hosts_com_risco[p.target_host]["protocolos"].add(p.protocol)

    for host, info in sorted(hosts_com_risco.items(), key=lambda x: -x[1]["risco_num"]):
        hi = host_info.get(host, {})
        nome = hi.get("fqdn") or hi.get("hostname") or host
        protos = sorted(info["protocolos"])

        acoes = []
        for proto in protos:
            if proto == "SMB":
                acoes.append("Bloquear porta 445 de redes não autorizadas")
                acoes.append("Implementar SMB signing obrigatório")
            elif proto == "SSH":
                acoes.append("Restringir SSH a bastion hosts autorizados")
            elif proto == "RDP":
                acoes.append("Permitir RDP apenas via jump server com MFA")
            elif proto == "HTTP":
                acoes.append("Implementar WAF e restringir acesso por IP de origem")

        recomendacoes.append({
            "host": host,
            "nome": nome,
            "risco": info["risco"],
            "protocolos_expostos": protos,
            "acoes": acoes,
            "prioridade": "P1" if info["risco_num"] >= 3 else "P2" if info["risco_num"] >= 2 else "P3",
        })

    return recomendacoes


if __name__ == "__main__":
    server.run(transport="stdio")
