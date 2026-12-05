"""
MCP Server — Análise de Movimentação Lateral.

Servidor especialista para análise de caminhos de movimentação lateral
em redes internas a partir de dados de reconhecimento (services_map).

Identifica vetores como SMB relay, SSH pivoting, RDP hopping, VNC e
analisa condições de segmentação de rede.

AVISO: Uso exclusivo em contexto de teste de intrusão autorizado.
Todos os resultados são analíticos — nenhum ataque é executado.
"""
from __future__ import annotations
import json
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mcp_servers.base import MCPServer

DISCLAIMER = (
    "⚠ Resultado analítico para pentest autorizado. "
    "Nenhuma ação ofensiva foi executada."
)


def _parse_services(raw) -> dict[str, list[dict]]:
    if isinstance(raw, str):
        return json.loads(raw)
    return raw or {}


def analisar_caminhos_laterais(args: dict) -> dict:
    """Identifica caminhos de movimentação lateral a partir de services_map."""
    svc_map = _parse_services(args.get("services_map", {}))
    paths = []

    for host, services in svc_map.items():
        ports = {s.get("port") for s in services}
        svc_names = {s.get("service", "") for s in services}

        if 445 in ports or "microsoft-ds" in svc_names:
            paths.append({
                "host": host,
                "vetor": "SMB (445/tcp)",
                "tecnica": "NTLM Relay / Pass-the-Hash / SMB Share Access",
                "mitre": "T1021.002",
                "risco": "critical",
                "descricao": (
                    f"SMB aberto em {host}. Permite relay de credenciais NTLM, "
                    "acesso a shares administrativos (C$, ADMIN$), e pass-the-hash "
                    "se credenciais forem obtidas."
                ),
                "pre_requisitos": ["Credenciais NTLM ou hash capturado", "SMB signing desabilitado para relay"],
                "ferramentas": ["responder", "ntlmrelayx", "crackmapexec", "impacket-smbexec"],
            })

        if 22 in ports or "ssh" in svc_names:
            version = ""
            for s in services:
                if s.get("service") == "ssh":
                    version = s.get("version", "")
            paths.append({
                "host": host,
                "vetor": "SSH (22/tcp)",
                "tecnica": "SSH Pivoting / Port Forwarding / ProxyChains",
                "mitre": "T1021.004",
                "risco": "high",
                "descricao": (
                    f"SSH disponível em {host} ({version}). "
                    "Com credenciais válidas, permite túnel SSH (-L/-D) para "
                    "pivotar para segmentos internos não acessíveis diretamente."
                ),
                "pre_requisitos": ["Credenciais SSH válidas ou chave privada"],
                "ferramentas": ["ssh", "proxychains", "chisel", "ligolo-ng"],
            })

        if 3389 in ports or "ms-wbt-server" in svc_names or "rdp" in svc_names:
            paths.append({
                "host": host,
                "vetor": "RDP (3389/tcp)",
                "tecnica": "RDP Session Hijacking / BlueKeep / SharpRDP",
                "mitre": "T1021.001",
                "risco": "high",
                "descricao": (
                    f"RDP aberto em {host}. Com credenciais válidas, permite "
                    "acesso GUI completo. Sessões desconectadas podem ser "
                    "sequestradas com SYSTEM (tscon)."
                ),
                "pre_requisitos": ["Credenciais válidas ou sessão desconectada"],
                "ferramentas": ["xfreerdp", "SharpRDP", "mimikatz (ts::sessions)"],
            })

        if 5900 in ports or "vnc" in svc_names:
            paths.append({
                "host": host,
                "vetor": "VNC (5900/tcp)",
                "tecnica": "VNC Authentication Bypass / Weak Password",
                "mitre": "T1021.005",
                "risco": "medium",
                "descricao": (
                    f"VNC aberto em {host}. Frequentemente configurado com "
                    "senha fraca ou sem autenticação. Permite acesso GUI completo."
                ),
                "pre_requisitos": ["Senha VNC (frequentemente fraca ou padrão)"],
                "ferramentas": ["vncviewer", "hydra vnc", "ncrack"],
            })

        if 135 in ports or "msrpc" in svc_names:
            paths.append({
                "host": host,
                "vetor": "WMI via RPC (135/tcp)",
                "tecnica": "WMI Exec / DCOM Lateral Movement",
                "mitre": "T1047",
                "risco": "high",
                "descricao": (
                    f"RPC aberto em {host}. Com credenciais administrativas, "
                    "permite execução remota via WMI (wmiexec) ou DCOM."
                ),
                "pre_requisitos": ["Credenciais de administrador local"],
                "ferramentas": ["impacket-wmiexec", "impacket-dcomexec", "crackmapexec"],
            })

        if 5985 in ports or 5986 in ports:
            paths.append({
                "host": host,
                "vetor": "WinRM (5985/5986)",
                "tecnica": "PowerShell Remoting / Evil-WinRM",
                "mitre": "T1021.006",
                "risco": "high",
                "descricao": (
                    f"WinRM habilitado em {host}. Com credenciais válidas, "
                    "permite shell PowerShell remoto com acesso completo."
                ),
                "pre_requisitos": ["Credenciais de usuário no grupo Remote Management Users"],
                "ferramentas": ["evil-winrm", "Enter-PSSession", "crackmapexec winrm"],
            })

    return {
        "disclaimer": DISCLAIMER,
        "total_caminhos": len(paths),
        "hosts_analisados": len(svc_map),
        "caminhos": paths,
        "resumo": {
            "critical": sum(1 for p in paths if p["risco"] == "critical"),
            "high": sum(1 for p in paths if p["risco"] == "high"),
            "medium": sum(1 for p in paths if p["risco"] == "medium"),
        },
    }


def mapear_segmentacao(args: dict) -> dict:
    """Analisa segmentação de rede a partir dos serviços descobertos."""
    svc_map = _parse_services(args.get("services_map", {}))
    subnets: dict[str, list[str]] = {}

    for host in svc_map:
        parts = host.rsplit(".", 1)
        if len(parts) == 2:
            subnet = parts[0] + ".0/24"
            subnets.setdefault(subnet, []).append(host)

    cross_segment = []
    subnet_list = list(subnets.keys())
    for i, s1 in enumerate(subnet_list):
        for s2 in subnet_list[i + 1:]:
            cross_segment.append({
                "de": s1,
                "para": s2,
                "hosts_origem": subnets[s1],
                "hosts_destino": subnets[s2],
                "possivel_pivot": True,
            })

    exposed_services = []
    for host, services in svc_map.items():
        for svc in services:
            port = svc.get("port", 0)
            if port in (22, 445, 3389, 5985, 135):
                exposed_services.append({
                    "host": host,
                    "porta": port,
                    "servico": svc.get("service", ""),
                    "risco": "Serviço administrativo exposto — indica falta de segmentação",
                })

    problemas = []
    if len(subnets) <= 1 and len(svc_map) > 1:
        problemas.append("Todos os hosts na mesma sub-rede — rede flat sem segmentação")
    if exposed_services:
        problemas.append(
            f"{len(exposed_services)} serviço(s) administrativo(s) exposto(s) entre segmentos"
        )

    return {
        "disclaimer": DISCLAIMER,
        "subnets_detectadas": len(subnets),
        "subnets": {k: v for k, v in subnets.items()},
        "servicos_administrativos_expostos": exposed_services,
        "caminhos_cross_segment": cross_segment,
        "problemas_segmentacao": problemas,
        "recomendacoes": [
            "Implementar VLANs com ACLs entre segmentos",
            "Restringir SMB (445), RDP (3389), WinRM (5985) por firewall",
            "Usar jump servers para acesso administrativo",
            "Habilitar SMB signing em todos os hosts Windows",
        ],
    }


def avaliar_ntlm_relay(args: dict) -> dict:
    """Avalia condições para ataque de NTLM relay."""
    svc_map = _parse_services(args.get("services_map", {}))
    host_info = args.get("host_info", {})

    targets_relay = []
    sources_relay = []

    for host, services in svc_map.items():
        ports = {s.get("port") for s in services}
        hi = host_info.get(host, {})
        os_info = hi.get("os", "").lower()

        if 445 in ports:
            targets_relay.append({
                "host": host,
                "hostname": hi.get("hostname", ""),
                "fqdn": hi.get("fqdn", ""),
                "servico": "SMB (445)",
                "condicao": "SMB aberto — potencial alvo de relay se signing não forçado",
            })

        if 80 in ports or 443 in ports or 8080 in ports:
            sources_relay.append({
                "host": host,
                "servico": "HTTP",
                "condicao": "Servidor web pode ser usado para capturar NTLM via WebDAV/UNC",
            })

    relay_viavel = len(targets_relay) > 0

    cenarios = []
    if relay_viavel:
        cenarios.append({
            "nome": "NTLM Relay para SMB",
            "descricao": (
                "Capturar hash NTLM via Responder (LLMNR/NBT-NS poisoning) "
                "e retransmitir para host com SMB sem signing."
            ),
            "passos": [
                "1. Iniciar Responder em modo envenenamento: responder -I eth0",
                "2. Capturar hash NTLM quando usuário acessa recurso inexistente",
                "3. Retransmitir com ntlmrelayx: ntlmrelayx.py -t smb://ALVO -smb2support",
                "4. Se bem-sucedido: shell SAM dump ou execução de comando",
            ],
            "mitre": ["T1557.001", "T1003.002"],
            "alvos": [t["host"] for t in targets_relay],
        })

        if sources_relay:
            cenarios.append({
                "nome": "NTLM Relay via HTTP → LDAP",
                "descricao": (
                    "Forçar autenticação NTLM de serviço web e retransmitir "
                    "para LDAP para modificar ACLs do Active Directory."
                ),
                "passos": [
                    "1. Identificar serviço web com autenticação NTLM",
                    "2. Usar PetitPotam ou PrinterBug para forçar autenticação",
                    "3. Retransmitir para LDAP: ntlmrelayx.py -t ldap://DC --escalate-user",
                ],
                "mitre": ["T1557.001", "T1484.001"],
            })

    return {
        "disclaimer": DISCLAIMER,
        "relay_viavel": relay_viavel,
        "alvos_potenciais": targets_relay,
        "fontes_captura": sources_relay,
        "cenarios_ataque": cenarios,
        "mitigacoes": [
            "Habilitar SMB signing em todos os hosts (GPO: RequireSecuritySignature)",
            "Habilitar EPA (Extended Protection for Authentication) em serviços web",
            "Desabilitar LLMNR e NBT-NS via GPO",
            "Implementar LDAP signing e channel binding no DC",
        ],
    }


def gerar_plano_movimentacao(args: dict) -> dict:
    """Gera plano detalhado de movimentação lateral."""
    svc_map = _parse_services(args.get("services_map", {}))
    host_info = args.get("host_info", {})
    ponto_entrada = args.get("ponto_entrada", "")

    if not ponto_entrada and svc_map:
        ponto_entrada = next(iter(svc_map))

    etapas = []
    hosts_alcancaveis = set()

    etapas.append({
        "fase": 1,
        "nome": "Acesso Inicial",
        "host": ponto_entrada,
        "descricao": f"Estabelecer foothold em {ponto_entrada}",
        "tecnica": "Exploração de vulnerabilidade ou credencial obtida",
        "mitre": "TA0001",
    })
    hosts_alcancaveis.add(ponto_entrada)

    fase = 2
    for host, services in svc_map.items():
        if host == ponto_entrada:
            continue
        ports = {s.get("port") for s in services}
        hi = host_info.get(host, {})
        hostname = hi.get("fqdn") or hi.get("hostname") or host

        if 445 in ports:
            etapas.append({
                "fase": fase,
                "nome": f"Movimentação → {hostname}",
                "host": host,
                "descricao": f"Lateral via SMB para {hostname} ({host})",
                "tecnica": "Pass-the-Hash / PSExec / WMIExec",
                "mitre": "T1021.002",
                "pre_requisito": "Hash NTLM ou credencial de admin local",
            })
            hosts_alcancaveis.add(host)
            fase += 1
        elif 22 in ports:
            etapas.append({
                "fase": fase,
                "nome": f"Pivot SSH → {hostname}",
                "host": host,
                "descricao": f"Túnel SSH para {hostname} ({host})",
                "tecnica": "SSH Tunneling (-L / -D) + ProxyChains",
                "mitre": "T1021.004",
                "pre_requisito": "Credencial SSH ou chave privada",
            })
            hosts_alcancaveis.add(host)
            fase += 1
        elif 3389 in ports:
            etapas.append({
                "fase": fase,
                "nome": f"RDP → {hostname}",
                "host": host,
                "descricao": f"Acesso RDP a {hostname} ({host})",
                "tecnica": "xfreerdp / SharpRDP",
                "mitre": "T1021.001",
                "pre_requisito": "Credencial de usuário com permissão RDP",
            })
            hosts_alcancaveis.add(host)
            fase += 1

    etapas.append({
        "fase": fase,
        "nome": "Coleta de Credenciais",
        "host": "Hosts comprometidos",
        "descricao": "Dump de credenciais em cada host alcançado",
        "tecnica": "Mimikatz / secretsdump / LSASS dump",
        "mitre": "T1003",
    })

    return {
        "disclaimer": DISCLAIMER,
        "ponto_entrada": ponto_entrada,
        "total_etapas": len(etapas),
        "hosts_alcancaveis": len(hosts_alcancaveis),
        "total_hosts": len(svc_map),
        "cobertura_percentual": round(len(hosts_alcancaveis) / max(len(svc_map), 1) * 100, 1),
        "plano": etapas,
    }


def main():
    server = MCPServer(
        "datasec-lateral-movement",
        "1.0.0",
        "Análise de movimentação lateral em redes internas (pentest autorizado)",
    )

    server.register_tool(
        "analisar_caminhos_laterais",
        "Identifica caminhos de movimentação lateral a partir de services_map",
        {
            "properties": {
                "services_map": {
                    "type": "object",
                    "description": "Mapa de serviços {host: [{port, service, version}]}",
                },
            },
            "required": ["services_map"],
        },
        analisar_caminhos_laterais,
    )

    server.register_tool(
        "mapear_segmentacao",
        "Analisa segmentação de rede a partir dos serviços descobertos",
        {
            "properties": {
                "services_map": {
                    "type": "object",
                    "description": "Mapa de serviços {host: [{port, service, version}]}",
                },
            },
            "required": ["services_map"],
        },
        mapear_segmentacao,
    )

    server.register_tool(
        "avaliar_ntlm_relay",
        "Avalia condições para ataques de NTLM relay na rede",
        {
            "properties": {
                "services_map": {
                    "type": "object",
                    "description": "Mapa de serviços {host: [{port, service, version}]}",
                },
                "host_info": {
                    "type": "object",
                    "description": "Informações dos hosts {ip: {hostname, fqdn, os}}",
                },
            },
            "required": ["services_map"],
        },
        avaliar_ntlm_relay,
    )

    server.register_tool(
        "gerar_plano_movimentacao",
        "Gera plano detalhado de movimentação lateral na rede",
        {
            "properties": {
                "services_map": {
                    "type": "object",
                    "description": "Mapa de serviços {host: [{port, service, version}]}",
                },
                "host_info": {
                    "type": "object",
                    "description": "Informações dos hosts {ip: {hostname, fqdn, os}}",
                },
                "ponto_entrada": {
                    "type": "string",
                    "description": "IP do host inicial (ponto de entrada)",
                },
            },
            "required": ["services_map"],
        },
        gerar_plano_movimentacao,
    )

    server.run()


if __name__ == "__main__":
    main()
