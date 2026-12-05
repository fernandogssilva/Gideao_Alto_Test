"""
MCP Server — Análise de Escalação de Privilégios.

Servidor especialista para identificação de vetores de escalação de
privilégios a partir de versões de serviço, configurações e credenciais.

Mapeia cadeias de escalação de acesso limitado até root/Administrator
e identifica misconfigurations exploráveis.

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

PRIVESC_DB = [
    {
        "service": "ssh", "product": "openssh", "version_max": "8.3",
        "vetor": "CVE-2020-15778 — Command injection via scp",
        "tipo": "local → user command exec",
        "risco": "high",
        "mitre": "T1068",
        "descricao": "Injeção de comando via nomes de arquivo no scp. Requer acesso SSH parcial.",
        "exploracao": "scp com metacaracteres de shell no nome do arquivo",
    },
    {
        "service": "ssh", "product": "openssh", "version_max": "8.7",
        "vetor": "CVE-2021-41617 — AuthorizedKeysCommand privesc",
        "tipo": "user → root",
        "risco": "high",
        "mitre": "T1548.001",
        "descricao": "Escalonamento quando AuthorizedKeysCommand está configurado.",
        "exploracao": "Explorar a condição de race no AuthorizedKeysCommand/AuthorizedPrincipalsCommand",
    },
    {
        "service": "ssh", "product": "openssh", "version_max": "9.7",
        "vetor": "CVE-2024-6387 — regreSSHion (unauthenticated → root)",
        "tipo": "unauthenticated → root",
        "risco": "critical",
        "mitre": "T1190",
        "descricao": "Race condition no signal handler do sshd permite RCE como root sem autenticação.",
        "exploracao": "Ataque remoto em ~10k tentativas; requer glibc e sshd compilado com suporte",
    },
    {
        "service": "http", "product": "apache", "version_max": "2.4.49",
        "vetor": "CVE-2021-41773 — Path traversal → RCE",
        "tipo": "unauthenticated → www-data/apache",
        "risco": "critical",
        "mitre": "T1190",
        "descricao": "Path traversal no Apache permite leitura de arquivos e RCE se mod_cgi ativo.",
        "exploracao": "curl com encoded traversal; com mod_cgi: reverse shell",
    },
    {
        "service": "http", "product": "apache", "version_max": "2.4.50",
        "vetor": "CVE-2021-42013 — RCE via double-encoding bypass",
        "tipo": "unauthenticated → www-data/apache → root (via sudo misconfig)",
        "risco": "critical",
        "mitre": "T1190",
        "descricao": "Bypass do fix do CVE-2021-41773. RCE se mod_cgi habilitado.",
        "exploracao": "Double-encoded path traversal para /bin/sh",
    },
    {
        "service": "smb", "product": "smb", "version_max": "99.0",
        "vetor": "NTLM Relay → Domain Admin",
        "tipo": "network user → domain admin",
        "risco": "critical",
        "mitre": "T1557.001",
        "descricao": "Relay de NTLM para LDAP do DC permite modificar ACLs e escalar a Domain Admin.",
        "exploracao": "Responder + ntlmrelayx com --escalate-user; requer SMB signing desabilitado",
    },
]

MISCONFIG_CHECKS = [
    {
        "nome": "SUID/SGID binaries",
        "descricao": "Binários com bit SUID/SGID que permitem escalar privilégios",
        "sistema": "linux",
        "verificacao": "find / -perm -4000 -o -perm -2000 2>/dev/null",
        "risco": "high",
        "mitre": "T1548.001",
    },
    {
        "nome": "Sudo sem senha",
        "descricao": "Regras sudo que permitem execução sem senha (NOPASSWD)",
        "sistema": "linux",
        "verificacao": "sudo -l",
        "risco": "critical",
        "mitre": "T1548.003",
    },
    {
        "nome": "Credenciais em arquivos",
        "descricao": "Senhas hardcoded em scripts, configs e logs",
        "sistema": "ambos",
        "verificacao": "grep -ri 'password\\|passwd\\|pwd' /etc/ /opt/ /var/www/",
        "risco": "high",
        "mitre": "T1552.001",
    },
    {
        "nome": "Serviços rodando como root",
        "descricao": "Serviços de aplicação executando como root/SYSTEM desnecessariamente",
        "sistema": "ambos",
        "verificacao": "ps aux | grep root (Linux) / services.msc (Windows)",
        "risco": "medium",
        "mitre": "T1543",
    },
    {
        "nome": "Kernel/OS desatualizado",
        "descricao": "Kernel ou SO sem patches com exploits conhecidos (DirtyPipe, PwnKit, etc.)",
        "sistema": "linux",
        "verificacao": "uname -r; cat /etc/os-release",
        "risco": "critical",
        "mitre": "T1068",
    },
    {
        "nome": "AlwaysInstallElevated",
        "descricao": "Política do Windows que permite instalar MSI como SYSTEM",
        "sistema": "windows",
        "verificacao": "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated",
        "risco": "critical",
        "mitre": "T1548.002",
    },
    {
        "nome": "Unquoted service paths",
        "descricao": "Caminhos de serviço sem aspas permitem DLL hijacking",
        "sistema": "windows",
        "verificacao": "wmic service get name,pathname | findstr /v /i \"C:\\Windows\"",
        "risco": "high",
        "mitre": "T1574.009",
    },
    {
        "nome": "Weak file permissions on services",
        "descricao": "Permissões fracas em binários de serviço do Windows",
        "sistema": "windows",
        "verificacao": "icacls <service_binary_path>",
        "risco": "high",
        "mitre": "T1574.010",
    },
]

DEFAULT_CREDS = [
    {"servico": "SSH", "usuario": "root", "senha": "root", "porta": 22},
    {"servico": "SSH", "usuario": "admin", "senha": "admin", "porta": 22},
    {"servico": "SSH", "usuario": "admin", "senha": "password", "porta": 22},
    {"servico": "MySQL", "usuario": "root", "senha": "", "porta": 3306},
    {"servico": "MySQL", "usuario": "root", "senha": "root", "porta": 3306},
    {"servico": "MySQL", "usuario": "admin", "senha": "admin", "porta": 3306},
    {"servico": "RDP", "usuario": "Administrator", "senha": "Password1", "porta": 3389},
    {"servico": "VNC", "usuario": "", "senha": "password", "porta": 5900},
    {"servico": "Apache Tomcat", "usuario": "tomcat", "senha": "tomcat", "porta": 8080},
    {"servico": "Apache Tomcat", "usuario": "admin", "senha": "admin", "porta": 8080},
    {"servico": "Grafana", "usuario": "admin", "senha": "admin", "porta": 3000},
    {"servico": "Jenkins", "usuario": "admin", "senha": "admin", "porta": 8080},
    {"servico": "Elasticsearch", "usuario": "elastic", "senha": "changeme", "porta": 9200},
    {"servico": "Redis", "usuario": "", "senha": "", "porta": 6379},
    {"servico": "PostgreSQL", "usuario": "postgres", "senha": "postgres", "porta": 5432},
]


def _parse_version(v: str):
    import re
    m = re.search(r"(\d+(?:\.\d+)+)", v)
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _version_lte(detected: str, max_v: str) -> bool:
    d = _parse_version(detected)
    m = _parse_version(max_v)
    if not d or not m:
        return True
    return d <= m


def identificar_vetores_privesc(args: dict) -> dict:
    """Identifica vetores de escalação de privilégios a partir de serviços."""
    services = args.get("services", [])
    if isinstance(services, str):
        services = json.loads(services)

    vetores = []
    for svc in services:
        svc_name = svc.get("service", "").lower()
        version = svc.get("version", "")
        host = svc.get("host", "")
        port = svc.get("port", 0)

        for entry in PRIVESC_DB:
            if entry["service"] not in svc_name and \
               not (entry["service"] == "smb" and "microsoft-ds" in svc_name) and \
               not (entry["service"] == "http" and "http" in svc_name):
                continue
            if not _version_lte(version, entry["version_max"]):
                continue
            vetores.append({
                "host": host,
                "porta": port,
                "servico": f"{svc_name} {version}",
                "vetor": entry["vetor"],
                "tipo_escalacao": entry["tipo"],
                "risco": entry["risco"],
                "mitre": entry["mitre"],
                "descricao": entry["descricao"],
                "exploracao": entry["exploracao"],
            })

    return {
        "disclaimer": DISCLAIMER,
        "total_vetores": len(vetores),
        "vetores": vetores,
        "resumo": {
            "critical": sum(1 for v in vetores if v["risco"] == "critical"),
            "high": sum(1 for v in vetores if v["risco"] == "high"),
            "medium": sum(1 for v in vetores if v["risco"] == "medium"),
        },
    }


def analisar_misconfiguracoes(args: dict) -> dict:
    """Analisa misconfigurations que permitem escalação de privilégios."""
    os_tipo = args.get("os_tipo", "ambos").lower()

    checks = []
    for mc in MISCONFIG_CHECKS:
        if os_tipo == "ambos" or mc["sistema"] == "ambos" or mc["sistema"] == os_tipo:
            checks.append({
                "nome": mc["nome"],
                "descricao": mc["descricao"],
                "sistema": mc["sistema"],
                "como_verificar": mc["verificacao"],
                "risco": mc["risco"],
                "mitre": mc["mitre"],
            })

    return {
        "disclaimer": DISCLAIMER,
        "filtro_os": os_tipo,
        "total_verificacoes": len(checks),
        "verificacoes": checks,
        "recomendacoes": [
            "Remover bit SUID de binários não essenciais",
            "Revisar regras sudo — eliminar NOPASSWD",
            "Usar gerenciador de secrets (Vault, DPAPI) em vez de senhas em arquivos",
            "Executar serviços de aplicação com usuário dedicado (não root/SYSTEM)",
            "Manter kernel/SO atualizado com patches de segurança",
            "Corrigir unquoted service paths e permissões de binários",
        ],
    }


def mapear_cadeia_escalacao(args: dict) -> dict:
    """Mapeia cadeia de escalação de privilégios do acesso inicial até root/admin."""
    services = args.get("services", [])
    if isinstance(services, str):
        services = json.loads(services)
    host_info = args.get("host_info", {})

    cadeia = []
    fase = 1

    web_svcs = [s for s in services if s.get("service", "") in ("http", "https", "http-proxy")]
    ssh_svcs = [s for s in services if s.get("service", "") == "ssh"]
    smb_svcs = [s for s in services if s.get("service", "") in ("microsoft-ds", "smb")]

    if web_svcs:
        s = web_svcs[0]
        host = s.get("host", "")
        version = s.get("version", "")
        cadeia.append({
            "fase": fase,
            "nivel_acesso": "unauthenticated → www-data",
            "tecnica": f"Exploração de vulnerabilidade web ({version})",
            "host": host,
            "descricao": "Obter shell como www-data/apache via path traversal ou RCE",
            "mitre": "T1190",
        })
        fase += 1
        cadeia.append({
            "fase": fase,
            "nivel_acesso": "www-data → root",
            "tecnica": "Escalação local (kernel exploit, sudo, SUID)",
            "host": host,
            "descricao": "Escalar de www-data para root usando exploit local ou misconfig",
            "mitre": "T1068",
        })
        fase += 1

    if ssh_svcs:
        s = ssh_svcs[0]
        host = s.get("host", "")
        if not web_svcs:
            cadeia.append({
                "fase": fase,
                "nivel_acesso": "unauthenticated → user",
                "tecnica": "Brute-force SSH ou credencial encontrada",
                "host": host,
                "descricao": "Acesso SSH com credencial fraca ou descoberta em enumeração",
                "mitre": "T1110.001",
            })
            fase += 1
        cadeia.append({
            "fase": fase,
            "nivel_acesso": "user → root (SSH)",
            "tecnica": "CVE-2024-6387 regreSSHion ou sudo misconfig",
            "host": host,
            "descricao": "Escalar via regreSSHion (se glibc) ou explorar sudo/SUID",
            "mitre": "T1068",
        })
        fase += 1

    if smb_svcs:
        s = smb_svcs[0]
        host = s.get("host", "")
        cadeia.append({
            "fase": fase,
            "nivel_acesso": "network → domain user",
            "tecnica": "NTLM Relay ou credencial capturada",
            "host": host,
            "descricao": "Captura de hash NTLM via Responder e relay para SMB",
            "mitre": "T1557.001",
        })
        fase += 1
        cadeia.append({
            "fase": fase,
            "nivel_acesso": "domain user → local admin",
            "tecnica": "Pass-the-Hash / Kerberoasting",
            "host": host,
            "descricao": "Escalar para admin local via PTH ou crack de ticket Kerberos",
            "mitre": "T1550.002",
        })
        fase += 1
        cadeia.append({
            "fase": fase,
            "nivel_acesso": "local admin → domain admin",
            "tecnica": "DCSync / Golden Ticket",
            "host": host,
            "descricao": "Com admin em host com sessão de DA: mimikatz → DCSync → Domain Admin",
            "mitre": "T1003.006",
        })
        fase += 1

    return {
        "disclaimer": DISCLAIMER,
        "total_fases": len(cadeia),
        "nivel_final": cadeia[-1]["nivel_acesso"].split(" → ")[-1] if cadeia else "N/A",
        "cadeia": cadeia,
    }


def avaliar_credenciais_padrao(args: dict) -> dict:
    """Avalia cenários de credenciais padrão para serviços descobertos."""
    services = args.get("services", [])
    if isinstance(services, str):
        services = json.loads(services)

    candidatos = []
    for svc in services:
        port = svc.get("port", 0)
        svc_name = svc.get("service", "")
        host = svc.get("host", "")

        for cred in DEFAULT_CREDS:
            if cred["porta"] == port or cred["servico"].lower() in svc_name.lower():
                candidatos.append({
                    "host": host,
                    "porta": port,
                    "servico": svc_name,
                    "usuario": cred["usuario"],
                    "senha": cred["senha"] if cred["senha"] else "(vazia)",
                    "ferramenta": f"hydra -l {cred['usuario']} -p {cred['senha']} {host} {svc_name}",
                })

    return {
        "disclaimer": DISCLAIMER,
        "total_candidatos": len(candidatos),
        "candidatos": candidatos,
        "recomendacoes": [
            "Alterar todas as credenciais padrão antes de expor serviços",
            "Implementar política de senhas fortes (>12 chars, complexidade)",
            "Usar autenticação por chave pública (SSH) em vez de senha",
            "Habilitar account lockout após 5 tentativas falhas",
        ],
    }


def main():
    server = MCPServer(
        "datasec-privesc-analysis",
        "1.0.0",
        "Análise de escalação de privilégios para pentest autorizado",
    )

    server.register_tool(
        "identificar_vetores_privesc",
        "Identifica vetores de escalação de privilégios a partir de serviços descobertos",
        {
            "properties": {
                "services": {
                    "type": "array",
                    "description": "Lista de serviços [{host, port, service, version}]",
                },
            },
            "required": ["services"],
        },
        identificar_vetores_privesc,
    )

    server.register_tool(
        "analisar_misconfiguracoes",
        "Lista verificações de misconfiguration que permitem escalação",
        {
            "properties": {
                "os_tipo": {
                    "type": "string",
                    "description": "Tipo de SO: 'linux', 'windows' ou 'ambos'",
                    "enum": ["linux", "windows", "ambos"],
                },
            },
        },
        analisar_misconfiguracoes,
    )

    server.register_tool(
        "mapear_cadeia_escalacao",
        "Mapeia cadeia completa de escalação de privilégios",
        {
            "properties": {
                "services": {
                    "type": "array",
                    "description": "Lista de serviços [{host, port, service, version}]",
                },
                "host_info": {
                    "type": "object",
                    "description": "Informações dos hosts {ip: {hostname, fqdn, os}}",
                },
            },
            "required": ["services"],
        },
        mapear_cadeia_escalacao,
    )

    server.register_tool(
        "avaliar_credenciais_padrao",
        "Avalia cenários de credenciais padrão para serviços expostos",
        {
            "properties": {
                "services": {
                    "type": "array",
                    "description": "Lista de serviços [{host, port, service, version}]",
                },
            },
            "required": ["services"],
        },
        avaliar_credenciais_padrao,
    )

    server.run()


if __name__ == "__main__":
    main()
