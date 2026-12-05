"""
Report Generator V2 — Professional pentest report matching RHP INFRA model.
SecurityFirst branding, CVSS 3.1, MITRE ATT&CK, Purple Team analysis.
"""
from __future__ import annotations
import html
import json
import re
from datetime import datetime, timezone


# ── Branding ────────────────────────────────────────────────────────
RED = "#D2040E"
DARK_RED = "#A0080C"
GRAPHITE = "#0B0D10"
SLATE = "#333D45"
TEXT_COLOR = "#3B4250"
WHITE = "#FFFFFF"
MIST = "#F1F1F2"
CYAN = "#46AEDC"

SEV_COLORS = {
    "critical": RED, "alto": "#E67E22", "high": "#E67E22",
    "medio": "#EAB308", "medium": "#EAB308",
    "baixo": "#3B82F6", "low": "#3B82F6",
    "informativo": "#6B7280", "info": "#6B7280",
}
SEV_LABELS = {
    "critical": "CRÍTICO", "high": "ALTO", "medium": "MÉDIO",
    "low": "BAIXO", "info": "INFORMATIVO",
}


def _h(text) -> str:
    return html.escape(str(text)) if text else ""


def _sev_color(sev: str) -> str:
    return SEV_COLORS.get(sev.lower(), "#6B7280")


def _sev_label(sev: str) -> str:
    return SEV_LABELS.get(sev.lower(), sev.upper())


def _cvss_color(score: float) -> str:
    if score >= 9.0:
        return RED
    if score >= 7.0:
        return "#E67E22"
    if score >= 4.0:
        return "#EAB308"
    if score >= 0.1:
        return "#3B82F6"
    return "#6B7280"


def _make_prefix(client: str) -> str:
    words = re.sub(r'[^A-Za-z0-9 ]', '', client).split()
    if len(words) >= 2:
        return "".join(w[0].upper() for w in words[:3])
    return client[:3].upper() if client else "SF1"


# ── CSS ─────────────────────────────────────────────────────────────
REPORT_CSS = f"""
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family:'Segoe UI','Inter',sans-serif; color:{TEXT_COLOR}; font-size:11pt; line-height:1.6; }}
@page {{ size:letter; margin:2.5cm 2cm; }}
@media print {{
  .cover {{ page-break-after:always; }}
  .toc {{ page-break-after:always; }}
  .section-break {{ page-break-before:always; }}
  .no-break {{ page-break-inside:avoid; }}
  .page-header, .page-footer {{ position:fixed; left:0; right:0; font-size:9pt; color:{SLATE}; }}
  .page-header {{ top:0.5cm; text-align:right; font-style:italic; }}
  .page-footer {{ bottom:0.5cm; text-align:center; border-top:2px solid {RED}; padding-top:4px; }}
}}
h1 {{ font-family:'Aptos Display','Segoe UI',sans-serif; font-size:16pt; font-weight:700;
      color:{GRAPHITE}; border-bottom:3px solid {RED}; padding-bottom:6px; margin:28px 0 14px; }}
h2 {{ font-family:'Aptos Display','Segoe UI',sans-serif; font-size:14pt; font-weight:700;
      color:{SLATE}; margin:22px 0 10px; }}
h3 {{ font-family:'Aptos Display','Segoe UI',sans-serif; font-size:12pt; font-weight:600;
      color:{SLATE}; margin:16px 0 8px; }}
p {{ margin-bottom:8px; }}
table {{ width:100%; border-collapse:collapse; margin:12px 0; font-size:10pt; }}
th {{ background:{GRAPHITE}; color:{WHITE}; padding:8px 12px; text-align:left; font-weight:600; }}
td {{ padding:7px 12px; border-bottom:1px solid #e5e7eb; vertical-align:top; }}
tr:nth-child(even) td {{ background:#f9fafb; }}
.sev-badge {{ display:inline-block; padding:2px 12px; border-radius:4px;
              font-size:10pt; font-weight:700; color:{WHITE}; text-transform:uppercase; }}
.cvss-badge {{ display:inline-block; padding:2px 10px; border-radius:4px;
               font-size:10pt; font-weight:700; color:{WHITE}; }}
.evidence-block {{ background:#0f172a; color:#cbd5e1; border-radius:8px; overflow:hidden;
                   margin:10px 0; font-family:'Cascadia Code','Consolas',monospace; font-size:9.5pt; }}
.evidence-header {{ background:#1e293b; color:#e2e8f0; padding:6px 14px; font-size:9pt;
                    display:flex; justify-content:space-between; align-items:center; }}
.evidence-cmd {{ color:#38bdf8; padding:10px 14px 2px; }}
.evidence-output {{ padding:4px 14px 12px; white-space:pre-wrap; line-height:1.45; max-height:500px; overflow-y:auto; }}
.figure-caption {{ text-align:center; font-size:9pt; color:{SLATE}; font-style:italic; margin:6px 0 16px; }}
.purple-box {{ border:1px solid #e5e7eb; border-radius:8px; margin:12px 0; overflow:hidden; }}
.purple-title {{ background:{GRAPHITE}; color:{WHITE}; padding:8px 14px; font-weight:600; font-size:10pt; }}
.purple-grid {{ display:grid; grid-template-columns:1fr 1fr 1fr; }}
.purple-cell {{ padding:10px 14px; border-right:1px solid #e5e7eb; font-size:10pt; }}
.purple-cell:last-child {{ border-right:none; }}
.purple-label {{ font-weight:600; color:{SLATE}; font-size:9pt; text-transform:uppercase; margin-bottom:4px; }}
.purple-row {{ padding:8px 14px; border-top:1px solid #e5e7eb; font-size:10pt; }}
.callout {{ background:#fef3c7; border-left:4px solid #f59e0b; padding:10px 14px; margin:12px 0;
            border-radius:0 6px 6px 0; font-size:10pt; }}
.callout-critical {{ background:#fde8e8; border-left-color:{RED}; }}
.callout-info {{ background:#eff6ff; border-left-color:#3b82f6; }}
.risk-matrix {{ border:2px solid {GRAPHITE}; }}
.risk-matrix th {{ font-size:9pt; text-align:center; }}
.risk-matrix td {{ text-align:center; font-size:9pt; font-weight:600; }}
.metric-row {{ display:flex; gap:16px; margin:14px 0; }}
.metric-card {{ flex:1; text-align:center; padding:14px; border-radius:8px; }}
.metric-num {{ font-family:'Aptos Display',sans-serif; font-size:28pt; font-weight:700; }}
.metric-label {{ font-size:9pt; margin-top:2px; }}
ul {{ margin:6px 0 6px 20px; }}
li {{ margin-bottom:4px; }}
a {{ color:{CYAN}; text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
.mitre-link {{ background:#1e293b; color:#38bdf8; padding:1px 6px; border-radius:3px;
               font-size:9pt; font-family:monospace; }}
"""


# ── Cover Page ──────────────────────────────────────────────────────
def _cover(engagement: dict) -> str:
    client = _h(engagement.get("client", "Cliente"))
    name = _h(engagement.get("name", "Pentest Infraestrutura"))
    now = datetime.now(timezone.utc).strftime("%d/%m/%Y")
    return f"""
    <div class="cover" style="background:{GRAPHITE};color:{WHITE};min-height:100vh;
         padding:60px 50px;display:flex;flex-direction:column;justify-content:space-between">
      <div>
        <div style="width:80px;height:80px;background:{RED};border-radius:12px;
             display:flex;align-items:center;justify-content:center;margin-bottom:30px">
          <span style="color:{WHITE};font-family:'Arial Black',sans-serif;font-size:28pt;
                font-weight:900;letter-spacing:-1px">1<span style="font-size:16pt">ST</span></span>
        </div>
        <div style="font-family:'Segoe UI',sans-serif;font-size:11pt;color:#94a3b8;
             text-transform:uppercase;letter-spacing:3px;margin-bottom:40px">
          SecurityFirst &mdash; SOC &amp; Infraestrutura
        </div>
      </div>
      <div>
        <div style="width:100px;height:4px;background:{RED};margin-bottom:20px"></div>
        <div style="font-family:'Aptos Display','Segoe UI',sans-serif;font-size:36pt;
             font-weight:700;line-height:1.15;margin-bottom:12px">
          RELATÓRIO<br>PENTEST INFRA
        </div>
        <div style="font-size:14pt;color:#94a3b8;margin-bottom:40px">{name}</div>
      </div>
      <div>
        <div style="border-top:1px solid #334155;padding-top:20px;display:flex;gap:60px;font-size:10pt">
          <div><span style="color:#64748b">Cliente</span><br><strong>{client}</strong></div>
          <div><span style="color:#64748b">Data</span><br><strong>{now}</strong></div>
          <div><span style="color:#64748b">Versão</span><br><strong>1.0</strong></div>
          <div><span style="color:#64748b">Classificação</span><br>
               <strong style="color:{RED}">DOCUMENTO CONFIDENCIAL</strong></div>
        </div>
      </div>
    </div>"""


# ── Table of Contents ───────────────────────────────────────────────
def _toc(finding_count: int) -> str:
    items = [
        ("1", "Modo de Atuação e Metodologia"),
        ("1.1", "Frameworks de Referência"),
        ("1.2", "Modalidades de Teste"),
        ("1.3", "Fases da Execução"),
        ("1.4", "Classificação de Criticidade"),
        ("2", "Objetivo"),
        ("3", "Escopo do Teste"),
        ("4", "Sumário Executivo"),
        ("4.1", "Visão Geral"),
        ("4.2", "Principais Resultados"),
        ("5", "Resumo de Riscos"),
        ("5.1", "Capacidades de Defesa e Pontos Positivos"),
        ("5.2", "Boas Práticas Percebidas"),
        ("5.3", "Detecção e Resposta Acionadas"),
        ("6", "Matriz CVSS e SLAs"),
        ("7", "Achados Detalhados"),
    ]
    for i in range(1, finding_count + 1):
        items.append((f"7.{i}", f"Achado {i:02d}"))
    items += [
        ("8", "Conclusão e Plano de Ação Estratégico"),
        ("9", "Referências"),
        ("10", "Contatos"),
    ]
    rows = ""
    for num, title in items:
        indent = 20 if "." in num else 0
        bold = "font-weight:700" if "." not in num else ""
        rows += f'<div style="display:flex;justify-content:space-between;padding:4px 0 4px {indent}px;{bold}">'
        rows += f'<span>{_h(num)}. {_h(title)}</span><span style="color:#94a3b8">···</span></div>\n'
    return f"""
    <div class="toc" style="padding:40px 50px">
      <h1 style="border-bottom-color:{RED}">Sumário</h1>
      <div style="margin-top:16px">{rows}</div>
    </div>"""


# ── Section 1: Methodology ─────────────────────────────────────────
def _section_methodology() -> str:
    return """
    <div class="section-break">
    <h1>1. Modo de Atuação e Metodologia</h1>
    <p>Os testes da SecurityFirst são conduzidos seguindo metodologia estruturada e reconhecida
    internacionalmente, combinando técnicas manuais e automatizadas. A abordagem é alinhada aos
    principais frameworks do setor, assegurando cobertura, repetibilidade e rastreabilidade.</p>

    <h2>1.1. Frameworks de Referência</h2>
    <ul>
    <li><strong>PTES</strong> (Penetration Testing Execution Standard) — estrutura padrão das fases de execução.</li>
    <li><strong>MITRE ATT&amp;CK</strong> — mapeamento de táticas, técnicas e procedimentos (TTPs) adversariais.</li>
    <li><strong>OWASP</strong> (Top 10, ASVS e WSTG) — referência para testes em aplicações web e APIs.</li>
    <li><strong>OSSTMM</strong> (Open Source Security Testing Methodology Manual) — medição da superfície de ataque.</li>
    <li><strong>NIST SP 800-115</strong> — diretrizes técnicas para avaliações de segurança da informação.</li>
    </ul>

    <h2>1.2. Modalidades de Teste</h2>
    <table>
    <tr><th>Modalidade</th><th>Descrição</th></tr>
    <tr><td><strong>Black Box</strong></td><td>Sem qualquer conhecimento prévio do ambiente, simulando um atacante externo sem informações internas.</td></tr>
    <tr><td><strong>Gray Box</strong></td><td>Com acesso parcial (ex.: conta de baixo privilégio e/ou VPN), simulando um atacante interno ou agente com algum nível de acesso.</td></tr>
    <tr><td><strong>White Box</strong></td><td>Com acesso total às informações (documentação, código-fonte, credenciais), permitindo avaliação mais profunda e detalhada.</td></tr>
    </table>

    <h2>1.3. Fases da Execução</h2>
    <h3>Fase 1: Reconhecimento e Enumeração</h3>
    <p>Varredura de rede para identificação de hosts ativos, portas abertas e versões de serviços.
    Enumeração de DNS, mapeamento de topologia, identificação de controladores de domínio,
    servidores membros e infraestrutura de rede. Identificação de aplicações web e serviços expostos.</p>

    <h3>Fase 2: Varredura de Vulnerabilidades</h3>
    <p>Execução de varreduras automatizadas com ferramentas líderes do setor sobre os segmentos em
    escopo, seguida de triagem manual para eliminação de falsos positivos e priorização de alvos.</p>

    <h3>Fase 3: Exploração</h3>
    <p>Exploração manual e controlada das vulnerabilidades identificadas para demonstração de impacto
    real. Todas as atividades são conduzidas de forma a evitar a interrupção dos sistemas em produção;
    nenhuma ação destrutiva é executada. Achados críticos são comunicados imediatamente ao cliente.</p>

    <h3>Fase 4: Pós-Exploração e Movimento Lateral</h3>
    <p>Após o acesso inicial, são realizadas atividades de movimento lateral e escalação de privilégios para
    demonstrar o alcance total das vulnerabilidades, mapeando a cadeia de ataque completa até o
    comprometimento dos ativos críticos.</p>

    <h3>Fase 5: Análise, Relatório e Plano de Mitigação</h3>
    <p>Consolidação dos achados, classificação por criticidade (CVSS 3.1) e elaboração do relatório
    técnico e executivo. O plano de mitigação prioriza cada vulnerabilidade por três dimensões:
    risco (CVSS), impacto ao negócio e viabilidade operacional de correção.</p>

    <h2>1.4. Classificação de Criticidade</h2>
    <p>As vulnerabilidades são classificadas segundo o padrão CVSS 3.1:</p>
    <table>
    <tr><th>Criticidade</th><th>CVSS 3.1</th><th>Descrição</th></tr>
    <tr><td><span class="sev-badge" style="background:#D2040E">CRÍTICO</span></td>
        <td>9.0 – 10.0</td>
        <td>Comprometimento total ou exposição grave; exige correção imediata.</td></tr>
    <tr><td><span class="sev-badge" style="background:#E67E22">ALTO</span></td>
        <td>7.0 – 8.9</td>
        <td>Impacto significativo à confidencialidade, integridade ou disponibilidade.</td></tr>
    <tr><td><span class="sev-badge" style="background:#EAB308">MÉDIO</span></td>
        <td>4.0 – 6.9</td>
        <td>Exploração condicional ou impacto moderado; corrigir em prazo planejado.</td></tr>
    <tr><td><span class="sev-badge" style="background:#3B82F6">BAIXO</span></td>
        <td>0.1 – 3.9</td>
        <td>Impacto limitado; correção dentro do ciclo de melhorias.</td></tr>
    <tr><td><span class="sev-badge" style="background:#6B7280">INFORMATIVO</span></td>
        <td>0.0</td>
        <td>Sem impacto direto; observação de boa prática ou hardening.</td></tr>
    </table>
    </div>"""


# ── Section 2: Objective ───────────────────────────────────────────
def _section_objective(engagement: dict) -> str:
    client = _h(engagement.get("client", "o cliente"))
    return f"""
    <h1>2. Objetivo</h1>
    <p>Este documento apresenta os resultados do Teste de Intrusão realizado no ambiente de
    <strong>{client}</strong>, com o objetivo de identificar e explorar, de forma controlada,
    vulnerabilidades reais na infraestrutura, redes e aplicações em escopo, demonstrando o
    impacto potencial ao negócio em caso de comprometimento.</p>
    <p>Os objetivos específicos do teste são:</p>
    <ul>
    <li>Identificar vulnerabilidades técnicas e lógicas nos ativos definidos no escopo.</li>
    <li>Demonstrar o impacto real de cada vulnerabilidade por meio de evidências de exploração.</li>
    <li>Mapear a cadeia de ataque completa, desde o acesso inicial até o comprometimento dos ativos críticos.</li>
    <li>Determinar o impacto sobre a confidencialidade, integridade e disponibilidade dos dados e sistemas.</li>
    <li>Fornecer recomendações práticas e priorizadas por risco, impacto e viabilidade de correção.</li>
    </ul>"""


# ── Section 3: Scope ───────────────────────────────────────────────
def _section_scope(engagement: dict) -> str:
    client = _h(engagement.get("client", ""))
    scope_raw = engagement.get("scope_targets", "[]")
    if isinstance(scope_raw, str):
        try:
            targets = json.loads(scope_raw)
        except (json.JSONDecodeError, ValueError):
            targets = []
    else:
        targets = scope_raw
    roe = _h(engagement.get("rules_of_engagement", ""))
    created = engagement.get("created_at", "")[:10]
    modality = "Gray Box"  # default
    segments = ", ".join(t.get("host", "") for t in targets) if targets else "Conforme escopo definido"

    return f"""
    <h1>3. Escopo do Teste</h1>
    <p>O Teste de Intrusão foi delimitado conforme os parâmetros abaixo. Quaisquer ativos não
    listados estão automaticamente fora do escopo do engajamento.</p>
    <table>
    <tr><th style="width:35%">Parâmetro</th><th>Valor</th></tr>
    <tr><td><strong>Domínio / Alvo</strong></td><td>{client} — infraestrutura interna</td></tr>
    <tr><td><strong>Segmentos de rede</strong></td><td>{_h(segments)}</td></tr>
    <tr><td><strong>Ativos no escopo</strong></td><td>Active Directory, servidores, SMB/RDP, serviços web, dispositivos de rede</td></tr>
    <tr><td><strong>Modalidade</strong></td><td>{modality}</td></tr>
    <tr><td><strong>Credenciais fornecidas</strong></td><td>Conforme regras de engajamento</td></tr>
    <tr><td><strong>Período</strong></td><td>{_h(created)}</td></tr>
    <tr><td><strong>Janela de execução</strong></td><td>Conforme regras de engajamento acordadas</td></tr>
    <tr><td><strong>Exclusões</strong></td><td>Testes destrutivos, indisponibilidade deliberada e DoS</td></tr>
    </table>
    {f'<p><strong>Regras de Engajamento:</strong> {roe}</p>' if roe else ''}"""


# ── Section 4: Executive Summary ──────────────────────────────────
def _section_executive_summary(findings: list, engagement: dict) -> str:
    total = len(findings)
    crit = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
    high = sum(1 for f in findings if f.get("severity", "").lower() == "high")
    med = sum(1 for f in findings if f.get("severity", "").lower() == "medium")
    low = sum(1 for f in findings if f.get("severity", "").lower() == "low")
    info = sum(1 for f in findings if f.get("severity", "").lower() == "info")
    client = _h(engagement.get("client", "o cliente"))

    top_impacts = []
    for f in sorted(findings, key=lambda x: x.get("cvss", 0) or 0, reverse=True)[:5]:
        top_impacts.append(f'<li>{_h(f.get("title", ""))}: {_h(f.get("description", "")[:200])}</li>')

    return f"""
    <div class="section-break">
    <h1>4. Sumário Executivo</h1>
    <p>Esta seção destina-se à alta liderança e apresenta, em linguagem não técnica, o panorama
    geral da postura de segurança avaliada, os principais riscos identificados e as recomendações estratégicas.</p>

    <h2>4.1. Visão Geral</h2>
    <p>O assessment da infraestrutura interna de <strong>{client}</strong> identificou
    <strong>{total} achados</strong>: {crit} de severidade crítica, {high} de severidade alta,
    {med} de severidade média, {low} de severidade baixa e {info} informativos.
    A prioridade estratégica deve ser interromper imediatamente as cadeias de ataque críticas
    e reduzir a superfície de movimento lateral.</p>

    <div class="metric-row">
      <div class="metric-card" style="background:#fde8e8">
        <div class="metric-num" style="color:{RED}">{crit}</div>
        <div class="metric-label" style="color:{RED}">Crítico</div></div>
      <div class="metric-card" style="background:#fef3e2">
        <div class="metric-num" style="color:#E67E22">{high}</div>
        <div class="metric-label" style="color:#E67E22">Alto</div></div>
      <div class="metric-card" style="background:#fefce8">
        <div class="metric-num" style="color:#EAB308">{med}</div>
        <div class="metric-label" style="color:#EAB308">Médio</div></div>
      <div class="metric-card" style="background:#eff6ff">
        <div class="metric-num" style="color:#3B82F6">{low}</div>
        <div class="metric-label" style="color:#3B82F6">Baixo</div></div>
      <div class="metric-card" style="background:{MIST}">
        <div class="metric-num" style="color:#6B7280">{info}</div>
        <div class="metric-label" style="color:#6B7280">Info</div></div>
    </div>

    <h2>4.2. Principais Resultados</h2>
    <ul>{''.join(top_impacts) if top_impacts else '<li>Nenhum achado registrado.</li>'}</ul>
    </div>"""


# ── Section 5: Risk Summary ───────────────────────────────────────
def _section_risk_summary(findings: list, defense_caps: list) -> str:
    rows = ""
    for f in sorted(findings, key=lambda x: x.get("cvss", 0) or 0, reverse=True):
        sev = f.get("severity", "info").lower()
        color = _sev_color(sev)
        label = _sev_label(sev)
        title = _h(f.get("title", ""))
        desc = _h((f.get("description", "") or "")[:150])
        rec = _h((f.get("recommendation", "") or "")[:150])
        rows += f"""<tr>
          <td><span class="sev-badge" style="background:{color}">{label}</span></td>
          <td>{title}</td><td>{desc}</td><td>{rec}</td></tr>"""

    defense_html = ""
    if defense_caps:
        items = "".join(f"<li>{_h(d.get('description', ''))}</li>" for d in defense_caps)
        defense_html = f"""
        <h2>5.1. Capacidades de Defesa e Pontos Positivos</h2>
        <p>Coerente com uma avaliação de risco, este relatório registra os controles que
        funcionaram adequadamente durante o engajamento.</p>
        <h2>5.2. Boas Práticas Percebidas</h2>
        <ul>{items}</ul>
        <h2>5.3. Detecção e Resposta Acionadas Durante o Teste</h2>
        <p>Os eventos de detecção e resposta acionados durante o teste são documentados
        nas evidências de cada achado, quando aplicável.</p>"""
    else:
        defense_html = """
        <h2>5.1. Capacidades de Defesa e Pontos Positivos</h2>
        <p>Os controles defensivos eficazes e as boas práticas identificadas durante o engajamento
        são documentados nesta seção quando observados.</p>
        <h2>5.2. Boas Práticas Percebidas</h2>
        <p>A serem documentadas conforme observações do engajamento.</p>
        <h2>5.3. Detecção e Resposta Acionadas Durante o Teste</h2>
        <p>Eventos de detecção registrados durante a execução do teste.</p>"""

    return f"""
    <div class="section-break">
    <h1>5. Resumo de Riscos</h1>
    <p>O quadro a seguir consolida as vulnerabilidades identificadas, ordenadas por criticidade.</p>
    <table>
    <tr><th>Criticidade</th><th>Vulnerabilidade</th><th>Impacto ao negócio</th><th>Recomendação</th></tr>
    {rows}
    </table>
    {defense_html}
    </div>"""


# ── Section 6: CVSS Matrix ────────────────────────────────────────
def _section_cvss_matrix() -> str:
    return f"""
    <div class="section-break">
    <h1>6. Matriz CVSS e SLAs de Correção</h1>
    <table class="risk-matrix">
    <tr><th rowspan="2" style="vertical-align:middle">Probabilidade</th>
        <th colspan="5" style="text-align:center">Impacto</th></tr>
    <tr><th>Muito Baixo</th><th>Baixo</th><th>Moderado</th><th>Alto</th><th>Crítico</th></tr>
    <tr><td><strong>Muito Alta</strong></td>
        <td style="background:#fefce8">Médio</td><td style="background:#fef3e2">Alto</td>
        <td style="background:#fde8e8">Crítico</td><td style="background:#fde8e8">Crítico</td>
        <td style="background:#fde8e8;color:{RED};font-weight:700">Crítico</td></tr>
    <tr><td><strong>Alta</strong></td>
        <td style="background:#eff6ff">Baixo</td><td style="background:#fefce8">Médio</td>
        <td style="background:#fef3e2">Alto</td><td style="background:#fde8e8">Crítico</td>
        <td style="background:#fde8e8;color:{RED};font-weight:700">Crítico</td></tr>
    <tr><td><strong>Moderada</strong></td>
        <td style="background:{MIST}">Info</td><td style="background:#eff6ff">Baixo</td>
        <td style="background:#fefce8">Médio</td><td style="background:#fef3e2">Alto</td>
        <td style="background:#fde8e8">Crítico</td></tr>
    <tr><td><strong>Baixa</strong></td>
        <td style="background:{MIST}">Info</td><td style="background:{MIST}">Info</td>
        <td style="background:#eff6ff">Baixo</td><td style="background:#fefce8">Médio</td>
        <td style="background:#fef3e2">Alto</td></tr>
    <tr><td><strong>Muito Baixa</strong></td>
        <td style="background:{MIST}">Info</td><td style="background:{MIST}">Info</td>
        <td style="background:{MIST}">Info</td><td style="background:#eff6ff">Baixo</td>
        <td style="background:#fefce8">Médio</td></tr>
    </table>

    <h2>SLAs de Correção Recomendados</h2>
    <table>
    <tr><th>Criticidade</th><th>SLA de Correção</th><th>Comunicação</th></tr>
    <tr><td><span class="sev-badge" style="background:{RED}">CRÍTICO</span></td>
        <td>Imediata (0–72h)</td><td>Comunicação imediata ao cliente durante o teste</td></tr>
    <tr><td><span class="sev-badge" style="background:#E67E22">ALTO</span></td>
        <td>7 dias</td><td>Inclusão no relatório com prioridade</td></tr>
    <tr><td><span class="sev-badge" style="background:#EAB308">MÉDIO</span></td>
        <td>30 dias</td><td>Inclusão no relatório</td></tr>
    <tr><td><span class="sev-badge" style="background:#3B82F6">BAIXO</span></td>
        <td>90 dias</td><td>Inclusão no relatório</td></tr>
    <tr><td><span class="sev-badge" style="background:#6B7280">INFORMATIVO</span></td>
        <td>Próximo ciclo</td><td>Recomendação de hardening</td></tr>
    </table>
    </div>"""


# ── Section 7: Detailed Findings ──────────────────────────────────
def _render_evidence_step(step: dict, fig_num: int) -> str:
    desc = _h(step.get("description", ""))
    cmd = _h(step.get("command", ""))
    output = _h(step.get("output", ""))
    step_num = step.get("step_number", 1)
    caption = _h(step.get("caption", f"Evidência do Passo {step_num:02d}"))

    out = f'<h3>Passo {step_num:02d}: {desc}</h3>\n'
    if cmd:
        out += f"""<div class="evidence-block">
          <div class="evidence-header"><span>Terminal</span><span style="color:#10b981">●</span></div>
          <div class="evidence-cmd">$ {cmd}</div>
          <div class="evidence-output">{output}</div>
        </div>\n"""
    elif output:
        out += f"""<div class="evidence-block">
          <div class="evidence-header"><span>Output</span></div>
          <div class="evidence-output">{output}</div>
        </div>\n"""
    out += f'<p class="figure-caption">Figura {fig_num} — {caption}</p>\n'
    return out


def _render_purple_team(pt: dict) -> str:
    protocol = _h(pt.get("vulnerable_protocol", "N/A"))
    correction = _h(pt.get("correction", "A definir"))
    mitigation = _h(pt.get("mitigation", "A definir"))
    detection = _h(pt.get("detection", "A definir"))
    tech = _h(pt.get("recommended_tech", "A definir"))

    return f"""
    <div class="purple-box">
      <div class="purple-title">Análise Purple Team — Validação de Correção, Mitigação e Detecção</div>
      <div class="purple-row"><span class="purple-label">Protocolo vulnerável:</span> {protocol}</div>
      <div class="purple-grid">
        <div class="purple-cell">
          <div class="purple-label">✅ Correção definitiva</div>
          <div>{correction}</div></div>
        <div class="purple-cell">
          <div class="purple-label">🛡️ Oportunidade de mitigação</div>
          <div>{mitigation}</div></div>
        <div class="purple-cell">
          <div class="purple-label">🔍 Oportunidade de detecção</div>
          <div>{detection}</div></div>
      </div>
      <div class="purple-row"><span class="purple-label">Tecnologia recomendada:</span> {tech}</div>
    </div>"""


def _render_finding(finding: dict, idx: int, prefix: str,
                    steps: list, purple: dict | None,
                    fig_counter: int) -> tuple[str, int]:
    fid = f"{prefix}-INFRA-{idx:02d}"
    title = _h(finding.get("title", ""))
    sev = finding.get("severity", "info").lower()
    color = _sev_color(sev)
    label = _sev_label(sev)
    cvss = finding.get("cvss") or 0.0
    cvss_c = _cvss_color(cvss)
    desc = _h(finding.get("description", ""))
    evidence_raw = _h(finding.get("evidence", ""))
    target = _h(finding.get("target", ""))
    cve = _h(finding.get("cve", "") or "")
    recommendation = _h(finding.get("recommendation", ""))
    mitre = _h(finding.get("mitre_technique", "") or "")
    environment = _h(finding.get("environment", "") or "Active Directory / Infraestrutura")
    business_impact = _h(finding.get("business_impact", "") or desc[:200])

    # Metadata table
    identifier_parts = []
    if cve:
        identifier_parts.append(cve)
    if mitre:
        identifier_parts.append(f'<span class="mitre-link">{mitre}</span>')
    identifier = " · ".join(identifier_parts) if identifier_parts else "Configuração inadequada"

    out = f"""
    <div class="section-break no-break">
    <h2 style="color:{GRAPHITE}">{fid} · {title}</h2>
    <table>
    <tr><th style="width:20%">Criticidade</th><th style="width:15%">CVSS 3.1</th>
        <th>Impacto</th></tr>
    <tr><td><span class="sev-badge" style="background:{color}">{label}</span></td>
        <td><span class="cvss-badge" style="background:{cvss_c}">{cvss:.1f}</span></td>
        <td>{business_impact[:200]}</td></tr>
    </table>
    <table>
    <tr><th style="width:20%">Ambiente</th><th style="width:30%">Item afetado</th>
        <th>Identificador</th></tr>
    <tr><td>{environment}</td><td style="font-family:monospace">{target}</td>
        <td>{identifier}</td></tr>
    </table>

    <h3>Detalhes</h3>
    <p>{desc}</p>

    <h3>Evidências</h3>"""

    if steps:
        for step in sorted(steps, key=lambda s: s.get("step_number", 0)):
            fig_counter += 1
            out += _render_evidence_step(step, fig_counter)
    elif evidence_raw:
        fig_counter += 1
        out += f"""<div class="evidence-block">
          <div class="evidence-header"><span>Evidência coletada</span></div>
          <div class="evidence-output">{evidence_raw}</div>
        </div>
        <p class="figure-caption">Figura {fig_counter} — Evidência de {title}</p>"""

    out += f"""
    <h3>Impacto</h3>
    <p>{business_impact}</p>

    <h3>Recomendações</h3>"""

    if recommendation:
        rec_items = recommendation.split("\n")
        for i, item in enumerate(rec_items, 1):
            item = item.strip()
            if item:
                out += f"<p><strong>{i}.</strong> {_h(item)}</p>\n"
    else:
        out += "<p>A definir conforme análise do ambiente.</p>"

    if purple:
        out += _render_purple_team(purple)
    else:
        out += _render_purple_team({
            "vulnerable_protocol": "A identificar",
            "correction": "Aplicar as recomendações descritas acima.",
            "mitigation": "Implementar controles compensatórios enquanto a correção definitiva não é aplicada.",
            "detection": "Monitorar tentativas de exploração via SIEM/EDR.",
            "recommended_tech": "SIEM, EDR/MDR, Hardening baseline",
        })

    out += "</div>"
    return out, fig_counter


# ── Section 8: Conclusion ─────────────────────────────────────────
def _section_conclusion(findings: list) -> str:
    crit = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
    high = sum(1 for f in findings if f.get("severity", "").lower() == "high")
    total = len(findings)

    return f"""
    <div class="section-break">
    <h1>8. Conclusão e Plano de Ação Estratégico</h1>
    <p>O assessment identificou <strong>{total} vulnerabilidades</strong> ({crit} críticas, {high} altas),
    demonstrando caminhos de ataque capazes de comprometer a infraestrutura avaliada.
    A prioridade estratégica deve ser interromper imediatamente as cadeias de ataque críticas
    e reduzir a superfície de movimento lateral.</p>

    <h2>8.1. Principais Impactos de Negócio</h2>
    <ul>
    <li>Comprometimento de credenciais privilegiadas, mecanismos de autenticação e infraestrutura de PKI.</li>
    <li>Exposição de dados sensíveis, com risco regulatório (LGPD/ANPD).</li>
    <li>Risco de indisponibilidade ou manipulação de sistemas críticos, servidores e dispositivos conectados.</li>
    </ul>

    <h2>8.2. Próximos Passos Recomendados</h2>
    <h3>Curto Prazo (Correção e Hardening)</h3>
    <ul>
    <li>Corrigir imediatamente todos os achados de severidade crítica.</li>
    <li>Rotacionar credenciais privilegiadas; remover persistências e revisar grupos administrativos.</li>
    <li>Desabilitar protocolos legados, exigir SMB Signing, NLA e hardening de serviços.</li>
    </ul>

    <h3>Médio e Longo Prazo</h3>
    <ul>
    <li>Reestruturar contas de serviço, aplicar tiering administrativo, gMSA e menor privilégio.</li>
    <li>Instituir ciclo contínuo de gestão de vulnerabilidades, hardening e detecção de TTPs MITRE ATT&amp;CK.</li>
    <li>Reteste de validação das correções com priorização por criticidade.</li>
    </ul>

    <h3>Plano de Ação em Três Camadas</h3>
    <p>O tratamento é organizado em três camadas de ação, aplicáveis a cada oportunidade de melhoria:</p>
    <table>
    <tr><th>Camada</th><th>Descrição</th><th>Objetivo</th></tr>
    <tr><td><strong>Correção definitiva</strong></td>
        <td>Elimina a causa raiz da exposição.</td>
        <td>Remover o vetor de ataque permanentemente.</td></tr>
    <tr><td><strong>Mitigação</strong></td>
        <td>Reduz a probabilidade ou impacto enquanto a correção não é concluída.</td>
        <td>Controle compensatório temporário.</td></tr>
    <tr><td><strong>Detecção</strong></td>
        <td>Monitora a tentativa de exploração, conectando-se às capacidades de SOC/Blue Team.</td>
        <td>Telemetria e resposta em caso de exploração.</td></tr>
    </table>
    </div>"""


# ── Section 9: References ─────────────────────────────────────────
def _section_references() -> str:
    return """
    <div class="section-break">
    <h1>9. Referências</h1>
    <ul>
    <li><strong>PTES</strong> — Penetration Testing Execution Standard.
        <a href="http://www.pentest-standard.org/">http://www.pentest-standard.org/</a></li>
    <li><strong>MITRE ATT&amp;CK</strong> — Enterprise Matrix.
        <a href="https://attack.mitre.org/">https://attack.mitre.org/</a></li>
    <li><strong>OWASP</strong> — Top 10, ASVS e WSTG.
        <a href="https://owasp.org/">https://owasp.org/</a></li>
    <li><strong>OSSTMM</strong> — Open Source Security Testing Methodology Manual.
        <a href="https://www.isecom.org/OSSTMM.3.pdf">https://www.isecom.org/OSSTMM.3.pdf</a></li>
    <li><strong>NIST SP 800-115</strong> — Technical Guide to Information Security Testing.
        <a href="https://csrc.nist.gov/publications/detail/sp/800-115/final">csrc.nist.gov</a></li>
    <li><strong>NIST SP 800-63B</strong> — Digital Identity Guidelines.
        <a href="https://pages.nist.gov/800-63-3/sp800-63b.html">pages.nist.gov</a></li>
    <li><strong>CIS Controls v8</strong> — Center for Internet Security.
        <a href="https://www.cisecurity.org/controls/v8">cisecurity.org</a></li>
    <li><strong>CVSS 3.1</strong> — Common Vulnerability Scoring System.
        <a href="https://www.first.org/cvss/">first.org/cvss</a></li>
    <li><strong>SpecterOps</strong> — Certified Pre-Owned: Abusing Active Directory Certificate Services.</li>
    <li><strong>Microsoft</strong> — Active Directory Certificate Services Security Guide.</li>
    </ul>
    </div>"""


# ── Section 10: Contacts ──────────────────────────────────────────
def _section_contacts() -> str:
    return f"""
    <div class="section-break" style="text-align:center;padding:60px 40px">
      <div style="width:80px;height:80px;background:{RED};border-radius:12px;
           display:inline-flex;align-items:center;justify-content:center;margin-bottom:24px">
        <span style="color:{WHITE};font-family:'Arial Black',sans-serif;font-size:28pt;
              font-weight:900;letter-spacing:-1px">1<span style="font-size:16pt">ST</span></span>
      </div>
      <div style="font-family:'Aptos Display',sans-serif;font-size:18pt;font-weight:700;
           color:{GRAPHITE};margin-bottom:4px">
        <span style="color:{RED}">security</span><span style="color:{SLATE}">first</span>
      </div>
      <div style="font-size:10pt;color:#94a3b8;margin-bottom:40px">
        SOC &amp; Infraestrutura
      </div>
      <div style="display:flex;justify-content:center;gap:60px;margin-top:40px;text-align:center">
        <div>
          <div style="font-weight:600;color:{GRAPHITE}">SOC / Infraestrutura</div>
          <div style="font-size:10pt;color:{SLATE}">Gerência de Operações</div>
        </div>
      </div>
      <div style="margin-top:40px;border-top:2px solid {RED};padding-top:16px;font-size:10pt;color:#94a3b8">
        SECURITYFIRST<br>www.securityfirst.com.br
      </div>
    </div>"""


# ── Main Generator ─────────────────────────────────────────────────
def generate_professional_report(
    engagement: dict,
    findings: list[dict],
    services: list[dict] | None = None,
    attack_chains: list[dict] | None = None,
    purple_teams: list[dict] | None = None,
    defense_caps: list[dict] | None = None,
    host_info: dict | None = None,
    exploitation_steps: dict[int, list[dict]] | None = None,
) -> str:
    """
    Generate a full professional pentest report in HTML.

    Parameters
    ----------
    engagement : dict with keys: id, name, client, contract_ref, status,
                 scope_targets, rules_of_engagement, created_at, etc.
    findings : list of dicts, each with: id, title, severity, description,
               evidence, target, tool_used, cve, cvss, recommendation,
               mitre_technique, environment, business_impact, etc.
    services : list of dicts (host, port, protocol, version, banner, risk).
    attack_chains : list of dicts (chain_id, steps, initial_access, impact).
    purple_teams : list of dicts (finding_id, vulnerable_protocol,
                   correction, mitigation, detection, recommended_tech).
    defense_caps : list of dicts (description, category).
    host_info : dict keyed by IP with hostname, fqdn, os, etc.
    exploitation_steps : dict keyed by finding_id, each a list of dicts
                         (step_number, command, output, description, caption).
    """
    services = services or []
    attack_chains = attack_chains or []
    purple_teams = purple_teams or []
    defense_caps = defense_caps or []
    host_info = host_info or {}
    exploitation_steps = exploitation_steps or {}

    purple_map: dict[int, dict] = {}
    for pt in purple_teams:
        fid = pt.get("finding_id")
        if fid is not None:
            purple_map[fid] = pt

    prefix = _make_prefix(engagement.get("client", "SF1"))
    sorted_findings = sorted(findings, key=lambda f: f.get("cvss", 0) or 0, reverse=True)

    # Build findings section
    findings_html = '<div class="section-break"><h1>7. Achados Detalhados</h1></div>\n'
    fig_counter = 0
    for idx, finding in enumerate(sorted_findings, 1):
        fid = finding.get("id", idx)
        steps = exploitation_steps.get(fid, [])
        purple = purple_map.get(fid)
        section, fig_counter = _render_finding(
            finding, idx, prefix, steps, purple, fig_counter
        )
        findings_html += section + "\n"

    report = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Relatório Pentest — {_h(engagement.get('client', ''))}</title>
<style>{REPORT_CSS}</style>
</head>
<body>

<div class="page-header">SecurityFirst — SOC &amp; Infraestrutura</div>
<div class="page-footer">DOCUMENTO CONFIDENCIAL — Página <span class="page-num"></span></div>

{_cover(engagement)}
{_toc(len(sorted_findings))}
{_section_methodology()}
{_section_objective(engagement)}
{_section_scope(engagement)}
{_section_executive_summary(sorted_findings, engagement)}
{_section_risk_summary(sorted_findings, defense_caps)}
{_section_cvss_matrix()}
{findings_html}
{_section_conclusion(sorted_findings)}
{_section_references()}
{_section_contacts()}

</body>
</html>"""
    return report


# ── Route helper (for FastAPI integration) ─────────────────────────
async def report_route(eid: int, db) -> str:
    """Fetch all data for engagement *eid* and generate the professional report."""
    cursor = await db.execute(
        "SELECT * FROM engagements WHERE id = ?", (eid,)
    )
    eng = await cursor.fetchone()
    if not eng:
        return "<h1>Engagement not found</h1>"
    engagement = dict(eng)

    cursor = await db.execute(
        "SELECT * FROM findings WHERE engagement_id = ? ORDER BY cvss DESC", (eid,)
    )
    findings = [dict(r) for r in await cursor.fetchall()]

    # Services (if table exists)
    services = []
    try:
        cursor = await db.execute(
            "SELECT * FROM services WHERE engagement_id = ?", (eid,)
        )
        services = [dict(r) for r in await cursor.fetchall()]
    except Exception:
        pass

    # Attack chains
    attack_chains = []
    try:
        cursor = await db.execute(
            "SELECT * FROM attack_chains WHERE engagement_id = ?", (eid,)
        )
        attack_chains = [dict(r) for r in await cursor.fetchall()]
    except Exception:
        pass

    # Purple team analyses
    purple_teams = []
    try:
        cursor = await db.execute(
            "SELECT * FROM purple_team WHERE engagement_id = ?", (eid,)
        )
        purple_teams = [dict(r) for r in await cursor.fetchall()]
    except Exception:
        pass

    # Defense capabilities
    defense_caps = []
    try:
        cursor = await db.execute(
            "SELECT * FROM defense_capabilities WHERE engagement_id = ?", (eid,)
        )
        defense_caps = [dict(r) for r in await cursor.fetchall()]
    except Exception:
        pass

    # Host info
    cursor = await db.execute(
        "SELECT * FROM host_info WHERE engagement_id = ?", (eid,)
    )
    host_rows = [dict(r) for r in await cursor.fetchall()]
    host_info = {h["ip"]: h for h in host_rows}

    # Exploitation steps
    exploitation_steps: dict[int, list[dict]] = {}
    try:
        cursor = await db.execute(
            "SELECT * FROM exploitation_steps WHERE finding_id IN "
            "(SELECT id FROM findings WHERE engagement_id = ?) "
            "ORDER BY finding_id, step_number", (eid,)
        )
        for row in await cursor.fetchall():
            r = dict(row)
            fid = r["finding_id"]
            exploitation_steps.setdefault(fid, []).append(r)
    except Exception:
        pass

    return generate_professional_report(
        engagement=engagement,
        findings=findings,
        services=services,
        attack_chains=attack_chains,
        purple_teams=purple_teams,
        defense_caps=defense_caps,
        host_info=host_info,
        exploitation_steps=exploitation_steps,
    )
