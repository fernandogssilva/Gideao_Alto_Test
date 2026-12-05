"""
Report Generator — produces executive and technical HTML reports.
Architecture ref: Blueprint Layer 9 (Report — compliance-ready, evidence chain).
"""
from __future__ import annotations
import html
import json
from datetime import datetime, timezone
from app.compliance import compliance_report, OWASP_TOP10
from app.red_team_engine import (
    build_attack_tree, map_kill_chain, analyze_lateral_paths,
    assess_privesc_paths, compute_business_impact,
    estimate_remediation, map_mitre_techniques, generate_attack_narrative,
    MITRE_TECHNIQUES,
)


def _h(text: str) -> str:
    return html.escape(str(text))


def _severity_color(sev: str) -> str:
    return {
        "critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b",
        "low": "#3b82f6", "info": "#6b7280",
    }.get(sev, "#6b7280")


def _severity_badge(sev: str) -> str:
    color = _severity_color(sev)
    return (f'<span style="display:inline-block;padding:2px 10px;border-radius:4px;'
            f'font-size:11px;font-weight:700;color:#fff;background:{color};'
            f'text-transform:uppercase">{_h(sev)}</span>')


def _render_task_evidence(task: dict) -> str:
    tool = _h(task.get("tool", ""))
    target = _h(task.get("target", ""))
    args = task.get("arguments", [])
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except (json.JSONDecodeError, ValueError):
            args = [args]
    args_str = " ".join(str(a) for a in args) if args else ""
    output = task.get("output", "") or ""
    exit_code = task.get("exit_code", 0)
    duration = task.get("completed_at", "")

    output_lines = output[:3000]
    if len(output) > 3000:
        output_lines += "\n... [truncated]"

    status_color = "#10b981" if exit_code == 0 else "#ef4444"
    status_text = "SUCCESS" if exit_code == 0 else f"FAILED (exit {exit_code})"

    return f"""
    <div style="margin-bottom:20px;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden">
      <div style="background:#1e293b;color:#e2e8f0;padding:8px 16px;font-size:13px;
                   display:flex;justify-content:space-between;align-items:center">
        <span style="font-weight:700">{tool} → {target}</span>
        <span style="color:{status_color};font-weight:600">{status_text}</span>
      </div>
      <div style="background:#0f172a;color:#94a3b8;padding:12px 16px;font-family:'Cascadia Code','Consolas',monospace;
                   font-size:11px;line-height:1.5">
        <div style="color:#38bdf8;margin-bottom:4px">$ {tool} {_h(args_str)} {target}</div>
      </div>
      <div style="background:#0f172a;color:#cbd5e1;padding:0 16px 12px;font-family:'Cascadia Code','Consolas',monospace;
                   font-size:11px;line-height:1.4;white-space:pre-wrap;max-height:400px;overflow-y:auto;
                   border-top:1px solid #1e293b">{_h(output_lines)}</div>
    </div>
    """


def _endpoint_badge(target: str, host_info: dict) -> str:
    """Render endpoint details block: IP, hostname, FQDN, NetBIOS, domain, OS."""
    info = host_info.get(target, {})
    if not info:
        return f'<span style="font-family:monospace;font-weight:600">{_h(target)}</span>'

    parts = [f'<span style="font-family:monospace;font-weight:700;font-size:14px">{_h(target)}</span>']
    hostname = info.get("hostname", "")
    fqdn = info.get("fqdn", "")
    netbios = info.get("netbios", "")
    domain = info.get("domain", "")
    os_info = info.get("os", "")

    details = []
    if fqdn:
        details.append(f'FQDN: <strong>{_h(fqdn)}</strong>')
    elif hostname:
        details.append(f'Hostname: <strong>{_h(hostname)}</strong>')
    if netbios:
        details.append(f'NetBIOS: <strong>{_h(netbios)}</strong>')
    if domain:
        details.append(f'Domínio: <strong>{_h(domain)}</strong>')
    if os_info:
        details.append(f'SO: <strong>{_h(os_info)}</strong>')

    if details:
        parts.append(
            '<div style="font-size:12px;color:#4b5563;margin-top:2px">'
            + " · ".join(details)
            + '</div>'
        )
    return "\n".join(parts)


def _build_redteam_sections(
    findings: list[dict],
    tasks: list[dict],
    host_info: dict | None = None,
) -> str:
    if host_info is None:
        host_info = {}
    import re as _re

    services: list[dict] = []
    services_map: dict[str, list[dict]] = {}
    for t in tasks:
        output = t.get("output", "") or ""
        target = t.get("target", "")
        for m in _re.finditer(r"(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?", output):
            svc = {
                "port": int(m.group(1)), "service": m.group(2),
                "version": (m.group(3) or "").strip(), "host": target,
            }
            services.append(svc)
            services_map.setdefault(target, []).append(svc)

    if not findings and not services:
        return ""

    impact = compute_business_impact(findings)
    remediation = estimate_remediation(findings)
    kill_chain = map_kill_chain(findings)
    mitre_map = map_mitre_techniques(findings)
    narrative = generate_attack_narrative(findings, services, host_info)
    lateral = analyze_lateral_paths(services_map, host_info)
    privesc = assess_privesc_paths(services, findings)

    sections: list[str] = []

    # ── 8. Business Impact ──
    grade_color = {
        "CRÍTICO": "#ef4444", "ALTO": "#f97316", "MODERADO": "#f59e0b",
        "BAIXO": "#3b82f6", "MÍNIMO": "#10b981",
    }.get(impact.grade, "#6b7280")

    risk_items = "".join(
        f'<li style="margin:4px 0">{_h(r)}</li>' for r in impact.top_risks
    )

    sections.append(f"""
<h2>8. Impacto de Negócio</h2>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin:12px 0">
  <div style="border:1px solid #e5e5e5;border-radius:8px;padding:16px;background:#fafafa">
    <div style="text-align:center;margin-bottom:12px">
      <div style="font-size:48px;font-weight:900;color:{grade_color}">{impact.overall:.0f}</div>
      <div style="font-size:11px;color:#666;text-transform:uppercase;font-weight:600">Score Geral</div>
      <div style="display:inline-block;padding:4px 16px;border-radius:6px;color:#fff;
                  background:{grade_color};font-weight:800;font-size:14px;margin-top:6px">{impact.grade}</div>
    </div>
    <table style="width:100%;font-size:13px">
      <tr><td style="font-weight:600">Financeiro</td><td style="text-align:right">{impact.financial:.0f}/100</td></tr>
      <tr><td style="font-weight:600">Reputacional</td><td style="text-align:right">{impact.reputational:.0f}/100</td></tr>
      <tr><td style="font-weight:600">Operacional</td><td style="text-align:right">{impact.operational:.0f}/100</td></tr>
      <tr><td style="font-weight:600">Regulatório</td><td style="text-align:right">{impact.regulatory:.0f}/100</td></tr>
    </table>
  </div>
  <div style="border:1px solid #e5e5e5;border-radius:8px;padding:16px;background:#fafafa">
    <h3 style="margin:0 0 8px 0;font-size:14px">Riscos Principais</h3>
    <ul style="margin:0;padding-left:20px;font-size:13px">{risk_items}</ul>
    <p style="margin-top:12px;font-size:12px;color:#4b5563">{_h(impact.summary)}</p>
  </div>
</div>
""")

    # ── 9. Kill Chain ──
    kc_rows = ""
    for step in kill_chain:
        techs = ", ".join(step.techniques[:3])
        tools = ", ".join(step.tools[:3])
        kc_rows += f"""
        <tr>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;text-align:center;font-weight:700;
                     font-size:18px;color:#e63946">{step.phase_number}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600">{_h(step.phase)}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(step.description[:120])}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:11px">{_h(techs)}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(tools)}</td>
        </tr>"""

    sections.append(f"""
<h2>9. Kill Chain — Cadeia de Ataque</h2>
<p style="font-size:13px;color:#4b5563;margin-bottom:8px">
  Mapeamento das fases de ataque segundo o Lockheed Martin Cyber Kill Chain.</p>
<table>
  <thead>
    <tr><th>#</th><th>Fase</th><th>Descrição</th><th>MITRE</th><th>Ferramentas</th></tr>
  </thead>
  <tbody>{kc_rows}</tbody>
</table>
""")

    # ── 10. MITRE ATT&CK ──
    mitre_rows = ""
    for tid, finding_idxs in sorted(mitre_map.items()):
        tech_data = MITRE_TECHNIQUES.get(tid, {})
        tactic = tech_data.get("tactic", "")
        technique = tech_data.get("technique", "")
        count = len(finding_idxs)
        mitre_rows += f"""
        <tr>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-weight:700">{_h(tid)}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(tactic)}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600">{_h(technique)}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;text-align:center">{count}</td>
        </tr>"""

    sections.append(f"""
<h2>10. Cobertura MITRE ATT&CK</h2>
<p style="font-size:13px;color:#4b5563;margin-bottom:8px">
  {len(mitre_map)} técnicas mapeadas a partir dos achados do teste de intrusão.</p>
<table>
  <thead>
    <tr><th>ID</th><th>Tática</th><th>Técnica</th><th>Achados</th></tr>
  </thead>
  <tbody>{mitre_rows}</tbody>
</table>
""")

    # ── 11. Lateral Movement & PrivEsc ──
    if lateral or privesc:
        lat_rows = ""
        for lp in lateral[:10]:
            lat_rows += f"""
            <tr>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:12px">{_h(lp.source_host)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;text-align:center;font-size:14px">→</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:12px">{_h(lp.target_host)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(lp.method[:60])}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb">{_severity_badge(lp.risk)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:11px">{_h(lp.mitre_technique)}</td>
            </tr>"""

        priv_rows = ""
        for pp in privesc[:10]:
            priv_rows += f"""
            <tr>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:12px">{_h(pp.host)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(pp.current_level)} → {_h(pp.target_level)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(pp.method[:60])}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(pp.cve or '-')}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(pp.probability)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:11px">{_h(pp.mitre_technique)}</td>
            </tr>"""

        sections.append(f"""
<h2>11. Movimentação Lateral e Escalação de Privilégios</h2>
{'<h3>Caminhos de Movimentação Lateral</h3>' + chr(10) + '<table><thead><tr><th>Origem</th><th></th><th>Destino</th><th>Método</th><th>Risco</th><th>MITRE</th></tr></thead><tbody>' + lat_rows + '</tbody></table>' if lat_rows else ''}
{'<h3>Vetores de Escalação de Privilégios</h3>' + chr(10) + '<table><thead><tr><th>Host</th><th>Escalação</th><th>Método</th><th>CVE</th><th>Probabilidade</th><th>MITRE</th></tr></thead><tbody>' + priv_rows + '</tbody></table>' if priv_rows else ''}
""")

    # ── 12. Remediation Roadmap ──
    if remediation:
        rem_rows = ""
        total_hours = 0
        for idx, item in enumerate(remediation[:20], 1):
            total_hours += item.effort_hours
            p_color = {1: "#ef4444", 2: "#f97316", 3: "#f59e0b", 4: "#3b82f6"}.get(item.priority, "#6b7280")
            rem_rows += f"""
            <tr>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;text-align:center;
                         font-weight:700;color:{p_color}">P{item.priority}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb">{_severity_badge(item.severity)}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px;font-weight:600">{_h(item.finding_title[:60])}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(item.action[:80])}</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;text-align:center">{item.effort_hours:.0f}h</td>
              <td style="padding:6px;border-bottom:1px solid #e5e7eb;font-size:12px">{_h(item.complexity)}</td>
            </tr>"""

        sections.append(f"""
<h2>12. Roadmap de Remediação</h2>
<p style="font-size:13px;color:#4b5563;margin-bottom:8px">
  Esforço total estimado: <strong>{total_hours:.0f} horas</strong> ({len(remediation)} ações)</p>
<table>
  <thead>
    <tr><th>Prior.</th><th>Sev.</th><th>Vulnerabilidade</th><th>Ação</th><th>Esforço</th><th>Complexidade</th></tr>
  </thead>
  <tbody>{rem_rows}</tbody>
</table>
""")

    # ── 13. Attack Narrative ──
    import re as _re2
    narrative_html = narrative.replace("\n\n", "</p><p>").replace("\n- ", "<br>• ").replace("\n", "<br>")
    narrative_html = _re2.sub(r"##\s*(.*?)(?=<)", r"<h3>\1</h3>", narrative_html)
    narrative_html = _re2.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", narrative_html)

    sections.append(f"""
<h2>13. Narrativa de Ataque</h2>
<div style="background:#fafafa;border:1px solid #e5e5e5;border-radius:8px;padding:20px;
            font-size:13px;line-height:1.7">{narrative_html}</div>
""")

    return "\n".join(sections)


def generate_executive_report(
    engagement: dict,
    findings: list[dict],
    risk_score: dict,
    mitre_coverage: dict,
    tasks: list[dict],
    chain_progress: dict | None = None,
    host_info: dict | None = None,
) -> str:
    """Generate a full HTML executive + technical report."""
    if host_info is None:
        host_info = {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    name = _h(engagement.get("name", "Engagement"))
    client = _h(engagement.get("client", ""))

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = f.get("severity", "info")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    total_findings = len(findings)
    total_tasks = len(tasks)
    tasks_ok = sum(1 for t in tasks if t.get("status") == "completed")
    coverage_pct = mitre_coverage.get("coverage_pct", 0)
    score = risk_score.get("score", 0)
    grade = risk_score.get("grade", "N/A")
    score_color = risk_score.get("color", "#6b7280")
    score_label = risk_score.get("label", "")

    comp = compliance_report(findings)

    findings_sorted = sorted(
        findings,
        key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
            f.get("severity", "info"), 5
        ),
    )

    finding_rows = ""
    for i, f in enumerate(findings_sorted, 1):
        tgt = f.get("target", "")
        hi = host_info.get(tgt, {})
        endpoint_name = hi.get("fqdn") or hi.get("hostname") or tgt
        finding_rows += f"""
        <tr>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">{i}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_severity_badge(f.get('severity','info'))}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600">{_h(f.get('title',''))}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">
            <span style="font-family:monospace;font-weight:600">{_h(endpoint_name)}</span>
            <div style="font-size:11px;color:#6b7280">{_h(tgt)}</div>
          </td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(f.get('cve','') or '-')}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">{(f.get('cvss') or 0):.1f}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(f.get('tool_used',''))}</td>
        </tr>"""

    owasp_rows = ""
    for cat in comp["categories"]:
        status_icon = {"fail": "FAIL", "warn": "WARN", "pass": "PASS"}.get(cat["status"], "?")
        status_color = {"fail": "#ef4444", "warn": "#f59e0b", "pass": "#10b981"}.get(cat["status"], "#6b7280")
        pci = ", ".join(cat.get("pci_dss", [])) or "-"
        owasp_rows += f"""
        <tr>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(cat['id'])}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-weight:600">{_h(cat['name'])}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;text-align:center">{cat['findings_count']}</td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;text-align:center">
            <span style="color:{status_color};font-weight:700">{status_icon}</span>
          </td>
          <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-size:11px">{_h(pci)}</td>
        </tr>"""

    finding_details = ""
    for i, f in enumerate(findings_sorted, 1):
        tgt = f.get("target", "")
        finding_details += f"""
        <div style="border:1px solid #e5e7eb;border-radius:8px;padding:16px;margin-bottom:16px;
                     border-left:4px solid {_severity_color(f.get('severity','info'))}">
          <h4 style="margin:0 0 8px 0">F-{i:03d}: {_h(f.get('title',''))}</h4>
          <div style="background:#f1f5f9;border-radius:6px;padding:10px 14px;margin-bottom:10px">
            <div style="font-size:12px;color:#64748b;font-weight:600;margin-bottom:4px">ENDPOINT AFETADO</div>
            {_endpoint_badge(tgt, host_info)}
          </div>
          <table style="width:100%;font-size:13px;margin-bottom:8px">
            <tr><td style="width:120px;font-weight:600">Severity</td><td>{_severity_badge(f.get('severity','info'))}</td></tr>
            <tr><td style="font-weight:600">CVE</td><td>{_h(f.get('cve','') or 'N/A')}</td></tr>
            <tr><td style="font-weight:600">CVSS</td><td>{(f.get('cvss') or 0):.1f}</td></tr>
            <tr><td style="font-weight:600">CWE</td><td>{_h(f.get('cwe','') or 'N/A')}</td></tr>
            <tr><td style="font-weight:600">Tool</td><td>{_h(f.get('tool_used',''))}</td></tr>
            <tr><td style="font-weight:600">Confidence</td><td>{_h(f.get('confidence',''))}</td></tr>
            <tr><td style="font-weight:600">OWASP</td><td>{_h(f.get('owasp_category','') or 'N/A')}</td></tr>
          </table>
          <p style="margin:4px 0"><strong>Description:</strong> {_h(f.get('description',''))}</p>
          <div style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:4px;padding:8px;
                       font-family:monospace;font-size:12px;margin:8px 0;white-space:pre-wrap;
                       max-height:200px;overflow-y:auto">{_h(f.get('evidence','')[:1000])}</div>
          <p style="margin:4px 0;color:#059669"><strong>Recommendation:</strong> {_h(f.get('recommendation',''))}</p>
        </div>"""

    endpoint_rows = ""
    if host_info:
        for ip, hi in sorted(host_info.items()):
            vuln_count = sum(1 for f in findings if f.get("target") == ip)
            sev_max = "info"
            for f in findings:
                if f.get("target") == ip:
                    s = f.get("severity", "info")
                    if {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(s, 5) < \
                       {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(sev_max, 5):
                        sev_max = s
            endpoint_rows += f"""
            <tr>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-weight:700">{_h(ip)}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(hi.get('hostname','') or '-')}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(hi.get('fqdn','') or '-')}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(hi.get('netbios','') or '-')}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(hi.get('domain','') or '-')}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_h(hi.get('os','') or '-')}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb;text-align:center">{vuln_count}</td>
              <td style="padding:8px;border-bottom:1px solid #e5e7eb">{_severity_badge(sev_max) if vuln_count else '-'}</td>
            </tr>"""

    endpoint_section = ""
    if endpoint_rows:
        endpoint_section = f"""
<h2>2. Inventário de Endpoints</h2>
<table>
  <thead>
    <tr>
      <th>IP</th><th>Hostname</th><th>FQDN</th><th>NetBIOS</th>
      <th>Domínio</th><th>Sistema Operacional</th><th>Vulns</th><th>Risco</th>
    </tr>
  </thead>
  <tbody>{endpoint_rows}</tbody>
</table>
"""

    elapsed = ""
    if chain_progress:
        secs = chain_progress.get("elapsed_seconds", 0)
        mins = int(secs // 60)
        elapsed = f"<p><strong>Duration:</strong> {mins}m {int(secs % 60)}s</p>"

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pentest Report — {name}</title>
<style>
  *{{margin:0;padding:0;box-sizing:border-box}}
  body{{font-family:'Aptos','Segoe UI',Arial,sans-serif;color:#2d2d2d;line-height:1.6;padding:40px;background:#fff}}
  .page{{max-width:900px;margin:0 auto}}
  h1{{font-size:28px;margin-bottom:4px;color:#2d2d2d;font-weight:700}}
  h2{{font-size:20px;margin:32px 0 12px;padding-bottom:6px;border-bottom:3px solid #e63946;color:#2d2d2d;font-weight:700}}
  h3{{font-size:16px;margin:20px 0 8px;color:#2d2d2d}}
  table{{width:100%;border-collapse:collapse;margin:12px 0}}
  th{{text-align:left;padding:8px;background:#f5f5f5;border-bottom:2px solid #e63946;font-size:12px;text-transform:uppercase;color:#2d2d2d;font-weight:700}}
  td{{padding:8px;border-bottom:1px solid #e5e5e5;font-size:13px}}
  .stat-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin:16px 0}}
  .stat-card{{text-align:center;padding:16px;border-radius:8px;border:1px solid #e5e5e5;background:#fafafa}}
  .stat-card .value{{font-size:32px;font-weight:800}}
  .stat-card .label{{font-size:12px;color:#666;text-transform:uppercase;font-weight:600}}
  .risk-gauge{{display:flex;align-items:center;gap:16px;padding:20px;border-radius:8px;border:1px solid #e5e5e5;margin:16px 0;background:#fafafa}}
  .risk-gauge .score{{font-size:48px;font-weight:900}}
  .risk-gauge .grade{{font-size:36px;font-weight:800;padding:4px 16px;border-radius:8px;color:#fff}}
  .sf-header{{background:#2d2d2d;color:#fff;padding:24px 32px;border-radius:8px;margin-bottom:32px;display:flex;justify-content:space-between;align-items:center}}
  .sf-header .brand{{display:flex;align-items:center;gap:16px}}
  .sf-header .brand svg{{width:48px;height:48px}}
  .sf-header .title{{text-align:right}}
  .sf-header .title h1{{color:#fff;margin:0;font-size:24px}}
  .sf-header .title p{{color:#ccc;font-size:13px;margin:0}}
  .sf-banner{{background:linear-gradient(135deg,#e63946,#c1121f);color:#fff;padding:12px 24px;border-radius:6px;font-weight:700;font-size:14px;text-align:center;margin-bottom:24px;text-transform:uppercase;letter-spacing:1px}}
  .footer{{margin-top:48px;padding-top:16px;border-top:2px solid #2d2d2d;font-size:11px;color:#999;text-align:center}}
  .footer strong{{color:#e63946}}
  .conf{{background:#fff3cd;border:1px solid #ffc107;border-radius:6px;padding:8px 16px;font-size:11px;color:#856404;margin-top:8px;text-align:center}}
  @media print{{body{{padding:20px}}h2{{page-break-before:auto}}.sf-header{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}}}
</style>
</head>
<body>
<div class="page">

<div class="sf-header">
  <div class="brand">
    <svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <circle cx="24" cy="24" r="22" fill="none" stroke="#e63946" stroke-width="2.5"/>
      <path d="M24 10v28M14 24h20" stroke="#e63946" stroke-width="2" stroke-linecap="round"/>
      <circle cx="24" cy="24" r="8" fill="none" stroke="#fff" stroke-width="1.5"/>
      <circle cx="24" cy="24" r="3" fill="#e63946"/>
    </svg>
    <div>
      <div style="font-size:20px;font-weight:800;letter-spacing:1px">SECURITYFIRST</div>
      <div style="font-size:11px;color:#ccc;letter-spacing:2px">PENTEST REPORT</div>
    </div>
  </div>
  <div class="title">
    <h1>{name}</h1>
    <p>Client: {client}</p>
    <p>{now}</p>
  </div>
</div>

<div class="sf-banner">DOCUMENTO CONFIDENCIAL — DISTRIBUICAO RESTRITA</div>

<h2>1. Executive Summary</h2>
<div class="risk-gauge">
  <div>
    <div class="score" style="color:{score_color}">{score}</div>
    <div style="font-size:12px;color:#6b7280">Risk Score (0-100)</div>
  </div>
  <div class="grade" style="background:{score_color}">{grade}</div>
  <div>
    <p><strong>Risk Level:</strong> {_h(score_label)}</p>
    <p><strong>Total Findings:</strong> {total_findings}</p>
    <p><strong>MITRE Coverage:</strong> {coverage_pct}%</p>
    {elapsed}
  </div>
</div>

<div class="stat-grid">
  <div class="stat-card" style="border-left:4px solid #ef4444">
    <div class="value" style="color:#ef4444">{sev_counts['critical']}</div>
    <div class="label">Critical</div>
  </div>
  <div class="stat-card" style="border-left:4px solid #f97316">
    <div class="value" style="color:#f97316">{sev_counts['high']}</div>
    <div class="label">High</div>
  </div>
  <div class="stat-card" style="border-left:4px solid #f59e0b">
    <div class="value" style="color:#f59e0b">{sev_counts['medium']}</div>
    <div class="label">Medium</div>
  </div>
  <div class="stat-card" style="border-left:4px solid #3b82f6">
    <div class="value" style="color:#3b82f6">{sev_counts['low']}</div>
    <div class="label">Low</div>
  </div>
</div>

{endpoint_section}

<h2>3. Findings Summary</h2>
<table>
  <thead>
    <tr>
      <th>#</th><th>Severity</th><th>Title</th><th>Target</th><th>CVE</th><th>CVSS</th><th>Tool</th>
    </tr>
  </thead>
  <tbody>{finding_rows}</tbody>
</table>

<h2>4. OWASP Top 10 Compliance</h2>
<p>Compliance Score: <strong>{comp['summary']['compliance_score']}%</strong>
   ({comp['summary']['pass']} PASS / {comp['summary']['warn']} WARN / {comp['summary']['fail']} FAIL)</p>
<table>
  <thead>
    <tr><th>ID</th><th>Category</th><th>Findings</th><th>Status</th><th>PCI-DSS</th></tr>
  </thead>
  <tbody>{owasp_rows}</tbody>
</table>

<h2>5. Detailed Findings</h2>
{finding_details}

<h2>6. Command Execution Evidence</h2>
<p>Below is the execution log showing each command run, its arguments, and output (terminal screenshot).</p>
{"".join(_render_task_evidence(t) for t in tasks if t.get("status") == "completed")}

<h2>7. Methodology</h2>
<p>This assessment followed a phased approach aligned with PTES (Penetration Testing Execution Standard):</p>
<ol style="margin:8px 0 8px 24px">
  <li><strong>Reconnaissance</strong> — technology detection, fingerprinting (httpx, whatweb)</li>
  <li><strong>Port Scanning</strong> — service and OS detection (nmap)</li>
  <li><strong>Discovery</strong> — directory and file bruteforce (ffuf, gobuster, feroxbuster)</li>
  <li><strong>Vulnerability Scanning</strong> — CVE and misconfiguration detection (nuclei, nikto)</li>
  <li><strong>Targeted Testing</strong> — SQL injection, CMS-specific testing (sqlmap, wpscan)</li>
</ol>
<p>Tools executed: {tasks_ok}/{total_tasks} completed successfully.</p>
<p>MITRE ATT&CK coverage: {coverage_pct}% of tactics ({mitre_coverage.get('total_tactics',14)} total).</p>

{_build_redteam_sections(findings, tasks, host_info)}

<div class="footer">
  <p>Generated by <strong>SecurityFirst</strong> — Gideao AutoTest Platform</p>
  <p style="margin-top:4px"><strong>CONFIDENCIAL</strong> — Este documento contem informacoes sensiveis de seguranca.</p>
  <p>Distribuicao restrita ao pessoal autorizado.</p>
  <div class="conf">Este relatorio foi gerado automaticamente pela plataforma Gideao AutoTest. Os resultados devem ser validados por um analista de seguranca qualificado.</div>
</div>

</div>
</body>
</html>"""
