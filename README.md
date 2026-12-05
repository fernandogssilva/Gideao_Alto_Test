# Gideao Alto Test

**Advanced Penetration Testing Platform** — SecurityFirst SOC & Infrastructure

> *"Gideao tested and selected his 300 warriors. This platform tests and validates your defenses."*

## Overview

Gideao Alto Test is a professional penetration testing platform designed for internal red team operations, vulnerability assessment, and security posture validation. It combines automated scanning, manual exploitation workflows, AI-guided offensive operations, and professional report generation in a single web-based interface.

### Key Features

- **Executive Dashboard** — Real-time risk metrics, severity distribution, MITRE ATT&CK heatmap, kill chain visualization
- **Asset Inventory** — Comprehensive host, service, and protocol discovery with risk classification
- **Active Directory Analysis** — BloodHound-style attack path visualization, privilege mapping, Kerberos/ADCS analysis
- **Vulnerability Management** — CVE tracking, CVSS 3.1 scoring, exploitability assessment
- **Exploitation Engine** — Step-by-step attack chains with evidence collection and proof of compromise
- **Purple Team Tracking** — Correction, mitigation, and detection status per finding with three-layer remediation plan
- **AI Offensive Advisor** — Context-aware exploitation guidance with playbooks for ADCS, Kerberos, NTLM, SMB, and AD attacks
- **Professional Reports** — PTES/MITRE ATT&CK-aligned reports with executive summary, technical findings, and Purple Team analysis

### Architecture

```
FastAPI + SQLite + aiosqlite
Single-file SPA (no external dependencies)
Local AI engine (rule-based, no external API calls)
MCP server integration (lateral movement, privesc, exploit intel, vuln management)
```

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the platform
python run.py

# Access at http://127.0.0.1:8470
# Default credentials: admin / ChangeMe!2026#Gideao
# Set GIDEAO_ADMIN_PW env var to override the default password
```

## Methodology

The platform follows established penetration testing frameworks:

| Framework | Usage |
|-----------|-------|
| **PTES** | Execution phases (Recon → Exploitation → Post-Exploitation) |
| **MITRE ATT&CK** | Technique/tactic mapping for every finding |
| **OWASP** | Web application testing guidelines |
| **OSSTMM** | Attack surface measurement |
| **NIST SP 800-115** | Security assessment planning |

## Report Model

Reports follow the professional pentest report structure with:

- Methodology and scope definition
- Executive summary with business impact
- Risk matrix (CVSS 3.1 × Probability × Impact)
- Detailed findings with step-by-step exploitation evidence
- Purple Team analysis per finding (Correction / Mitigation / Detection)
- Three-layer remediation action plan
- Defense capabilities assessment

## Project Structure

```
app/
  main.py              — FastAPI application + API endpoints
  database.py          — SQLite schema + migrations
  models.py            — Pydantic data models
  auth.py              — OAuth2 authentication
  report_gen.py        — Legacy report generator
  report_gen_v2.py     — Professional report generator (RHP model)
  red_team_engine.py   — Attack trees, kill chains, MITRE mapping
  ai_offensive.py      — AI exploitation guidance + playbooks
  hexstrike.py         — Active Directory attack phases
  netreaper.py         — Network discovery phases
  chain_engine.py      — Autonomous attack chain runner
  vuln_analyzer.py     — Vulnerability analysis engine
  templates/
    dashboard.html     — Multi-view SPA frontend
mcp_servers/           — Specialist MCP servers
  lateral_movement.py
  privesc_analysis.py
  vuln_management.py
  exploit_advisor.py
```

## Security Notice

This platform is designed for **authorized security testing only**. Use exclusively within:
- Contracted penetration testing engagements
- Internal red team exercises with written authorization
- Security research in controlled lab environments
- CTF competitions

Unauthorized use against systems you do not own or have explicit permission to test is illegal.

## License

Proprietary — SecurityFirst. Internal use only.

---

**SecurityFirst** — SOC & Infrastructure  
Advanced Penetration Testing Platform v2.0
