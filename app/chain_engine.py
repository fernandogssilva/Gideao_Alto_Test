"""
Chain Engine — Autonomous Attack Orchestration.
Implements the Planner-Executor-Perceptor pattern from the DATASEC blueprint.

The Chain Engine:
  1. Plans phases based on engagement scope
  2. Executes tools via the sandboxed tool_executor
  3. Parses output via the Perceptor (parsers.py)
  4. Feeds intelligence forward to decide next actions
  5. Auto-creates findings from parsed output
  6. Tracks budget and progress

Architecture ref: Blueprint Layers 2 (Orchestrator) + 7 (Validation).
"""
from __future__ import annotations
import asyncio
import json
import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.parsers import parse_tool_output, ParsedOutput, VulnFinding, evidence_hash
from app.tool_executor import execute_tool, is_killed
from app.scope_engine import build_allowlist, check_scope, ScopeViolation


@dataclass
class KnowledgeBase:
    """Accumulated intelligence across all phases."""
    hosts: set[str] = field(default_factory=set)
    services: list[dict] = field(default_factory=list)
    technologies: list[dict] = field(default_factory=list)
    paths: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    os_info: dict[str, str] = field(default_factory=dict)
    web_targets: set[str] = field(default_factory=set)
    db_targets: set[str] = field(default_factory=set)
    cms_detected: dict[str, str] = field(default_factory=dict)
    findings_hashes: set[str] = field(default_factory=set)

    def add_parsed(self, parsed: ParsedOutput):
        for h in parsed.hosts_discovered:
            self.hosts.add(h)
        for s in parsed.services:
            svc_dict = {"host": s.host, "port": s.port, "protocol": s.protocol,
                        "service": s.service, "version": s.version}
            if svc_dict not in self.services:
                self.services.append(svc_dict)
            if s.service in ("http", "https", "http-proxy"):
                scheme = "https" if s.service == "https" or s.port == 443 else "http"
                port_part = "" if s.port in (80, 443) else f":{s.port}"
                self.web_targets.add(f"{scheme}://{s.host}{port_part}")
            if s.service in ("mysql", "ms-sql-s", "ms-sql", "postgresql", "oracle"):
                self.db_targets.add(f"{s.host}:{s.port}")
        for t in parsed.technologies:
            td = {"name": t.name, "version": t.version, "category": t.category}
            if td not in self.technologies:
                self.technologies.append(td)
            name_lower = t.name.lower()
            if "wordpress" in name_lower:
                self.cms_detected[parsed.target] = "wordpress"
            elif "joomla" in name_lower:
                self.cms_detected[parsed.target] = "joomla"
            elif "drupal" in name_lower:
                self.cms_detected[parsed.target] = "drupal"
        for p in parsed.paths:
            pd = {"url": p.url, "path": p.path, "status": p.status_code}
            if pd not in self.paths:
                self.paths.append(pd)
        if parsed.os_detected:
            self.os_info[parsed.target] = parsed.os_detected
        for f in parsed.findings:
            fhash = hashlib.md5(
                f"{f.title}|{f.target}|{f.tool_used}".encode()
            ).hexdigest()
            if fhash not in self.findings_hashes:
                self.findings_hashes.add(fhash)
                self.findings.append({
                    "title": f.title, "severity": f.severity,
                    "description": f.description, "evidence": f.evidence,
                    "target": f.target, "tool_used": f.tool_used,
                    "cve": f.cve, "cvss": f.cvss, "cwe": f.cwe,
                    "recommendation": f.recommendation,
                    "confidence": f.confidence,
                    "owasp_category": f.owasp_category,
                    "template_id": f.template_id,
                })


@dataclass
class PhaseResult:
    phase: str
    tool: str
    target: str
    success: bool
    exit_code: int
    duration: float
    output_preview: str
    parsed: ParsedOutput | None = None
    error: str = ""


@dataclass
class ChainProgress:
    engagement_id: int
    status: str = "idle"  # idle, running, paused, completed, aborted
    current_phase: str = ""
    current_tool: str = ""
    current_target: str = ""
    phases_completed: list[str] = field(default_factory=list)
    total_tasks: int = 0
    tasks_completed: int = 0
    tasks_failed: int = 0
    findings_count: int = 0
    start_time: float = 0
    elapsed_seconds: float = 0
    phase_results: list[dict] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    knowledge: KnowledgeBase = field(default_factory=KnowledgeBase)


_active_chains: dict[int, ChainProgress] = {}


SMART_PHASES = [
    {
        "name": "recon",
        "description": "Reconnaissance — technology detection and fingerprinting",
        "tools": ["httpx", "whatweb"],
        "auto_approve": True,
        "condition": None,
    },
    {
        "name": "portscan",
        "description": "Port scanning — service and OS detection",
        "tools": ["nmap"],
        "auto_approve": True,
        "condition": None,
    },
    {
        "name": "discovery",
        "description": "Path discovery — directory and file bruteforce",
        "tools": ["ffuf", "gobuster", "feroxbuster"],
        "auto_approve": True,
        "condition": "has_web",
    },
    {
        "name": "vulnscan",
        "description": "Vulnerability scanning — CVE and misconfiguration detection",
        "tools": ["nuclei", "nikto"],
        "auto_approve": True,
        "condition": "has_web",
    },
    {
        "name": "targeted_web",
        "description": "Targeted web testing — SQL injection, CMS-specific",
        "tools": ["sqlmap"],
        "auto_approve": False,
        "condition": "has_web",
    },
    {
        "name": "targeted_cms",
        "description": "CMS-specific testing — WordPress, Joomla, Drupal",
        "tools": ["wpscan"],
        "auto_approve": False,
        "condition": "has_wordpress",
    },
]


def _build_tool_args(tool: str, target: str, kb: KnowledgeBase) -> list[str]:
    """Generate intelligent arguments based on accumulated knowledge."""
    if tool == "nmap":
        import sys
        if sys.platform == "win32":
            return ["-sT", "-sV", "--top-ports", "1000", "-T4", "--open"]
        return ["-sV", "-sC", "--top-ports", "1000", "-T4", "--open"]
    if tool == "nuclei":
        return ["-u", target, "-severity", "critical,high,medium,low",
                "-silent", "-nc"]
    if tool == "httpx":
        return ["-u", target, "-silent", "-title", "-tech-detect",
                "-status-code", "-follow-redirects", "-nc"]
    if tool == "ffuf":
        return ["-u", f"{target}/FUZZ", "-mc", "200,201,301,302,403",
                "-t", "30", "-ac", "-s"]
    if tool == "gobuster":
        return ["dir", "-u", target, "-t", "30", "-q",
                "--no-error", "--status-codes", "200,201,301,302,403"]
    if tool == "feroxbuster":
        return ["-u", target, "-t", "30", "-q", "--auto-tune",
                "-s", "200,201,301,302,403"]
    if tool == "nikto":
        return ["-h", target, "-Tuning", "1234567890abc", "-nointeractive"]
    if tool == "sqlmap":
        web_paths = [p["url"] for p in kb.paths
                     if p.get("status") in (200, 301, 302)
                     and "?" in p.get("url", "")]
        if web_paths:
            return ["-u", web_paths[0], "--batch", "--level=1", "--risk=1",
                    "--threads=4"]
        return ["-u", target, "--batch", "--forms", "--crawl=2",
                "--level=1", "--risk=1", "--threads=4"]
    if tool == "whatweb":
        return ["--log-brief=/dev/stdout", "--color=never"]
    if tool == "wpscan":
        return ["--url", target, "--no-banner", "--format", "cli",
                "--enumerate", "vp,vt,u1-5"]
    return []


def _check_phase_condition(condition: str | None, kb: KnowledgeBase) -> bool:
    if condition is None:
        return True
    if condition == "has_web":
        return bool(kb.web_targets)
    if condition == "has_wordpress":
        return bool(kb.cms_detected)
    if condition == "has_db":
        return bool(kb.db_targets)
    return True


def _get_targets_for_phase(phase: dict, original_targets: list[str],
                           kb: KnowledgeBase) -> list[str]:
    """Smart target selection based on phase and accumulated knowledge."""
    name = phase["name"]
    if name in ("recon", "portscan"):
        all_targets = set(original_targets) | kb.hosts
        return list(all_targets)
    if name in ("discovery", "vulnscan"):
        if kb.web_targets:
            return list(kb.web_targets)
        return original_targets
    if name == "targeted_web":
        if kb.web_targets:
            return list(kb.web_targets)
        return original_targets
    if name == "targeted_cms":
        cms_targets = []
        for t, cms in kb.cms_detected.items():
            if cms == "wordpress":
                for wt in kb.web_targets:
                    if t in wt:
                        cms_targets.append(wt)
        return cms_targets or original_targets
    return original_targets


def get_chain_progress(eid: int) -> ChainProgress | None:
    return _active_chains.get(eid)


def abort_chain(eid: int):
    if eid in _active_chains:
        _active_chains[eid].status = "aborted"
        _active_chains[eid].log.append("CHAIN ABORTED by operator")


async def run_autonomous_chain(
    eid: int,
    targets: list[str],
    allowed_tools: list[str],
    scope_targets: list[dict],
    max_duration: int = 3600,
    db_callback=None,
    auto_approve_all: bool = False,
) -> ChainProgress:
    """
    Execute a full autonomous pentest chain.
    This is the core differentiator — intelligent, phased, adaptive execution.
    """
    from app.scope_engine import build_allowlist
    from app.models import ScopeTarget

    progress = ChainProgress(engagement_id=eid)
    progress.status = "running"
    progress.start_time = time.time()
    _active_chains[eid] = progress

    scope_objs = [ScopeTarget(**t) if isinstance(t, dict) else t for t in scope_targets]
    allowlist = build_allowlist(scope_objs)

    kb = KnowledgeBase()
    kb.hosts.update(targets)
    progress.knowledge = kb

    progress.log.append(f"[CHAIN] Starting autonomous pentest on {len(targets)} target(s)")
    progress.log.append(f"[CHAIN] Allowed tools: {', '.join(allowed_tools) or 'all'}")
    progress.log.append(f"[CHAIN] Max duration: {max_duration}s")

    for phase_def in SMART_PHASES:
        if progress.status == "aborted" or is_killed():
            progress.log.append("[CHAIN] Aborted — kill switch or manual stop")
            break

        elapsed = time.time() - progress.start_time
        if elapsed > max_duration:
            progress.log.append(f"[CHAIN] Time limit reached ({max_duration}s)")
            break

        phase_name = phase_def["name"]

        if not _check_phase_condition(phase_def["condition"], kb):
            progress.log.append(f"[PHASE] Skipping {phase_name}: condition not met")
            continue

        progress.current_phase = phase_name
        progress.log.append(f"[PHASE] === {phase_def['description']} ===")

        phase_targets = _get_targets_for_phase(phase_def, targets, kb)
        available_tools = [t for t in phase_def["tools"]
                           if not allowed_tools or t in allowed_tools]

        if not available_tools:
            progress.log.append(f"[PHASE] No tools available for {phase_name}")
            continue

        for tool in available_tools:
            if progress.status == "aborted" or is_killed():
                break

            for tgt in phase_targets:
                if progress.status == "aborted" or is_killed():
                    break

                progress.current_tool = tool
                progress.current_target = tgt
                progress.total_tasks += 1

                try:
                    check_scope(allowlist, tgt, tool, allowed_tools)
                except ScopeViolation as e:
                    progress.log.append(f"[SCOPE] BLOCKED: {tool} -> {tgt}: {e.reason}")
                    progress.tasks_failed += 1
                    continue

                needs_approval = not (phase_def["auto_approve"] or auto_approve_all)
                if needs_approval:
                    progress.log.append(
                        f"[HITL] Waiting approval: {tool} -> {tgt} (phase: {phase_name})"
                    )

                args = _build_tool_args(tool, tgt, kb)
                progress.log.append(f"[EXEC] Running: {tool} {' '.join(args[:6])} {tgt}")

                result = await execute_tool(
                    tool=tool, target=tgt, arguments=args,
                    allowlist=allowlist, allowed_tools=allowed_tools,
                    timeout=min(300, max_duration - int(time.time() - progress.start_time)),
                )

                duration = result.duration_seconds
                raw_output = result.stdout
                if result.stderr and "KILL SWITCH" not in result.stderr:
                    raw_output += f"\n[STDERR]\n{result.stderr}"

                phase_result = PhaseResult(
                    phase=phase_name, tool=tool, target=tgt,
                    success=result.exit_code == 0,
                    exit_code=result.exit_code,
                    duration=duration,
                    output_preview=raw_output[:2000],
                )

                if result.exit_code == 0 and raw_output.strip():
                    parsed = parse_tool_output(tool, tgt, raw_output)
                    phase_result.parsed = parsed
                    kb.add_parsed(parsed)
                    progress.findings_count = len(kb.findings)
                    progress.log.append(
                        f"[PERCEPTOR] {tool}: {parsed.raw_summary}"
                    )
                    if parsed.findings:
                        for f in parsed.findings:
                            progress.log.append(
                                f"[FINDING] [{f.severity.upper()}] {f.title}"
                            )
                elif result.exit_code != 0:
                    phase_result.error = result.stderr[:500]
                    progress.log.append(
                        f"[ERROR] {tool} failed (exit={result.exit_code}): {result.stderr[:200]}"
                    )

                progress.phase_results.append({
                    "phase": phase_result.phase,
                    "tool": phase_result.tool,
                    "target": phase_result.target,
                    "success": phase_result.success,
                    "exit_code": phase_result.exit_code,
                    "duration": phase_result.duration,
                    "output_preview": phase_result.output_preview[:1000],
                    "findings_count": len(phase_result.parsed.findings) if phase_result.parsed else 0,
                    "error": phase_result.error,
                })

                if result.exit_code == 0:
                    progress.tasks_completed += 1
                else:
                    progress.tasks_failed += 1

                if db_callback:
                    await db_callback(eid, tool, tgt, args, result, raw_output,
                                      phase_result.parsed)

        progress.phases_completed.append(phase_name)
        progress.log.append(
            f"[PHASE] {phase_name} complete. "
            f"Knowledge: {len(kb.hosts)} host(s), {len(kb.services)} service(s), "
            f"{len(kb.web_targets)} web target(s), {len(kb.findings)} finding(s)"
        )

    progress.elapsed_seconds = time.time() - progress.start_time
    progress.status = "completed" if progress.status != "aborted" else "aborted"
    progress.current_phase = ""
    progress.current_tool = ""
    progress.current_target = ""

    progress.log.append(
        f"[CHAIN] Finished in {progress.elapsed_seconds:.1f}s. "
        f"Tasks: {progress.tasks_completed} OK, {progress.tasks_failed} failed. "
        f"Findings: {progress.findings_count}"
    )

    return progress


def build_attack_graph(kb: KnowledgeBase) -> dict:
    """Build attack path graph from accumulated knowledge."""
    nodes = []
    edges = []
    node_id = 0

    target_nodes = {}
    for host in kb.hosts:
        nodes.append({
            "id": node_id, "type": "host", "label": host,
            "data": {"os": kb.os_info.get(host, "unknown")},
        })
        target_nodes[host] = node_id
        node_id += 1

    service_nodes = {}
    for svc in kb.services:
        key = f"{svc['host']}:{svc['port']}"
        nodes.append({
            "id": node_id, "type": "service",
            "label": f"{svc['service']}:{svc['port']}",
            "data": svc,
        })
        service_nodes[key] = node_id
        if svc["host"] in target_nodes:
            edges.append({
                "from": target_nodes[svc["host"]], "to": node_id,
                "label": "exposes",
            })
        node_id += 1

    for finding in kb.findings:
        severity = finding.get("severity", "info")
        color = {
            "critical": "#ef4444", "high": "#f97316",
            "medium": "#f59e0b", "low": "#3b82f6", "info": "#6b7280",
        }.get(severity, "#6b7280")
        nodes.append({
            "id": node_id, "type": "finding",
            "label": finding["title"][:50],
            "data": finding, "color": color,
        })
        host = finding.get("target", "")
        for svc_key, svc_nid in service_nodes.items():
            if host in svc_key:
                edges.append({
                    "from": svc_nid, "to": node_id,
                    "label": severity,
                })
                break
        else:
            if host in target_nodes:
                edges.append({
                    "from": target_nodes[host], "to": node_id,
                    "label": severity,
                })
        node_id += 1

    return {"nodes": nodes, "edges": edges}
