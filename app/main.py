import json
import hashlib
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Depends, HTTPException, Request, status, BackgroundTasks
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import settings, BASE_DIR
from app.database import init_db, get_db
from app.auth import (
    hash_password, verify_password, create_token,
    get_current_user, require_role, oauth2_scheme,
)
from app.audit import log_audit, verify_chain
from app.models import (
    Role, EngagementStatus, ApprovalStatus, Severity,
    UserCreate, UserOut, Token, EngagementCreate, EngagementOut,
    TaskCreate, TaskOut, FindingCreate, FindingOut, DashboardStats,
    ScopeTarget,
    ServiceCreate, ServiceOut,
    ExploitationStepCreate, ExploitationStepOut,
    PurpleTeamCreate, PurpleTeamOut,
    AttackChainCreate, AttackChainOut,
    ADObjectCreate, ADObjectOut,
    ADRelationshipCreate, ADRelationshipOut,
    DefenseCapabilityCreate, DefenseCapabilityOut,
    AIContextCreate, AIContextOut,
    FindingCreateExtended, FindingOutExtended,
)
from app.scope_engine import build_allowlist, check_scope, ScopeViolation
from app.tool_executor import (
    execute_tool, check_tools_available,
    activate_kill_switch, deactivate_kill_switch, is_killed,
)
from app.agents.state_graph import get_or_create_graph, remove_graph
from app.agents.planner import create_plan, get_next_actions
from app.ai_engine import (
    compute_risk_score, get_mitre_coverage, analyze_engagement as ai_analyze,
    MITRE_TACTICS, TOOL_MITRE_MAP,
)
from app.parsers import parse_tool_output, evidence_hash
from app.chain_engine import (
    run_autonomous_chain, get_chain_progress, abort_chain,
    build_attack_graph, KnowledgeBase,
)
from app.compliance import compliance_report, map_finding_to_owasp
from app.report_gen import generate_executive_report
from app.report_gen_v2 import generate_professional_report, report_route as report_v2_route
from app.hexstrike import (
    AD_PHASES, AD_MITRE_MAP, ADKnowledge, build_ad_tool_args,
    check_ad_condition, parse_enum4linux, parse_crackmapexec,
    parse_kerbrute, parse_impacket_npusers, parse_impacket_spns,
    score_attack_paths, parse_nmap_ad, update_ad_knowledge,
)
from app.netreaper import (
    NET_PHASES, NET_MITRE_MAP, NetKnowledge, build_net_tool_args,
    check_net_condition, parse_nmap_sweep, parse_nmap_vulns,
    parse_nmap_ssl, parse_testssl, classify_service_risk,
    extract_host_info,
)
from app.vuln_analyzer import generate_advanced_findings
from app.red_team_engine import (
    build_attack_tree, map_kill_chain, analyze_lateral_paths,
    assess_privesc_paths, assess_exfil_risk, compute_business_impact,
    estimate_remediation, map_mitre_techniques, generate_attack_narrative,
    MITRE_TECHNIQUES,
)
from app.git_auditor import audit_repository, audit_to_dict

try:
    from app.ai_offensive import suggest_next_steps, generate_purple_team, build_exploitation_playbook
except ImportError:
    suggest_next_steps = generate_purple_team = build_exploitation_playbook = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    db = await get_db()
    try:
        cursor = await db.execute("SELECT COUNT(*) as cnt FROM users")
        row = await cursor.fetchone()
        if row["cnt"] == 0:
            import os
            default_pw = os.environ.get("GIDEAO_ADMIN_PW", "ChangeMe!2026#Gideao")
            admin_hash = hash_password(default_pw)
            await db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("admin", admin_hash, "admin"),
            )
            await db.commit()
            await log_audit(db, "system", "user_created", "user", "admin",
                            "Default admin user created on first boot")
            await db.commit()
    finally:
        await db.close()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
)

templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))


# ── Auth ─────────────────────────────────────────────────────────────

@app.post("/api/auth/login", response_model=Token)
async def login(form: OAuth2PasswordRequestForm = Depends()):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM users WHERE username = ? AND active = 1",
            (form.username,),
        )
        user = await cursor.fetchone()
        if not user or not verify_password(form.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Credenciais invalidas")
        token = create_token({"sub": user["username"], "role": user["role"]})
        await log_audit(db, user["username"], "login", "auth", "", "Login successful")
        await db.commit()
        return Token(access_token=token)
    finally:
        await db.close()


@app.post("/api/auth/users", response_model=UserOut)
async def create_user(data: UserCreate,
                      user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT id FROM users WHERE username = ?", (data.username,)
        )
        if await cursor.fetchone():
            raise HTTPException(400, "Username already exists")
        pw_hash = hash_password(data.password)
        cursor = await db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (data.username, pw_hash, data.role.value),
        )
        await log_audit(db, user["username"], "user_created", "user",
                        str(cursor.lastrowid), f"Created user {data.username}")
        await db.commit()
        return UserOut(id=cursor.lastrowid, username=data.username,
                       role=data.role,
                       created_at=datetime.now(timezone.utc).isoformat())
    finally:
        await db.close()


@app.get("/api/auth/me")
async def me(user: dict = Depends(get_current_user)):
    return {"username": user["username"], "role": user["role"]}


# ── Engagements ──────────────────────────────────────────────────────

@app.post("/api/engagements", response_model=EngagementOut)
async def create_engagement(data: EngagementCreate,
                            user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        targets_json = json.dumps([t.model_dump() for t in data.scope_targets])
        tools_json = json.dumps(data.allowed_tools)
        init_status = EngagementStatus.PENDING_APPROVAL if data.requires_approval else EngagementStatus.DRAFT
        cursor = await db.execute(
            """INSERT INTO engagements
               (name, client, contract_ref, status, scope_targets, allowed_tools,
                max_duration_seconds, rules_of_engagement, created_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (data.name, data.client, data.contract_ref, init_status.value,
             targets_json, tools_json, data.max_duration_seconds,
             data.rules_of_engagement, user["username"]),
        )
        eid = cursor.lastrowid
        await log_audit(db, user["username"], "engagement_created", "engagement",
                        str(eid), f"{data.name} | client={data.client}")
        await db.commit()

        return await _get_engagement(db, eid)
    finally:
        await db.close()


@app.get("/api/engagements", response_model=list[EngagementOut])
async def list_engagements(user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute("SELECT * FROM engagements ORDER BY id DESC")
        rows = await cursor.fetchall()
        return [_row_to_engagement(r) for r in rows]
    finally:
        await db.close()


@app.get("/api/engagements/{eid}", response_model=EngagementOut)
async def get_engagement(eid: int, user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        return await _get_engagement(db, eid)
    finally:
        await db.close()


@app.post("/api/engagements/{eid}/approve")
async def approve_engagement(eid: int,
                             user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        if eng.status != EngagementStatus.PENDING_APPROVAL:
            raise HTTPException(400, f"Cannot approve engagement in status {eng.status}")
        await db.execute(
            "UPDATE engagements SET status = ? WHERE id = ?",
            (EngagementStatus.APPROVED.value, eid),
        )
        await log_audit(db, user["username"], "engagement_approved", "engagement",
                        str(eid), f"Approved by {user['username']}")
        await db.commit()
        return {"status": "approved", "engagement_id": eid}
    finally:
        await db.close()


@app.post("/api/engagements/{eid}/start")
async def start_engagement(eid: int,
                           user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        if eng.status not in (EngagementStatus.APPROVED, EngagementStatus.DRAFT):
            raise HTTPException(400, f"Cannot start engagement in status {eng.status}")
        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE engagements SET status = ?, started_at = ? WHERE id = ?",
            (EngagementStatus.RUNNING.value, now, eid),
        )
        graph = get_or_create_graph(eid)
        targets = [t.model_dump() for t in eng.scope_targets]
        create_plan(graph, targets, eng.allowed_tools)
        await log_audit(db, user["username"], "engagement_started", "engagement",
                        str(eid), f"Started with {len(graph.nodes)} planned nodes")
        await db.commit()
        return {
            "status": "running",
            "engagement_id": eid,
            "plan": graph.summary(),
            "next_actions": get_next_actions(graph),
        }
    finally:
        await db.close()


@app.post("/api/engagements/{eid}/stop")
async def stop_engagement(eid: int,
                          user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE engagements SET status = ?, completed_at = ? WHERE id = ?",
            (EngagementStatus.ABORTED.value, now, eid),
        )
        remove_graph(eid)
        await log_audit(db, user["username"], "engagement_aborted", "engagement",
                        str(eid), "Manually stopped")
        await db.commit()
        return {"status": "aborted", "engagement_id": eid}
    finally:
        await db.close()


# ── Tasks ────────────────────────────────────────────────────────────

@app.post("/api/engagements/{eid}/tasks", response_model=TaskOut)
async def create_task(eid: int, data: TaskCreate,
                      user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        if eng.status != EngagementStatus.RUNNING:
            raise HTTPException(400, "Engagement is not running")

        allowlist = build_allowlist(eng.scope_targets)
        try:
            check_scope(allowlist, data.target, data.tool, eng.allowed_tools)
        except ScopeViolation as e:
            await log_audit(db, user["username"], "scope_violation", "task", "",
                            f"{e.reason} | target={data.target} tool={data.tool}")
            await db.commit()
            raise HTTPException(403, f"Scope violation: {e.reason}")

        approval = ApprovalStatus.PENDING if data.requires_approval else ApprovalStatus.APPROVED
        args_json = json.dumps(data.arguments)
        cursor = await db.execute(
            """INSERT INTO tasks (engagement_id, tool, target, arguments, approval_status)
               VALUES (?, ?, ?, ?, ?)""",
            (eid, data.tool, data.target, args_json, approval.value),
        )
        tid = cursor.lastrowid
        await log_audit(db, user["username"], "task_created", "task",
                        str(tid), f"{data.tool} -> {data.target}")
        await db.commit()
        return await _get_task(db, tid)
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/tasks", response_model=list[TaskOut])
async def list_tasks(eid: int, user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM tasks WHERE engagement_id = ? ORDER BY id", (eid,)
        )
        rows = await cursor.fetchall()
        return [_row_to_task(r) for r in rows]
    finally:
        await db.close()


@app.post("/api/tasks/{tid}/approve")
async def approve_task(tid: int,
                       user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        task = await _get_task(db, tid)
        if task.approval_status != ApprovalStatus.PENDING:
            raise HTTPException(400, "Task is not pending approval")
        await db.execute(
            "UPDATE tasks SET approval_status = ?, approved_by = ? WHERE id = ?",
            (ApprovalStatus.APPROVED.value, user["username"], tid),
        )
        await log_audit(db, user["username"], "task_approved", "task", str(tid),
                        f"Approved {task.tool} -> {task.target}")
        await db.commit()
        return {"status": "approved", "task_id": tid}
    finally:
        await db.close()


@app.post("/api/tasks/{tid}/reject")
async def reject_task(tid: int,
                      user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        await db.execute(
            "UPDATE tasks SET approval_status = ? WHERE id = ?",
            (ApprovalStatus.REJECTED.value, tid),
        )
        await log_audit(db, user["username"], "task_rejected", "task", str(tid), "")
        await db.commit()
        return {"status": "rejected", "task_id": tid}
    finally:
        await db.close()


@app.post("/api/tasks/{tid}/execute")
async def execute_task_endpoint(tid: int,
                                user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        task = await _get_task(db, tid)
        if task.approval_status != ApprovalStatus.APPROVED:
            raise HTTPException(400, "Task must be approved before execution")
        if task.status not in ("pending", "failed"):
            raise HTTPException(400, f"Task already in status {task.status}")

        cursor = await db.execute(
            "SELECT * FROM engagements WHERE id = ?", (task.engagement_id,)
        )
        eng_row = await cursor.fetchone()
        eng = _row_to_engagement(eng_row)
        allowlist = build_allowlist(eng.scope_targets)

        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE tasks SET status = 'running', started_at = ? WHERE id = ?",
            (now, tid),
        )
        await db.commit()

        result = await execute_tool(
            tool=task.tool,
            target=task.target,
            arguments=task.arguments,
            allowlist=allowlist,
            allowed_tools=eng.allowed_tools,
            timeout=eng.max_duration_seconds,
        )

        completed = datetime.now(timezone.utc).isoformat()
        parts = []
        if result.stdout:
            parts.append(result.stdout)
        if result.stderr:
            parts.append(f"[STDERR]\n{result.stderr}")
        output_text = "\n".join(parts)[:50000]
        final_status = "completed" if result.exit_code == 0 else "failed"

        await db.execute(
            """UPDATE tasks SET status = ?, output = ?, exit_code = ?,
               completed_at = ? WHERE id = ?""",
            (final_status, output_text, result.exit_code, completed, tid),
        )
        await log_audit(db, user["username"], "task_executed", "task", str(tid),
                        f"exit={result.exit_code} duration={result.duration_seconds}s hash={result.output_hash}")
        await db.commit()

        return {
            "task_id": tid,
            "status": final_status,
            "exit_code": result.exit_code,
            "duration": result.duration_seconds,
            "output_hash": result.output_hash,
            "output_preview": output_text[:2000],
        }
    finally:
        await db.close()


# ── Findings ─────────────────────────────────────────────────────────

@app.post("/api/engagements/{eid}/findings", response_model=FindingOut)
async def create_finding(eid: int, data: FindingCreate,
                         user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        evidence_hash = hashlib.sha256(data.evidence.encode()).hexdigest()
        cursor = await db.execute(
            """INSERT OR IGNORE INTO findings
               (engagement_id, title, severity, description, evidence,
                evidence_hash, target, tool_used, cve, cvss, recommendation)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (eid, data.title, data.severity.value, data.description,
             data.evidence, evidence_hash, data.target, data.tool_used,
             data.cve, data.cvss, data.recommendation),
        )
        fid = cursor.lastrowid
        await log_audit(db, user["username"], "finding_created", "finding",
                        str(fid), f"{data.severity.value}: {data.title}")
        await db.commit()
        return await _get_finding(db, fid)
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/findings", response_model=list[FindingOut])
async def list_findings(eid: int, user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id DESC", (eid,)
        )
        return [_row_to_finding(r) for r in await cursor.fetchall()]
    finally:
        await db.close()


@app.post("/api/findings/{fid}/validate")
async def validate_finding(fid: int,
                           user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        await db.execute(
            "UPDATE findings SET validated = 1, validated_by = ? WHERE id = ?",
            (user["username"], fid),
        )
        await log_audit(db, user["username"], "finding_validated", "finding",
                        str(fid), f"Validated by {user['username']}")
        await db.commit()
        return {"status": "validated", "finding_id": fid}
    finally:
        await db.close()


# ── Kill Switch ──────────────────────────────────────────────────────

@app.post("/api/kill-switch/activate")
async def kill_switch_on(reason: str = "Manual activation",
                         user: dict = Depends(require_role(Role.ADMIN))):
    activate_kill_switch()
    db = await get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE kill_switch SET active = 1, activated_by = ?, activated_at = ?, reason = ?",
            (user["username"], now, reason),
        )
        await log_audit(db, user["username"], "kill_switch_activated", "system", "",
                        f"Reason: {reason}")
        await db.commit()
    finally:
        await db.close()
    return {"kill_switch": "ACTIVE", "reason": reason}


@app.post("/api/kill-switch/deactivate")
async def kill_switch_off(user: dict = Depends(require_role(Role.ADMIN))):
    deactivate_kill_switch()
    db = await get_db()
    try:
        await db.execute("UPDATE kill_switch SET active = 0")
        await log_audit(db, user["username"], "kill_switch_deactivated", "system", "", "")
        await db.commit()
    finally:
        await db.close()
    return {"kill_switch": "INACTIVE"}


@app.get("/api/kill-switch")
async def kill_switch_status(user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute("SELECT * FROM kill_switch WHERE id = 1")
        row = await cursor.fetchone()
        return {
            "active": bool(row["active"]),
            "activated_by": row["activated_by"],
            "activated_at": row["activated_at"],
            "reason": row["reason"],
        }
    finally:
        await db.close()


# ── Audit & System ───────────────────────────────────────────────────

@app.get("/api/audit")
async def get_audit_log(limit: int = 100,
                        user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        await db.close()


@app.get("/api/audit/verify")
async def verify_audit_chain(user: dict = Depends(require_role(Role.ADMIN))):
    db = await get_db()
    try:
        return await verify_chain(db)
    finally:
        await db.close()


@app.get("/api/tools")
async def list_tools(user: dict = Depends(get_current_user)):
    return await check_tools_available()


@app.get("/api/stats", response_model=DashboardStats)
async def dashboard_stats(user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        stats = DashboardStats()

        cur = await db.execute("SELECT COUNT(*) as c FROM engagements")
        stats.total_engagements = (await cur.fetchone())["c"]

        cur = await db.execute(
            "SELECT COUNT(*) as c FROM engagements WHERE status = 'running'")
        stats.active_engagements = (await cur.fetchone())["c"]

        cur = await db.execute("SELECT COUNT(*) as c FROM findings")
        stats.total_findings = (await cur.fetchone())["c"]

        cur = await db.execute(
            "SELECT COUNT(*) as c FROM findings WHERE severity = 'critical'")
        stats.critical_findings = (await cur.fetchone())["c"]

        cur = await db.execute(
            "SELECT COUNT(*) as c FROM findings WHERE severity = 'high'")
        stats.high_findings = (await cur.fetchone())["c"]

        cur = await db.execute(
            "SELECT COUNT(*) as c FROM tasks WHERE approval_status = 'pending'")
        stats.pending_approvals = (await cur.fetchone())["c"]

        cur = await db.execute("SELECT COUNT(*) as c FROM tasks")
        stats.total_tasks = (await cur.fetchone())["c"]

        cur = await db.execute(
            "SELECT COUNT(*) as c FROM tasks WHERE status = 'completed'")
        stats.tasks_completed = (await cur.fetchone())["c"]

        cur = await db.execute(
            "SELECT COUNT(*) as c FROM tasks WHERE status = 'running'")
        stats.tasks_running = (await cur.fetchone())["c"]

        return stats
    finally:
        await db.close()


# ── MITRE ATT&CK ────────────────────────────────────────────────────

@app.get("/api/mitre/tactics")
async def mitre_tactics(user: dict = Depends(get_current_user)):
    return {"tactics": MITRE_TACTICS, "tool_map": TOOL_MITRE_MAP}


@app.get("/api/mitre/coverage/{eid}")
async def mitre_coverage(eid: int, user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT DISTINCT tool FROM tasks WHERE engagement_id = ? AND status = 'completed'",
            (eid,),
        )
        rows = await cursor.fetchall()
        tools_used = [r["tool"] for r in rows]
        return get_mitre_coverage(tools_used)
    finally:
        await db.close()


@app.get("/api/mitre/coverage")
async def mitre_coverage_global(user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT DISTINCT tool FROM tasks WHERE status = 'completed'"
        )
        rows = await cursor.fetchall()
        tools_used = [r["tool"] for r in rows]
        return get_mitre_coverage(tools_used)
    finally:
        await db.close()


# ── AI Analysis ─────────────────────────────────────────────────────

@app.get("/api/ai/analyze/{eid}")
async def ai_analyze_endpoint(eid: int,
                              user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        cursor = await db.execute(
            "SELECT * FROM tasks WHERE engagement_id = ? ORDER BY id", (eid,)
        )
        tasks = [dict(r) for r in await cursor.fetchall()]
        for t in tasks:
            t["arguments"] = json.loads(t["arguments"])

        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id DESC", (eid,)
        )
        findings = [dict(r) for r in await cursor.fetchall()]

        result = ai_analyze(findings, tasks, eng.model_dump())
        await log_audit(db, user["username"], "ai_analysis", "engagement",
                        str(eid), f"Risk={result['risk']['score']}")
        await db.commit()
        return result
    finally:
        await db.close()


@app.get("/api/stats/extended")
async def extended_stats(user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        stats = {}
        cur = await db.execute("SELECT COUNT(*) as c FROM engagements")
        stats["total_engagements"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM engagements WHERE status = 'running'")
        stats["active_engagements"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM engagements WHERE status = 'completed'")
        stats["completed_engagements"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM findings")
        stats["total_findings"] = (await cur.fetchone())["c"]
        for sev in ("critical", "high", "medium", "low", "info"):
            cur = await db.execute(
                "SELECT COUNT(*) as c FROM findings WHERE severity = ?", (sev,)
            )
            stats[f"{sev}_findings"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM tasks")
        stats["total_tasks"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM tasks WHERE status = 'completed'")
        stats["tasks_completed"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM tasks WHERE status = 'running'")
        stats["tasks_running"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM tasks WHERE status = 'failed'")
        stats["tasks_failed"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT COUNT(*) as c FROM tasks WHERE approval_status = 'pending'")
        stats["pending_approvals"] = (await cur.fetchone())["c"]
        cur = await db.execute("SELECT DISTINCT tool FROM tasks WHERE status = 'completed'")
        rows = await cur.fetchall()
        stats["tools_used"] = [r["tool"] for r in rows]
        cur = await db.execute("SELECT * FROM findings ORDER BY id DESC")
        all_findings = [dict(r) for r in await cur.fetchall()]
        stats["risk"] = compute_risk_score(all_findings)
        cur = await db.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 10"
        )
        stats["recent_activity"] = [dict(r) for r in await cur.fetchall()]
        return stats
    finally:
        await db.close()


# ── Autonomous Chain ────────────────────────────────────────────────

async def _chain_db_callback(eid, tool, target, args, result, raw_output, parsed):
    """Callback to persist chain results to database."""
    db = await get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        args_json = json.dumps(args)
        final_status = "completed" if result.exit_code == 0 else "failed"
        cursor = await db.execute(
            """INSERT INTO tasks (engagement_id, tool, target, arguments, status,
               approval_status, output, exit_code, created_at, started_at, completed_at)
               VALUES (?, ?, ?, ?, ?, 'approved', ?, ?, ?, ?, ?)""",
            (eid, tool, target, args_json, final_status,
             raw_output[:50000], result.exit_code, now, now, now),
        )
        tid = cursor.lastrowid
        await log_audit(db, "autochain", "task_executed", "task", str(tid),
                        f"exit={result.exit_code} tool={tool} target={target}")

        if parsed and parsed.findings:
            for f in parsed.findings:
                ev_hash = evidence_hash(f.evidence)
                owasp = f.owasp_category or map_finding_to_owasp({
                    "title": f.title, "cwe": f.cwe, "description": f.description,
                })
                await db.execute(
                    """INSERT OR IGNORE INTO findings
                       (engagement_id, title, severity, description, evidence,
                        evidence_hash, target, tool_used, cve, cvss, recommendation, validated)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                    (eid, f.title, f.severity, f.description, f.evidence[:5000],
                     ev_hash, f.target, f.tool_used, f.cve or None,
                     f.cvss or None,
                     f.recommendation + (f"\n[OWASP: {owasp}]" if owasp else "")),
                )
                await log_audit(db, "autochain", "finding_auto_created", "finding",
                                "", f"[{f.severity}] {f.title[:80]}")
        await db.commit()
    finally:
        await db.close()


@app.post("/api/engagements/{eid}/autorun")
async def autorun_engagement(eid: int, background_tasks: BackgroundTasks,
                             user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    """Launch full autonomous pentest chain."""
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        if eng.status not in (EngagementStatus.APPROVED, EngagementStatus.DRAFT):
            raise HTTPException(400, f"Cannot autorun engagement in status {eng.status}")

        progress = get_chain_progress(eid)
        if progress and progress.status == "running":
            raise HTTPException(409, "Chain already running for this engagement")

        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE engagements SET status = ?, started_at = ? WHERE id = ?",
            (EngagementStatus.RUNNING.value, now, eid),
        )
        await log_audit(db, user["username"], "autorun_started", "engagement",
                        str(eid), f"Autonomous chain started")
        await db.commit()

        targets = [t.host for t in eng.scope_targets]
        scope_dicts = [t.model_dump() for t in eng.scope_targets]

        async def _run_chain():
            try:
                await run_autonomous_chain(
                    eid=eid, targets=targets,
                    allowed_tools=eng.allowed_tools,
                    scope_targets=scope_dicts,
                    max_duration=eng.max_duration_seconds,
                    db_callback=_chain_db_callback,
                    auto_approve_all=False,
                )
                db2 = await get_db()
                try:
                    done = datetime.now(timezone.utc).isoformat()
                    await db2.execute(
                        "UPDATE engagements SET status = ?, completed_at = ? WHERE id = ?",
                        (EngagementStatus.COMPLETED.value, done, eid),
                    )
                    await log_audit(db2, "autochain", "autorun_completed", "engagement",
                                    str(eid), "Chain completed")
                    await db2.commit()
                finally:
                    await db2.close()
            except Exception as e:
                db2 = await get_db()
                try:
                    await log_audit(db2, "autochain", "autorun_error", "engagement",
                                    str(eid), str(e)[:500])
                    await db2.commit()
                finally:
                    await db2.close()

        background_tasks.add_task(_run_chain)

        return {
            "status": "started",
            "engagement_id": eid,
            "message": "Autonomous chain running in background. Poll /api/engagements/{eid}/progress for status.",
        }
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/progress")
async def chain_progress_endpoint(eid: int,
                                  user: dict = Depends(get_current_user)):
    progress = get_chain_progress(eid)
    if not progress:
        return {"status": "idle", "engagement_id": eid}
    return {
        "engagement_id": eid,
        "status": progress.status,
        "current_phase": progress.current_phase,
        "current_tool": progress.current_tool,
        "current_target": progress.current_target,
        "phases_completed": progress.phases_completed,
        "total_tasks": progress.total_tasks,
        "tasks_completed": progress.tasks_completed,
        "tasks_failed": progress.tasks_failed,
        "findings_count": progress.findings_count,
        "elapsed_seconds": progress.elapsed_seconds or (
            __import__("time").time() - progress.start_time if progress.start_time else 0
        ),
        "phase_results": progress.phase_results[-20:],
        "log": progress.log[-50:],
        "knowledge": {
            "hosts": list(progress.knowledge.hosts),
            "services_count": len(progress.knowledge.services),
            "web_targets": list(progress.knowledge.web_targets),
            "technologies_count": len(progress.knowledge.technologies),
            "paths_count": len(progress.knowledge.paths),
            "cms_detected": progress.knowledge.cms_detected,
        },
    }


@app.post("/api/engagements/{eid}/abort")
async def abort_chain_endpoint(eid: int,
                               user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    abort_chain(eid)
    db = await get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE engagements SET status = ?, completed_at = ? WHERE id = ?",
            (EngagementStatus.ABORTED.value, now, eid),
        )
        await log_audit(db, user["username"], "autorun_aborted", "engagement",
                        str(eid), "Chain aborted by operator")
        await db.commit()
    finally:
        await db.close()
    return {"status": "aborted", "engagement_id": eid}


@app.post("/api/tasks/{tid}/parse")
async def parse_task_output_endpoint(tid: int,
                                     user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    """Parse a completed task's output into findings."""
    db = await get_db()
    try:
        task = await _get_task(db, tid)
        if task.status != "completed" or not task.output:
            raise HTTPException(400, "Task must be completed with output to parse")

        parsed = parse_tool_output(task.tool, task.target, task.output)
        created = 0
        for f in parsed.findings:
            ev_hash = evidence_hash(f.evidence)
            owasp = f.owasp_category or map_finding_to_owasp({
                "title": f.title, "cwe": f.cwe, "description": f.description,
            })
            await db.execute(
                """INSERT OR IGNORE INTO findings
                   (engagement_id, title, severity, description, evidence,
                    evidence_hash, target, tool_used, cve, cvss, recommendation, validated)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                (task.engagement_id, f.title, f.severity, f.description,
                 f.evidence[:5000], ev_hash, f.target, f.tool_used,
                 f.cve or None, f.cvss or None,
                 f.recommendation + (f"\n[OWASP: {owasp}]" if owasp else "")),
            )
            created += 1
        await log_audit(db, user["username"], "output_parsed", "task",
                        str(tid), f"Created {created} findings from {task.tool} output")
        await db.commit()

        return {
            "task_id": tid,
            "tool": task.tool,
            "findings_created": created,
            "summary": parsed.raw_summary,
            "hosts_discovered": parsed.hosts_discovered,
            "services": [{"host": s.host, "port": s.port, "service": s.service}
                         for s in parsed.services],
            "technologies": [{"name": t.name, "version": t.version}
                             for t in parsed.technologies],
        }
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/attack-graph")
async def attack_graph_endpoint(eid: int,
                                user: dict = Depends(get_current_user)):
    progress = get_chain_progress(eid)
    if not progress:
        return {"nodes": [], "edges": [], "message": "No chain data. Run autorun first."}
    return build_attack_graph(progress.knowledge)


@app.get("/api/engagements/{eid}/compliance")
async def compliance_endpoint(eid: int,
                              user: dict = Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ?", (eid,)
        )
        rows = await cursor.fetchall()
        findings = [dict(r) for r in rows]
        return compliance_report(findings)
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/report", response_class=HTMLResponse)
async def report_endpoint(eid: int,
                          user: dict = Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id DESC", (eid,)
        )
        findings = [dict(r) for r in await cursor.fetchall()]
        cursor = await db.execute(
            "SELECT * FROM tasks WHERE engagement_id = ? ORDER BY id", (eid,)
        )
        tasks = [dict(r) for r in await cursor.fetchall()]
        for t in tasks:
            t["arguments"] = json.loads(t["arguments"])

        tools_used = list({t["tool"] for t in tasks if t["status"] == "completed"})
        risk = compute_risk_score(findings)
        mitre = get_mitre_coverage(tools_used)

        progress = get_chain_progress(eid)
        chain_data = None
        if progress:
            chain_data = {
                "elapsed_seconds": progress.elapsed_seconds,
                "tasks_completed": progress.tasks_completed,
                "tasks_failed": progress.tasks_failed,
                "log": progress.log,
            }

        hi_cursor = await db.execute(
            "SELECT ip, hostname, fqdn, netbios, domain, os FROM host_info WHERE engagement_id = ?",
            (eid,),
        )
        hi_rows = await hi_cursor.fetchall()
        hi_map = {}
        for r in hi_rows:
            hi_map[r["ip"]] = {
                "ip": r["ip"], "hostname": r["hostname"] or "",
                "fqdn": r["fqdn"] or "", "netbios": r["netbios"] or "",
                "domain": r["domain"] or "", "os": r["os"] or "",
            }

        report_html = generate_executive_report(
            engagement=eng.model_dump(),
            findings=findings,
            risk_score=risk,
            mitre_coverage=mitre,
            tasks=tasks,
            chain_progress=chain_data,
            host_info=hi_map,
        )

        await log_audit(db, user["username"], "report_generated", "engagement",
                        str(eid), f"Report with {len(findings)} findings")
        await db.commit()
        return HTMLResponse(content=report_html)
    finally:
        await db.close()


# ── HexStrike (AD) ───────────────────────────────────────────────────

@app.get("/api/hexstrike/phases")
async def hexstrike_phases(user=Depends(get_current_user)):
    return {"phases": AD_PHASES, "mitre_map": AD_MITRE_MAP}


@app.get("/api/hexstrike/tools")
async def hexstrike_tools(user=Depends(get_current_user)):
    ad_tools = ["enum4linux-ng", "ldapsearch", "kerbrute", "crackmapexec",
                "nxc", "impacket-GetNPUsers", "impacket-GetUserSPNs",
                "impacket-secretsdump", "smbclient"]
    result = {}
    for t in ad_tools:
        import shutil
        result[t] = {"installed": shutil.which(t) is not None, "category": "AD"}
    return result


@app.post("/api/hexstrike/scan/{eid}")
async def hexstrike_scan(eid: int, background_tasks: BackgroundTasks,
                         user=Depends(get_current_user)):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        targets = [t.host for t in eng.scope_targets]
        await log_audit(db, user["username"], "hexstrike_started", "engagement",
                        str(eid), f"AD scan on {len(targets)} target(s)")
        await db.commit()
        background_tasks.add_task(
            _run_hexstrike_chain, eid, targets, eng.allowed_tools,
            [t.model_dump() for t in eng.scope_targets],
            eng.max_duration_seconds
        )
        return {"status": "started", "engagement_id": eid, "mode": "hexstrike_ad"}
    finally:
        await db.close()


async def _run_hexstrike_chain(eid, targets, allowed_tools, scope_targets, max_dur):
    from app.chain_engine import _active_chains, ChainProgress
    import time
    progress = ChainProgress(engagement_id=eid)
    progress.status = "running"
    progress.start_time = time.time()
    _active_chains[eid] = progress
    ad_kb = ADKnowledge()
    scope_objs = [ScopeTarget(**t) if isinstance(t, dict) else t for t in scope_targets]
    allowlist = build_allowlist(scope_objs)

    progress.log.append(f"[HEXSTRIKE] AD pentest on {len(targets)} target(s)")
    progress.log.append(f"[HEXSTRIKE] Phases: {', '.join(p['name'] for p in AD_PHASES)}")

    db = await get_db()
    try:
        for phase_def in AD_PHASES:
            if progress.status == "aborted" or is_killed():
                break
            elapsed = time.time() - progress.start_time
            if elapsed > max_dur:
                progress.log.append(f"[HEXSTRIKE] Time limit {max_dur}s reached")
                break

            phase_name = phase_def["name"]
            services_list = progress.knowledge.services if hasattr(progress, 'knowledge') else []
            if not check_ad_condition(phase_def["condition"], ad_kb, services_list):
                progress.log.append(f"[PHASE] Skipping {phase_name}: condition not met")
                continue

            progress.current_phase = phase_name
            progress.log.append(f"[PHASE] === {phase_def['description']} ===")

            available_tools = [t for t in phase_def["tools"]
                               if not allowed_tools or t in allowed_tools]
            if not available_tools:
                progress.log.append(f"[PHASE] No tools for {phase_name}")
                continue

            for tool in available_tools:
                if progress.status == "aborted":
                    break
                for tgt in targets:
                    if progress.status == "aborted":
                        break
                    try:
                        args = build_ad_tool_args(tool, tgt, ad_kb)
                        progress.log.append(f"[EXEC] Running: {tool} {' '.join(args)}")
                        progress.current_tool = tool
                        progress.current_target = tgt
                        progress.total_tasks += 1

                        _rem = max_dur - int(time.time() - progress.start_time)
                        result = await execute_tool(
                            tool=tool, target=tgt, arguments=args,
                            allowlist=allowlist, allowed_tools=allowed_tools,
                            timeout=min(300, max(30, _rem)),
                        )
                        duration = result.duration_seconds
                        progress.elapsed_seconds = time.time() - progress.start_time

                        if result.exit_code == 0:
                            progress.tasks_completed += 1
                            parsed = parse_tool_output(tool, tgt, result.stdout)
                            progress.knowledge.add_parsed(parsed)

                            ad_parsed = None
                            if tool == "nmap":
                                ad_parsed = parse_nmap_ad(result.stdout, tgt)
                            elif tool in ("enum4linux-ng", "enum4linux"):
                                ad_parsed = parse_enum4linux(result.stdout, tgt)
                            elif tool in ("crackmapexec", "nxc"):
                                ad_parsed = parse_crackmapexec(result.stdout, tgt)
                            elif tool == "kerbrute":
                                ad_parsed = parse_kerbrute(result.stdout, tgt)
                            elif tool == "impacket-GetNPUsers":
                                ad_parsed = parse_impacket_npusers(result.stdout, tgt)
                            elif tool == "impacket-GetUserSPNs":
                                ad_parsed = parse_impacket_spns(result.stdout, tgt)
                            if ad_parsed:
                                update_ad_knowledge(ad_kb, ad_parsed, result.stdout, tgt)
                                seen = {f.title for f in parsed.findings}
                                for f in ad_parsed.findings:
                                    if f.title not in seen:
                                        parsed.findings.append(f)
                                if ad_parsed.raw_summary:
                                    parsed.raw_summary = ad_parsed.raw_summary

                            progress.log.append(
                                f"[PERCEPTOR] {tool}: {parsed.raw_summary or 'done'}"
                            )

                            for f in parsed.findings:
                                progress.findings_count += 1
                                progress.log.append(
                                    f"[FINDING] [{f.severity.upper()}] {f.title}"
                                )
                                ev_h = evidence_hash(f.evidence[:2000])
                                await db.execute(
                                    """INSERT OR IGNORE INTO findings
                                    (engagement_id, title, severity, description,
                                     evidence, evidence_hash, target, tool_used,
                                     cve, cvss, cwe, recommendation, confidence,
                                     owasp_category)
                                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                    (eid, f.title, f.severity, f.description,
                                     f.evidence[:2000], ev_h, f.target,
                                     f.tool_used, f.cve, f.cvss, f.cwe,
                                     f.recommendation, f.confidence,
                                     f.owasp_category),
                                )

                            await db.execute(
                                """INSERT INTO tasks
                                (engagement_id, tool, target, arguments, status,
                                 exit_code, stdout, stderr, duration, output_hash)
                                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                                (eid, tool, tgt, json.dumps(args), "completed",
                                 result.exit_code, result.stdout[:5000],
                                 result.stderr[:2000], duration, result.output_hash),
                            )
                        else:
                            progress.tasks_failed += 1
                            progress.log.append(
                                f"[ERROR] {tool} failed (exit={result.exit_code}): "
                                f"{result.stderr[:200]}"
                            )
                            await db.execute(
                                """INSERT INTO tasks
                                (engagement_id, tool, target, arguments, status,
                                 exit_code, stdout, stderr, duration, output_hash)
                                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                                (eid, tool, tgt, json.dumps(args), "failed",
                                 result.exit_code, result.stdout[:2000],
                                 result.stderr[:2000], duration, result.output_hash),
                            )
                        await db.commit()
                    except Exception as exc:
                        import traceback
                        progress.tasks_failed += 1
                        tb = traceback.format_exc()
                        progress.log.append(
                            f"[EXCEPTION] {tool} on {tgt}: {exc}\n{tb[-500:]}"
                        )

            progress.phases_completed.append(phase_name)
            progress.log.append(
                f"[PHASE] {phase_name} complete. "
                f"Knowledge: {len(ad_kb.domain_controllers)} DC(s), "
                f"{len(ad_kb.users)} user(s), {len(ad_kb.groups)} group(s)"
            )

        attack_paths = score_attack_paths(ad_kb)
        if attack_paths:
            progress.log.append(f"[HEXSTRIKE] {len(attack_paths)} attack path(s) identified")
            for ap in attack_paths:
                progress.log.append(f"[PATH] {ap['name']} (risk: {ap['risk']}, score: {ap['score']})")
                steps_txt = " → ".join(ap["steps"])
                mitre_txt = ", ".join(ap.get("mitre", []))
                sev = {"critical": "critical", "high": "high",
                       "medium": "medium"}.get(ap["risk"], "medium")
                ap_evidence = f"MITRE ATT&CK: {mitre_txt}"
                ap_hash = evidence_hash(ap_evidence)
                await db.execute(
                    """INSERT OR IGNORE INTO findings
                    (engagement_id, title, severity, description, evidence,
                     evidence_hash, target, tool_used, cve, cvss, cwe,
                     recommendation, confidence, owasp_category)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (eid, f"[ATTACK PATH] {ap['name']}", sev,
                     f"Cadeia de ataque priorizada (score {ap['score']}/10). "
                     f"Passos: {steps_txt}",
                     ap_evidence, ap_hash,
                     ", ".join(ad_kb.domain_controllers) or "AD",
                     "hexstrike-ai", None, float(ap["score"]), "CWE-284",
                     "Interromper a cadeia no passo mais inicial viável "
                     "(ex.: exigir SMB signing, desabilitar SMBv1, "
                     "rotacionar contas de serviço, habilitar pré-autenticação).",
                     "analysis", "A05:2021"),
                )
                progress.findings_count += 1
            await db.commit()

        progress.status = "completed"
        progress.elapsed_seconds = time.time() - progress.start_time
        progress.log.append(
            f"[HEXSTRIKE] Finished in {progress.elapsed_seconds:.1f}s. "
            f"Tasks: {progress.tasks_completed} OK, {progress.tasks_failed} failed. "
            f"Findings: {progress.findings_count}"
        )
        await db.execute(
            "UPDATE engagements SET status = ? WHERE id = ?",
            ("completed", eid),
        )
        await db.commit()
    except Exception as exc:
        import traceback
        progress.status = "error"
        progress.elapsed_seconds = time.time() - progress.start_time
        progress.log.append(f"[FATAL] {exc}\n{traceback.format_exc()[-800:]}")
    finally:
        await db.close()


# ── NetReaper (Network) ─────────────────────────────────────────────

@app.get("/api/netreaper/phases")
async def netreaper_phases(user=Depends(get_current_user)):
    return {"phases": NET_PHASES, "mitre_map": NET_MITRE_MAP}


@app.get("/api/netreaper/tools")
async def netreaper_tools(user=Depends(get_current_user)):
    net_tools = ["nmap", "masscan", "nuclei", "testssl", "crackmapexec", "nxc"]
    result = {}
    for t in net_tools:
        import shutil
        result[t] = {"installed": shutil.which(t) is not None, "category": "Network"}
    return result


@app.post("/api/netreaper/scan/{eid}")
async def netreaper_scan(eid: int, background_tasks: BackgroundTasks,
                         user=Depends(get_current_user)):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        targets = [t.host for t in eng.scope_targets]
        await log_audit(db, user["username"], "netreaper_started", "engagement",
                        str(eid), f"Network scan on {len(targets)} target(s)")
        await db.commit()
        background_tasks.add_task(
            _run_netreaper_chain, eid, targets, eng.allowed_tools,
            [t.model_dump() for t in eng.scope_targets],
            eng.max_duration_seconds
        )
        return {"status": "started", "engagement_id": eid, "mode": "netreaper_network"}
    finally:
        await db.close()


def _parse_smb_enum(raw: str, target: str) -> list:
    from app.parsers import VulnFinding
    import re
    findings = []
    if re.search(r"message_signing:\s*disabled", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"SMB signing desabilitado em {target}",
            severity="high",
            description="SMB Message Signing está desabilitado, permitindo ataques de NTLM relay. "
                        "Um atacante pode interceptar autenticações NTLM e retransmiti-las para acessar recursos.",
            evidence=f"smb-security-mode: message_signing: disabled\nTarget: {target}",
            target=target, tool_used="nmap", cve=None, cvss=7.4,
            cwe="CWE-294",
            recommendation="Habilitar SMB signing via GPO: 'Microsoft network server: Digitally sign communications (always)' = Enabled",
            confidence="confirmed", owasp_category="A07:2021",
        ))
    if re.search(r"smb2-security-mode.*Message signing enabled but not required", raw, re.DOTALL | re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"SMBv2 signing não obrigatório em {target}",
            severity="medium",
            description="SMBv2 aceita conexões sem assinatura. Ataques de relay são possíveis contra este host.",
            evidence="smb2-security-mode: Message signing enabled but not required",
            target=target, tool_used="nmap", cwe="CWE-294",
            recommendation="Configurar GPO para exigir SMB signing em todas as conexões.",
            confidence="confirmed", owasp_category="A07:2021",
        ))
    for m in re.finditer(r"smb-enum-shares:.*?\n((?:\|.*\n)*)", raw, re.MULTILINE):
        shares_text = m.group(1)
        anon_shares = re.findall(r"\|\s+(\S+)\s+.*?READ", shares_text)
        if anon_shares:
            findings.append(VulnFinding(
                title=f"Shares SMB acessíveis em {target}: {', '.join(anon_shares[:5])}",
                severity="high",
                description=f"Shares SMB com acesso de leitura encontrados: {', '.join(anon_shares)}. "
                            "Podem conter informações sensíveis acessíveis sem autenticação.",
                evidence=f"Shares com READ: {', '.join(anon_shares)}\n{shares_text[:500]}",
                target=target, tool_used="nmap", cwe="CWE-732",
                recommendation="Revisar permissões dos shares SMB. Remover acesso anônimo. Usar ACLs restritivas.",
                confidence="confirmed", owasp_category="A01:2021",
            ))
    if re.search(r"smb-enum-users", raw):
        users = re.findall(r"\|\s+(\S+\\?\S+)\s", raw[raw.find("smb-enum-users"):])
        if users:
            findings.append(VulnFinding(
                title=f"Enumeração de usuários SMB em {target}: {len(users)} encontrados",
                severity="medium",
                description=f"Enumeração de usuários via SMB null session revelou {len(users)} conta(s). "
                            "Facilita ataques de password spraying e brute-force.",
                evidence=f"Usuários: {', '.join(users[:20])}",
                target=target, tool_used="nmap", cwe="CWE-200",
                recommendation="Desabilitar null sessions. Configurar RestrictAnonymous=2 no registro.",
                confidence="confirmed", owasp_category="A01:2021",
            ))
    if re.search(r"SMBv1", raw, re.IGNORECASE) and re.search(r"enabled|supported", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"SMBv1 habilitado em {target} — vulnerável a EternalBlue",
            severity="critical",
            description="SMBv1 está habilitado. Protocolo obsoleto com vulnerabilidades críticas conhecidas "
                        "(EternalBlue, WannaCry). Deve ser desabilitado imediatamente.",
            evidence="SMBv1 detected as enabled/supported",
            target=target, tool_used="nmap", cve="CVE-2017-0144", cvss=9.8, cwe="CWE-120",
            recommendation="Desabilitar SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
            confidence="confirmed", owasp_category="A06:2021",
        ))
    return findings


def _parse_udp_scan(raw: str, target: str) -> list:
    from app.parsers import VulnFinding
    import re
    findings = []
    if re.search(r"161/udp\s+open\s+snmp", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"SNMP exposto em {target} (UDP/161)",
            severity="high",
            description="Serviço SNMP acessível. Permite enumeração de interfaces de rede, rotas, "
                        "processos, software instalado e configurações do sistema. Com community string padrão, "
                        "pode permitir leitura/escrita de configuração.",
            evidence=f"161/udp open snmp\nTarget: {target}",
            target=target, tool_used="nmap", cwe="CWE-200",
            recommendation="Desabilitar SNMP se não necessário. Trocar community strings padrão. "
                           "Usar SNMPv3 com autenticação. Filtrar porta 161/UDP no firewall.",
            confidence="confirmed", owasp_category="A05:2021",
        ))
    if re.search(r"53/udp\s+open\s+domain", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"DNS aberto em {target} (UDP/53)",
            severity="low",
            description="Servidor DNS acessível. Pode permitir enumeração de zona, cache poisoning "
                        "ou amplificação DDoS se mal configurado.",
            evidence=f"53/udp open domain\nTarget: {target}",
            target=target, tool_used="nmap", cwe="CWE-200",
            recommendation="Configurar recursão restrita. Implementar DNSSEC. Limitar acesso por ACL.",
            confidence="confirmed", owasp_category="A05:2021",
        ))
    if re.search(r"123/udp\s+open\s+ntp", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"NTP exposto em {target} (UDP/123) — risco de amplificação",
            severity="medium",
            description="Serviço NTP acessível. Pode ser usado em ataques de amplificação DDoS (monlist) "
                        "e permite enumeração de peers e informações de sistema.",
            evidence=f"123/udp open ntp\nTarget: {target}",
            target=target, tool_used="nmap", cwe="CWE-406",
            recommendation="Desabilitar monlist. Atualizar NTP. Filtrar acesso por ACL.",
            confidence="confirmed", owasp_category="A05:2021",
        ))
    if re.search(r"69/udp\s+open\s+tftp", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"TFTP exposto em {target} (UDP/69) — sem autenticação",
            severity="high",
            description="TFTP não possui mecanismo de autenticação. Qualquer pessoa pode ler/gravar arquivos. "
                        "Comumente usado para exfiltrar configurações de roteadores e switches.",
            evidence=f"69/udp open tftp\nTarget: {target}",
            target=target, tool_used="nmap", cve=None, cvss=7.5, cwe="CWE-306",
            recommendation="Desabilitar TFTP se não necessário. Substituir por SCP/SFTP. Filtrar porta 69/UDP.",
            confidence="confirmed", owasp_category="A07:2021",
        ))
    return findings


def _parse_dns_recon(raw: str, target: str) -> list:
    from app.parsers import VulnFinding
    import re
    findings = []
    if re.search(r"dns-zone-transfer.*?AXFR", raw, re.DOTALL | re.IGNORECASE):
        zone_data = raw[raw.lower().find("dns-zone-transfer"):
                        raw.lower().find("dns-zone-transfer") + 1000]
        findings.append(VulnFinding(
            title=f"Transferência de zona DNS permitida em {target}",
            severity="high",
            description="O servidor DNS permite transferência de zona (AXFR) sem restrição. "
                        "Isso expõe toda a estrutura DNS interna, incluindo servidores, serviços e topologia.",
            evidence=f"dns-zone-transfer: AXFR allowed\n{zone_data[:500]}",
            target=target, tool_used="nmap", cwe="CWE-200",
            recommendation="Restringir AXFR apenas para servidores DNS secundários autorizados. "
                           "Configurar allow-transfer no BIND ou equivalente.",
            confidence="confirmed", owasp_category="A01:2021",
        ))
    if re.search(r"dns-brute:.*?\n((?:\|.*\n)+)", raw, re.MULTILINE):
        brute_m = re.search(r"dns-brute:.*?\n((?:\|.*\n)+)", raw, re.MULTILINE)
        if brute_m:
            hosts_found = re.findall(r"\|\s+(\S+)\s+-\s+(\S+)", brute_m.group(1))
            if hosts_found:
                hosts_list = ", ".join(f"{h[0]} ({h[1]})" for h in hosts_found[:10])
                findings.append(VulnFinding(
                    title=f"DNS brute-force revelou {len(hosts_found)} host(s) em {target}",
                    severity="low",
                    description=f"Enumeração DNS por brute-force descobriu {len(hosts_found)} registros: {hosts_list}",
                    evidence=f"Hosts: {hosts_list}",
                    target=target, tool_used="nmap", cwe="CWE-200",
                    recommendation="Implementar rate-limiting no DNS. Usar DNS split-horizon para redes internas.",
                    confidence="confirmed", owasp_category="A05:2021",
                ))
    return findings


def _parse_web_scan(raw: str, target: str) -> list:
    """Parse nmap web script output for security header issues and info disclosure."""
    from app.parsers import VulnFinding
    import re
    findings = []
    missing_headers = []
    sec_headers = {
        "X-Frame-Options": ("Clickjacking", "CWE-1021", "medium"),
        "X-Content-Type-Options": ("MIME type sniffing", "CWE-16", "low"),
        "Strict-Transport-Security": ("HSTS ausente", "CWE-319", "medium"),
        "Content-Security-Policy": ("CSP ausente", "CWE-16", "medium"),
        "X-XSS-Protection": ("XSS Protection ausente", "CWE-79", "low"),
    }
    if "http-security-headers" in raw or "http-headers" in raw:
        for hdr, (desc, cwe, sev) in sec_headers.items():
            if hdr.lower() not in raw.lower():
                missing_headers.append((hdr, desc, cwe, sev))
    if missing_headers:
        hdrs_list = ", ".join(h[0] for h in missing_headers)
        max_sev = "medium" if any(h[3] == "medium" for h in missing_headers) else "low"
        findings.append(VulnFinding(
            title=f"Security headers ausentes em {target}",
            severity=max_sev,
            description=f"Headers de segurança HTTP faltando: {hdrs_list}. "
                        "A ausência destes headers permite ataques como clickjacking, MIME sniffing e XSS.",
            evidence=f"Headers ausentes: {hdrs_list}\nScan output (trecho): {raw[:500]}",
            target=target,
            tool_used="nmap",
            cwe="CWE-16",
            recommendation="Configurar headers de segurança no servidor web: "
                           "X-Frame-Options: DENY, X-Content-Type-Options: nosniff, "
                           "Strict-Transport-Security: max-age=31536000, "
                           "Content-Security-Policy: default-src 'self'",
            confidence="high",
            owasp_category="A05:2021",
        ))
    for m in re.finditer(r"http-enum:.*?\n((?:\|.*\n)*)", raw, re.MULTILINE):
        dirs = [line.strip().lstrip("|_ ") for line in m.group(1).split("\n") if line.strip()]
        if dirs:
            findings.append(VulnFinding(
                title=f"Diretórios/arquivos sensíveis descobertos em {target}",
                severity="medium",
                description=f"Enumeração HTTP descobriu {len(dirs)} diretório(s)/arquivo(s) acessíveis: "
                            + ", ".join(dirs[:10]),
                evidence=f"Directories found:\n" + "\n".join(dirs[:20]),
                target=target,
                tool_used="nmap",
                cwe="CWE-538",
                recommendation="Revisar diretórios expostos e restringir acesso via .htaccess ou regras de firewall.",
                confidence="confirmed",
                owasp_category="A01:2021",
            ))
    if re.search(r"\.git", raw, re.IGNORECASE):
        findings.append(VulnFinding(
            title=f"Repositório Git exposto em {target}",
            severity="high",
            description="Diretório .git acessível publicamente. Permite download completo do código fonte, "
                        "incluindo credenciais em commits históricos.",
            evidence="http-git: .git directory found",
            target=target,
            tool_used="nmap",
            cve=None,
            cvss=7.5,
            cwe="CWE-538",
            recommendation="Bloquear acesso ao diretório .git no servidor web. Configurar regra deny no Apache/Nginx.",
            confidence="confirmed",
            owasp_category="A01:2021",
        ))
    server_m = re.search(r"http-server-header:\s*(.+)", raw)
    if server_m:
        server_ver = server_m.group(1).strip()
        if re.search(r"\d+\.\d+", server_ver):
            findings.append(VulnFinding(
                title=f"Versão do servidor web exposta em {target}",
                severity="low",
                description=f"O servidor expõe sua versão no header Server: {server_ver}. "
                            "Facilita reconhecimento e busca de exploits específicos.",
                evidence=f"Server header: {server_ver}",
                target=target,
                tool_used="nmap",
                cwe="CWE-200",
                recommendation="Configurar ServerTokens Prod (Apache) ou server_tokens off (Nginx).",
                confidence="confirmed",
                owasp_category="A05:2021",
            ))
    return findings


async def _run_netreaper_chain(eid, targets, allowed_tools, scope_targets, max_dur):
    from app.chain_engine import _active_chains, ChainProgress
    import time
    progress = ChainProgress(engagement_id=eid)
    progress.status = "running"
    progress.start_time = time.time()
    _active_chains[eid] = progress
    net_kb = NetKnowledge()
    scope_objs = [ScopeTarget(**t) if isinstance(t, dict) else t for t in scope_targets]
    allowlist = build_allowlist(scope_objs)

    progress.log.append(f"[NETREAPER] Network pentest on {len(targets)} target(s)")

    db = await get_db()
    try:
        for phase_def in NET_PHASES:
            if progress.status == "aborted" or is_killed():
                break
            elapsed = time.time() - progress.start_time
            if elapsed > max_dur:
                break

            phase_name = phase_def["name"]
            services_list = progress.knowledge.services
            if not check_net_condition(phase_def["condition"], net_kb, services_list):
                progress.log.append(f"[PHASE] Skipping {phase_name}: condition not met")
                continue

            progress.current_phase = phase_name
            progress.log.append(f"[PHASE] === {phase_def['description']} ===")

            available_tools = [t for t in phase_def["tools"]
                               if not allowed_tools or t in allowed_tools]
            if not available_tools:
                continue

            for tool in available_tools:
                if progress.status == "aborted":
                    break
                for tgt in targets:
                    if progress.status == "aborted":
                        break
                    try:
                        args = build_net_tool_args(tool, tgt, net_kb, phase_name)
                        progress.log.append(f"[EXEC] Running: {tool} {' '.join(args)}")
                        progress.current_tool = tool
                        progress.current_target = tgt
                        progress.total_tasks += 1

                        result = None
                        for _retry in range(2):
                            _rem = max_dur - int(time.time() - progress.start_time)
                            if _rem <= 30:
                                progress.log.append("[TIMEOUT] Tempo esgotado — pulando")
                                break
                            result = await execute_tool(
                                tool=tool, target=tgt, arguments=args,
                                allowlist=allowlist, allowed_tools=allowed_tools,
                                timeout=min(300, max(30, _rem)),
                            )
                            if result.exit_code == 0:
                                break
                            if _retry == 0 and result.exit_code != 0:
                                progress.log.append(
                                    f"[RETRY] {tool} falhou (exit {result.exit_code}), tentando novamente..."
                                )
                                await asyncio.sleep(2)
                        progress.elapsed_seconds = time.time() - progress.start_time

                        if result and result.exit_code == 0:
                            progress.tasks_completed += 1
                            parsed = parse_tool_output(tool, tgt, result.stdout)
                            progress.knowledge.add_parsed(parsed)

                            if phase_name == "net_sweep":
                                sweep = parse_nmap_sweep(result.stdout, tgt)
                                for h in sweep.hosts_discovered:
                                    net_kb.live_hosts.add(h)
                                net_kb.live_hosts.add(tgt)
                                progress.log.append(
                                    f"[PERCEPTOR] {len(net_kb.live_hosts)} live hosts"
                                )
                            elif phase_name == "net_portscan":
                                for svc in parsed.services:
                                    svc_dict = {"host": svc.host, "port": svc.port,
                                                "service": svc.service, "version": svc.version}
                                    net_kb.services_map.setdefault(svc.host, []).append(svc_dict)
                                    if svc.service in ("ssh",):
                                        net_kb.ssh_hosts.append(svc.host)
                                    elif svc.service in ("ms-wbt-server", "rdp"):
                                        net_kb.rdp_hosts.append(svc.host)
                                    elif svc.service in ("vnc",):
                                        net_kb.vnc_hosts.append(svc.host)
                                    elif svc.service in ("http", "https", "http-proxy"):
                                        net_kb.web_interfaces.append(svc_dict)
                                hi = extract_host_info(result.stdout)
                                for ip, hdata in hi.items():
                                    net_kb.host_info.setdefault(ip, {}).update(
                                        {k: v for k, v in hdata.items() if v}
                                    )
                                import socket
                                for ip in list(net_kb.services_map.keys()):
                                    if ip not in net_kb.host_info or not net_kb.host_info[ip].get("hostname"):
                                        try:
                                            hostname = socket.getfqdn(ip)
                                            if hostname and hostname != ip:
                                                entry = net_kb.host_info.setdefault(ip, {"ip": ip})
                                                entry["hostname"] = hostname
                                                if "." in hostname:
                                                    entry["fqdn"] = hostname
                                                    parts = hostname.split(".")
                                                    if len(parts) >= 2:
                                                        entry["domain"] = ".".join(parts[1:])
                                        except Exception:
                                            pass
                                    try:
                                        rdns = socket.gethostbyaddr(ip)
                                        if rdns and rdns[0]:
                                            entry = net_kb.host_info.setdefault(ip, {"ip": ip})
                                            if not entry.get("hostname"):
                                                entry["hostname"] = rdns[0]
                                            if not entry.get("fqdn") and "." in rdns[0]:
                                                entry["fqdn"] = rdns[0]
                                    except Exception:
                                        pass
                                progress.log.append(
                                    f"[PERCEPTOR] {sum(len(v) for v in net_kb.services_map.values())} services on {len(net_kb.services_map)} host(s)"
                                )
                                for ip, hi_data in net_kb.host_info.items():
                                    names = [v for k, v in hi_data.items() if k != "ip" and v]
                                    if names:
                                        progress.log.append(f"[DNS] {ip} → {', '.join(names)}")
                            elif phase_name == "net_vuln":
                                vulns = parse_nmap_vulns(result.stdout, tgt)
                                for f in vulns.findings:
                                    parsed.findings.append(f)
                            elif phase_name == "net_ssl":
                                if tool == "testssl":
                                    ssl_r = parse_testssl(result.stdout, tgt)
                                else:
                                    ssl_r = parse_nmap_ssl(result.stdout, tgt)
                                for f in ssl_r.findings:
                                    parsed.findings.append(f)
                            elif phase_name == "net_web":
                                web_findings = _parse_web_scan(result.stdout, tgt)
                                for f in web_findings:
                                    parsed.findings.append(f)
                            elif phase_name == "net_smb_enum":
                                smb_findings = _parse_smb_enum(result.stdout, tgt)
                                for f in smb_findings:
                                    parsed.findings.append(f)
                            elif phase_name == "net_udp":
                                udp_findings = _parse_udp_scan(result.stdout, tgt)
                                for f in udp_findings:
                                    parsed.findings.append(f)
                            elif phase_name == "net_dns":
                                dns_findings = _parse_dns_recon(result.stdout, tgt)
                                for f in dns_findings:
                                    parsed.findings.append(f)

                            for f in parsed.findings:
                                progress.findings_count += 1
                                progress.log.append(
                                    f"[FINDING] [{f.severity.upper()}] {f.title}"
                                )
                                ev_h = evidence_hash(f.evidence[:2000])
                                await db.execute(
                                    """INSERT OR IGNORE INTO findings
                                    (engagement_id, title, severity, description,
                                     evidence, evidence_hash, target, tool_used,
                                     cve, cvss, cwe, recommendation, confidence,
                                     owasp_category)
                                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                    (eid, f.title, f.severity, f.description,
                                     f.evidence[:2000], ev_h, f.target,
                                     f.tool_used, f.cve, f.cvss, f.cwe,
                                     f.recommendation, f.confidence,
                                     f.owasp_category),
                                )

                            await db.execute(
                                """INSERT INTO tasks
                                (engagement_id, tool, target, arguments, status,
                                 exit_code, stdout, stderr, duration, output_hash)
                                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                                (eid, tool, tgt, json.dumps(args), "completed",
                                 result.exit_code, result.stdout[:5000],
                                 result.stderr[:2000], result.duration_seconds,
                                 result.output_hash),
                            )
                        elif result:
                            progress.tasks_failed += 1
                            progress.log.append(
                                f"[ERROR] {tool} failed: {result.stderr[:200]}"
                            )
                            await db.execute(
                                """INSERT INTO tasks
                                (engagement_id, tool, target, arguments, status,
                                 exit_code, stdout, stderr, duration, output_hash)
                                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                                (eid, tool, tgt, json.dumps(args), "failed",
                                 result.exit_code, result.stdout[:2000],
                                 result.stderr[:2000], result.duration_seconds,
                                 result.output_hash),
                            )
                        else:
                            progress.tasks_failed += 1
                            progress.log.append(f"[SKIP] {tool} no result (timeout)")
                        await db.commit()
                    except Exception as exc:
                        import traceback
                        progress.tasks_failed += 1
                        tb = traceback.format_exc()
                        progress.log.append(
                            f"[EXCEPTION] {tool} on {tgt}: {exc}\n{tb[-500:]}"
                        )

            progress.phases_completed.append(phase_name)

        critical_svcs = classify_service_risk(progress.knowledge.services)
        if critical_svcs:
            progress.log.append(
                f"[NETREAPER] {len(critical_svcs)} risky service(s) classified"
            )

        # Advanced analysis: version correlation + exploit chains
        progress.log.append("[ANALYZER] Running advanced version/exploit analysis...")
        _cur = await db.execute(
            "SELECT tool, target, stdout FROM tasks WHERE engagement_id=? AND stdout IS NOT NULL",
            (eid,),
        )
        task_rows = await _cur.fetchall()
        raw_tasks = [{"tool": r[0], "target": r[1], "stdout": r[2]} for r in task_rows]
        adv_findings, exploit_chains = generate_advanced_findings(raw_tasks)
        for f in adv_findings:
            ev = f.evidence[:2000] if f.evidence else ""
            eh = evidence_hash(ev)
            await db.execute(
                """INSERT OR IGNORE INTO findings
                (engagement_id, title, severity, description, evidence,
                 evidence_hash, target, tool_used, cve, cvss, cwe,
                 recommendation, confidence, owasp_category)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (eid, f.title, f.severity, f.description, ev, eh,
                 f.target, f.tool_used, f.cve, f.cvss, f.cwe,
                 f.recommendation, f.confidence, f.owasp_category),
            )
            progress.findings_count += 1
        await db.commit()
        progress.log.append(
            f"[ANALYZER] {len(adv_findings)} advanced findings + "
            f"{len(exploit_chains)} exploit chain(s)"
        )

        for ip, hdata in net_kb.host_info.items():
            await db.execute(
                """INSERT OR REPLACE INTO host_info
                   (engagement_id, ip, hostname, fqdn, netbios, domain, os)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (eid, ip, hdata.get("hostname", ""), hdata.get("fqdn", ""),
                 hdata.get("netbios", ""), hdata.get("domain", ""),
                 hdata.get("os", "")),
            )
        await db.commit()

        progress.status = "completed"
        progress.elapsed_seconds = time.time() - progress.start_time
        progress.log.append(
            f"[NETREAPER] Finished in {progress.elapsed_seconds:.1f}s. "
            f"Tasks: {progress.tasks_completed} OK, {progress.tasks_failed} failed. "
            f"Findings: {progress.findings_count}"
        )
        await db.execute(
            "UPDATE engagements SET status = ? WHERE id = ?", ("completed", eid)
        )
        await db.commit()
    except Exception as exc:
        import traceback
        progress.status = "error"
        progress.elapsed_seconds = time.time() - progress.start_time
        progress.log.append(f"[FATAL] {exc}\n{traceback.format_exc()[-800:]}")
    finally:
        await db.close()


# ── Git Auditor ──────────────────────────────────────────────────────

@app.post("/api/git-audit")
async def git_audit_endpoint(request: Request, user=Depends(get_current_user)):
    body = await request.json()
    repo_path = body.get("repo_path", "")
    repo_url = body.get("repo_url", "")
    if not repo_path:
        raise HTTPException(400, "repo_path is required")
    report = audit_repository(repo_path, repo_url)
    db = await get_db()
    try:
        await log_audit(db, user["username"], "git_audit", "repository",
                        repo_path, report.summary)
        await db.commit()
    finally:
        await db.close()
    return audit_to_dict(report)


@app.get("/api/git-audit/self")
async def git_audit_self(user=Depends(get_current_user)):
    report = audit_repository(str(BASE_DIR), "self-audit")
    return audit_to_dict(report)


# ── Red Team Analysis ────────────────────────────────────────────────

@app.get("/api/redteam/{eid}/analysis")
async def redteam_full_analysis(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id", (eid,)
        )
        findings = [dict(r) for r in await cursor.fetchall()]
        cursor = await db.execute(
            "SELECT * FROM tasks WHERE engagement_id = ? AND status='completed'", (eid,)
        )
        tasks = [dict(r) for r in await cursor.fetchall()]

        hi_cursor = await db.execute(
            "SELECT ip, hostname, fqdn, netbios, domain, os FROM host_info WHERE engagement_id = ?",
            (eid,),
        )
        hi_map = {}
        for r in await hi_cursor.fetchall():
            hi_map[r["ip"]] = {
                "ip": r["ip"], "hostname": r["hostname"] or "",
                "fqdn": r["fqdn"] or "", "netbios": r["netbios"] or "",
                "domain": r["domain"] or "", "os": r["os"] or "",
            }

        services = []
        services_map: dict[str, list[dict]] = {}
        for t in tasks:
            output = t.get("output", "") or ""
            target = t.get("target", "")
            import re
            for m in re.finditer(r"(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?", output):
                svc = {
                    "port": int(m.group(1)), "service": m.group(2),
                    "version": (m.group(3) or "").strip(), "host": target,
                }
                services.append(svc)
                services_map.setdefault(target, []).append(svc)

        tree = build_attack_tree(findings, services, hi_map)
        kill_chain = map_kill_chain(findings)
        lateral = analyze_lateral_paths(services_map, hi_map)
        privesc = assess_privesc_paths(services, findings)
        exfil = assess_exfil_risk(services)
        impact = compute_business_impact(findings)
        remediation = estimate_remediation(findings)
        mitre_map = map_mitre_techniques(findings)
        narrative = generate_attack_narrative(findings, services, hi_map)

        def _node_to_dict(node):
            return {
                "id": node.id, "label": node.label,
                "severity": node.severity, "technique": node.technique,
                "finding_idx": node.finding_idx,
                "children": [_node_to_dict(c) for c in node.children],
            }

        return {
            "attack_tree": {
                "root": _node_to_dict(tree.root),
                "total_nodes": tree.total_nodes,
                "max_depth": tree.max_depth,
                "critical_paths": tree.critical_paths,
            },
            "kill_chain": [
                {"phase": s.phase, "phase_number": s.phase_number,
                 "description": s.description, "techniques": s.techniques,
                 "tools": s.tools} for s in kill_chain
            ],
            "lateral_movement": [
                {"source": p.source_host, "target": p.target_host,
                 "method": p.method, "protocol": p.protocol,
                 "port": p.port, "risk": p.risk,
                 "mitre": p.mitre_technique} for p in lateral
            ],
            "privilege_escalation": [
                {"host": p.host, "from": p.current_level,
                 "to": p.target_level, "method": p.method,
                 "cve": p.cve, "probability": p.probability,
                 "mitre": p.mitre_technique} for p in privesc
            ],
            "exfiltration_risk": [
                {"host": r.host, "service": r.service, "port": r.port,
                 "channel": r.channel, "bandwidth": r.bandwidth,
                 "detection_risk": r.detection_risk} for r in exfil
            ],
            "business_impact": {
                "financial": impact.financial, "reputational": impact.reputational,
                "operational": impact.operational, "regulatory": impact.regulatory,
                "overall": impact.overall, "grade": impact.grade,
                "summary": impact.summary, "top_risks": impact.top_risks,
            },
            "remediation_roadmap": [
                {"title": i.finding_title, "severity": i.severity,
                 "action": i.action, "effort_hours": i.effort_hours,
                 "complexity": i.complexity, "priority": i.priority,
                 "dependencies": i.dependencies} for i in remediation
            ],
            "mitre_mapping": {
                tid: {
                    "findings": idxs,
                    "tactic": MITRE_TECHNIQUES.get(tid, {}).get("tactic", ""),
                    "technique": MITRE_TECHNIQUES.get(tid, {}).get("technique", ""),
                }
                for tid, idxs in mitre_map.items()
            },
            "narrative": narrative,
        }
    finally:
        await db.close()


@app.get("/api/redteam/{eid}/narrative")
async def redteam_narrative(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id", (eid,)
        )
        findings = [dict(r) for r in await cursor.fetchall()]
        cursor = await db.execute(
            "SELECT * FROM tasks WHERE engagement_id = ? AND status='completed'", (eid,)
        )
        tasks = [dict(r) for r in await cursor.fetchall()]

        hi_cursor = await db.execute(
            "SELECT ip, hostname, fqdn, netbios, domain, os FROM host_info WHERE engagement_id = ?",
            (eid,),
        )
        hi_map = {}
        for r in await hi_cursor.fetchall():
            hi_map[r["ip"]] = dict(r)

        services = []
        import re
        for t in tasks:
            output = t.get("output", "") or ""
            target = t.get("target", "")
            for m in re.finditer(r"(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?", output):
                services.append({
                    "port": int(m.group(1)), "service": m.group(2),
                    "version": (m.group(3) or "").strip(), "host": target,
                })

        return {"narrative": generate_attack_narrative(findings, services, hi_map)}
    finally:
        await db.close()


@app.get("/api/redteam/mitre-db")
async def redteam_mitre_db(user=Depends(get_current_user)):
    return {
        tid: {"tactic": d["tactic"], "technique": d["technique"],
              "description": d["description"]}
        for tid, d in MITRE_TECHNIQUES.items()
    }


# ── Dashboard (HTML) ─────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "app_name": settings.app_name,
        "version": settings.app_version,
    })


# ── Helpers ──────────────────────────────────────────────────────────

async def _get_engagement(db, eid: int) -> EngagementOut:
    cursor = await db.execute("SELECT * FROM engagements WHERE id = ?", (eid,))
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(404, "Engagement not found")
    return _row_to_engagement(row)


def _row_to_engagement(row) -> EngagementOut:
    targets = json.loads(row["scope_targets"])
    tools = json.loads(row["allowed_tools"])
    return EngagementOut(
        id=row["id"], name=row["name"], client=row["client"],
        contract_ref=row["contract_ref"],
        status=EngagementStatus(row["status"]),
        scope_targets=[ScopeTarget(**t) for t in targets],
        allowed_tools=tools,
        max_duration_seconds=row["max_duration_seconds"],
        rules_of_engagement=row["rules_of_engagement"],
        created_by=row["created_by"],
        created_at=row["created_at"],
        started_at=row["started_at"],
        completed_at=row["completed_at"],
    )


async def _get_task(db, tid: int) -> TaskOut:
    cursor = await db.execute("SELECT * FROM tasks WHERE id = ?", (tid,))
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(404, "Task not found")
    return _row_to_task(row)


def _row_to_task(row) -> TaskOut:
    return TaskOut(
        id=row["id"], engagement_id=row["engagement_id"],
        tool=row["tool"], target=row["target"],
        arguments=json.loads(row["arguments"]),
        status=row["status"],
        approval_status=ApprovalStatus(row["approval_status"]),
        approved_by=row["approved_by"],
        output=row["output"], exit_code=row["exit_code"],
        created_at=row["created_at"],
        started_at=row["started_at"],
        completed_at=row["completed_at"],
    )


async def _get_finding(db, fid: int) -> FindingOut:
    cursor = await db.execute("SELECT * FROM findings WHERE id = ?", (fid,))
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(404, "Finding not found")
    return _row_to_finding(row)


def _row_to_finding(row) -> FindingOut:
    return FindingOut(
        id=row["id"], engagement_id=row["engagement_id"],
        title=row["title"], severity=Severity(row["severity"]),
        description=row["description"], evidence=row["evidence"],
        evidence_hash=row["evidence_hash"], target=row["target"],
        tool_used=row["tool_used"], cve=row["cve"], cvss=row["cvss"],
        recommendation=row["recommendation"],
        validated=bool(row["validated"]),
        validated_by=row["validated_by"],
        created_at=row["created_at"],
    )


def _row_to_finding_extended(row) -> FindingOutExtended:
    return FindingOutExtended(
        id=row["id"], engagement_id=row["engagement_id"],
        title=row["title"], severity=Severity(row["severity"]),
        description=row["description"], evidence=row["evidence"],
        evidence_hash=row["evidence_hash"], target=row["target"],
        tool_used=row["tool_used"], cve=row["cve"], cvss=row["cvss"],
        recommendation=row["recommendation"],
        validated=bool(row["validated"]),
        validated_by=row["validated_by"],
        created_at=row["created_at"],
        mitre_technique=row["mitre_technique"] or "",
        mitre_tactic=row["mitre_tactic"] or "",
        environment=row["environment"] or "",
        affected_item=row["affected_item"] or "",
        identifier=row["identifier"] or "",
        attack_complexity=row["attack_complexity"] or "low",
        business_impact=row["business_impact"] or "",
        proof_of_compromise=row["proof_of_compromise"] or "",
        exploitation_steps_json=row["exploitation_steps_json"] or "[]",
    )


# ── Gideão Alto Test: Services ───────────────────────────────────────

@app.post("/api/engagements/{eid}/services", response_model=ServiceOut, status_code=201)
async def create_service(eid: int, svc: ServiceCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        await _get_engagement(db, eid)
        extra = json.dumps(svc.extra_info)
        cursor = await db.execute(
            """INSERT INTO services
            (engagement_id, host, port, protocol, service_name, version,
             banner, state, risk_level, cpe, extra_info)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (eid, svc.host, svc.port, svc.protocol, svc.service_name,
             svc.version, svc.banner, svc.state, svc.risk_level, svc.cpe, extra),
        )
        await db.commit()
        sid = cursor.lastrowid
        cur2 = await db.execute("SELECT * FROM services WHERE id = ?", (sid,))
        row = await cur2.fetchone()
        return ServiceOut(
            id=row["id"], engagement_id=row["engagement_id"],
            host=row["host"], port=row["port"], protocol=row["protocol"],
            service_name=row["service_name"], version=row["version"],
            banner=row["banner"], state=row["state"],
            risk_level=row["risk_level"], cpe=row["cpe"],
            extra_info=json.loads(row["extra_info"]),
            discovered_at=row["discovered_at"],
        )
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/services", response_model=list[ServiceOut])
async def list_services(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM services WHERE engagement_id = ? ORDER BY host, port", (eid,)
        )
        rows = await cursor.fetchall()
        return [
            ServiceOut(
                id=r["id"], engagement_id=r["engagement_id"],
                host=r["host"], port=r["port"], protocol=r["protocol"],
                service_name=r["service_name"], version=r["version"],
                banner=r["banner"], state=r["state"],
                risk_level=r["risk_level"], cpe=r["cpe"],
                extra_info=json.loads(r["extra_info"]),
                discovered_at=r["discovered_at"],
            )
            for r in rows
        ]
    finally:
        await db.close()


@app.delete("/api/engagements/{eid}/services/{sid}", status_code=204)
async def delete_service(eid: int, sid: int, user=Depends(require_role(Role.ADMIN, Role.OPERATOR))):
    db = await get_db()
    try:
        await db.execute(
            "DELETE FROM services WHERE id = ? AND engagement_id = ?", (sid, eid)
        )
        await db.commit()
    finally:
        await db.close()


# ── Exploitation Steps ───────────────────────────────────────────────

@app.post("/api/findings/{fid}/exploitation-steps", response_model=ExploitationStepOut, status_code=201)
async def create_exploitation_step(fid: int, step: ExploitationStepCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            """INSERT INTO exploitation_steps
            (finding_id, step_number, phase, command, output, description,
             screenshot_path, success)
            VALUES (?,?,?,?,?,?,?,?)""",
            (fid, step.step_number, step.phase, step.command, step.output,
             step.description, step.screenshot_path, int(step.success)),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM exploitation_steps WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return ExploitationStepOut(
            id=row["id"], finding_id=row["finding_id"],
            step_number=row["step_number"], phase=row["phase"],
            command=row["command"], output=row["output"],
            description=row["description"],
            screenshot_path=row["screenshot_path"],
            success=bool(row["success"]), timestamp=row["timestamp"],
        )
    finally:
        await db.close()


@app.get("/api/findings/{fid}/exploitation-steps", response_model=list[ExploitationStepOut])
async def list_exploitation_steps(fid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM exploitation_steps WHERE finding_id = ? ORDER BY step_number", (fid,)
        )
        rows = await cursor.fetchall()
        return [
            ExploitationStepOut(
                id=r["id"], finding_id=r["finding_id"],
                step_number=r["step_number"], phase=r["phase"],
                command=r["command"], output=r["output"],
                description=r["description"],
                screenshot_path=r["screenshot_path"],
                success=bool(r["success"]), timestamp=r["timestamp"],
            )
            for r in rows
        ]
    finally:
        await db.close()


# ── Purple Team ──────────────────────────────────────────────────────

@app.post("/api/findings/{fid}/purple-team", response_model=PurpleTeamOut, status_code=201)
async def create_purple_team(fid: int, pt: PurpleTeamCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            """INSERT INTO purple_team
            (finding_id, protocol_vulnerable, correction, correction_status,
             mitigation, mitigation_status, detection, detection_status,
             recommended_tech)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (fid, pt.protocol_vulnerable, pt.correction, pt.correction_status,
             pt.mitigation, pt.mitigation_status, pt.detection,
             pt.detection_status, pt.recommended_tech),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM purple_team WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return PurpleTeamOut(
            id=row["id"], finding_id=row["finding_id"],
            protocol_vulnerable=row["protocol_vulnerable"],
            correction=row["correction"],
            correction_status=row["correction_status"],
            mitigation=row["mitigation"],
            mitigation_status=row["mitigation_status"],
            detection=row["detection"],
            detection_status=row["detection_status"],
            recommended_tech=row["recommended_tech"],
            validated_at=row["validated_at"],
            validated_by=row["validated_by"],
        )
    finally:
        await db.close()


@app.get("/api/findings/{fid}/purple-team", response_model=PurpleTeamOut)
async def get_purple_team(fid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute("SELECT * FROM purple_team WHERE finding_id = ?", (fid,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(404, "Purple team analysis not found")
        return PurpleTeamOut(
            id=row["id"], finding_id=row["finding_id"],
            protocol_vulnerable=row["protocol_vulnerable"],
            correction=row["correction"],
            correction_status=row["correction_status"],
            mitigation=row["mitigation"],
            mitigation_status=row["mitigation_status"],
            detection=row["detection"],
            detection_status=row["detection_status"],
            recommended_tech=row["recommended_tech"],
            validated_at=row["validated_at"],
            validated_by=row["validated_by"],
        )
    finally:
        await db.close()


@app.put("/api/findings/{fid}/purple-team", response_model=PurpleTeamOut)
async def update_purple_team(fid: int, pt: PurpleTeamCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        await db.execute(
            """UPDATE purple_team SET
            protocol_vulnerable=?, correction=?, correction_status=?,
            mitigation=?, mitigation_status=?, detection=?,
            detection_status=?, recommended_tech=?,
            validated_at=?, validated_by=?
            WHERE finding_id=?""",
            (pt.protocol_vulnerable, pt.correction, pt.correction_status,
             pt.mitigation, pt.mitigation_status, pt.detection,
             pt.detection_status, pt.recommended_tech,
             datetime.now(timezone.utc).isoformat(), user, fid),
        )
        await db.commit()
        return await get_purple_team(fid, user)
    finally:
        await db.close()


# ── Attack Chains ────────────────────────────────────────────────────

@app.post("/api/engagements/{eid}/attack-chains", response_model=AttackChainOut, status_code=201)
async def create_attack_chain(eid: int, chain: AttackChainCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        await _get_engagement(db, eid)
        cursor = await db.execute(
            """INSERT INTO attack_chains
            (engagement_id, name, description, initial_access, final_impact,
             steps, mitre_techniques, risk_score)
            VALUES (?,?,?,?,?,?,?,?)""",
            (eid, chain.name, chain.description, chain.initial_access,
             chain.final_impact, json.dumps(chain.steps),
             json.dumps(chain.mitre_techniques), chain.risk_score),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM attack_chains WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return AttackChainOut(
            id=row["id"], engagement_id=row["engagement_id"],
            name=row["name"], description=row["description"],
            initial_access=row["initial_access"],
            final_impact=row["final_impact"],
            steps=json.loads(row["steps"]),
            mitre_techniques=json.loads(row["mitre_techniques"]),
            risk_score=row["risk_score"],
            created_at=row["created_at"],
        )
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/attack-chains", response_model=list[AttackChainOut])
async def list_attack_chains(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM attack_chains WHERE engagement_id = ? ORDER BY risk_score DESC", (eid,)
        )
        rows = await cursor.fetchall()
        return [
            AttackChainOut(
                id=r["id"], engagement_id=r["engagement_id"],
                name=r["name"], description=r["description"],
                initial_access=r["initial_access"],
                final_impact=r["final_impact"],
                steps=json.loads(r["steps"]),
                mitre_techniques=json.loads(r["mitre_techniques"]),
                risk_score=r["risk_score"],
                created_at=r["created_at"],
            )
            for r in rows
        ]
    finally:
        await db.close()


# ── AD Objects (BloodHound-style) ────────────────────────────────────

@app.post("/api/engagements/{eid}/ad-objects", response_model=ADObjectOut, status_code=201)
async def create_ad_object(eid: int, obj: ADObjectCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        await _get_engagement(db, eid)
        cursor = await db.execute(
            """INSERT INTO ad_objects
            (engagement_id, object_type, name, distinguished_name, sid, properties)
            VALUES (?,?,?,?,?,?)""",
            (eid, obj.object_type, obj.name, obj.distinguished_name,
             obj.sid, json.dumps(obj.properties)),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM ad_objects WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return ADObjectOut(
            id=row["id"], engagement_id=row["engagement_id"],
            object_type=row["object_type"], name=row["name"],
            distinguished_name=row["distinguished_name"],
            sid=row["sid"], properties=json.loads(row["properties"]),
        )
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/ad-objects", response_model=list[ADObjectOut])
async def list_ad_objects(eid: int, obj_type: str = None, user=Depends(get_current_user)):
    db = await get_db()
    try:
        if obj_type:
            cursor = await db.execute(
                "SELECT * FROM ad_objects WHERE engagement_id = ? AND object_type = ? ORDER BY name",
                (eid, obj_type),
            )
        else:
            cursor = await db.execute(
                "SELECT * FROM ad_objects WHERE engagement_id = ? ORDER BY object_type, name", (eid,)
            )
        rows = await cursor.fetchall()
        return [
            ADObjectOut(
                id=r["id"], engagement_id=r["engagement_id"],
                object_type=r["object_type"], name=r["name"],
                distinguished_name=r["distinguished_name"],
                sid=r["sid"], properties=json.loads(r["properties"]),
            )
            for r in rows
        ]
    finally:
        await db.close()


# ── AD Relationships ─────────────────────────────────────────────────

@app.post("/api/engagements/{eid}/ad-relationships", response_model=ADRelationshipOut, status_code=201)
async def create_ad_relationship(eid: int, rel: ADRelationshipCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            """INSERT INTO ad_relationships
            (engagement_id, source_dn, target_dn, relationship_type, properties, is_attack_path)
            VALUES (?,?,?,?,?,?)""",
            (eid, rel.source_dn, rel.target_dn, rel.relationship_type,
             json.dumps(rel.properties), int(rel.is_attack_path)),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM ad_relationships WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return ADRelationshipOut(
            id=row["id"], engagement_id=row["engagement_id"],
            source_dn=row["source_dn"], target_dn=row["target_dn"],
            relationship_type=row["relationship_type"],
            properties=json.loads(row["properties"]),
            is_attack_path=bool(row["is_attack_path"]),
        )
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/ad-relationships", response_model=list[ADRelationshipOut])
async def list_ad_relationships(eid: int, attack_paths_only: bool = False, user=Depends(get_current_user)):
    db = await get_db()
    try:
        if attack_paths_only:
            cursor = await db.execute(
                "SELECT * FROM ad_relationships WHERE engagement_id = ? AND is_attack_path = 1", (eid,)
            )
        else:
            cursor = await db.execute(
                "SELECT * FROM ad_relationships WHERE engagement_id = ?", (eid,)
            )
        rows = await cursor.fetchall()
        return [
            ADRelationshipOut(
                id=r["id"], engagement_id=r["engagement_id"],
                source_dn=r["source_dn"], target_dn=r["target_dn"],
                relationship_type=r["relationship_type"],
                properties=json.loads(r["properties"]),
                is_attack_path=bool(r["is_attack_path"]),
            )
            for r in rows
        ]
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/ad-attack-paths")
async def get_ad_attack_paths(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        rels = await db.execute(
            "SELECT * FROM ad_relationships WHERE engagement_id = ? AND is_attack_path = 1", (eid,)
        )
        rel_rows = await rels.fetchall()
        objs = await db.execute("SELECT * FROM ad_objects WHERE engagement_id = ?", (eid,))
        obj_rows = await objs.fetchall()
        obj_map = {}
        for o in obj_rows:
            obj_map[o["distinguished_name"]] = {
                "name": o["name"], "type": o["object_type"],
                "sid": o["sid"], "properties": json.loads(o["properties"]),
            }
        paths = []
        for r in rel_rows:
            paths.append({
                "source": obj_map.get(r["source_dn"], {"name": r["source_dn"]}),
                "target": obj_map.get(r["target_dn"], {"name": r["target_dn"]}),
                "relationship": r["relationship_type"],
                "properties": json.loads(r["properties"]),
            })
        return {"engagement_id": eid, "attack_paths": paths, "total": len(paths)}
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/ad-stats")
async def get_ad_stats(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        type_counts = {}
        cur = await db.execute(
            "SELECT object_type, COUNT(*) as cnt FROM ad_objects WHERE engagement_id = ? GROUP BY object_type",
            (eid,),
        )
        for row in await cur.fetchall():
            type_counts[row["object_type"]] = row["cnt"]
        rel_cur = await db.execute(
            "SELECT relationship_type, COUNT(*) as cnt FROM ad_relationships WHERE engagement_id = ? GROUP BY relationship_type",
            (eid,),
        )
        rel_counts = {}
        for row in await rel_cur.fetchall():
            rel_counts[row["relationship_type"]] = row["cnt"]
        atk_cur = await db.execute(
            "SELECT COUNT(*) as cnt FROM ad_relationships WHERE engagement_id = ? AND is_attack_path = 1",
            (eid,),
        )
        atk_row = await atk_cur.fetchone()
        return {
            "engagement_id": eid,
            "object_counts": type_counts,
            "relationship_counts": rel_counts,
            "attack_path_count": atk_row["cnt"],
            "total_objects": sum(type_counts.values()),
            "total_relationships": sum(rel_counts.values()),
        }
    finally:
        await db.close()


# ── AD Graph Data (for BloodHound-style visualization) ───────────────

@app.get("/api/engagements/{eid}/ad-graph")
async def get_ad_graph(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        objs = await db.execute("SELECT * FROM ad_objects WHERE engagement_id = ?", (eid,))
        obj_rows = await objs.fetchall()
        rels = await db.execute("SELECT * FROM ad_relationships WHERE engagement_id = ?", (eid,))
        rel_rows = await rels.fetchall()
        nodes = []
        for o in obj_rows:
            props = json.loads(o["properties"])
            nodes.append({
                "id": o["distinguished_name"] or f"obj_{o['id']}",
                "label": o["name"],
                "type": o["object_type"],
                "sid": o["sid"],
                "properties": props,
            })
        edges = []
        for r in rel_rows:
            edges.append({
                "source": r["source_dn"],
                "target": r["target_dn"],
                "type": r["relationship_type"],
                "is_attack_path": bool(r["is_attack_path"]),
                "properties": json.loads(r["properties"]),
            })
        return {"nodes": nodes, "edges": edges}
    finally:
        await db.close()


# ── Defense Capabilities ─────────────────────────────────────────────

@app.post("/api/engagements/{eid}/defenses", response_model=DefenseCapabilityOut, status_code=201)
async def create_defense(eid: int, d: DefenseCapabilityCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            """INSERT INTO defense_capabilities
            (engagement_id, capability, description, status, detected_during_test)
            VALUES (?,?,?,?,?)""",
            (eid, d.capability, d.description, d.status, int(d.detected_during_test)),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM defense_capabilities WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return DefenseCapabilityOut(
            id=row["id"], engagement_id=row["engagement_id"],
            capability=row["capability"], description=row["description"],
            status=row["status"],
            detected_during_test=bool(row["detected_during_test"]),
        )
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/defenses", response_model=list[DefenseCapabilityOut])
async def list_defenses(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM defense_capabilities WHERE engagement_id = ?", (eid,)
        )
        rows = await cursor.fetchall()
        return [
            DefenseCapabilityOut(
                id=r["id"], engagement_id=r["engagement_id"],
                capability=r["capability"], description=r["description"],
                status=r["status"],
                detected_during_test=bool(r["detected_during_test"]),
            )
            for r in rows
        ]
    finally:
        await db.close()


# ── AI Offensive Context ─────────────────────────────────────────────

@app.post("/api/engagements/{eid}/ai-context", response_model=AIContextOut, status_code=201)
async def create_ai_context(eid: int, ctx: AIContextCreate, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            """INSERT INTO ai_context (engagement_id, context_type, content, metadata)
            VALUES (?,?,?,?)""",
            (eid, ctx.context_type, ctx.content, json.dumps(ctx.metadata)),
        )
        await db.commit()
        cur2 = await db.execute("SELECT * FROM ai_context WHERE id = ?", (cursor.lastrowid,))
        row = await cur2.fetchone()
        return AIContextOut(
            id=row["id"], engagement_id=row["engagement_id"],
            context_type=row["context_type"], content=row["content"],
            metadata=json.loads(row["metadata"]),
            created_at=row["created_at"],
        )
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/ai-context", response_model=list[AIContextOut])
async def list_ai_contexts(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM ai_context WHERE engagement_id = ? ORDER BY created_at DESC", (eid,)
        )
        rows = await cursor.fetchall()
        return [
            AIContextOut(
                id=r["id"], engagement_id=r["engagement_id"],
                context_type=r["context_type"], content=r["content"],
                metadata=json.loads(r["metadata"]),
                created_at=r["created_at"],
            )
            for r in rows
        ]
    finally:
        await db.close()


# ── AI Suggest Next Steps ────────────────────────────────────────────

@app.post("/api/engagements/{eid}/ai-suggest")
async def ai_suggest(eid: int, user=Depends(get_current_user)):
    if suggest_next_steps is None:
        raise HTTPException(501, "ai_offensive module not available")
    db = await get_db()
    try:
        findings_cur = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ?", (eid,)
        )
        findings = await findings_cur.fetchall()
        services_cur = await db.execute(
            "SELECT * FROM services WHERE engagement_id = ?", (eid,)
        )
        services = await services_cur.fetchall()
        finding_dicts = [dict(f) for f in findings]
        service_dicts = [dict(s) for s in services]
        suggestions = suggest_next_steps(finding_dicts, service_dicts)
        return {"engagement_id": eid, "suggestions": suggestions}
    finally:
        await db.close()


# ── AI Generate Purple Team Analysis ─────────────────────────────────

@app.post("/api/findings/{fid}/ai-purple-team")
async def ai_purple_team_analysis(fid: int, user=Depends(get_current_user)):
    if generate_purple_team is None:
        raise HTTPException(501, "ai_offensive module not available")
    db = await get_db()
    try:
        cursor = await db.execute("SELECT * FROM findings WHERE id = ?", (fid,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(404, "Finding not found")
        analysis = generate_purple_team(dict(row))
        return {"finding_id": fid, "purple_team": analysis}
    finally:
        await db.close()


# ── AI Exploitation Playbook ─────────────────────────────────────────

@app.post("/api/findings/{fid}/ai-playbook")
async def ai_exploitation_playbook(fid: int, user=Depends(get_current_user)):
    if build_exploitation_playbook is None:
        raise HTTPException(501, "ai_offensive module not available")
    db = await get_db()
    try:
        cursor = await db.execute("SELECT * FROM findings WHERE id = ?", (fid,))
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(404, "Finding not found")
        svc_cur = await db.execute(
            "SELECT * FROM services WHERE engagement_id = ? AND host = ?",
            (row["engagement_id"], row["target"]),
        )
        services = [dict(s) for s in await svc_cur.fetchall()]
        playbook = build_exploitation_playbook(dict(row), services)
        return {"finding_id": fid, "playbook": playbook}
    finally:
        await db.close()


# ── Extended Findings ────────────────────────────────────────────────

@app.get("/api/engagements/{eid}/findings-extended", response_model=list[FindingOutExtended])
async def list_findings_extended(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY severity, created_at DESC",
            (eid,),
        )
        rows = await cursor.fetchall()
        return [_row_to_finding_extended(r) for r in rows]
    finally:
        await db.close()


# ── Executive Summary ────────────────────────────────────────────────

@app.get("/api/engagements/{eid}/executive-summary")
async def executive_summary(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        eng = await _get_engagement(db, eid)
        sev_cur = await db.execute(
            "SELECT severity, COUNT(*) as cnt FROM findings WHERE engagement_id = ? GROUP BY severity",
            (eid,),
        )
        severity_dist = {r["severity"]: r["cnt"] for r in await sev_cur.fetchall()}
        svc_cur = await db.execute(
            "SELECT COUNT(*) as cnt, COUNT(DISTINCT host) as hosts FROM services WHERE engagement_id = ?",
            (eid,),
        )
        svc_row = await svc_cur.fetchone()
        chain_cur = await db.execute(
            "SELECT COUNT(*) as cnt FROM attack_chains WHERE engagement_id = ?", (eid,)
        )
        chain_row = await chain_cur.fetchone()
        ad_cur = await db.execute(
            "SELECT COUNT(*) as cnt FROM ad_objects WHERE engagement_id = ?", (eid,)
        )
        ad_row = await ad_cur.fetchone()
        atk_cur = await db.execute(
            "SELECT COUNT(*) as cnt FROM ad_relationships WHERE engagement_id = ? AND is_attack_path = 1",
            (eid,),
        )
        atk_row = await atk_cur.fetchone()
        total_findings = sum(severity_dist.values())
        risk_score = (
            severity_dist.get("critical", 0) * 10
            + severity_dist.get("high", 0) * 7
            + severity_dist.get("medium", 0) * 4
            + severity_dist.get("low", 0) * 1
        )
        max_possible = total_findings * 10 if total_findings else 1
        risk_pct = round(risk_score / max_possible * 100, 1)
        return {
            "engagement": {"id": eng.id, "name": eng.name, "client": eng.client, "status": eng.status.value},
            "risk_score": risk_pct,
            "severity_distribution": severity_dist,
            "total_findings": total_findings,
            "total_services": svc_row["cnt"],
            "unique_hosts": svc_row["hosts"],
            "attack_chains": chain_row["cnt"],
            "ad_objects": ad_row["cnt"],
            "ad_attack_paths": atk_row["cnt"],
        }
    finally:
        await db.close()


# ── Professional Report V2 ─────────────────────────────────────────

@app.get("/api/engagements/{eid}/host-info")
async def get_host_info(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM host_info WHERE engagement_id = ?", (eid,)
        )
        rows = [dict(r) for r in await cursor.fetchall()]
        return rows
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/report-v2", response_class=HTMLResponse)
async def professional_report(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        return HTMLResponse(await report_v2_route(eid, db))
    finally:
        await db.close()


# ── Atomic Red Team ──────────────────────────────────────────────────

from app.atomic_red_team import (
    get_catalog, get_test, get_tests_by_technique, get_tests_by_tactic,
    get_tests_by_tag, execute_test as art_execute, run_campaign as art_campaign,
    get_campaign_presets, get_tactic_summary, get_technique_coverage,
)
import uuid as _uuid


@app.get("/api/atomic/catalog")
async def atomic_catalog(tactic: str = "", tag: str = "", user=Depends(get_current_user)):
    if tactic:
        return get_tests_by_tactic(tactic)
    if tag:
        return get_tests_by_tag(tag)
    return get_catalog()


@app.get("/api/atomic/catalog/{technique_id}")
async def atomic_by_technique(technique_id: str, user=Depends(get_current_user)):
    return get_tests_by_technique(technique_id)


@app.get("/api/atomic/test/{test_id}")
async def atomic_test_detail(test_id: str, user=Depends(get_current_user)):
    t = get_test(test_id)
    if not t:
        raise HTTPException(404, "Test not found")
    return t


@app.get("/api/atomic/presets")
async def atomic_presets(user=Depends(get_current_user)):
    return get_campaign_presets()


@app.get("/api/atomic/tactics")
async def atomic_tactics(user=Depends(get_current_user)):
    return get_tactic_summary()


@app.get("/api/atomic/coverage")
async def atomic_coverage(user=Depends(get_current_user)):
    return get_technique_coverage()


@app.post("/api/engagements/{eid}/atomic/execute")
async def atomic_execute(eid: int, body: dict, user=Depends(get_current_user)):
    test_id = body.get("test_id")
    if not test_id:
        raise HTTPException(400, "test_id required")
    overrides = body.get("args", {})
    result = await art_execute(test_id, overrides)
    db = await get_db()
    try:
        await db.execute(
            """INSERT INTO atomic_results
               (engagement_id, test_id, technique_id, status, started_at,
                completed_at, duration_ms, output, exit_code, detected,
                detection_detail, error, executed_by)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (eid, result.test_id, result.technique_id, result.status,
             result.started_at, result.completed_at, result.duration_ms,
             result.output, result.exit_code, int(result.detected),
             result.detection_detail, result.error, user.get("sub", "system")),
        )
        await db.commit()
    finally:
        await db.close()
    return {
        "test_id": result.test_id,
        "technique_id": result.technique_id,
        "status": result.status,
        "duration_ms": result.duration_ms,
        "exit_code": result.exit_code,
        "output": result.output[:5000],
        "error": result.error,
    }


@app.post("/api/engagements/{eid}/atomic/campaign")
async def atomic_campaign(eid: int, body: dict, user=Depends(get_current_user)):
    preset = body.get("preset")
    test_ids = body.get("test_ids")
    overrides = body.get("args", {})

    if preset:
        presets = get_campaign_presets()
        if preset not in presets:
            raise HTTPException(400, f"Unknown preset: {preset}")
        test_ids = presets[preset]["tests"]
    elif not test_ids:
        raise HTTPException(400, "preset or test_ids required")

    campaign_id = str(_uuid.uuid4())[:8]
    results = await art_campaign(test_ids, overrides, max_concurrent=3)

    db = await get_db()
    try:
        for r in results:
            await db.execute(
                """INSERT INTO atomic_results
                   (engagement_id, test_id, technique_id, status, started_at,
                    completed_at, duration_ms, output, exit_code, detected,
                    detection_detail, error, campaign_id, executed_by)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (eid, r.test_id, r.technique_id, r.status,
                 r.started_at, r.completed_at, r.duration_ms,
                 r.output, r.exit_code, int(r.detected),
                 r.detection_detail, r.error, campaign_id, user.get("sub", "system")),
            )
        await db.commit()
    finally:
        await db.close()

    summary = {"success": 0, "failed": 0, "blocked": 0, "timeout": 0, "skipped": 0}
    for r in results:
        summary[r.status] = summary.get(r.status, 0) + 1

    return {
        "campaign_id": campaign_id,
        "total_tests": len(results),
        "summary": summary,
        "results": [
            {"test_id": r.test_id, "technique_id": r.technique_id,
             "status": r.status, "duration_ms": r.duration_ms,
             "exit_code": r.exit_code, "error": r.error}
            for r in results
        ],
    }


@app.get("/api/engagements/{eid}/atomic/results")
async def atomic_results(eid: int, campaign_id: str = "", user=Depends(get_current_user)):
    db = await get_db()
    try:
        if campaign_id:
            rows = await db.execute_fetchall(
                "SELECT * FROM atomic_results WHERE engagement_id=? AND campaign_id=? ORDER BY id",
                (eid, campaign_id),
            )
        else:
            rows = await db.execute_fetchall(
                "SELECT * FROM atomic_results WHERE engagement_id=? ORDER BY id DESC LIMIT 200",
                (eid,),
            )
        return [dict(r) for r in rows]
    finally:
        await db.close()


@app.get("/api/engagements/{eid}/atomic/stats")
async def atomic_stats(eid: int, user=Depends(get_current_user)):
    db = await get_db()
    try:
        total = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM atomic_results WHERE engagement_id=?", (eid,)
        ))[0]["c"]
        by_status = await db.execute_fetchall(
            "SELECT status, COUNT(*) as c FROM atomic_results WHERE engagement_id=? GROUP BY status",
            (eid,),
        )
        by_tactic = await db.execute_fetchall(
            """SELECT technique_id, status, COUNT(*) as c
               FROM atomic_results WHERE engagement_id=?
               GROUP BY technique_id, status""",
            (eid,),
        )
        return {
            "total_executions": total,
            "by_status": {r["status"]: r["c"] for r in by_status},
            "by_technique": [dict(r) for r in by_tactic],
        }
    finally:
        await db.close()


# ── Pentest Tools Catalog ────────────────────────────────────────────

PENTEST_TOOLS_CATALOG = [
    {"name": "Nmap", "category": "Scanner", "description": "Network discovery and security auditing",
     "github_url": "https://github.com/nmap/nmap", "license": "NPSL", "stars": 10000,
     "install_command": "winget install --scope user Insecure.Nmap", "security_status": "verified"},
    {"name": "Metasploit Framework", "category": "Exploitation", "description": "Penetration testing framework with exploits, payloads, and post-exploitation modules",
     "github_url": "https://github.com/rapid7/metasploit-framework", "license": "BSD-3", "stars": 34000,
     "install_command": "Manual: https://www.metasploit.com/download", "security_status": "verified"},
    {"name": "Nuclei", "category": "Scanner", "description": "Fast vulnerability scanner based on community templates",
     "github_url": "https://github.com/projectdiscovery/nuclei", "license": "MIT", "stars": 21000,
     "install_command": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "security_status": "verified"},
    {"name": "SQLMap", "category": "Exploitation", "description": "Automatic SQL injection and database takeover tool",
     "github_url": "https://github.com/sqlmapproject/sqlmap", "license": "GPL-2.0", "stars": 32000,
     "install_command": "pip install --user sqlmap", "security_status": "verified"},
    {"name": "Gobuster", "category": "Discovery", "description": "Directory/file, DNS, and VHost brute-forcing",
     "github_url": "https://github.com/OJ/gobuster", "license": "Apache-2.0", "stars": 10000,
     "install_command": "go install github.com/OJ/gobuster/v3@latest", "security_status": "verified"},
    {"name": "Nikto", "category": "Scanner", "description": "Web server vulnerability scanner",
     "github_url": "https://github.com/sullo/nikto", "license": "GPL-2.0", "stars": 8500,
     "install_command": "git clone https://github.com/sullo/nikto.git", "security_status": "verified"},
    {"name": "Impacket", "category": "Post-Exploitation", "description": "Network protocols library for SMB, NTLM, Kerberos, DCSync, secretsdump",
     "github_url": "https://github.com/fortra/impacket", "license": "Apache-1.1", "stars": 14000,
     "install_command": "pip install --user impacket", "security_status": "verified"},
    {"name": "BloodHound", "category": "AD Analysis", "description": "Active Directory attack path mapping and privilege analysis",
     "github_url": "https://github.com/BloodHoundAD/BloodHound", "license": "GPL-3.0", "stars": 10000,
     "install_command": "Manual: https://bloodhound.readthedocs.io/en/latest/installation/", "security_status": "verified"},
    {"name": "CrackMapExec / NetExec", "category": "Post-Exploitation", "description": "Network information gathering, SMB, LDAP, WinRM, MSSQL exploitation",
     "github_url": "https://github.com/Pennyw0rth/NetExec", "license": "BSD-2", "stars": 3000,
     "install_command": "pip install --user netexec", "security_status": "verified"},
    {"name": "Certipy", "category": "AD Exploitation", "description": "ADCS (Active Directory Certificate Services) exploitation — ESC1 through ESC8",
     "github_url": "https://github.com/ly4k/Certipy", "license": "MIT", "stars": 6000,
     "install_command": "pip install --user certipy-ad", "security_status": "verified"},
    {"name": "Responder", "category": "Credential Capture", "description": "LLMNR/NBT-NS/MDNS poisoner for credential capture",
     "github_url": "https://github.com/lgandx/Responder", "license": "GPL-3.0", "stars": 5500,
     "install_command": "git clone https://github.com/lgandx/Responder.git", "security_status": "verified"},
    {"name": "Feroxbuster", "category": "Discovery", "description": "Fast, recursive content discovery tool written in Rust",
     "github_url": "https://github.com/epi052/feroxbuster", "license": "MIT", "stars": 6000,
     "install_command": "winget install --scope user epi052.feroxbuster", "security_status": "verified"},
    {"name": "Subfinder", "category": "Recon", "description": "Subdomain discovery tool with passive sources",
     "github_url": "https://github.com/projectdiscovery/subfinder", "license": "MIT", "stars": 10000,
     "install_command": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "security_status": "verified"},
    {"name": "httpx", "category": "Recon", "description": "Fast HTTP probe with technology detection",
     "github_url": "https://github.com/projectdiscovery/httpx", "license": "MIT", "stars": 8000,
     "install_command": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest", "security_status": "verified"},
    {"name": "Wfuzz", "category": "Fuzzing", "description": "Web application fuzzer for brute-forcing parameters, directories, and payloads",
     "github_url": "https://github.com/xmendez/wfuzz", "license": "GPL-2.0", "stars": 6000,
     "install_command": "pip install --user wfuzz", "security_status": "verified"},
    {"name": "Caldera", "category": "BAS/Red Team", "description": "MITRE ATT&CK automated adversary emulation platform",
     "github_url": "https://github.com/mitre/caldera", "license": "Apache-2.0", "stars": 5500,
     "install_command": "git clone https://github.com/mitre/caldera.git --recursive", "security_status": "verified"},
]


@app.get("/api/tools/catalog")
async def tools_catalog(user=Depends(get_current_user)):
    db = await get_db()
    try:
        rows = await db.execute_fetchall("SELECT * FROM pentest_tools ORDER BY name")
        installed = {r["name"]: dict(r) for r in rows}
        result = []
        for t in PENTEST_TOOLS_CATALOG:
            entry = {**t}
            if t["name"] in installed:
                entry["installed"] = True
                entry["binary_path"] = installed[t["name"]]["binary_path"]
                entry["version"] = installed[t["name"]]["version"]
            else:
                entry["installed"] = False
            result.append(entry)
        return result
    finally:
        await db.close()


@app.post("/api/tools/register")
async def tools_register(body: dict, user=Depends(get_current_user)):
    db = await get_db()
    try:
        await db.execute(
            """INSERT OR REPLACE INTO pentest_tools
               (name, category, description, github_url, version, binary_path,
                installed, security_status, license, stars)
               VALUES (?,?,?,?,?,?,1,?,?,?)""",
            (body["name"], body.get("category", ""), body.get("description", ""),
             body.get("github_url", ""), body.get("version", ""),
             body.get("binary_path", ""), body.get("security_status", "verified"),
             body.get("license", ""), body.get("stars", 0)),
        )
        await db.commit()
        return {"status": "registered", "name": body["name"]}
    finally:
        await db.close()
