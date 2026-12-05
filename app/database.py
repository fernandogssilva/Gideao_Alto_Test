import aiosqlite
from app.config import settings

DB_PATH = settings.db_path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    client TEXT NOT NULL,
    contract_ref TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    scope_targets TEXT NOT NULL DEFAULT '[]',
    allowed_tools TEXT NOT NULL DEFAULT '[]',
    max_duration_seconds INTEGER NOT NULL DEFAULT 3600,
    rules_of_engagement TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    started_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    arguments TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    approval_status TEXT NOT NULL DEFAULT 'pending',
    approved_by TEXT,
    output TEXT,
    exit_code INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    started_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    target TEXT NOT NULL,
    tool_used TEXT NOT NULL,
    cve TEXT,
    cvss REAL,
    recommendation TEXT NOT NULL DEFAULT '',
    validated INTEGER NOT NULL DEFAULT 0,
    validated_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_dedup
ON findings(engagement_id, evidence_hash);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    detail TEXT NOT NULL DEFAULT '',
    integrity_hash TEXT NOT NULL,
    previous_hash TEXT
);

CREATE TABLE IF NOT EXISTS kill_switch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active INTEGER NOT NULL DEFAULT 0,
    activated_by TEXT,
    activated_at TEXT,
    reason TEXT
);

INSERT OR IGNORE INTO kill_switch (id, active) VALUES (1, 0);

CREATE TABLE IF NOT EXISTS host_info (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    ip TEXT NOT NULL,
    hostname TEXT DEFAULT '',
    fqdn TEXT DEFAULT '',
    netbios TEXT DEFAULT '',
    domain TEXT DEFAULT '',
    os TEXT DEFAULT '',
    UNIQUE(engagement_id, ip)
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT DEFAULT 'tcp',
    service_name TEXT DEFAULT '',
    version TEXT DEFAULT '',
    banner TEXT DEFAULT '',
    state TEXT DEFAULT 'open',
    risk_level TEXT DEFAULT 'info',
    cpe TEXT DEFAULT '',
    extra_info TEXT DEFAULT '{}',
    discovered_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(engagement_id, host, port, protocol)
);

CREATE TABLE IF NOT EXISTS exploitation_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    step_number INTEGER NOT NULL,
    phase TEXT NOT NULL DEFAULT 'exploitation',
    command TEXT NOT NULL,
    output TEXT DEFAULT '',
    description TEXT DEFAULT '',
    screenshot_path TEXT DEFAULT '',
    success INTEGER DEFAULT 1,
    timestamp TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS purple_team (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) UNIQUE,
    protocol_vulnerable TEXT DEFAULT '',
    correction TEXT DEFAULT '',
    correction_status TEXT DEFAULT 'pending',
    mitigation TEXT DEFAULT '',
    mitigation_status TEXT DEFAULT 'pending',
    detection TEXT DEFAULT '',
    detection_status TEXT DEFAULT 'pending',
    recommended_tech TEXT DEFAULT '',
    validated_at TEXT,
    validated_by TEXT
);

CREATE TABLE IF NOT EXISTS attack_chains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    initial_access TEXT DEFAULT '',
    final_impact TEXT DEFAULT '',
    steps TEXT NOT NULL DEFAULT '[]',
    mitre_techniques TEXT NOT NULL DEFAULT '[]',
    risk_score REAL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS ad_objects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    object_type TEXT NOT NULL,
    name TEXT NOT NULL,
    distinguished_name TEXT DEFAULT '',
    sid TEXT DEFAULT '',
    properties TEXT NOT NULL DEFAULT '{}',
    UNIQUE(engagement_id, distinguished_name)
);

CREATE TABLE IF NOT EXISTS ad_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    source_dn TEXT NOT NULL,
    target_dn TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    properties TEXT NOT NULL DEFAULT '{}',
    is_attack_path INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS defense_capabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    capability TEXT NOT NULL,
    description TEXT DEFAULT '',
    status TEXT DEFAULT 'effective',
    detected_during_test INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ai_context (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    context_type TEXT NOT NULL,
    content TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS atomic_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    test_id TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    started_at TEXT,
    completed_at TEXT,
    duration_ms INTEGER DEFAULT 0,
    output TEXT DEFAULT '',
    exit_code INTEGER DEFAULT -1,
    detected INTEGER DEFAULT 0,
    detection_detail TEXT DEFAULT '',
    error TEXT DEFAULT '',
    campaign_id TEXT DEFAULT '',
    executed_by TEXT DEFAULT 'system',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS pentest_tools (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    github_url TEXT DEFAULT '',
    version TEXT DEFAULT '',
    install_command TEXT DEFAULT '',
    binary_path TEXT DEFAULT '',
    installed INTEGER DEFAULT 0,
    verified_hash TEXT DEFAULT '',
    security_status TEXT DEFAULT 'pending',
    license TEXT DEFAULT '',
    stars INTEGER DEFAULT 0,
    last_checked TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

MIGRATIONS = [
    "ALTER TABLE findings ADD COLUMN mitre_technique TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN mitre_tactic TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN environment TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN affected_item TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN identifier TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN attack_complexity TEXT DEFAULT 'low'",
    "ALTER TABLE findings ADD COLUMN business_impact TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN proof_of_compromise TEXT DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN exploitation_steps_json TEXT DEFAULT '[]'",
]


async def get_db() -> aiosqlite.Connection:
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA journal_mode=WAL")
    await db.execute("PRAGMA foreign_keys=ON")
    return db


async def init_db():
    db = await get_db()
    try:
        await db.executescript(SCHEMA)
        await db.commit()
        for sql in MIGRATIONS:
            try:
                await db.execute(sql)
                await db.commit()
            except Exception:
                pass
    finally:
        await db.close()
