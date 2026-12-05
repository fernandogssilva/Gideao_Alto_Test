from __future__ import annotations
import enum
from datetime import datetime
from pydantic import BaseModel, Field


class Role(str, enum.Enum):
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"


class EngagementStatus(str, enum.Enum):
    DRAFT = "draft"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    ABORTED = "aborted"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ApprovalStatus(str, enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=8)
    role: Role = Role.VIEWER


class UserOut(BaseModel):
    id: int
    username: str
    role: Role
    created_at: str


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ScopeTarget(BaseModel):
    host: str
    ports: list[str] = Field(default_factory=lambda: ["1-65535"])
    protocols: list[str] = Field(default_factory=lambda: ["tcp"])
    excluded_paths: list[str] = Field(default_factory=list)
    notes: str = ""


class EngagementCreate(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    client: str
    contract_ref: str
    scope_targets: list[ScopeTarget]
    allowed_tools: list[str] = Field(default_factory=list)
    max_duration_seconds: int = 3600
    rules_of_engagement: str = ""
    requires_approval: bool = True


class EngagementOut(BaseModel):
    id: int
    name: str
    client: str
    contract_ref: str
    status: EngagementStatus
    scope_targets: list[ScopeTarget]
    allowed_tools: list[str]
    max_duration_seconds: int
    rules_of_engagement: str
    created_by: str
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None


class TaskCreate(BaseModel):
    tool: str
    target: str
    arguments: list[str] = Field(default_factory=list)
    requires_approval: bool = True


class TaskOut(BaseModel):
    id: int
    engagement_id: int
    tool: str
    target: str
    arguments: list[str]
    status: str
    approval_status: ApprovalStatus
    approved_by: str | None = None
    output: str | None = None
    exit_code: int | None = None
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None


class FindingCreate(BaseModel):
    title: str
    severity: Severity
    description: str
    evidence: str
    target: str
    tool_used: str
    cve: str | None = None
    cvss: float | None = None
    recommendation: str = ""


class FindingOut(BaseModel):
    id: int
    engagement_id: int
    title: str
    severity: Severity
    description: str
    evidence: str
    evidence_hash: str
    target: str
    tool_used: str
    cve: str | None = None
    cvss: float | None = None
    recommendation: str
    validated: bool
    validated_by: str | None = None
    created_at: str


class AuditEntry(BaseModel):
    timestamp: str
    actor: str
    action: str
    target: str
    detail: str
    integrity_hash: str


class DashboardStats(BaseModel):
    total_engagements: int = 0
    active_engagements: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    pending_approvals: int = 0
    total_tasks: int = 0
    tasks_completed: int = 0
    tasks_running: int = 0


# ── Gideao Alto Test: extended models ──────────────────────────────

class ServiceCreate(BaseModel):
    host: str
    port: int
    protocol: str = "tcp"
    service_name: str = ""
    version: str = ""
    banner: str = ""
    state: str = "open"
    risk_level: str = "info"
    cpe: str = ""
    extra_info: dict = Field(default_factory=dict)


class ServiceOut(BaseModel):
    id: int
    engagement_id: int
    host: str
    port: int
    protocol: str
    service_name: str
    version: str
    banner: str
    state: str
    risk_level: str
    cpe: str
    extra_info: dict
    discovered_at: str


class ExploitationStepCreate(BaseModel):
    step_number: int
    phase: str = "exploitation"
    command: str
    output: str = ""
    description: str = ""
    screenshot_path: str = ""
    success: bool = True


class ExploitationStepOut(BaseModel):
    id: int
    finding_id: int
    step_number: int
    phase: str
    command: str
    output: str
    description: str
    screenshot_path: str
    success: bool
    timestamp: str


class PurpleTeamCreate(BaseModel):
    protocol_vulnerable: str = ""
    correction: str = ""
    correction_status: str = "pending"
    mitigation: str = ""
    mitigation_status: str = "pending"
    detection: str = ""
    detection_status: str = "pending"
    recommended_tech: str = ""


class PurpleTeamOut(BaseModel):
    id: int
    finding_id: int
    protocol_vulnerable: str
    correction: str
    correction_status: str
    mitigation: str
    mitigation_status: str
    detection: str
    detection_status: str
    recommended_tech: str
    validated_at: str | None = None
    validated_by: str | None = None


class AttackChainCreate(BaseModel):
    name: str
    description: str = ""
    initial_access: str = ""
    final_impact: str = ""
    steps: list[dict] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    risk_score: float = 0.0


class AttackChainOut(BaseModel):
    id: int
    engagement_id: int
    name: str
    description: str
    initial_access: str
    final_impact: str
    steps: list[dict]
    mitre_techniques: list[str]
    risk_score: float
    created_at: str


class ADObjectCreate(BaseModel):
    object_type: str
    name: str
    distinguished_name: str = ""
    sid: str = ""
    properties: dict = Field(default_factory=dict)


class ADObjectOut(BaseModel):
    id: int
    engagement_id: int
    object_type: str
    name: str
    distinguished_name: str
    sid: str
    properties: dict


class ADRelationshipCreate(BaseModel):
    source_dn: str
    target_dn: str
    relationship_type: str
    properties: dict = Field(default_factory=dict)
    is_attack_path: bool = False


class ADRelationshipOut(BaseModel):
    id: int
    engagement_id: int
    source_dn: str
    target_dn: str
    relationship_type: str
    properties: dict
    is_attack_path: bool


class DefenseCapabilityCreate(BaseModel):
    capability: str
    description: str = ""
    status: str = "effective"
    detected_during_test: bool = False


class DefenseCapabilityOut(BaseModel):
    id: int
    engagement_id: int
    capability: str
    description: str
    status: str
    detected_during_test: bool


class AIContextCreate(BaseModel):
    context_type: str
    content: str
    metadata: dict = Field(default_factory=dict)


class AIContextOut(BaseModel):
    id: int
    engagement_id: int
    context_type: str
    content: str
    metadata: dict
    created_at: str


class FindingCreateExtended(FindingCreate):
    mitre_technique: str = ""
    mitre_tactic: str = ""
    environment: str = ""
    affected_item: str = ""
    identifier: str = ""
    attack_complexity: str = "low"
    business_impact: str = ""


class FindingOutExtended(FindingOut):
    mitre_technique: str = ""
    mitre_tactic: str = ""
    environment: str = ""
    affected_item: str = ""
    identifier: str = ""
    attack_complexity: str = "low"
    business_impact: str = ""
    proof_of_compromise: str = ""
    exploitation_steps_json: str = "[]"
