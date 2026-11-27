from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from attesta.models import AssetType, VerdictState


class AssetCreate(BaseModel):
    name: str
    asset_type: AssetType = AssetType.HOST
    host: str | None = None
    ssh_port: int = 22
    ssh_user: str | None = None
    ssh_key_path: str | None = None
    repo_path: str | None = None
    os_id: str | None = None
    client_tag: str = "default"
    environment: str = "production"
    owner: str = "ops"
    is_canary: bool = False
    coverage_level: str = "full"
    apply_enabled: bool = False
    monitoring_paused: bool = False


class AssetOut(AssetCreate):
    id: str
    push_token: str = ""
    last_facts_at: datetime | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AdvisoryIn(BaseModel):
    primary_id: str
    aliases: list[str] = Field(default_factory=list)
    source: str = "manual"
    title: str
    description: str = ""
    severity: str = "unknown"
    kev_listed: bool = False
    epss_score: float | None = None
    affected_packages: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


class AdvisoryOut(AdvisoryIn):
    id: str
    synced_at: datetime

    model_config = {"from_attributes": True}


class RuleApproveIn(BaseModel):
    approver: str
    notes: str = ""


class RuleOut(BaseModel):
    id: str
    rule_id: str
    version: int
    status: str = "unreviewed"
    fixture_passed: bool
    approved: bool
    drafted_by_ai: bool
    confidence: float | None
    created_at: datetime

    model_config = {"from_attributes": True}


class VerdictOut(BaseModel):
    id: str
    finding_id: str = ""
    scan_run_id: str
    asset_id: str
    rule_id: str
    state: VerdictState
    lifecycle_state: str = "matched"
    unreviewed_rule: bool = False
    reasons: list[str]
    raw_facts: dict[str, Any]
    first_exposed_at: datetime | None
    closed_at: datetime | None
    drift_reopened: bool
    compensating_control_owner: str | None = None
    compensating_control_expires_at: datetime | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanRequest(BaseModel):
    rule_id: str
    asset_names: list[str] | None = None
    trigger: str = "manual"
    use_fixtures: bool = False  # For offline/demo runs without live SSH


class EvidenceVerifyOut(BaseModel):
    valid: bool
    total_records: int
    broken_at_sequence: int | None = None
    reason: str | None = None
