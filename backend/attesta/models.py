from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from attesta.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid4().hex


class VerdictState(StrEnum):
    EXPOSED = "exposed"
    PATCHED = "patched"
    BACKPORT_PATCHED = "backport_patched"
    MITIGATED_BY_CONFIG = "mitigated_by_config"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class HealthWatchState(Base):
    """Local notification bookkeeping. Never used to assess or authorize a check."""
    __tablename__ = "health_watch_state"
    profile: Mapped[str] = mapped_column(String(64), primary_key=True)
    observations: Mapped[dict] = mapped_column(JSON)


class AssetType(StrEnum):
    HOST = "host"
    REPO = "repo"
    CONTAINER = "container"


class Advisory(Base):
    __tablename__ = "advisories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    primary_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # e.g. CVE-2024-7347
    aliases: Mapped[list[str]] = mapped_column(JSON, default=list)  # GHSA, OSV, USN, DSA, etc.
    source: Mapped[str] = mapped_column(String(64))  # nvd, osv, ghsa, manual
    title: Mapped[str] = mapped_column(String(512))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(32), default="unknown")
    kev_listed: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    affected_packages: Mapped[list[str]] = mapped_column(JSON, default=list)
    references: Mapped[list[str]] = mapped_column(JSON, default=list)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    rules: Mapped[list["Rule"]] = relationship(back_populates="advisory")


class Rule(Base):
    __tablename__ = "rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    rule_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    advisory_id: Mapped[str | None] = mapped_column(ForeignKey("advisories.id"), nullable=True)
    yaml_content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32), default="unreviewed")  # draft, tests_failed, unreviewed, approved, retired
    fixture_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    drafted_by_ai: Mapped[bool] = mapped_column(Boolean, default=False)
    citations: Mapped[list[dict]] = mapped_column(JSON, default=list)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    advisory: Mapped[Advisory | None] = relationship(back_populates="rules")
    approvals: Mapped[list["Approval"]] = relationship(back_populates="rule")


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    rule_id: Mapped[str] = mapped_column(ForeignKey("rules.id"))
    rule_version: Mapped[int] = mapped_column(Integer)
    approver: Mapped[str] = mapped_column(String(128))
    notes: Mapped[str] = mapped_column(Text, default="")
    fixture_test_passed: Mapped[bool] = mapped_column(Boolean, default=True)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    rule: Mapped[Rule] = relationship(back_populates="approvals")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    asset_type: Mapped[str] = mapped_column(String(32), default=AssetType.HOST.value)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    ssh_user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ssh_key_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    repo_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    os_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    client_tag: Mapped[str] = mapped_column(String(128), default="default")
    environment: Mapped[str] = mapped_column(String(64), default="production")
    owner: Mapped[str] = mapped_column(String(128), default="ops")
    is_canary: Mapped[bool] = mapped_column(Boolean, default=False)
    coverage_level: Mapped[str] = mapped_column(String(32), default="full")  # full, version_only, blind
    apply_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    monitoring_paused: Mapped[bool] = mapped_column(Boolean, default=False)
    push_token: Mapped[str] = mapped_column(String(64), default=new_id)
    last_facts_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_facts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="asset")


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    rule_id: Mapped[str] = mapped_column(String(128), index=True)
    requested_by: Mapped[str | None] = mapped_column(String(128))
    failure: Mapped[str | None] = mapped_column(String(128))
    trigger: Mapped[str] = mapped_column(String(64), default="manual")  # manual, drift, verify
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="running")
    summary: Mapped[dict] = mapped_column(JSON, default=dict)

    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="scan_run")


class Verdict(Base):
    __tablename__ = "verdicts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(String(160), default="", index=True)
    scan_run_id: Mapped[str] = mapped_column(ForeignKey("scan_runs.id"), index=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(128), index=True)
    state: Mapped[str] = mapped_column(String(32), default=VerdictState.UNKNOWN.value)
    lifecycle_state: Mapped[str] = mapped_column(String(32), default="matched")
    unreviewed_rule: Mapped[bool] = mapped_column(Boolean, default=False)
    reasons: Mapped[list[str]] = mapped_column(JSON, default=list)
    raw_facts: Mapped[dict] = mapped_column(JSON, default=dict)
    first_exposed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    drift_reopened: Mapped[bool] = mapped_column(Boolean, default=False)
    compensating_control_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    compensating_control_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan_run: Mapped[ScanRun] = relationship(back_populates="verdicts")
    asset: Mapped[Asset] = relationship(back_populates="verdicts")


class CollectorReceipt(Base):
    __tablename__ = "collector_receipts"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires: Mapped[int] = mapped_column(Integer, index=True)


class RevokedEvidence(Base):
    """Forensic-only archive. Never used for approvals, restores or evidence reports."""
    __tablename__ = "revoked_evidence"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    revoked_signer: Mapped[str] = mapped_column(String(64))
    original: Mapped[dict] = mapped_column(JSON)
    retired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    sequence: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64))  # verdict, approval, drift, sweep, export
    subject_id: Mapped[str] = mapped_column(String(128))
    payload: Mapped[dict] = mapped_column(JSON)
    feed_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    record_hash: Mapped[str] = mapped_column(String(64), unique=True)
    signature: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FeedSyncStatus(Base):
    __tablename__ = "feed_sync_status"

    source: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_cursor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    records_synced: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(32), default="never")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class CompromiseSweep(Base):
    __tablename__ = "compromise_sweeps"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(128), index=True)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    status: Mapped[str] = mapped_column(String(32), default="clean")  # clean, suspicious, error
    findings: Mapped[list[dict]] = mapped_column(JSON, default=list)
    raw_artifacts: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    action: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(128), default="operator")
    subject_id: Mapped[str] = mapped_column(String(160), index=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
