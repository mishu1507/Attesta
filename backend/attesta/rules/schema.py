from typing import Any, Literal

from pydantic import BaseModel, Field


AllowlistedCheckType = Literal[
    "package_version",
    "config_dump",
    "loaded_modules",
    "lockfile_parse",
    "php_reachability",
    "safe_probe",
    "service_status",
]

DowntimeRisk = Literal["none", "brief", "reboot_required"]


class RuleAppliesTo(BaseModel):
    asset_types: list[Literal["host", "repo", "container"]] = Field(default_factory=lambda: ["host"])
    os: list[str] = Field(default_factory=list)
    package: str


class RuleCondition(BaseModel):
    version_below_fixed: bool | None = None
    config_contains: str | None = None
    config_absent: str | None = None
    module_loaded: str | None = None
    module_absent: str | None = None
    reachability_symbol_used: str | None = None
    reachability_symbol_absent: str | None = None
    service_active: str | None = None


class VerifyStep(BaseModel):
    type: AllowlistedCheckType
    target: str | None = None
    description: str = ""


class RuleTests(BaseModel):
    vulnerable_fixture: str
    fixed_fixture: str
    mitigated_fixture: str | None = None
    unknown_fixture: str | None = None


class RemediationRunbook(BaseModel):
    os_family: str = "default"
    steps: list[str] = Field(default_factory=list)
    mitigate_steps: list[str] = Field(default_factory=list)
    rollback: list[str] = Field(default_factory=list)
    health_check: str = ""
    downtime_risk: DowntimeRisk = "none"
    downtime_warning: str = "Graceful reload; zero expected downtime."
    zero_downtime_alternative: str | None = None


class RuleDefinition(BaseModel):
    id: str
    advisory_id: str
    title: str
    severity: str = "high"
    version: int = 1
    applies_to: RuleAppliesTo
    fixed_versions: dict[str, str] = Field(default_factory=dict)
    backport_fixed_versions: dict[str, str] = Field(default_factory=dict)
    exposed_if: list[RuleCondition] = Field(default_factory=list)
    mitigated_if: list[RuleCondition] = Field(default_factory=list)
    verify: list[VerifyStep] = Field(default_factory=list)
    remediation: list[RemediationRunbook] = Field(default_factory=list)
    tests: RuleTests
    citations: list[dict[str, Any]] = Field(default_factory=list)
