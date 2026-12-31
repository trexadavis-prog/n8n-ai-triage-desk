from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RiskLevel(StrEnum):
    GREEN = "GREEN"
    YELLOW = "YELLOW"
    RED = "RED"


class ReviewStatus(StrEnum):
    AUTO_RESOLVED = "AUTO_RESOLVED"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    ESCALATED = "ESCALATED"


class TriageRequest(BaseModel):
    pack_id: str = Field(..., description="Policy pack identifier (e.g. it_ops, saas_support)")
    title: str = Field(..., min_length=1, max_length=200)
    body: str = Field(..., min_length=1, max_length=10000)
    requester_role: str = Field(default="", max_length=120)
    system_name: str = Field(default="", max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)
    source: str = Field(default="api", description="Originating channel: api | ui | n8n | mcp")


class CitedPolicy(BaseModel):
    rule_id: str
    title: str
    risk_level: RiskLevel
    score: float
    action: str


class TriageResponse(BaseModel):
    case_id: str
    pack_id: str
    pack_name: str
    risk_level: RiskLevel
    llm_risk_level: RiskLevel
    confidence: float
    rationale: str
    recommended_action: str
    redacted_body: str
    redaction_counts: dict[str, int]
    cited_policies: list[CitedPolicy]
    safety_floor_applied: bool
    safety_floor_reasons: list[str]
    missing_fields: list[str]
    status: ReviewStatus
    provider: str
    audit_hash: str
    created_at: str


class ReviewDecisionRequest(BaseModel):
    reviewer: str = Field(..., min_length=1, max_length=120)
    decision: str = Field(..., pattern="^(approve|reject|escalate|override)$")
    override_risk_level: RiskLevel | None = None
    notes: str = Field(default="", max_length=2000)


class ReviewRecord(BaseModel):
    case_id: str
    pack_id: str
    title: str
    redacted_body: str
    risk_level: RiskLevel
    llm_risk_level: RiskLevel
    safety_floor_applied: bool
    safety_floor_reasons: list[str]
    cited_policies: list[dict[str, Any]]
    redaction_counts: dict[str, int]
    recommended_action: str
    rationale: str
    status: ReviewStatus
    reviewer: str | None = None
    review_decision: str | None = None
    review_notes: str | None = None
    created_at: str
    updated_at: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_index: int | None = None
    head_hash: str | None = None
