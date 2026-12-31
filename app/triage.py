from __future__ import annotations

import uuid

from app.audit import AuditStore, utc_now
from app.llm import Classifier, build_classifier
from app.models import (
    ReviewRecord,
    ReviewStatus,
    RiskLevel,
    TriageRequest,
    TriageResponse,
)
from app.policies import PolicyPack, PolicyRegistry
from app.rag import retrieve_policies
from app.redactor import RedactionResult, redact_sensitive

_RISK_RANK = {RiskLevel.GREEN: 0, RiskLevel.YELLOW: 1, RiskLevel.RED: 2}


def _find_missing_fields(pack: PolicyPack, req: TriageRequest) -> list[str]:
    provided: dict[str, str] = {}
    if req.requester_role.strip():
        provided["requester_role"] = req.requester_role.strip()
    if req.system_name.strip():
        provided["system_name"] = req.system_name.strip()
    for k, v in req.metadata.items():
        if v is not None and str(v).strip():
            provided[k] = str(v).strip()
    return [f for f in pack.required_fields if f not in provided]


def enforce_safety_floor(
    pack: PolicyPack,
    llm_risk: RiskLevel,
    title: str,
    redaction: RedactionResult,
    missing_fields: list[str],
) -> tuple[RiskLevel, bool, list[str]]:
    """Deterministically enforce hard pack triggers and secret-leak floors."""
    combined = f"{title} {redaction.redacted_text}".lower()
    reasons: list[str] = []
    floor_level = RiskLevel.GREEN

    if redaction.has_secret_leak:
        floor_level = RiskLevel.RED
        reasons.append("Leaked secret/API token detected and redacted -> forced RED.")

    matched_red = [t for t in pack.red_triggers if t in combined]
    if matched_red:
        floor_level = RiskLevel.RED
        reasons.append(f"Hard RED policy trigger matched: {', '.join(matched_red[:3])}.")

    if floor_level != RiskLevel.RED:
        matched_yellow = [t for t in pack.yellow_triggers if t in combined]
        if matched_yellow:
            floor_level = RiskLevel.YELLOW
            reasons.append(
                f"Approval-gated YELLOW trigger matched: {', '.join(matched_yellow[:3])}."
            )
        if missing_fields:
            floor_level = RiskLevel.YELLOW
            reasons.append(f"Missing required metadata fields: {', '.join(missing_fields)}.")

    final_level = llm_risk
    applied = False
    if _RISK_RANK[floor_level] > _RISK_RANK[llm_risk]:
        final_level = floor_level
        applied = True

    return final_level, applied, reasons


class TriageEngine:
    """Coordinates Pre-LLM Redaction -> Hybrid RAG -> Classifier -> Safety Floor -> Audit."""

    def __init__(
        self,
        registry: PolicyRegistry,
        store: AuditStore,
        classifier: Classifier | None = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.classifier = classifier or build_classifier()

    def triage(self, req: TriageRequest) -> TriageResponse:
        pack = self.registry.get(req.pack_id)
        case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
        created_at = utc_now()

        # 1. Deterministic pre-LLM PII & secret redaction
        redaction = redact_sensitive(req.body)
        title_redaction = redact_sensitive(req.title)
        merged_counts = dict(redaction.counts)
        for k, v in title_redaction.counts.items():
            merged_counts[k] = merged_counts.get(k, 0) + v

        # 2. Required field check
        missing_fields = _find_missing_fields(pack, req)

        # 3. Hybrid RAG over the active Policy Pack
        cited = retrieve_policies(
            pack, f"{title_redaction.redacted_text} {redaction.redacted_text}"
        )

        # 4. LLM classification (strictly on redacted text)
        verdict = self.classifier.classify(
            pack=pack,
            title=title_redaction.redacted_text,
            redacted_body=redaction.redacted_text,
            cited_policies=cited,
        )

        # 5. Deterministic post-validation safety floor
        combined_redaction = RedactionResult(
            redacted_text=redaction.redacted_text,
            counts=merged_counts,
        )
        final_risk, floor_applied, floor_reasons = enforce_safety_floor(
            pack=pack,
            llm_risk=verdict.risk_level,
            title=title_redaction.redacted_text,
            redaction=combined_redaction,
            missing_fields=missing_fields,
        )

        status = (
            ReviewStatus.AUTO_RESOLVED
            if final_risk == RiskLevel.GREEN
            else ReviewStatus.PENDING_REVIEW
        )

        # 6. Tamper-evident SHA-256 audit log
        audit_hash = self.store.append_audit(
            event_type="INTAKE_TRIAGED",
            case_id=case_id,
            payload={
                "pack_id": pack.pack_id,
                "source": req.source,
                "llm_risk_level": verdict.risk_level.value,
                "final_risk_level": final_risk.value,
                "safety_floor_applied": floor_applied,
                "safety_floor_reasons": floor_reasons,
                "missing_fields": missing_fields,
                "redaction_counts": merged_counts,
                "cited_rule_ids": [c.rule_id for c in cited],
                "provider": verdict.provider,
                "status": status.value,
            },
        )

        # 7. Persist in Review Desk queue
        record = ReviewRecord(
            case_id=case_id,
            pack_id=pack.pack_id,
            title=title_redaction.redacted_text,
            redacted_body=redaction.redacted_text,
            risk_level=final_risk,
            llm_risk_level=verdict.risk_level,
            safety_floor_applied=floor_applied,
            safety_floor_reasons=floor_reasons,
            cited_policies=[c.model_dump() for c in cited],
            redaction_counts=merged_counts,
            recommended_action=verdict.recommended_action,
            rationale=verdict.rationale,
            status=status,
            created_at=created_at,
            updated_at=created_at,
        )
        self.store.save_review(record)

        return TriageResponse(
            case_id=case_id,
            pack_id=pack.pack_id,
            pack_name=pack.name,
            risk_level=final_risk,
            llm_risk_level=verdict.risk_level,
            confidence=verdict.confidence,
            rationale=verdict.rationale,
            recommended_action=verdict.recommended_action,
            redacted_body=redaction.redacted_text,
            redaction_counts=merged_counts,
            cited_policies=cited,
            safety_floor_applied=floor_applied,
            safety_floor_reasons=floor_reasons,
            missing_fields=missing_fields,
            status=status,
            provider=verdict.provider,
            audit_hash=audit_hash,
            created_at=created_at,
        )
