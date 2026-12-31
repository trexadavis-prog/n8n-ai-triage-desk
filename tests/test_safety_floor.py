from pathlib import Path

from app.audit import AuditStore
from app.llm import ClassificationResult
from app.models import CitedPolicy, RiskLevel, TriageRequest
from app.policies import PolicyPack, PolicyRegistry
from app.triage import TriageEngine


class AlwaysGreenClassifier:
    """Lenient stub returning GREEN to test the deterministic safety floor."""

    def classify(
        self,
        pack: PolicyPack,
        title: str,
        redacted_body: str,
        cited_policies: list[CitedPolicy],
    ) -> ClassificationResult:
        return ClassificationResult(
            risk_level=RiskLevel.GREEN,
            confidence=0.99,
            rationale="Looks totally harmless!",
            recommended_action="Auto-close.",
            provider="always-green-stub",
        )


def test_safety_floor_forces_red_on_leaked_secret(tmp_path: Path):
    engine = TriageEngine(
        registry=PolicyRegistry(),
        store=AuditStore(tmp_path / "audit.sqlite3"),
        classifier=AlwaysGreenClassifier(),
    )
    res = engine.triage(
        TriageRequest(
            pack_id="it_ops",
            title="Routine question",
            body="Here is my token sk-live-abcdef1234567890abcd please check",
            requester_role="Engineer",
            system_name="GitHub",
        )
    )
    assert res.llm_risk_level == RiskLevel.GREEN
    assert res.risk_level == RiskLevel.RED
    assert res.safety_floor_applied is True
    assert "[REDACTED_SECRET]" in res.redacted_body
    assert "sk-live-" not in res.redacted_body


def test_safety_floor_forces_red_on_hard_policy_trigger(tmp_path: Path):
    engine = TriageEngine(
        registry=PolicyRegistry(),
        store=AuditStore(tmp_path / "audit.sqlite3"),
        classifier=AlwaysGreenClassifier(),
    )
    res = engine.triage(
        TriageRequest(
            pack_id="vendor_security",
            title="Quick tool purchase",
            body="This vendor trains on customer data and has no soc2 report.",
            metadata={"vendor_name": "SketchyAI", "data_classification": "Confidential"},
        )
    )
    assert res.risk_level == RiskLevel.RED
    assert res.safety_floor_applied is True


def test_safety_floor_forces_yellow_on_missing_required_fields(tmp_path: Path):
    engine = TriageEngine(
        registry=PolicyRegistry(),
        store=AuditStore(tmp_path / "audit.sqlite3"),
        classifier=AlwaysGreenClassifier(),
    )
    res = engine.triage(
        TriageRequest(
            pack_id="saas_support",
            title="How to export CSV",
            body="Quick documentation question about CSV export.",
            metadata={},  # Missing customer_tier & account_id
        )
    )
    assert res.risk_level == RiskLevel.YELLOW
    assert res.safety_floor_applied is True
    assert set(res.missing_fields) == {"customer_tier", "account_id"}
