import sqlite3
from pathlib import Path

from app.audit import AuditStore
from app.models import ReviewDecisionRequest, RiskLevel, TriageRequest
from app.policies import PolicyRegistry
from app.triage import TriageEngine


def test_audit_chain_verifies_and_detects_tampering(tmp_path: Path):
    db_path = tmp_path / "audit.sqlite3"
    store = AuditStore(db_path)
    engine = TriageEngine(registry=PolicyRegistry(), store=store)

    r1 = engine.triage(
        TriageRequest(
            pack_id="it_ops",
            title="VPN request",
            body="Need vpn access to staging environment.",
            requester_role="Analyst",
            system_name="VPN",
        )
    )
    store.record_decision(
        r1.case_id,
        ReviewDecisionRequest(
            reviewer="lead@example.org",
            decision="approve",
            notes="Verified with manager.",
        ),
    )

    verified = store.verify_chain()
    assert verified.valid is True
    assert verified.total_entries == 2
    assert verified.broken_index is None

    # Tamper with row 1 payload directly in SQLite
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_log SET payload_json = "
            "replace(payload_json, 'YELLOW', 'GREEN') WHERE id = 1"
        )

    tampered = store.verify_chain()
    assert tampered.valid is False
    assert tampered.broken_index == 0


def test_override_decision_updates_risk_level(tmp_path: Path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    engine = TriageEngine(registry=PolicyRegistry(), store=store)

    r1 = engine.triage(
        TriageRequest(
            pack_id="it_ops",
            title="Staging access",
            body="Need staging environment access.",
            requester_role="Analyst",
            system_name="AWS",
        )
    )
    updated, _ = store.record_decision(
        r1.case_id,
        ReviewDecisionRequest(
            reviewer="sec@example.org",
            decision="override",
            override_risk_level=RiskLevel.RED,
            notes="Escalated after manual check.",
        ),
    )
    assert updated.risk_level == RiskLevel.RED
    assert updated.review_decision == "override"
