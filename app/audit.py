from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.models import (
    AuditVerifyResponse,
    ReviewDecisionRequest,
    ReviewRecord,
    ReviewStatus,
    RiskLevel,
)

GENESIS_HASH = "0" * 64


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _compute_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    raw = f"{prev_hash}|{_canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AuditStore:
    """SQLite store for the HITL review queue and tamper-evident SHA-256 audit chain."""

    def __init__(self, db_path: str | Path = "data/audit.sqlite3") -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reviews (
                    case_id TEXT PRIMARY KEY,
                    pack_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    redacted_body TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    llm_risk_level TEXT NOT NULL,
                    safety_floor_applied INTEGER NOT NULL,
                    safety_floor_reasons_json TEXT NOT NULL,
                    cited_policies_json TEXT NOT NULL,
                    redaction_counts_json TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reviewer TEXT,
                    review_decision TEXT,
                    review_notes TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

    def append_audit(self, event_type: str, case_id: str, payload: dict[str, Any]) -> str:
        created_at = utc_now()
        full_payload = {
            "event_type": event_type,
            "case_id": case_id,
            "created_at": created_at,
            "data": payload,
        }
        with self._connect() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else GENESIS_HASH
            entry_hash = _compute_hash(prev_hash, full_payload)
            conn.execute(
                """
                INSERT INTO audit_log
                    (event_type, case_id, payload_json, prev_hash, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event_type,
                    case_id,
                    _canonical_json(full_payload),
                    prev_hash,
                    entry_hash,
                    created_at,
                ),
            )
        return entry_hash

    def verify_chain(self) -> AuditVerifyResponse:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, payload_json, prev_hash, entry_hash FROM audit_log ORDER BY id ASC"
            ).fetchall()

        expected_prev = GENESIS_HASH
        head_hash: str | None = None
        for idx, row in enumerate(rows):
            if row["prev_hash"] != expected_prev:
                return AuditVerifyResponse(
                    valid=False,
                    total_entries=len(rows),
                    broken_index=idx,
                    head_hash=head_hash,
                )
            payload = json.loads(row["payload_json"])
            recomputed = _compute_hash(expected_prev, payload)
            if recomputed != row["entry_hash"]:
                return AuditVerifyResponse(
                    valid=False,
                    total_entries=len(rows),
                    broken_index=idx,
                    head_hash=head_hash,
                )
            expected_prev = recomputed
            head_hash = recomputed

        return AuditVerifyResponse(
            valid=True,
            total_entries=len(rows),
            broken_index=None,
            head_hash=head_hash,
        )

    def list_audit_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, event_type, case_id, payload_json, prev_hash, entry_hash, created_at "
                "FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "event_type": r["event_type"],
                "case_id": r["case_id"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def save_review(self, record: ReviewRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviews (
                    case_id, pack_id, title, redacted_body, risk_level, llm_risk_level,
                    safety_floor_applied, safety_floor_reasons_json, cited_policies_json,
                    redaction_counts_json, recommended_action, rationale, status,
                    reviewer, review_decision, review_notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.case_id,
                    record.pack_id,
                    record.title,
                    record.redacted_body,
                    record.risk_level.value,
                    record.llm_risk_level.value,
                    int(record.safety_floor_applied),
                    json.dumps(record.safety_floor_reasons),
                    json.dumps(record.cited_policies),
                    json.dumps(record.redaction_counts),
                    record.recommended_action,
                    record.rationale,
                    record.status.value,
                    record.reviewer,
                    record.review_decision,
                    record.review_notes,
                    record.created_at,
                    record.updated_at,
                ),
            )

    def _row_to_review(self, r: sqlite3.Row) -> ReviewRecord:
        return ReviewRecord(
            case_id=r["case_id"],
            pack_id=r["pack_id"],
            title=r["title"],
            redacted_body=r["redacted_body"],
            risk_level=RiskLevel(r["risk_level"]),
            llm_risk_level=RiskLevel(r["llm_risk_level"]),
            safety_floor_applied=bool(r["safety_floor_applied"]),
            safety_floor_reasons=json.loads(r["safety_floor_reasons_json"]),
            cited_policies=json.loads(r["cited_policies_json"]),
            redaction_counts=json.loads(r["redaction_counts_json"]),
            recommended_action=r["recommended_action"],
            rationale=r["rationale"],
            status=ReviewStatus(r["status"]),
            reviewer=r["reviewer"],
            review_decision=r["review_decision"],
            review_notes=r["review_notes"],
            created_at=r["created_at"],
            updated_at=r["updated_at"],
        )

    def list_reviews(self, status: str | None = None, limit: int = 50) -> list[ReviewRecord]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM reviews WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM reviews ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_review(r) for r in rows]

    def get_review(self, case_id: str) -> ReviewRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM reviews WHERE case_id = ?", (case_id,)).fetchone()
        return self._row_to_review(row) if row else None

    def record_decision(
        self, case_id: str, decision_req: ReviewDecisionRequest
    ) -> tuple[ReviewRecord, str]:
        existing = self.get_review(case_id)
        if existing is None:
            raise KeyError(f"Case {case_id!r} not found")

        status_map = {
            "approve": ReviewStatus.APPROVED,
            "reject": ReviewStatus.REJECTED,
            "escalate": ReviewStatus.ESCALATED,
            "override": ReviewStatus.APPROVED,
        }
        new_status = status_map[decision_req.decision]
        new_risk = (
            decision_req.override_risk_level
            if decision_req.decision == "override" and decision_req.override_risk_level
            else existing.risk_level
        )
        updated_at = utc_now()

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE reviews
                SET risk_level = ?, status = ?, reviewer = ?, review_decision = ?,
                    review_notes = ?, updated_at = ?
                WHERE case_id = ?
                """,
                (
                    new_risk.value,
                    new_status.value,
                    decision_req.reviewer,
                    decision_req.decision,
                    decision_req.notes,
                    updated_at,
                    case_id,
                ),
            )

        audit_hash = self.append_audit(
            event_type="HITL_REVIEW_DECISION",
            case_id=case_id,
            payload={
                "reviewer": decision_req.reviewer,
                "decision": decision_req.decision,
                "previous_risk_level": existing.risk_level.value,
                "final_risk_level": new_risk.value,
                "new_status": new_status.value,
                "notes": decision_req.notes,
            },
        )
        updated = self.get_review(case_id)
        assert updated is not None
        return updated, audit_hash

    def compliance_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT risk_level, status, safety_floor_applied FROM reviews"
            ).fetchall()

        by_risk = {"GREEN": 0, "YELLOW": 0, "RED": 0}
        by_status: dict[str, int] = {}
        floor_count = 0
        for r in rows:
            lvl = str(r["risk_level"]).upper()
            if lvl in by_risk:
                by_risk[lvl] += 1
            st = str(r["status"])
            by_status[st] = by_status.get(st, 0) + 1
            if r["safety_floor_applied"]:
                floor_count += 1

        chain = self.verify_chain()
        return {
            "total_cases": len(rows),
            "by_risk_level": by_risk,
            "by_status": by_status,
            "safety_floor_overrides": floor_count,
            "audit_chain_valid": chain.valid,
            "audit_entries": chain.total_entries,
        }
