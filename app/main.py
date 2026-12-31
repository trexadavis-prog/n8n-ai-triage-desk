from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from app.audit import AuditStore
from app.llm import Classifier, build_classifier
from app.models import (
    AuditVerifyResponse,
    ReviewDecisionRequest,
    ReviewRecord,
    TriageRequest,
    TriageResponse,
)
from app.policies import DEFAULT_POLICIES_DIR, PolicyRegistry
from app.triage import TriageEngine

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    db_path: str | Path | None = None,
    policies_dir: str | Path | None = None,
    classifier: Classifier | None = None,
) -> FastAPI:
    app = FastAPI(
        title="n8n-ai-triage-desk",
        version="0.1.0",
        description="Generalized n8n + FastAPI AI Intake Triage & HITL Approval Desk.",
    )

    resolved_db = db_path or os.getenv("TRIAGE_DB_PATH", "data/audit.sqlite3")
    resolved_policies = policies_dir or DEFAULT_POLICIES_DIR

    registry = PolicyRegistry(resolved_policies)
    store = AuditStore(resolved_db)
    engine = TriageEngine(
        registry=registry, store=store, classifier=classifier or build_classifier()
    )

    app.state.registry = registry
    app.state.store = store
    app.state.engine = engine

    @app.get("/", include_in_schema=False)
    def review_desk_ui() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "packs_loaded": len(registry.list_packs()),
            "n8n_webhook_configured": bool(os.getenv("N8N_TRIAGE_WEBHOOK_URL", "").strip()),
        }

    @app.get("/packs")
    def list_packs() -> list[dict[str, Any]]:
        return [p.to_summary() for p in registry.list_packs()]

    @app.post("/triage", response_model=TriageResponse)
    def triage_endpoint(req: TriageRequest) -> TriageResponse:
        try:
            return engine.triage(req)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/intake/dispatch")
    def dispatch_intake(req: TriageRequest) -> JSONResponse:
        """Route via n8n webhook if configured; otherwise run FastAPI engine directly."""
        webhook_url = os.getenv("N8N_TRIAGE_WEBHOOK_URL", "").strip()
        if webhook_url:
            try:
                resp = httpx.post(webhook_url, json=req.model_dump(), timeout=15.0)
                resp.raise_for_status()
                return JSONResponse(
                    {"routed_via": "n8n", "result": resp.json()},
                    status_code=200,
                )
            except Exception:
                # Graceful fallback to direct FastAPI demo mode when n8n isn't running
                pass
        try:
            result = engine.triage(req)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return JSONResponse(
            {"routed_via": "fastapi_direct", "result": result.model_dump()},
            status_code=200,
        )

    @app.get("/reviews", response_model=list[ReviewRecord])
    def list_reviews(status: str | None = None, limit: int = 50) -> list[ReviewRecord]:
        return store.list_reviews(status=status, limit=limit)

    @app.get("/reviews/{case_id}", response_model=ReviewRecord)
    def get_review(case_id: str) -> ReviewRecord:
        rec = store.get_review(case_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id!r} not found")
        return rec

    @app.post("/reviews/{case_id}/decision")
    def submit_decision(case_id: str, body: ReviewDecisionRequest) -> dict[str, Any]:
        try:
            updated, audit_hash = store.record_decision(case_id, body)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"review": updated.model_dump(), "audit_hash": audit_hash}

    @app.get("/audit/verify", response_model=AuditVerifyResponse)
    def verify_audit() -> AuditVerifyResponse:
        return store.verify_chain()

    @app.get("/audit/entries")
    def audit_entries(limit: int = 50) -> list[dict[str, Any]]:
        return store.list_audit_entries(limit=limit)

    @app.get("/compliance/summary")
    def compliance_summary() -> dict[str, Any]:
        return store.compliance_summary()

    return app


app = create_app()
