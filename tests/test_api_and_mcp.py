import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit import AuditStore
from app.main import create_app
from app.mcp_server import TriageMCPServer
from app.policies import PolicyRegistry
from app.triage import TriageEngine


def test_api_end_to_end_and_web_ui(tmp_path: Path):
    app = create_app(db_path=tmp_path / "api.sqlite3")
    client = TestClient(app)

    # Web Review Desk UI served at /
    ui = client.get("/")
    assert ui.status_code == 200
    assert "n8n AI Triage" in ui.text

    # Policy packs endpoint
    packs = client.get("/packs").json()
    assert len(packs) == 3

    # GREEN auto-resolve via /intake/dispatch
    g = client.post(
        "/intake/dispatch",
        json={
            "pack_id": "it_ops",
            "title": "Password reset",
            "body": "Need an Okta MFA password reset for alex@acme.test.",
            "requester_role": "Engineer",
            "system_name": "Okta SSO",
        },
    )
    assert g.status_code == 200
    assert g.json()["result"]["risk_level"] == "GREEN"
    assert g.json()["result"]["status"] == "AUTO_RESOLVED"

    # RED escalation via /triage + HITL decision
    red = client.post(
        "/triage",
        json={
            "pack_id": "saas_support",
            "title": "Data breach report",
            "body": "Suspected data breach; our attorney is involved.",
            "metadata": {"customer_tier": "Enterprise", "account_id": "ACCT-1"},
        },
    ).json()
    assert red["risk_level"] == "RED"
    assert red["status"] == "PENDING_REVIEW"

    dec = client.post(
        f"/reviews/{red['case_id']}/decision",
        json={
            "reviewer": "vp-cs@example.org",
            "decision": "escalate",
            "notes": "Paged incident team.",
        },
    )
    assert dec.status_code == 200
    assert dec.json()["review"]["status"] == "ESCALATED"

    # Compliance summary + Audit verification
    summary = client.get("/compliance/summary").json()
    assert summary["total_cases"] == 2
    assert summary["by_risk_level"]["GREEN"] == 1
    assert summary["by_risk_level"]["RED"] == 1
    assert summary["audit_chain_valid"] is True

    verify = client.get("/audit/verify").json()
    assert verify["valid"] is True
    assert verify["total_entries"] == 3


def test_mcp_server_tools(tmp_path: Path):
    engine = TriageEngine(
        registry=PolicyRegistry(),
        store=AuditStore(tmp_path / "mcp.sqlite3"),
    )
    mcp = TriageMCPServer(engine)

    tools = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t["name"] for t in tools["result"]["tools"]}
    assert {
        "list_policy_packs",
        "triage_request",
        "get_pending_reviews",
        "submit_review_decision",
        "verify_audit_chain",
    } <= names

    triage_msg = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "triage_request",
                "arguments": {
                    "pack_id": "vendor_security",
                    "title": "New AI CRM",
                    "body": "Vendor stores pii and has no soc2.",
                    "metadata": {"vendor_name": "FooAI", "data_classification": "PII"},
                },
            },
        }
    )
    payload = json.loads(triage_msg["result"]["content"][0]["text"])
    assert payload["risk_level"] == "RED"

    verify_msg = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "verify_audit_chain", "arguments": {}},
        }
    )
    verify_payload = json.loads(verify_msg["result"]["content"][0]["text"])
    assert verify_payload["valid"] is True


def test_n8n_workflows_are_valid_json():
    wf_dir = Path(__file__).resolve().parent.parent / "workflows" / "local"
    files = sorted(wf_dir.glob("*.json"))
    assert len(files) == 2
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        assert "nodes" in data and "connections" in data
        assert len(data["nodes"]) >= 3
