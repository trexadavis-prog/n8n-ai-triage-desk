# Specification — `n8n-ai-triage-desk`

## 1. Purpose
`n8n-ai-triage-desk` is a domain-agnostic AI intake triage and Human-in-the-Loop (HITL) approval system built on **n8n** and **Python FastAPI**. It demonstrates how to pair LLM classification with **deterministic safety guarantees** so no sensitive data leaks to a model and no high-risk request bypasses human oversight.

## 2. Core Functional Requirements
1. **Swappable Policy Packs (`policies/*.yaml`):**
   - Domain rules, required metadata fields, hard `RED` / `YELLOW` triggers, and demo presets live in YAML files—not Python code or n8n nodes.
   - Selecting `pack_id` (`it_ops`, `saas_support`, `vendor_security`, or any newly added YAML file) dynamically configures RAG retrieval, required-field validation, and safety floors.
2. **Pre-LLM Deterministic PII & Secret Redaction (`app/redactor.py`):**
   - Redacts emails, phone numbers, SSNs, credit-card numbers, and API keys/bearer tokens **before** any text reaches the LLM.
   - Emits deterministic typed placeholders (`[REDACTED_EMAIL]`, `[REDACTED_SECRET]`, etc.) and redaction counts.
3. **Hybrid RAG Policy Lookup (`app/rag.py`):**
   - Scores policy rules in the active pack using weighted lexical overlap + BM25-style TF-IDF weighting.
   - Returns top-k cited rule IDs (`IT-SEC-01`, `SUP-BILL-02`, `VND-CRIT-01`) attached to every triage response.
4. **Pluggable LLM Classifier + Deterministic Safety Floor (`app/llm.py`, `app/triage.py`):**
   - Supports `mock` (offline deterministic default), `ollama` (local LLM), and `gemini` (cloud Gemini Flash).
   - Post-validator enforces a strict **safety floor**:
     - Any matched `red_triggers` OR any detected leaked secret (`[REDACTED_SECRET]`) forces `risk_level = RED` regardless of LLM output.
     - Any missing `required_fields` or matched `yellow_triggers` forces at least `risk_level = YELLOW`.
   - Records `safety_floor_applied: true` and `safety_floor_reasons` whenever deterministic Python overrode a more lenient LLM classification.
5. **Tamper-Evident SHA-256 Hash-Chained Audit Log (`app/audit.py`):**
   - Stores every intake triage event and every human review decision in SQLite with `prev_hash` → `entry_hash = sha256(prev_hash + canonical_json)`.
   - Exposes `GET /audit/verify` to recompute the entire chain and detect tampering.
6. **Two Generalized n8n Workflows (`workflows/`):**
   - `intake-triage-router.json`: Webhook → `POST /triage` → Switch (`GREEN` auto-resolve, `YELLOW` HITL queue, `RED` escalation workflow).
   - `hitl-escalation-resolution.json`: Handles `RED` escalations and records human resolution decisions via `POST /reviews/{case_id}/decision`.
7. **Zero-Build Web Review Desk UI (`app/static/index.html`):**
   - Served at `/` by FastAPI with zero Node build step.
   - Supports 1-click Green/Yellow/Red presets across all 3 packs, live redaction & policy-citation trace inspection, one-click human decisions (Approve / Override / Reject / Escalate), and live audit-chain integrity verification.
8. **MCP Server (`app/mcp_server.py`):**
   - Exposes `list_policy_packs`, `triage_request`, `get_pending_reviews`, `submit_review_decision`, and `verify_audit_chain` over JSON-RPC / stdio.

## 3. Non-Functional Requirements
- **Zero-Key Offline Testability:** `pytest` and the local Web UI must run with `TRIAGE_LLM_PROVIDER=mock`, requiring zero API keys and zero network access.
- **Portability:** Runs locally via `uvicorn` or containerized via `compose.yaml` (Docker or Podman).
