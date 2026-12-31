# n8n-ai-triage-desk

A **domain-agnostic AI Intake Triage & Human-in-the-Loop (HITL) Approval Desk** powered by **n8n**, **Python FastAPI**, and **swappable YAML Policy Packs**.

Swap domains—from **IT & Access Ops** to **SaaS Customer Support Escalations** or **Vendor Security Reviews**—with **zero Python or n8n workflow edits**, while enforcing deterministic PII/secret redaction, Hybrid RAG policy citations, hard safety-floor overrides, and a tamper-evident SHA-256 hash-chained audit ledger.

> **Architecture & Spec:** See [docs/SPEC.md](docs/SPEC.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/adr/](docs/adr/).

![n8n AI Triage & HITL Review Desk screenshot](docs/screenshot.png)

---

## Architecture

```mermaid
flowchart LR
    UI["Web Review Desk UI /\nWebhook / MCP"] --> W1["n8n Workflow 1\nIntake Triage Router"]
    W1 --> API["FastAPI /triage"]
    API --> RED["1. Pre-LLM PII &\nSecret Redactor"]
    RED --> RAG["2. Hybrid RAG\n(Active YAML Policy Pack)"]
    RAG --> LLM["3. Pluggable Classifier\n(mock | ollama | gemini)"]
    LLM --> FLOOR["4. Deterministic\nSafety Floor"]
    FLOOR --> AUDIT["5. SQLite SHA-256\nHash-Chained Audit Log"]
    AUDIT --> SW{"Risk Level"}
    SW -->|GREEN| AUTO["Auto-Resolve"]
    SW -->|YELLOW| HITL["HITL Review Queue"]
    SW -->|RED| W2["n8n Workflow 2\nP1 Escalation"] --> HITL
```

### Key Capabilities
- **3 Swappable YAML Policy Packs (`policies/`):**
  - `it_ops` — IT & Access Operations
  - `saas_support` — SaaS Customer Support & Billing Escalations
  - `vendor_security` — Vendor Security & Procurement Intake
- **4-Layer Deterministic Safety & Audit Stack:**
  1. **Pre-LLM PII & Secret Redactor (`app/redactor.py`):** Strips emails, phones, SSNs, credit cards, and API tokens before any LLM sees the text.
  2. **Hybrid RAG Policy Lookup (`app/rag.py`):** BM25 + keyword-phrase scoring cites exact policy rule IDs (`IT-SEC-01`, `SUP-ESC-01`, `VND-CRIT-01`).
  3. **Deterministic Safety Floor (`app/triage.py`):** Hard `RED` triggers or leaked secrets force `RED` even if an LLM predicts `GREEN`; missing required fields force at least `YELLOW`.
  4. **SHA-256 Hash-Chained Audit Log (`app/audit.py`):** Every triage and human decision is hash-chained in SQLite and verifiable via `GET /audit/verify`.
- **Zero-Build Web Review Desk UI (`/`):** Served directly by FastAPI with 1-click Green/Yellow/Red presets across all 3 packs, live trace inspection, one-click Approve/Reject/Escalate actions, and live audit-chain verification.
- **Pluggable LLM Backends & MCP Server:** Runs offline with `TRIAGE_LLM_PROVIDER=mock` (zero API keys), locally with **Ollama**, or in the cloud with **Gemini Flash**, plus a stdio **MCP server** (`app/mcp_server.py`).

---

## Quickstart (Offline, Zero API Keys)

Requires **Python 3.11+**.

```bash
python -m pip install -e ".[dev]"
uvicorn app.main:app --reload
```

Open **http://localhost:8000/** in your browser to use the interactive **Web Review Desk UI** immediately (no API keys or n8n required for local demo mode).

Run the test suite & linter:

```bash
pytest -v
ruff check app tests
```

---

## Full Stack with n8n + Optional Local Ollama (Docker / Podman)

```bash
# FastAPI + n8n
docker compose up --build

# Or include local Ollama for private local LLM inference
TRIAGE_LLM_PROVIDER=ollama docker compose --profile local-llm up --build
```

Import the two generalized workflows from `workflows/local/` into n8n at `http://localhost:5678`:
1. `workflows/local/intake-triage-router.json`
2. `workflows/local/hitl-escalation-resolution.json`

---

## Adding a Custom Policy Pack

Drop a new YAML file into `policies/<your_pack>.yaml` defining `pack_id`, `name`, `required_fields`, `red_triggers`, `yellow_triggers`, and `rules`. Restart FastAPI—the new domain automatically appears in `/packs`, the Web Review Desk UI, n8n routing, and MCP tools.

---

## License

MIT — see [LICENSE](LICENSE).
