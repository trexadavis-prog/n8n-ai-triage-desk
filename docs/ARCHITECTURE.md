# Architecture — `n8n-ai-triage-desk`

## System Overview

`n8n-ai-triage-desk` separates **workflow orchestration** (n8n), **deterministic safety & state** (FastAPI + SQLite), **domain rules** (YAML Policy Packs), and **human oversight** (Web Review Desk UI).

```mermaid
flowchart LR
    USER["Intake Request\n(Web UI / Webhook / MCP)"] --> N8N1["n8n Workflow 1\nIntake Triage Router"]
    N8N1 --> API["FastAPI /triage"]

    subgraph ENGINE["Deterministic Safety & Triage Engine (Python)"]
        direction TB
        RED["1. Pre-LLM PII & Secret Redactor"]
        RAG["2. Hybrid RAG Policy Lookup\n(Active YAML Policy Pack)"]
        LLM["3. Pluggable LLM Classifier\n(mock | ollama | gemini)"]
        FLOOR["4. Deterministic Safety Floor\n(Hard RED/YELLOW Overrides)"]
        AUDIT["5. SQLite SHA-256\nHash-Chained Audit Log"]
        RED --> RAG --> LLM --> FLOOR --> AUDIT
    end

    API --> RED
    AUDIT --> ROUTE{"Risk Level\nSwitch (n8n)"}
    ROUTE -->|GREEN| AUTO["Auto-Resolve\n& Log Response"]
    ROUTE -->|YELLOW| DESK["HITL Review Desk Queue\n(Approve / Override / Reject)"]
    ROUTE -->|RED| N8N2["n8n Workflow 2\nP1 Escalation & Human Sign-Off"]
    N8N2 --> DESK
    DESK -->|"POST /reviews/{id}/decision"| AUDIT
```

## Module Boundaries

| Module | Responsibility |
| :--- | :--- |
| `app/policies.py` | Loads and validates swappable YAML Policy Packs from `policies/` |
| `app/redactor.py` | Deterministic regex PII & secret redaction before any LLM call |
| `app/rag.py` | Hybrid BM25 + keyword overlap retrieval over the active Policy Pack |
| `app/llm.py` | Clean `Classifier` interface with `MockClassifier`, `OllamaClassifier`, and `GeminiClassifier` |
| `app/triage.py` | Orchestrates Redact → RAG → Classify → Deterministic Safety Floor → Audit/Queue |
| `app/audit.py` | SQLite persistence for the HITL review queue and SHA-256 hash-chained audit ledger |
| `app/main.py` | FastAPI HTTP endpoints + serves the zero-build Web Review Desk UI at `/` |
| `app/mcp_server.py` | Model Context Protocol (MCP) tool interface for AI agents |
| `workflows/` | Generalized n8n workflow exports (`cloud/` and `local/`) |
