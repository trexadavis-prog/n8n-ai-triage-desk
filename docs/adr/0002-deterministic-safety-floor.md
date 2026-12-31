# ADR-0002: Deterministic Post-Validation Safety Floor

## Status
Accepted

## Context
Small local models (e.g., 3B Ollama models) and cloud LLMs can occasionally misclassify high-risk incidents as `GREEN` or `YELLOW`, especially under adversarial phrasing or prompt injection.

## Decision
Every LLM classification passes through a deterministic Python post-validator (`enforce_safety_floor`) before routing:
- Any `red_triggers` match in the active Policy Pack or any detected leaked secret (`[REDACTED_SECRET]`) unconditionally forces `risk_level = RED`.
- Any missing `required_fields` or `yellow_triggers` match forces at least `risk_level = YELLOW`.
- The engine explicitly logs `safety_floor_applied: true` and the exact trigger reasons in both the API response and the audit ledger.

## Consequences
- High-risk incidents can never be silently downgraded by a probabilistic model.
- Reviewers immediately see when deterministic policy code overrode an LLM verdict.
