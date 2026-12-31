# ADR-0001: Policy Packs as Swappable YAML Data

## Status
Accepted

## Context
Hardcoding domain rules (such as healthcare-specific eligibility criteria) inside Python modules or n8n Switch nodes makes the triage engine brittle and single-purpose.

## Decision
All domain-specific rules, required fields, `RED`/`YELLOW` safety triggers, and demo presets live in declarative YAML files under `policies/<pack_id>.yaml`. The FastAPI engine and both n8n workflows are 100% domain-agnostic and select the active pack dynamically via `pack_id`.

## Consequences
- Adding a new enterprise domain (e.g., HR, Legal, Finance) requires adding one YAML file with zero Python or n8n workflow edits.
- Policy changes are git-versioned and reviewable in pull requests.
