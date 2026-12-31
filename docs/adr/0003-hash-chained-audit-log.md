# ADR-0003: Tamper-Evident SHA-256 Hash-Chained Audit Log

## Status
Accepted

## Context
Enterprise triage and Human-in-the-Loop approval systems require verifiable proof of what was redacted, which policy rules were cited, whether a safety floor fired, and who approved or overrode an escalation.

## Decision
Every triage event and human review decision is appended to a SQLite `audit_log` table where each row hashes `prev_hash + canonical_json(event)` using SHA-256. The `/audit/verify` endpoint recomputes the entire chain from the genesis hash (`"0" * 64`) and reports any broken link.

## Consequences
- Zero external infrastructure required (SQLite runs locally and in containers).
- Any post-hoc modification or deletion of historical audit entries is immediately detected by `/audit/verify`.
