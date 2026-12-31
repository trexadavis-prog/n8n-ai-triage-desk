from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Protocol

import httpx

from app.models import CitedPolicy, RiskLevel
from app.policies import PolicyPack


@dataclass(frozen=True)
class ClassificationResult:
    risk_level: RiskLevel
    confidence: float
    rationale: str
    recommended_action: str
    provider: str


class Classifier(Protocol):
    def classify(
        self,
        pack: PolicyPack,
        title: str,
        redacted_body: str,
        cited_policies: list[CitedPolicy],
    ) -> ClassificationResult: ...


def _build_prompt(
    pack: PolicyPack,
    title: str,
    redacted_body: str,
    cited_policies: list[CitedPolicy],
) -> str:
    rules_text = "\n".join(
        f"- {p.rule_id} [{p.risk_level}]: {p.title} -> {p.action}" for p in cited_policies
    )
    return (
        f"You are an enterprise intake triage classifier for domain '{pack.name}'.\n"
        "Classify the redacted request below into GREEN, YELLOW, or RED.\n"
        "Respond ONLY with valid JSON: "
        '{"risk_level": "GREEN|YELLOW|RED", "confidence": 0.0-1.0, '
        '"rationale": "short explanation", "recommended_action": "next step"}.\n\n'
        f"Relevant Policy Rules:\n{rules_text}\n\n"
        f"Title: {title}\n"
        f"Redacted Body: {redacted_body}\n"
    )


def _parse_json_verdict(raw_text: str, provider: str, fallback_action: str) -> ClassificationResult:
    text = raw_text.strip()
    if "```" in text:
        parts = text.split("```")
        for part in parts:
            cleaned = part.removeprefix("json").strip()
            if cleaned.startswith("{"):
                text = cleaned
                break
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        text = text[start : end + 1]
    data = json.loads(text)
    level = RiskLevel(str(data.get("risk_level", "YELLOW")).strip().upper())
    confidence = float(data.get("confidence", 0.75))
    confidence = max(0.0, min(1.0, confidence))
    rationale = str(data.get("rationale", "Classified against policy rules.")).strip()
    action = str(data.get("recommended_action", fallback_action)).strip()
    return ClassificationResult(
        risk_level=level,
        confidence=round(confidence, 2),
        rationale=rationale,
        recommended_action=action,
        provider=provider,
    )


class MockClassifier:
    """Deterministic offline classifier for zero-key local demos and CI."""

    def classify(
        self,
        pack: PolicyPack,
        title: str,
        redacted_body: str,
        cited_policies: list[CitedPolicy],
    ) -> ClassificationResult:
        combined = f"{title} {redacted_body}".lower()
        top_policy = cited_policies[0] if cited_policies else None

        if any(t in combined for t in pack.red_triggers) or "[redacted_secret]" in combined:
            level = RiskLevel.RED
            confidence = 0.96
            rationale = (
                f"High-risk escalation signal matched under {pack.name} "
                f"(cited {top_policy.rule_id if top_policy else 'policy'})."
            )
        elif any(t in combined for t in pack.yellow_triggers):
            level = RiskLevel.YELLOW
            confidence = 0.89
            rationale = (
                f"Approval-gated operational request matched under {pack.name} "
                f"(cited {top_policy.rule_id if top_policy else 'policy'})."
            )
        elif top_policy and top_policy.score > 0:
            level = top_policy.risk_level
            confidence = 0.86
            rationale = f"Matched policy rule {top_policy.rule_id}: {top_policy.title}."
        else:
            level = RiskLevel.YELLOW
            confidence = 0.65
            rationale = "No routine auto-resolve policy matched; defaulting to human review."

        action = (
            top_policy.action
            if top_policy
            else "Route to Human-in-the-Loop Review Desk for verification."
        )
        return ClassificationResult(
            risk_level=level,
            confidence=confidence,
            rationale=rationale,
            recommended_action=action,
            provider="mock",
        )


class OllamaClassifier:
    """Local Ollama privacy-first classifier (e.g. qwen2.5-coder:3b)."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).rstrip(
            "/"
        )
        self.model = model or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
        self.timeout = timeout or float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "30"))

    def classify(
        self,
        pack: PolicyPack,
        title: str,
        redacted_body: str,
        cited_policies: list[CitedPolicy],
    ) -> ClassificationResult:
        prompt = _build_prompt(pack, title, redacted_body, cited_policies)
        fallback = cited_policies[0].action if cited_policies else "Route to HITL Review Desk."
        resp = httpx.post(
            f"{self.base_url}/api/generate",
            json={"model": self.model, "prompt": prompt, "stream": False, "format": "json"},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return _parse_json_verdict(resp.json()["response"], f"ollama:{self.model}", fallback)


class GeminiClassifier:
    """Cloud Gemini Flash classifier via REST API."""

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY", "")
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    def classify(
        self,
        pack: PolicyPack,
        title: str,
        redacted_body: str,
        cited_policies: list[CitedPolicy],
    ) -> ClassificationResult:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY is required when TRIAGE_LLM_PROVIDER=gemini")
        prompt = _build_prompt(pack, title, redacted_body, cited_policies)
        fallback = cited_policies[0].action if cited_policies else "Route to HITL Review Desk."
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent?key={self.api_key}"
        )
        resp = httpx.post(
            url,
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=30.0,
        )
        resp.raise_for_status()
        text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
        return _parse_json_verdict(text, f"gemini:{self.model}", fallback)


def build_classifier(provider: str | None = None) -> Classifier:
    selected = (provider or os.getenv("TRIAGE_LLM_PROVIDER", "mock")).strip().lower()
    if selected == "mock":
        return MockClassifier()
    if selected == "ollama":
        return OllamaClassifier()
    if selected == "gemini":
        return GeminiClassifier()
    raise ValueError(f"Unsupported TRIAGE_LLM_PROVIDER: {selected!r} (expected mock|ollama|gemini)")
