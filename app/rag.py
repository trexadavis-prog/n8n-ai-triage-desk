from __future__ import annotations

import math
import re
from collections import Counter

from app.models import CitedPolicy
from app.policies import PolicyPack

_TOKEN = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def retrieve_policies(pack: PolicyPack, query_text: str, top_k: int = 3) -> list[CitedPolicy]:
    """Hybrid BM25-style TF-IDF + explicit keyword-phrase retrieval over the active Policy Pack."""
    if not pack.rules:
        return []

    query_lower = query_text.lower()
    query_tokens = set(_tokenize(query_text))
    docs = [
        _tokenize(f"{r.title} {r.summary} {' '.join(r.keywords)} {r.action}") for r in pack.rules
    ]
    n_docs = len(docs)
    avg_len = sum(len(d) for d in docs) / max(n_docs, 1)

    df: Counter[str] = Counter()
    for d in docs:
        for tok in set(d):
            df[tok] += 1

    scored: list[tuple[float, CitedPolicy]] = []
    k1 = 1.5
    b = 0.75

    for rule, doc_tokens in zip(pack.rules, docs, strict=True):
        tf = Counter(doc_tokens)
        bm25 = 0.0
        for qt in query_tokens:
            if qt not in tf:
                continue
            idf = math.log(1.0 + (n_docs - df[qt] + 0.5) / (df[qt] + 0.5))
            denom = tf[qt] + k1 * (1.0 - b + b * len(doc_tokens) / max(avg_len, 1.0))
            bm25 += idf * (tf[qt] * (k1 + 1.0)) / max(denom, 1e-6)

        # Phrase/keyword boost for exact multi-word policy keywords
        phrase_boost = sum(2.0 for kw in rule.keywords if kw in query_lower)
        total_score = round(bm25 + phrase_boost, 3)

        scored.append(
            (
                total_score,
                CitedPolicy(
                    rule_id=rule.id,
                    title=rule.title,
                    risk_level=rule.risk_level,
                    score=total_score,
                    action=rule.action,
                ),
            )
        )

    scored.sort(key=lambda item: item[0], reverse=True)
    results = [policy for score, policy in scored[:top_k] if score > 0]
    if not results:
        results = [scored[0][1]]
    return results
