from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.models import RiskLevel

DEFAULT_POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"


@dataclass(frozen=True)
class PolicyRule:
    id: str
    risk_level: RiskLevel
    title: str
    summary: str
    keywords: list[str]
    action: str


@dataclass(frozen=True)
class PolicyPack:
    pack_id: str
    name: str
    description: str
    required_fields: list[str]
    red_triggers: list[str]
    yellow_triggers: list[str]
    rules: list[PolicyRule]
    presets: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_summary(self) -> dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "name": self.name,
            "description": self.description,
            "required_fields": self.required_fields,
            "rule_count": len(self.rules),
            "presets": self.presets,
        }


class PolicyRegistry:
    """Loads and serves swappable YAML Policy Packs from disk."""

    def __init__(self, policies_dir: Path | str = DEFAULT_POLICIES_DIR) -> None:
        self._dir = Path(policies_dir)
        self._packs: dict[str, PolicyPack] = {}
        self.reload()

    def reload(self) -> None:
        self._packs.clear()
        if not self._dir.exists():
            return
        for path in sorted(self._dir.glob("*.yaml")):
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or "pack_id" not in raw:
                continue
            rules = [
                PolicyRule(
                    id=r["id"],
                    risk_level=RiskLevel(r["risk_level"].upper()),
                    title=r["title"],
                    summary=r["summary"],
                    keywords=[str(k).lower() for k in r.get("keywords", [])],
                    action=r["action"],
                )
                for r in raw.get("rules", [])
            ]
            pack = PolicyPack(
                pack_id=str(raw["pack_id"]),
                name=str(raw["name"]),
                description=str(raw.get("description", "")),
                required_fields=[str(f) for f in raw.get("required_fields", [])],
                red_triggers=[str(t).lower() for t in raw.get("red_triggers", [])],
                yellow_triggers=[str(t).lower() for t in raw.get("yellow_triggers", [])],
                rules=rules,
                presets=raw.get("presets", {}),
            )
            self._packs[pack.pack_id] = pack

    def list_packs(self) -> list[PolicyPack]:
        return list(self._packs.values())

    def get(self, pack_id: str) -> PolicyPack:
        if pack_id not in self._packs:
            available = ", ".join(sorted(self._packs)) or "(none)"
            raise KeyError(f"Unknown policy pack {pack_id!r}. Available: {available}")
        return self._packs[pack_id]
