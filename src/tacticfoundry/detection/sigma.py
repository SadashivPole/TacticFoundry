"""Sigma rule converter.

Converts Sigma detection rules (YAML) into DetectionRule-compatible dicts.
Reuses the DetectionRule model — no new database tables required.

Sigma field mapping:
  title        → name
  id           → rule_id
  description  → description
  author       → author
  references   → references (list[str])
  tags         → tags (list[str])
  level        → severity (low/medium/high/critical)
  detection    → detection (JSONB)
  status       → status (draft/active/disabled/deprecated)
  source       → "sigma" (hardcoded)
"""

from __future__ import annotations

from typing import Any

import yaml

# Sigma level → TacticFoundry severity
LEVEL_MAP = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def parse_sigma(sigma_yaml: str) -> dict[str, Any]:
    """Parse a Sigma rule YAML string into a DetectionRule-compatible dict.

    Returns a dict with keys matching DetectionRuleCreate fields:
      rule_id, name, description, author, source, status, mitre_tactic,
      mitre_technique, mitre_technique_sub, detection, references, tags,
      false_positive_rate, severity, is_enabled, schedule
    """
    doc = yaml.safe_load(sigma_yaml)
    if not isinstance(doc, dict):
        raise ValueError("Sigma rule must be a YAML mapping")

    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("Sigma rule must have a 'detection' section")

    rule_id = str(doc.get("id") or doc.get("title") or "unknown")
    name = str(doc.get("title") or rule_id)

    # Extract MITRE tags from tags list
    tags = doc.get("tags") or []
    mitre_tactic = None
    mitre_technique = None
    mitre_technique_sub = None
    for tag in tags:
        if isinstance(tag, str):
            if tag.startswith("attack.t") or tag.startswith("attack.T"):
                # e.g., attack.t1059.003 or attack.T1059.003
                parts = tag.split(".")
                if len(parts) >= 3:
                    mitre_technique = parts[1].upper()
                    mitre_technique_sub = parts[2].upper()
                elif len(parts) == 2:
                    mitre_technique = parts[1].upper()
            elif tag.startswith("attack."):
                mitre_tactic = tag.split(".", 1)[1]

    return {
        "rule_id": rule_id,
        "name": name,
        "description": doc.get("description"),
        "author": doc.get("author"),
        "source": "sigma",
        "status": "draft",
        "mitre_tactic": mitre_tactic,
        "mitre_technique": mitre_technique,
        "mitre_technique_sub": mitre_technique_sub,
        "detection": detection,
        "references": doc.get("references") or [],
        "tags": tags,
        "false_positive_rate": None,
        "severity": LEVEL_MAP.get(str(doc.get("level") or "").lower()),
        "owner_id": None,
        "is_enabled": True,
        "schedule": None,
    }


sigma_to_create = parse_sigma
