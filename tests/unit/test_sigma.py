"""Unit tests for Sigma rule converter.

Runs without PostgreSQL — tests parse_sigma and sigma_to_create directly.
"""

from __future__ import annotations

import pytest

from tacticfoundry.detection.sigma import parse_sigma, sigma_to_create

SIGMA_RULE = """
title: PowerShell Base64 Encoded Command
id: 0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d
description: Detects base64-encoded PowerShell commands which may indicate obfuscated script execution.
author: security-team
references:
  - https://attack.mitre.org/techniques/T1059/003/
tags:
  - attack.t1059.003
  - attack.execution
  - powershell
  - base64
detection:
  selection:
    CommandLine|contains: 'EncodedCommand'
  condition: selection
level: high
falsepositives:
  - Legitimate admin scripts using base64
"""

SIGMA_RULE_MINIMAL = """
title: Minimal Rule
id: minimal-rule-001
detection:
  selection:
    EventID: 4624
  condition: selection
"""

SIGMA_RULE_INVALID_NO_DETECTION = """
title: Bad Rule
id: bad-rule-001
description: Missing detection section
"""

SIGMA_RULE_NOT_A_DICT = """
- item1
- item2
"""


class TestParseSigma:
    """Tests for parse_sigma function."""

    def test_parse_full_sigma_rule(self):
        """Test parsing a complete Sigma rule with all fields."""
        result = parse_sigma(SIGMA_RULE)

        assert result["rule_id"] == "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d"
        assert result["name"] == "PowerShell Base64 Encoded Command"
        assert result["description"] == "Detects base64-encoded PowerShell commands which may indicate obfuscated script execution."
        assert result["author"] == "security-team"
        assert result["source"] == "sigma"
        assert result["status"] == "draft"
        assert result["severity"] == "high"
        assert result["is_enabled"] is True
        assert result["mitre_tactic"] == "execution"
        assert result["mitre_technique"] == "T1059"
        assert result["mitre_technique_sub"] == "003"
        assert result["detection"] == {
            "selection": {"CommandLine|contains": "EncodedCommand"},
            "condition": "selection",
        }
        assert result["references"] == ["https://attack.mitre.org/techniques/T1059/003/"]
        assert result["tags"] == ["attack.t1059.003", "attack.execution", "powershell", "base64"]

    def test_parse_minimal_sigma_rule(self):
        """Test parsing a minimal Sigma rule with only required fields."""
        result = parse_sigma(SIGMA_RULE_MINIMAL)

        assert result["rule_id"] == "minimal-rule-001"
        assert result["name"] == "Minimal Rule"
        assert result["description"] is None
        assert result["author"] is None
        assert result["source"] == "sigma"
        assert result["status"] == "draft"
        assert result["severity"] is None
        assert result["mitre_tactic"] is None
        assert result["mitre_technique"] is None
        assert result["detection"] == {
            "selection": {"EventID": 4624},
            "condition": "selection",
        }

    def test_parse_sigma_missing_detection(self):
        """Test that missing 'detection' section raises ValueError."""
        with pytest.raises(ValueError, match="detection"):
            parse_sigma(SIGMA_RULE_INVALID_NO_DETECTION)

    def test_parse_sigma_not_a_dict(self):
        """Test that non-dict YAML raises ValueError."""
        with pytest.raises(ValueError, match="mapping"):
            parse_sigma(SIGMA_RULE_NOT_A_DICT)

    def test_sigma_to_create_alias(self):
        """Test that sigma_to_create is an alias for parse_sigma."""
        assert sigma_to_create is parse_sigma
        result = sigma_to_create(SIGMA_RULE_MINIMAL)
        assert result["rule_id"] == "minimal-rule-001"

    def test_parse_sigma_critical_level(self):
        """Test that 'critical' level maps to 'critical' severity."""
        yaml_str = """
title: Critical Rule
id: crit-001
detection:
  selection:
    EventID: 1
  condition: selection
level: critical
"""
        result = parse_sigma(yaml_str)
        assert result["severity"] == "critical"

    def test_parse_sigma_low_level(self):
        """Test that 'low' level maps to 'low' severity."""
        yaml_str = """
title: Low Rule
id: low-001
detection:
  selection:
    EventID: 1
  condition: selection
level: low
"""
        result = parse_sigma(yaml_str)
        assert result["severity"] == "low"

    def test_parse_sigma_medium_level(self):
        """Test that 'medium' level maps to 'medium' severity."""
        yaml_str = """
title: Medium Rule
id: med-001
detection:
  selection:
    EventID: 1
  condition: selection
level: medium
"""
        result = parse_sigma(yaml_str)
        assert result["severity"] == "medium"

    def test_parse_sigma_unknown_level(self):
        """Test that unknown level maps to None severity."""
        yaml_str = """
title: Unknown Level Rule
id: unk-001
detection:
  selection:
    EventID: 1
  condition: selection
level: informational
"""
        result = parse_sigma(yaml_str)
        assert result["severity"] is None

    def test_parse_sigma_no_tags(self):
        """Test parsing a rule with no tags."""
        yaml_str = """
title: No Tags Rule
id: no-tags-001
detection:
  selection:
    EventID: 1
  condition: selection
"""
        result = parse_sigma(yaml_str)
        assert result["tags"] == []
        assert result["mitre_tactic"] is None
        assert result["mitre_technique"] is None

    def test_parse_sigma_empty_string(self):
        """Test that empty string raises ValueError."""
        with pytest.raises(ValueError):
            parse_sigma("")
