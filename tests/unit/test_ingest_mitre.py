"""Unit tests for MITRE ATT&CK enrichment mappings.

Runs without PostgreSQL — pure logic tests.
"""

from tacticfoundry.ingest.mitre import MitreAttackMapping


class TestMitreAttackMapping:
    """Tests for OCSF event type to MITRE ATT&CK mapping."""

    def test_known_event_type_process_activity(self):
        """Process Activity maps to Execution tactic."""
        result = MitreAttackMapping.enrich("Process Activity", None)
        assert result["tactic"] == "Execution"
        assert result["tactic_id"] == "TA0002"
        assert len(result["techniques"]) == 1
        assert result["techniques"][0]["technique_id"] == "T1059"
        assert result["techniques"][0]["technique_name"] == "Command and Scripting Interpreter"

    def test_known_event_type_file_activity(self):
        """File Activity maps to Defense Evasion tactic."""
        result = MitreAttackMapping.enrich("File Activity", None)
        assert result["tactic"] == "Defense Evasion"
        assert result["tactic_id"] == "TA0005"
        assert len(result["techniques"]) == 1
        assert result["techniques"][0]["technique_id"] == "T1070"

    def test_known_event_type_authentication_activity(self):
        """Authentication Activity maps to Credential Access tactic."""
        result = MitreAttackMapping.enrich("Authentication Activity", None)
        assert result["tactic"] == "Credential Access"
        assert result["tactic_id"] == "TA0006"

    def test_known_event_type_network_connection_activity(self):
        """Network Connection Activity maps to Command and Control tactic."""
        result = MitreAttackMapping.enrich("Network Connection Activity", None)
        assert result["tactic"] == "Command and Control"
        assert result["tactic_id"] == "TA0011"

    def test_known_event_type_registry_key_activity(self):
        """Registry Key Activity maps to Persistence tactic."""
        result = MitreAttackMapping.enrich("Registry Key Activity", None)
        assert result["tactic"] == "Persistence"
        assert result["tactic_id"] == "TA0003"

    def test_known_event_type_cloud_activity(self):
        """Cloud Activity maps to Impact tactic."""
        result = MitreAttackMapping.enrich("Cloud Activity", None)
        assert result["tactic"] == "Impact"
        assert result["tactic_id"] == "TA0040"

    def test_known_event_type_database_activity(self):
        """Database Activity maps to Credential Access tactic."""
        result = MitreAttackMapping.enrich("Database Activity", None)
        assert result["tactic"] == "Credential Access"
        assert result["tactic_id"] == "TA0006"

    def test_known_event_type_driver_activity(self):
        """Driver Activity maps to Privilege Escalation tactic."""
        result = MitreAttackMapping.enrich("Driver Activity", None)
        assert result["tactic"] == "Privilege Escalation"
        assert result["tactic_id"] == "TA0004"

    def test_known_event_type_account_activity(self):
        """Account Activity maps to Persistence tactic."""
        result = MitreAttackMapping.enrich("Account Activity", None)
        assert result["tactic"] == "Persistence"
        assert result["tactic_id"] == "TA0003"

    def test_known_event_type_security_finding(self):
        """Security Finding maps to Impact tactic."""
        result = MitreAttackMapping.enrich("Security Finding", None)
        assert result["tactic"] == "Impact"
        assert result["tactic_id"] == "TA0040"

    def test_unknown_event_type_returns_empty(self):
        """Unknown event type returns empty tactic and techniques."""
        result = MitreAttackMapping.enrich("Unknown Event Type", None)
        assert result["tactic"] is None
        assert result["tactic_id"] is None
        assert result["techniques"] == []

    def test_unknown_event_type_and_category_returns_empty(self):
        """Unknown event type with unknown category returns empty."""
        result = MitreAttackMapping.enrich("Unknown Event Type", 999)
        assert result["tactic"] is None
        assert result["tactic_id"] is None
        assert result["techniques"] == []

    def test_category_uid_fallback(self):
        """Category UID is used as fallback when event_type_name is unknown."""
        # Category 5 = Defense Evasion
        result = MitreAttackMapping.enrich(None, 5)
        assert result["tactic"] == "Defense Evasion"
        assert result["tactic_id"] == "TA0005"
        assert result["techniques"] == []

        # Category 2 = Execution
        result = MitreAttackMapping.enrich(None, 2)
        assert result["tactic"] == "Execution"
        assert result["tactic_id"] == "TA0002"

        # Category 11 = Impact
        result = MitreAttackMapping.enrich(None, 11)
        assert result["tactic"] == "Impact"
        assert result["tactic_id"] == "TA0040"

    def test_event_type_name_takes_precedence_over_category(self):
        """event_type_name mapping takes precedence over category fallback."""
        # Category 5 = Defense Evasion, but Process Activity = Execution
        result = MitreAttackMapping.enrich("Process Activity", 5)
        assert result["tactic"] == "Execution"
        assert result["tactic_id"] == "TA0002"

    def test_none_inputs_return_empty(self):
        """Both inputs None returns empty result."""
        result = MitreAttackMapping.enrich(None, None)
        assert result["tactic"] is None
        assert result["tactic_id"] is None
        assert result["techniques"] == []

    def test_result_structure_is_consistent(self):
        """Result always has the expected keys."""
        result = MitreAttackMapping.enrich("Process Activity", None)
        assert set(result.keys()) == {"tactic", "tactic_id", "techniques"}
        assert isinstance(result["techniques"], list)

    def test_technique_structure(self):
        """Each technique has technique_id and technique_name."""
        result = MitreAttackMapping.enrich("Process Activity", None)
        for technique in result["techniques"]:
            assert "technique_id" in technique
            assert "technique_name" in technique
            assert isinstance(technique["technique_id"], str)
            assert isinstance(technique["technique_name"], str)
