"""Unit tests for adversary simulation engine.

Runs without PostgreSQL — tests AtomicTest, list_atomic_tests, get_atomic_test,
simulate_technique directly.
"""

from __future__ import annotations

import pytest

from tacticfoundry.detection.adversary import (
    AdversarySimulationError,
    AtomicTest,
    get_atomic_test,
    list_atomic_tests,
    simulate_technique,
)


class TestAtomicTest:
    """Tests for AtomicTest class."""

    def test_atomic_test_creation(self):
        """Test creating an AtomicTest instance."""
        test = AtomicTest(
            technique_id="T1059.003",
            technique_name="PowerShell",
            name="Test Atomic Test",
            description="A test description",
            simulated_events=[{"EventID": 1}],
            expected_detection_rule_ids=["T1059.003"],
        )
        assert test.technique_id == "T1059.003"
        assert test.technique_name == "PowerShell"
        assert test.name == "Test Atomic Test"
        assert test.description == "A test description"
        assert test.simulated_events == [{"EventID": 1}]
        assert test.expected_detection_rule_ids == ["T1059.003"]

    def test_atomic_test_run(self):
        """Test running an atomic test returns simulated events."""
        events = [{"EventID": 1}, {"EventID": 2}]
        test = AtomicTest(
            technique_id="T1003",
            technique_name="Test",
            name="Test",
            description="Test",
            simulated_events=events,
        )
        result = test.run()
        assert result == events
        # Should return a copy, not the same list
        assert result is not test.simulated_events

    def test_atomic_test_default_expected_ids(self):
        """Test AtomicTest with no expected detection rule IDs."""
        test = AtomicTest(
            technique_id="T9999",
            technique_name="Test",
            name="Test",
            description="Test",
            simulated_events=[],
        )
        assert test.expected_detection_rule_ids == []


class TestListAtomicTests:
    """Tests for list_atomic_tests function."""

    def test_list_atomic_tests(self):
        """Test listing all atomic tests."""
        tests = list_atomic_tests()
        assert isinstance(tests, list)
        assert len(tests) > 0
        # Check structure
        for t in tests:
            assert "technique_id" in t
            assert "technique_name" in t
            assert "name" in t
            assert "description" in t
            assert "expected_detection_rule_ids" in t

    def test_list_atomic_tests_includes_known(self):
        """Test that known techniques are listed."""
        tests = list_atomic_tests()
        technique_ids = {t["technique_id"] for t in tests}
        assert "T1059.003" in technique_ids
        assert "T1003.001" in technique_ids
        assert "T1566.001" in technique_ids


class TestGetAtomicTest:
    """Tests for get_atomic_test function."""

    def test_get_existing_technique(self):
        """Test getting an existing atomic test."""
        test = get_atomic_test("T1059.003")
        assert test is not None
        assert test.technique_id == "T1059.003"
        assert test.technique_name == "PowerShell"
        assert len(test.simulated_events) == 2

    def test_get_nonexistent_technique(self):
        """Test getting a non-existent atomic test returns None."""
        assert get_atomic_test("T9999.9999") is None

    def test_get_atomic_test_t1003(self):
        """Test getting T1003.001 atomic test."""
        test = get_atomic_test("T1003.001")
        assert test is not None
        assert test.technique_name == "LSASS Memory Dump"
        assert len(test.simulated_events) == 1
        assert test.simulated_events[0]["CommandLine"] == "procdump -ma lsass.exe"

    def test_get_atomic_test_t1566(self):
        """Test getting T1566.001 atomic test."""
        test = get_atomic_test("T1566.001")
        assert test is not None
        assert test.technique_name == "Spearphishing Attachment"
        assert test.simulated_events[0]["ProcessName"] == "OUTLOOK.EXE"


class TestSimulateTechnique:
    """Tests for simulate_technique function."""

    def test_simulate_technique(self):
        """Test simulating a known technique."""
        events = simulate_technique("T1059.003")
        assert events is not None
        assert len(events) == 2
        assert events[0]["EventID"] == 4688
        assert "EncodedCommand" in events[0]["CommandLine"]

    def test_simulate_technique_not_found(self):
        """Test simulating an unknown technique returns None."""
        assert simulate_technique("T9999.9999") is None

    def test_simulate_technique_returns_copy(self):
        """Test that simulate_technique returns a copy of events."""
        events1 = simulate_technique("T1003.001")
        events2 = simulate_technique("T1003.001")
        assert events1 is not events2  # Different list objects
        assert events1 == events2  # Same content

    def test_simulate_all_techniques(self):
        """Test simulating all known techniques."""
        for test in list_atomic_tests():
            events = simulate_technique(test["technique_id"])
            assert events is not None
            assert len(events) > 0
            for event in events:
                assert isinstance(event, dict)


class TestAdversarySimulationError:
    """Tests for AdversarySimulationError."""

    def test_adversary_simulation_error(self):
        """Test AdversarySimulationError is a proper exception."""
        err = AdversarySimulationError("test error")
        assert str(err) == "test error"
        assert isinstance(err, Exception)
