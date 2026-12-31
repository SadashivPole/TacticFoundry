"""Unit tests for SentinelForge normalizer (ported from SentinelForge).

Runs without PostgreSQL — tests NormalizedEvent, ProcessInfo, NetworkInfo,
AuthenticationInfo, and normalize() function.
"""

from __future__ import annotations

import pytest

from tacticfoundry.sentinelforge_engine.normalizer import (
    AuthenticationInfo,
    NetworkInfo,
    NormalizedEvent,
    ProcessInfo,
    normalize,
    normalize_stream,
)

# ---------------------------------------------------------------------------
# Dataclass tests
# ---------------------------------------------------------------------------


class TestProcessInfo:
    def test_defaults_are_none(self):
        p = ProcessInfo()
        assert p.pid is None
        assert p.name is None
        assert p.command_line is None

    def test_values_preserved(self):
        p = ProcessInfo(pid=1234, ppid=1, name="cmd.exe", command_line="cmd /c dir")
        assert p.pid == 1234
        assert p.ppid == 1
        assert p.name == "cmd.exe"
        assert p.command_line == "cmd /c dir"


class TestNetworkInfo:
    def test_defaults_are_none(self):
        n = NetworkInfo()
        assert n.direction is None
        assert n.remote_address is None
        assert n.remote_port is None

    def test_values_preserved(self):
        n = NetworkInfo(
            direction="outbound",
            remote_address="203.0.113.45",
            remote_port=4433,
            protocol="https",
        )
        assert n.remote_address == "203.0.113.45"
        assert n.remote_port == 4433


class TestAuthenticationInfo:
    def test_defaults_are_none(self):
        a = AuthenticationInfo()
        assert a.outcome is None
        assert a.username is None
        assert a.source_address is None

    def test_values_preserved(self):
        a = AuthenticationInfo(
            outcome="failure",
            username="admin",
            source_address="10.0.0.1",
        )
        assert a.outcome == "failure"
        assert a.username == "admin"


class TestNormalizedEvent:
    def test_raw_preserved_verbatim(self):
        raw = {"custom": "payload", "nested": {"key": "value"}}
        event = NormalizedEvent(
            event_id="evt-1",
            source="json",
            raw=raw,
        )
        assert event.raw == raw

    def test_ingested_at_auto_generated(self):
        event = NormalizedEvent(event_id="evt-1", source="json", raw={})
        assert event.ingested_at is not None
        assert "T" in event.ingested_at  # ISO-8601 format


# ---------------------------------------------------------------------------
# normalize() tests
# ---------------------------------------------------------------------------


class TestNormalize:
    def test_normalize_preserves_raw(self):
        raw = {"event_type": "auth.login.failure", "user": "admin"}
        event = normalize(raw, source="json")
        assert event.raw == raw
        assert event.event_id is not None

    def test_normalize_extracts_fields(self):
        raw = {
            "timestamp": "2024-01-15T10:30:00Z",
            "event_type": "process.create",
            "user": "admin",
            "host": "host-1",
        }
        event = normalize(raw, source="json")
        assert event.timestamp == "2024-01-15T10:30:00+00:00"
        assert event.event_type == "process.create"
        assert event.user == "admin"
        assert event.host == "host-1"

    def test_normalize_with_auth(self):
        raw = {
            "authentication": {
                "outcome": "failure",
                "username": "admin",
                "source_address": "10.0.0.1",
            }
        }
        event = normalize(raw, source="json")
        assert event.authentication is not None
        assert event.authentication.outcome == "failure"
        assert event.authentication.username == "admin"
        assert event.authentication.source_address == "10.0.0.1"

    def test_normalize_with_process(self):
        raw = {
            "process": {
                "pid": 1234,
                "ppid": 1,
                "name": "cmd.exe",
                "command_line": "cmd /c dir",
            }
        }
        event = normalize(raw, source="json")
        assert event.process is not None
        assert event.process.pid == 1234
        assert event.process.name == "cmd.exe"
        assert event.process.command_line == "cmd /c dir"

    def test_normalize_with_network(self):
        raw = {
            "network": {
                "direction": "outbound",
                "remote_address": "203.0.113.45",
                "remote_port": 4433,
                "protocol": "https",
            }
        }
        event = normalize(raw, source="json")
        assert event.network is not None
        assert event.network.remote_address == "203.0.113.45"
        assert event.network.remote_port == 4433

    def test_normalize_sysmon_process_create(self):
        raw = {
            "Event": {
                "System": {
                    "EventID": 1,
                    "TimeCreated": {"SystemTime": "2024-01-15T10:30:00Z"},
                    "Computer": "host-1",
                },
                "EventData": {
                    "Data": [
                        {"Name": "Image", "#text": "C:\\Windows\\System32\\cmd.exe"},
                        {"Name": "CommandLine", "#text": "cmd /c whoami"},
                        {"Name": "ProcessId", "#text": "1234"},
                        {"Name": "ParentProcessId", "#text": "1"},
                    ]
                },
            }
        }
        event = normalize(raw, source="sysmon")
        assert event.event_type == "process.create"
        assert event.host == "host-1"
        assert event.process is not None
        assert event.process.name == "C:\\Windows\\System32\\cmd.exe"
        assert event.process.pid == 1234

    def test_normalize_sysmon_network(self):
        raw = {
            "Event": {
                "System": {
                    "EventID": 3,
                    "TimeCreated": {"SystemTime": "2024-01-15T10:30:00Z"},
                    "Computer": "host-1",
                },
                "EventData": {
                    "Data": [
                        {
                            "Name": "Image",
                            "#text": "C:\\Windows\\System32\\powershell.exe",
                        },
                        {"Name": "DestinationIp", "#text": "203.0.113.45"},
                        {"Name": "DestinationPort", "#text": "4433"},
                        {"Name": "Protocol", "#text": "tcp"},
                    ]
                },
            }
        }
        event = normalize(raw, source="sysmon")
        assert event.event_type == "network.connection"
        assert event.network is not None
        assert event.network.remote_address == "203.0.113.45"
        assert event.network.remote_port == 4433

    def test_normalize_never_invents_timestamp(self):
        raw = {"event_type": "process.create"}
        event = normalize(raw, source="json")
        assert event.timestamp is None

    def test_normalize_raises_on_non_dict(self):
        with pytest.raises(TypeError):
            normalize("not a dict", source="json")  # type: ignore[arg-type]

    def test_normalize_event_id_from_raw(self):
        raw = {"event_id": "custom-id-123", "event_type": "process.create"}
        event = normalize(raw, source="json")
        assert event.event_id == "custom-id-123"

    def test_normalize_stream_preserves_order(self):
        raw_events = [
            {"event_id": "evt-1", "event_type": "a"},
            {"event_id": "evt-2", "event_type": "b"},
            {"event_id": "evt-3", "event_type": "c"},
        ]
        results = list(
            normalize_stream(
                iter(raw_events),
                source="json",
                source_file="test.json",
                start_position=1,
            )
        )
        assert len(results) == 3
        assert [r.event_id for r in results] == ["evt-1", "evt-2", "evt-3"]
