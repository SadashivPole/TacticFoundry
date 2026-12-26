"""Unit tests for Splunk HEC connector.

Runs without PostgreSQL — tests splunk_event_to_ocsf and splunk_hec_to_events directly.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from tacticfoundry.connectors.splunk import (
    SplunkHECConfig,
    splunk_event_to_ocsf,
    splunk_hec_to_events,
)

SPLUNK_HEC_SINGLE = {
    "event": {
        "EventID": 4624,
        "CommandLine": "powershell -EncodedCommand AAA==",
        "User": "NT AUTHORITY\\SYSTEM",
    },
    "sourcetype": "WinEventLog:Security",
    "source": "WinEventLog",
    "host": "WEB01",
    "index": "main",
    "time": "2024-01-15T10:30:00Z",
}

SPLUNK_HEC_BATCH = {
    "event": [
        {
            "EventID": 4624,
            "CommandLine": "powershell.exe",
            "User": "NT AUTHORITY\\SYSTEM",
        },
        {
            "EventID": 4625,
            "CommandLine": "cmd.exe",
            "User": "DOMAIN\\user",
        },
    ],
    "sourcetype": "WinEventLog:Security",
    "source": "WinEventLog",
    "host": "WEB01",
    "index": "main",
}

SPLUNK_HEC_NO_TIME = {
    "event": {"EventID": 1},
    "sourcetype": "syslog",
    "source": "udp:514",
    "host": "webserver01",
}

SPLUNK_HEC_EVENT_NOT_DICT = {
    "event": "raw string event",
    "sourcetype": "test",
}

SPLUNK_HEC_EMPTY = {}


class TestSplunkEventToOCSF:
    """Tests for splunk_event_to_ocsf function."""

    def test_convert_single_event(self):
        """Test converting a single Splunk HEC event."""
        result = splunk_event_to_ocsf(SPLUNK_HEC_SINGLE)

        assert result["source"] == "WinEventLog:Security"
        assert result["source_event_id"] == "WinEventLog"
        assert result["ingested_by"] == "splunk-hec-connector"
        assert result["data"]["EventID"] == 4624
        assert result["data"]["CommandLine"] == "powershell -EncodedCommand AAA=="
        assert result["data"]["_splunk"]["sourcetype"] == "WinEventLog:Security"
        assert result["data"]["_splunk"]["host"] == "WEB01"
        assert result["data"]["_splunk"]["index"] == "main"
        assert result["event_time"] is not None

    def test_event_time_parsed(self):
        """Test event_time is parsed from ISO format."""
        result = splunk_event_to_ocsf(SPLUNK_HEC_SINGLE)
        assert isinstance(result["event_time"], datetime)
        assert result["event_time"].year == 2024
        assert result["event_time"].month == 1
        assert result["event_time"].day == 15

    def test_event_time_none_when_missing(self):
        """Test event_time is None when time field is missing."""
        result = splunk_event_to_ocsf(SPLUNK_HEC_NO_TIME)
        assert result["event_time"] is None

    def test_event_not_dict_wrapped(self):
        """Test non-dict event is wrapped in raw key."""
        result = splunk_event_to_ocsf(SPLUNK_HEC_EVENT_NOT_DICT)
        assert result["data"]["raw"] == "raw string event"
        assert result["data"].get("EventID") is None  # no EventID in wrapped

    def test_batch_conversion(self):
        """Test converting a batch of Splunk HEC events."""
        result = splunk_hec_to_events(SPLUNK_HEC_BATCH)
        assert len(result) == 2
        assert result[0]["data"]["EventID"] == 4624
        assert result[1]["data"]["EventID"] == 4625

    def test_empty_payload(self):
        """Test empty payload returns empty list."""
        result = splunk_hec_to_events(SPLUNK_HEC_EMPTY)
        assert result == []

    def test_single_event_in_batch_format(self):
        """Test single event (not batch) is handled."""
        # Single event as top-level 'event' dict
        payload = {
            "event": {"EventID": 1},
            "sourcetype": "test",
        }
        result = splunk_hec_to_events(payload)
        assert len(result) == 1
        assert result[0]["data"]["EventID"] == 1


class TestSplunkHECConfig:
    """Tests for SplunkHECConfig class."""

    def test_config_creation(self):
        """Test creating a SplunkHECConfig."""
        config = SplunkHECConfig(
            hec_token="test-token",
            hec_host="splunk.example.com",
            hec_port=8088,
            hec_ssl=True,
            index="main",
        )
        assert config.hec_token == "test-token"
        assert config.hec_host == "splunk.example.com"
        assert config.hec_port == 8088
        assert config.hec_ssl is True
        assert config.index == "main"

    def test_config_headers(self):
        """Test config headers."""
        config = SplunkHECConfig(hec_token="abc123")
        headers = config.headers()
        assert headers["Authorization"] == "Splunk abc123"
        assert headers["Content-Type"] == "application/json"

    def test_config_event_url_ssl(self):
        """Test event URL with SSL."""
        config = SplunkHECConfig(
            hec_token="token",
            hec_host="splunk.example.com",
            hec_port=8088,
            hec_ssl=True,
        )
        assert config.event_url() == "https://splunk.example.com:8088/services/collector/event"

    def test_config_event_url_no_ssl(self):
        """Test event URL without SSL."""
        config = SplunkHECConfig(
            hec_token="token",
            hec_host="splunk.example.com",
            hec_port=8088,
            hec_ssl=False,
        )
        assert config.event_url() == "http://splunk.example.com:8088/services/collector/event"

    def test_config_defaults(self):
        """Test config default values."""
        config = SplunkHECConfig(hec_token="token")
        assert config.hec_host == "localhost"
        assert config.hec_port == 8088
        assert config.hec_ssl is True
        assert config.index == "main"
