"""Integration tests for Splunk connector API.

Runs against a real PostgreSQL database via the test fixtures.
"""

from __future__ import annotations

from uuid import uuid4

from tacticfoundry.tests.integration.helpers import make_user_and_session as _make_user_and_session


SPLUNK_HEC_PAYLOAD = {
    "event": {
        "EventID": 4624,
        "CommandLine": "powershell -EncodedCommand AAA==",
        "User": "NT AUTHORITY\\\\SYSTEM",
    },
    "sourcetype": "WinEventLog:Security",
    "source": "WinEventLog",
    "host": "WEB01",
    "index": "main",
    "time": "2024-01-15T10:30:00Z",
}


class TestConnectorList:
    """Integration tests for GET /api/v1/connectors."""

    def test_list_connectors(self, client, db_session, auth_headers):
        """GET /api/v1/connectors lists configured connectors."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.get(
            "/api/v1/connectors",
            headers=headers,
        )
        assert resp.status_code == 200, f"List failed: {resp.text}"
        body = resp.json()
        assert isinstance(body, list)
        assert len(body) > 0
        splunk = body[0]
        assert splunk["name"] == "splunk"
        assert splunk["type"] == "siem"


class TestSplunkIngest:
    """Integration tests for POST /api/v1/connectors/splunk/ingest."""

    def test_ingest_splunk_events(self, client, db_session, auth_headers):
        """POST /api/v1/connectors/splunk/ingest ingests Splunk events."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/connectors/splunk/ingest",
            headers=headers,
            json=SPLUNK_HEC_PAYLOAD,
        )
        assert resp.status_code == 202, f"Ingest failed: {resp.text}"
        body = resp.json()
        assert body["connector"] == "splunk"
        assert body["events_ingested"] == 1
        assert len(body["events"]) == 1
        event = body["events"][0]
        assert event["source"] == "WinEventLog:Security"
        assert event["data"]["EventID"] == 4624
        assert event["ingested_by"] == "splunk-hec-connector"

    def test_ingest_splunk_batch(self, client, db_session, auth_headers):
        """POST /api/v1/connectors/splunk/ingest ingests a batch of events."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        batch_payload = {
            "event": [
                {"EventID": 4624, "CommandLine": "powershell.exe"},
                {"EventID": 4625, "CommandLine": "cmd.exe"},
            ],
            "sourcetype": "WinEventLog:Security",
            "source": "WinEventLog",
            "host": "WEB01",
        }
        resp = client.post(
            "/api/v1/connectors/splunk/ingest",
            headers=headers,
            json=batch_payload,
        )
        assert resp.status_code == 202
        body = resp.json()
        assert body["events_ingested"] == 2
        assert body["events"][0]["data"]["EventID"] == 4624
        assert body["events"][1]["data"]["EventID"] == 4625

    def test_ingest_splunk_empty_payload(self, client, db_session, auth_headers):
        """POST /api/v1/connectors/splunk/ingest returns 400 for empty payload."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/connectors/splunk/ingest",
            headers=headers,
            json={},
        )
        assert resp.status_code == 400

    def test_ingest_splunk_invalid_payload(self, client, db_session, auth_headers):
        """POST /api/v1/connectors/splunk/ingest returns 400 for invalid payload."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/connectors/splunk/ingest",
            headers=headers,
            json={"not": "a valid hec payload"},
        )
        assert resp.status_code == 400
