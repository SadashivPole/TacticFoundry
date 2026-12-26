"""Unit tests for OutboxPublisher.

Runs without PostgreSQL — uses mocked database session.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest

from tacticfoundry.db.models import Outbox
from tacticfoundry.db.models.base import utc_now
from tacticfoundry.ingest.outbox_consumer import OutboxPublishError, OutboxPublisher


class _FakeQuery:
    """Mock SQLAlchemy query chain for OutboxPublisher tests."""

    def __init__(self, entries):
        self._entries = list(entries)
        self._filters = []
        self._order_by = None
        self._limit_val = None
        self._group_by = None

    def filter(self, *args, **kwargs):
        self._filters.append((args, kwargs))
        return self

    def order_by(self, *args, **kwargs):
        self._order_by = args
        return self

    def limit(self, n):
        self._limit_val = n
        return self

    def group_by(self, *args):
        self._group_by = args
        return self

    def count(self):
        return len(self.all())

    def first(self):
        results = self.all()
        return results[0] if results else None

    def all(self):
        now = utc_now()
        results = list(self._entries)

        # Apply filtering from _filters
        for args, kwargs in self._filters:
            for arg in args:
                if hasattr(arg, 'right') and hasattr(arg, 'left'):
                    # SQLAlchemy column expression like Outbox.status == "pending"
                    col_value = arg.right
                    # SQLAlchemy wraps values in BindParameter - extract .value
                    if hasattr(col_value, 'value'):
                        col_value = col_value.value
                    col_name = getattr(arg.left, 'name', None) or str(arg.left)
                    # Handle col_name with table prefix (e.g., "outbox.status")
                    status_match = col_name == 'status' or col_name.endswith('.status')
                    retry_match = col_name == 'next_retry_at' or col_name.endswith('.next_retry_at')
                    if status_match and isinstance(col_value, str):
                        results = [e for e in results if e.status == col_value]
                    if retry_match:
                        results = [
                            e for e in results
                            if e.next_retry_at is None or e.next_retry_at <= now
                        ]
                    # Also handle complex expressions by string matching
                    arg_str = str(arg)
                    if 'next_retry_at' in arg_str and 'is_(' in arg_str:
                        # Handle next_retry_at.is_(None) - entries with NULL next_retry_at are due
                        pass  # Already handled by the retry_match filter above
            for k, v in kwargs.items():
                if k == "status" and isinstance(v, str):
                    results = [e for e in results if e.status == v]
                if k == "is_active" and isinstance(v, bool):
                    results = [e for e in results if e.is_active == v]

        # Apply sorting
        if self._order_by:
            results.sort(key=lambda e: e.created_at or datetime.min)

        # Apply limit
        if self._limit_val:
            results = results[: self._limit_val]

        # Handle group_by - return list of (status, count) tuples
        if self._group_by:
            counts = Counter(e.status for e in results)
            return [(status, count) for status, count in counts.items()]

        return results


class _FakeSession:
    """Mock SQLAlchemy session for OutboxPublisher tests."""

    def __init__(self, entries=None):
        self._entries = list(entries or [])
        self.committed = False
        self.added = []

    def query(self, *args, **kwargs):
        # Return _FakeQuery for any model/class/column
        return _FakeQuery(self._entries)

    def commit(self):
        self.committed = True

    def add(self, obj):
        self.added.append(obj)
        self._entries.append(obj)


def _make_outbox_entry(
    destination: str = "test_dest",
    status: str = "pending",
    attempts: int = 0,
    next_retry_at: datetime | None = None,
    event_id: str | None = None,
) -> Outbox:
    """Create an Outbox entry for testing."""
    from uuid import uuid4

    return Outbox(
        id=uuid4(),
        event_id=uuid4() if event_id is None else event_id,
        destination=destination,
        payload={"msg": "test"},
        status=status,
        attempts=attempts,
        next_retry_at=next_retry_at,
    )


class TestOutboxPublisher:
    """Tests for OutboxPublisher logic."""

    def test_publish_due_publishes_pending_entries(self):
        """Pending entries with no next_retry_at are published."""
        entry = _make_outbox_entry(destination="splunk", status="pending")
        session = _FakeSession([entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 1
        assert counts["failed"] == 0
        assert counts["retried"] == 0
        assert counts["dead_lettered"] == 0
        assert session.committed

        # Verify entry was published
        assert entry.status == "published"
        assert entry.attempts == 1
        assert entry.next_retry_at is None
        assert entry.payload["_published_to"] == "splunk"
        assert "_published_at" in entry.payload

    def test_publish_due_filters_non_pending(self):
        """Non-pending entries are not processed."""
        published_entry = _make_outbox_entry(destination="splunk", status="published")
        failed_entry = _make_outbox_entry(destination="splunk", status="failed")
        dead_letter_entry = _make_outbox_entry(destination="splunk", status="dead_letter")
        session = _FakeSession([published_entry, failed_entry, dead_letter_entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 0
        assert counts["failed"] == 0
        assert counts["retried"] == 0
        assert counts["dead_lettered"] == 0

    def test_publish_due_filters_future_retry(self):
        """Entries with next_retry_at in the future are not processed."""
        future_entry = _make_outbox_entry(
            destination="splunk",
            status="pending",
            next_retry_at=utc_now() + timedelta(hours=1),
        )
        session = _FakeSession([future_entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 0
        assert future_entry.status == "pending"

    def test_publish_due_processes_overdue_retry(self):
        """Entries with next_retry_at in the past are processed."""
        overdue_entry = _make_outbox_entry(
            destination="splunk",
            status="pending",
            next_retry_at=utc_now() - timedelta(minutes=5),
        )
        session = _FakeSession([overdue_entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 1
        assert overdue_entry.status == "published"

    def test_publish_failing_destination_retried(self):
        """Failing destination is retried with backoff."""
        entry = _make_outbox_entry(destination="fail_always", status="pending", attempts=0)
        session = _FakeSession([entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["retried"] == 1
        assert counts["published"] == 0
        assert entry.status == "failed"
        assert entry.attempts == 1
        assert entry.last_error is not None
        assert "unreachable" in entry.last_error
        assert entry.next_retry_at is not None
        assert entry.next_retry_at > utc_now()

    def test_publish_backoff_delay_increases(self):
        """Backoff delay increases with each attempt."""
        publisher = OutboxPublisher.__new__(OutboxPublisher)
        publisher.MAX_ATTEMPTS = 5
        publisher.BASE_DELAY_SECONDS = 5
        publisher.MAX_DELAY_SECONDS = 3600

        # Attempt 1 -> 5s
        assert publisher._backoff_delay(1) == 5
        # Attempt 2 -> 10s
        assert publisher._backoff_delay(2) == 10
        # Attempt 3 -> 20s
        assert publisher._backoff_delay(3) == 20
        # Attempt 4 -> 40s
        assert publisher._backoff_delay(4) == 40
        # Attempt 5 -> 80s
        assert publisher._backoff_delay(5) == 80

    def test_publish_backoff_capped_at_max(self):
        """Backoff delay is capped at MAX_DELAY_SECONDS."""
        publisher = OutboxPublisher.__new__(OutboxPublisher)
        publisher.MAX_ATTEMPTS = 5
        publisher.BASE_DELAY_SECONDS = 5
        publisher.MAX_DELAY_SECONDS = 3600

        # Large attempt should be capped
        assert publisher._backoff_delay(20) == 3600

    def test_publish_dead_letter_after_max_attempts(self):
        """Entry is dead-lettered after MAX_ATTEMPTS failures."""
        entry = _make_outbox_entry(
            destination="fail_always",
            status="pending",
            attempts=4,  # One more attempt hits MAX_ATTEMPTS=5
            next_retry_at=utc_now(),
        )
        session = _FakeSession([entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["dead_lettered"] == 1
        assert counts["published"] == 0
        assert counts["retried"] == 0
        assert entry.status == "dead_letter"
        assert entry.attempts == 5
        assert entry.next_retry_at is None

    def test_publish_empty_outbox(self):
        """Empty outbox returns zero counts."""
        session = _FakeSession([])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 0
        assert counts["failed"] == 0
        assert counts["retried"] == 0
        assert counts["dead_lettered"] == 0

    def test_publish_mixed_entries(self):
        """Mix of publishable and failing entries processed correctly."""
        good_entry = _make_outbox_entry(destination="splunk", status="pending", attempts=0)
        bad_entry = _make_outbox_entry(destination="fail_always", status="pending", attempts=0)
        session = _FakeSession([good_entry, bad_entry])
        publisher = OutboxPublisher(session)

        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 1
        assert counts["retried"] == 1
        assert good_entry.status == "published"
        assert bad_entry.status == "failed"

    def test_get_due_count(self):
        """get_due_count returns correct count of due entries."""
        pending_entry = _make_outbox_entry(destination="splunk", status="pending")
        future_entry = _make_outbox_entry(
            destination="splunk",
            status="pending",
            next_retry_at=utc_now() + timedelta(hours=1),
        )
        published_entry = _make_outbox_entry(destination="splunk", status="published")
        session = _FakeSession([pending_entry, future_entry, published_entry])
        publisher = OutboxPublisher(session)

        assert publisher.get_due_count() == 1

    def test_get_status_counts(self):
        """get_status_counts returns counts by status."""
        pending1 = _make_outbox_entry(destination="a", status="pending")
        pending2 = _make_outbox_entry(destination="b", status="pending")
        published = _make_outbox_entry(destination="c", status="published")
        dead = _make_outbox_entry(destination="d", status="dead_letter")
        session = _FakeSession([pending1, pending2, published, dead])
        publisher = OutboxPublisher(session)

        counts = publisher.get_status_counts()
        assert counts["pending"] == 2
        assert counts["published"] == 1
        assert counts["dead_letter"] == 1

    def test_outbox_publish_error_is_exception(self):
        """OutboxPublishError is a proper exception."""
        err = OutboxPublishError("test error")
        assert str(err) == "test error"
        assert isinstance(err, Exception)
