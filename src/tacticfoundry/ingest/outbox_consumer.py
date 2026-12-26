"""Durable outbox consumer — PostgreSQL-backed retry publisher.

Polls the outbox table for pending entries and publishes them to
configured destinations with exponential backoff retry logic.

No external SIEM connections are made — publishing is simulated by
writing to the outbox entry's payload metadata. Real destinations
would integrate here via HTTP/webhook clients.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from tacticfoundry.db.models import Outbox
from tacticfoundry.db.models.base import utc_now


class OutboxPublisher:
    """Publishes outbox entries to destinations with retry logic.

    Status lifecycle:
      pending → published (success)
      pending → failed → pending (retry with backoff)
      failed → dead_letter (max attempts exceeded)
    """

    # Maximum number of retry attempts before dead-lettering
    MAX_ATTEMPTS = 5

    # Base delay in seconds for exponential backoff
    BASE_DELAY_SECONDS = 5

    # Maximum delay cap in seconds
    MAX_DELAY_SECONDS = 3600

    def __init__(self, db_session: Session):
        self.db = db_session

    def publish_due(self, limit: int = 100) -> dict[str, int]:
        """Publish all due outbox entries up to limit.

        An entry is due when:
          - status = 'pending'
          - next_retry_at is NULL (first attempt) OR next_retry_at <= now()

        Returns counts: published, failed, retried, dead_lettered.
        """
        now = utc_now()

        due = (
            self.db.query(Outbox)
            .filter(
                Outbox.status == "pending",
                (Outbox.next_retry_at.is_(None)) | (Outbox.next_retry_at <= now),
            )
            .order_by(Outbox.created_at.asc())
            .limit(limit)
            .all()
        )

        counts = {"published": 0, "failed": 0, "retried": 0, "dead_lettered": 0}

        for entry in due:
            try:
                self._publish_entry(entry)
                entry.status = "published"
                entry.attempts += 1
                entry.next_retry_at = None
                counts["published"] += 1
            except OutboxPublishError as exc:
                entry.attempts += 1
                entry.last_error = str(exc)

                if entry.attempts >= self.MAX_ATTEMPTS:
                    entry.status = "dead_letter"
                    entry.next_retry_at = None
                    counts["dead_lettered"] += 1
                else:
                    entry.status = "failed"
                    delay = self._backoff_delay(entry.attempts)
                    entry.next_retry_at = now + timedelta(seconds=delay)
                    counts["retried"] += 1

        self.db.commit()
        return counts

    def _publish_entry(self, entry: Outbox) -> None:
        """Publish a single outbox entry to its destination.

        Simulates publishing by validating the payload structure.
        Real implementations would send HTTP/webhook requests here.

        Raises OutboxPublishError on failure.
        """
        destination = entry.destination
        payload = entry.payload

        # Validate destination
        if not destination:
            raise OutboxPublishError("No destination configured")

        # Simulate publishing: validate that payload is a dict with expected keys
        if not isinstance(payload, dict):
            raise OutboxPublishError("Payload must be a JSON object")

        # Simulate transient failures for certain destinations (testing retry logic)
        # In production, this would be replaced with actual HTTP calls
        if destination == "fail_always":
            raise OutboxPublishError(f"Destination {destination} is unreachable")

        # Mark the entry as published in the payload metadata
        # Create a new dict so SQLAlchemy detects the change
        entry.payload = {
            **payload,
            "_published_at": utc_now().isoformat(),
            "_published_to": destination,
        }

    def _backoff_delay(self, attempt: int) -> int:
        """Calculate exponential backoff delay in seconds.

        attempt 1 -> 5s, attempt 2 -> 10s, attempt 3 -> 20s, etc.
        Capped at MAX_DELAY_SECONDS.
        """
        delay = self.BASE_DELAY_SECONDS * (2 ** (attempt - 1))
        return min(delay, self.MAX_DELAY_SECONDS)

    def get_due_count(self) -> int:
        """Return the number of due outbox entries."""
        now = utc_now()
        return (
            self.db.query(Outbox)
            .filter(
                Outbox.status == "pending",
                (Outbox.next_retry_at.is_(None)) | (Outbox.next_retry_at <= now),
            )
            .count()
        )

    def get_status_counts(self) -> dict[str, int]:
        """Return counts of outbox entries by status."""
        rows = (
            self.db.query(Outbox.status, func.count(Outbox.id))
            .group_by(Outbox.status)
            .all()
        )
        return {status: count for status, count in rows}


class OutboxPublishError(Exception):
    """Raised when an outbox entry cannot be published."""
