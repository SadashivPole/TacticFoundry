"""Common event normalization schema (ported from SentinelForge, MIT License).

Maps raw reader output to :class:`NormalizedEvent`. Every normalized event
carries its original raw payload under ``raw`` so that detection rules and the
SOC dashboard can always point back to the exact log evidence. No fields are
invented: only data present in the raw log (or a generated event id) is used.

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class ProcessInfo:
    pid: int | None = None
    ppid: int | None = None
    process_guid: str | None = None
    parent_process_guid: str | None = None
    name: str | None = None
    path: str | None = None
    command_line: str | None = None
    user: str | None = None
    hash_sha256: str | None = None


@dataclass(frozen=True)
class NetworkInfo:
    direction: str | None = None  # inbound | outbound | unknown
    local_address: str | None = None
    remote_address: str | None = None
    local_port: int | None = None
    remote_port: int | None = None
    protocol: str | None = None  # tcp | udp | ...


@dataclass(frozen=True)
class AuthenticationInfo:
    outcome: str | None = None  # success | failure | ...
    method: str | None = None
    username: str | None = None
    source_address: str | None = None


@dataclass(frozen=True)
class NormalizedEvent:
    """A normalized security event with the original raw log preserved."""

    event_id: str
    source: str  # json | jsonl | sysmon
    raw: dict  # original payload, preserved verbatim
    timestamp: str | None = None  # ISO-8601 UTC (absent when not parseable)
    event_type: str | None = None
    user: str | None = None
    host: str | None = None
    process: ProcessInfo | None = None
    network: NetworkInfo | None = None
    authentication: AuthenticationInfo | None = None
    ingested_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iso_now() -> str:
    return datetime.now(UTC).isoformat()


def _to_iso(value: Any) -> str | None:
    """Best-effort ISO-8601 conversion of a timestamp present in the log.

    Returns None when no parseable timestamp exists; we never invent one.
    """
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value)
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.isoformat()
        except ValueError:
            continue
    return None


def _first(d: dict, *keys: str) -> str | None:
    for key in keys:
        if key in d and d[key] is not None:
            return str(d[key])
    return None


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _extract_sysmon_fields(raw: dict) -> dict[str, str]:
    event = raw.get("Event", {}) if isinstance(raw, dict) else {}
    data_items = (
        (event.get("EventData", {}) or {}).get("Data", [])
        if isinstance(event, dict)
        else []
    )
    fields: dict[str, str] = {}
    for item in data_items:
        if not isinstance(item, dict):
            continue
        name = item.get("Name") or item.get("@Name")
        if name is None:
            continue
        fields[str(name)] = item.get("#text", item.get("text", "")) or ""
    return fields


def _parse_sysmon_event_id(value: Any) -> int | None:
    """Parse a Sysmon Event ID into an integer."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            return None
    if isinstance(value, dict):
        for key in ("#text", "$", "text", "Value"):
            if key in value:
                try:
                    return int(str(value[key]).strip())
                except ValueError:
                    return None
        return None
    return None


def _generate_event_id(
    raw: dict, source_file: str | None = None, position: int | None = None
) -> str:
    """Generate a deterministic event ID from source identity + content."""
    import hashlib
    import json

    identity_parts: list[str] = []
    if source_file is not None:
        identity_parts.append(f"source:{source_file}")
    if position is not None:
        identity_parts.append(f"position:{position}")
    identity_parts.append(
        f"content:{json.dumps(raw, sort_keys=True, ensure_ascii=False)}"
    )

    return hashlib.sha256("|".join(identity_parts).encode("utf-8")).hexdigest()


def _get_event_id(
    raw: dict,
    source_file: str | None = None,
    position: int | None = None,
    allow_fallback: bool = False,
) -> str:
    """Return an event id from the raw record without inventing semantics."""
    for key in ("event_id", "id", "EventID", "record_id", "uuid"):
        value = raw.get(key)
        if value is not None:
            return str(value)
    if source_file is None and not allow_fallback:
        raise ValueError(
            "Cannot generate event ID without source_file: record lacks a "
            "source-supplied event ID and no source identity was provided. "
            "Persistent batch/stream ingestion requires source_file so that "
            "identical records receive distinct IDs. Provide source_file or "
            "ensure records carry an event_id field."
        )
    return _generate_event_id(raw, source_file=source_file, position=position)


def normalize(
    raw: dict,
    source: str = "json",
    source_file: str | None = None,
    position: int | None = None,
    allow_fallback: bool = True,
) -> NormalizedEvent:
    """Normalize one raw event into :class:`NormalizedEvent`.

    ``source`` must be one of ``json``, ``jsonl`` or ``sysmon``. The original
    ``raw`` dict is stored verbatim under ``NormalizedEvent.raw``.
    """
    if not isinstance(raw, dict):
        raise TypeError("raw event must be a dict")

    event_id = _get_event_id(
        raw, source_file=source_file, position=position, allow_fallback=allow_fallback
    )

    if source == "sysmon":
        fields = _extract_sysmon_fields(raw)
        system = (raw.get("Event", {}) or {}).get("System", {}) or {}
        time_created = system.get("TimeCreated")
        if isinstance(time_created, dict):
            time_created = time_created.get("SystemTime")
        elif time_created is not None:
            time_created = str(time_created)
        timestamp = _to_iso(time_created or _first(fields, "TimeCreated"))
        sysmon_event_id = _parse_sysmon_event_id(system.get("EventID"))
        if sysmon_event_id == 1:
            event_type = "process.create"
        elif sysmon_event_id == 3:
            event_type = "network.connection"
        elif sysmon_event_id == 11:
            event_type = "file.create"
        elif sysmon_event_id == 22:
            event_type = "dns.query"
        else:
            event_type = _first(fields, "EventType", "Type") or ""
        user = _first(fields, "User", "UserName", "SubjectUserName")
        host = _first(system, "Computer", "Host") or _first(
            fields, "Computer", "HostName"
        )
        process = ProcessInfo(
            pid=_int(_first(fields, "ProcessId", "PID")),
            ppid=_int(_first(fields, "ParentProcessId", "PPID")),
            process_guid=_first(fields, "ProcessGuid"),
            parent_process_guid=_first(fields, "ParentProcessGuid"),
            name=_first(fields, "Image", "ProcessName"),
            path=_first(fields, "Image"),
            command_line=_first(fields, "CommandLine"),
            user=user,
            hash_sha256=_first(fields, "Hash", "SHA256", "Hashes"),
        )
        network = None
        if sysmon_event_id == 3:
            network = NetworkInfo(
                direction="outbound",
                remote_address=_first(fields, "DestinationIp", "DestinationAddress"),
                remote_port=_int(_first(fields, "DestinationPort")),
                protocol=_first(fields, "Protocol"),
            )
        authentication = None
    else:
        timestamp = _to_iso(
            _first(raw, "timestamp", "time", "@timestamp", "event_time", "TimeCreated")
        )
        event_type = _first(raw, "event_type", "eventType", "type") or ""
        user = _first(raw, "user", "username", "UserName")
        host = _first(raw, "host", "hostname", "Computer")

        proc_raw = raw.get("process")
        process = None
        if isinstance(proc_raw, dict):
            process = ProcessInfo(
                pid=_int(proc_raw.get("pid") or proc_raw.get("PID")),
                ppid=_int(proc_raw.get("ppid") or proc_raw.get("PPID")),
                name=_first(proc_raw, "name", "process_name", "Image"),
                path=_first(proc_raw, "path", "executable", "Image"),
                command_line=_first(
                    proc_raw, "command_line", "commandLine", "CommandLine"
                ),
                user=_first(proc_raw, "user", "username"),
                hash_sha256=_first(proc_raw, "hash_sha256", "sha256", "Hash"),
            )

        net_raw = raw.get("network")
        network = None
        if isinstance(net_raw, dict):
            network = NetworkInfo(
                direction=_first(net_raw, "direction"),
                local_address=_first(net_raw, "local_address", "localAddress"),
                remote_address=_first(net_raw, "remote_address", "remoteAddress"),
                local_port=_int(net_raw.get("local_port") or net_raw.get("localPort")),
                remote_port=_int(
                    net_raw.get("remote_port") or net_raw.get("remotePort")
                ),
                protocol=_first(net_raw, "protocol"),
            )

        auth_raw = raw.get("authentication")
        authentication = None
        if isinstance(auth_raw, dict):
            authentication = AuthenticationInfo(
                outcome=_first(auth_raw, "outcome", "status", "result"),
                method=_first(auth_raw, "method", "auth_method"),
                username=_first(auth_raw, "username", "user"),
                source_address=_first(
                    auth_raw, "source_address", "src_address", "source_ip"
                ),
            )

    return NormalizedEvent(
        event_id=event_id,
        timestamp=timestamp,
        source=source,
        raw=raw,
        event_type=event_type,
        user=user,
        host=host,
        process=process,
        network=network,
        authentication=authentication,
    )


def normalize_stream(
    raw_events: Iterator[dict],
    source: str = "json",
    source_file: str | None = None,
    start_position: int = 1,
) -> Iterator[NormalizedEvent]:
    """Normalize an iterator of raw events, preserving order."""
    position = start_position
    for raw in raw_events:
        yield normalize(
            raw,
            source=source,
            source_file=source_file,
            position=position,
            allow_fallback=False,
        )
        position += 1
