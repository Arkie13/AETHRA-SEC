"""Keyed integrity seals for stored findings, Snort alerts and detections (§56, STRIDE Tampering).

The audit log is protected by a hash chain (:mod:`aethra_sec.security.integrity`).
Scan findings are not a log - a finding's ``resolved_at`` legitimately changes
when a newer assessment supersedes it or an administrator resolves it - so a
chain over them would have to be rewritten on every such change. Each finding
instead carries its own seal:

    integrity_seal = HMAC-SHA256(key, canonical(finding fields))

Every column of the finding is covered, ``resolved_at`` included, and the
application reseals a row whenever it changes that column itself. A change
made anywhere else - straight in the database - leaves the seal stale, and
verification reports it.

The key lives in a file outside the database (``integrity.key`` in the data
directory), so someone who can edit the database but cannot read that file
cannot compute a valid seal for an altered row. Like the audit chain, this is
not a defence against an attacker who controls the application host itself;
that is what least-privilege accounts and operating-system controls are for.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping

from aethra_sec.config import paths

KEY_FILENAME = "integrity.key"
_FIELD_SEPARATOR = "\x1f"

#: The finding columns a seal covers, in their fixed order.
FINDING_SEAL_FIELDS: tuple[str, ...] = (
    "id", "scan_id", "scan_host_id", "host_id", "ip_address", "port", "protocol",
    "service", "title", "observation", "concern", "risk_level", "risk_rationale",
    "evidence", "reference_id", "reference_source", "verification_required",
    "source", "cvss_base_score", "cvss_source", "resolved_at", "created_at",
)


#: The Snort alert and detection columns a seal covers, in their fixed order.
ALERT_SEAL_FIELDS: tuple[str, ...] = (
    "id", "alert_time", "received_at", "time_source", "generator_id", "signature_id", "revision", "message",
    "classification", "priority", "severity", "protocol", "src_ip", "src_port", "dst_ip", "dst_port",
    "interface", "sensor", "transport", "raw_alert", "src_host_id", "dst_host_id", "incident_id", "status",
    "evaluation", "evaluated_by", "evaluated_at", "duplicate_count", "dedup_key", "last_alert_time", "peak_pps",
    "created_at",
)
ANOMALY_SEAL_FIELDS: tuple[str, ...] = (
    "id", "rule_id", "category", "title", "observation", "why_it_matters", "what_to_check", "severity",
    "peak_severity", "confidence", "src_ip", "dst_ip", "dst_port", "protocol", "interface", "observed_value",
    "latest_value", "latest_measured_at", "threshold_value", "window_seconds", "detected_at", "reviewed_at",
    "reviewed_by", "event_count", "first_seen", "last_seen", "evidence", "host_id", "incident_id", "evaluation",
    "source", "created_at",
)
#: Sealed table -> its columns. Findings keep their own seal form (seal_finding).
SEALED_TABLES: dict[str, tuple[str, ...]] = {
    "snort_alerts": ALERT_SEAL_FIELDS,
    "traffic_anomalies": ANOMALY_SEAL_FIELDS,
}


def _canonical_value(value: Any) -> str:
    """Render one column for sealing, identically however the driver returns it."""
    if value is None:
        return "\x00"
    if isinstance(value, datetime):
        absolute = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        return absolute.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, float):
        return repr(round(value, 4))
    if hasattr(value, "is_finite"):  # Decimal from a DECIMAL column
        return repr(round(float(value), 4))
    return str(value)


class RecordSealer:
    """Computes and checks keyed seals with one installation-wide key."""

    def __init__(self, key: bytes) -> None:
        """Use ``key`` (at least 32 bytes) for every seal."""
        if len(key) < 32:
            raise ValueError("An integrity key must be at least 32 bytes.")
        self._key = key

    @classmethod
    def from_file(cls, path: Path | None = None) -> "RecordSealer":
        """Load the installation's key, creating it on first use.

        The file is created once with a random key and never rewritten: a new
        key would make every existing seal fail verification.
        """
        path = path or paths.data_dir() / KEY_FILENAME
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            key = secrets.token_bytes(32)
            # Exclusive create, so two processes starting together cannot each
            # write a different key.
            try:
                with open(path, "xb") as handle:
                    handle.write(key.hex().encode("ascii"))
                if os.name != "nt":
                    os.chmod(path, 0o600)
            except FileExistsError:
                pass
        return cls(bytes.fromhex(path.read_text(encoding="ascii").strip()))

    def seal_finding(self, row: Mapping[str, Any]) -> str:
        """The seal for one ``scan_findings`` row (a mapping of its columns)."""
        payload = _FIELD_SEPARATOR.join(_canonical_value(row.get(f)) for f in FINDING_SEAL_FIELDS)
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def finding_is_intact(self, row: Mapping[str, Any]) -> bool:
        """True when the row's stored seal matches its current contents."""
        stored = row.get("integrity_seal") or ""
        return bool(stored) and hmac.compare_digest(stored, self.seal_finding(row))

    def seal_row(self, table: str, row: Mapping[str, Any]) -> str:
        """The seal for one row of a sealed table. The table name is part of the
        sealed material, so a seal cannot be copied onto a row of another table."""
        fields = SEALED_TABLES[table]
        payload = _FIELD_SEPARATOR.join((table, *(_canonical_value(row.get(f)) for f in fields)))
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def row_is_intact(self, table: str, row: Mapping[str, Any]) -> bool:
        """True when the row's stored seal matches its current contents."""
        stored = row.get("integrity_seal") or ""
        return bool(stored) and hmac.compare_digest(stored, self.seal_row(table, row))


@dataclass(frozen=True)
class SealReport:
    """Outcome of verifying every finding's seal."""

    checked: int
    altered: tuple[int, ...]
    unsealed: tuple[int, ...]

    @property
    def is_valid(self) -> bool:
        """True when every finding is sealed and intact."""
        return not self.altered and not self.unsealed
