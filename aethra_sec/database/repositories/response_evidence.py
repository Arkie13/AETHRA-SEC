"""Response observations, mitigation records and firewall evidence.

Three tables kept apart from the detection record on purpose (migration 29):
``traffic_anomalies`` says an attack was detected; these say what came back
from the target, whether an operator applied a mitigation, and what the
firewall could confirm. None of them ever rewrites a detection.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

from aethra_sec.database.repositories.base import Repository, as_bool, as_dt, as_int, as_text
from aethra_sec.utils.timeutil import to_db, utcnow


@dataclass(frozen=True)
class ResponseObservation:
    anomaly_id: int
    requester_ip: str
    responder_ip: str | None
    protocol_family: str
    requests: int
    responses: int
    error_responses: int
    unmatched: int
    unknown_packets: int
    reverse_packets: int
    responder_is_local: bool | None
    observation_status: str
    firewall_status: str | None
    last_request_at: datetime | None
    last_response_at: datetime | None
    counted_from: datetime | None
    updated_at: datetime | None


@dataclass(frozen=True)
class MitigationAction:
    id: int
    anomaly_id: int | None
    source_ip: str
    target_ip: str | None
    protocol_family: str
    method: str
    rule_name: str
    note: str
    applied_at: datetime | None
    recorded_by: int | None
    recorded_at: datetime | None
    status: str
    status_detail: str
    post_requests: int | None
    post_responses: int | None
    post_unmatched: int | None
    firewall_status: str | None
    verified_at: datetime | None


@dataclass(frozen=True)
class FirewallEvidenceRecord:
    id: int
    collected_at: datetime | None
    anomaly_id: int | None
    mitigation_action_id: int | None
    source_ip: str
    target_ip: str | None
    protocol_family: str
    block_status: str
    drop_events: int | None
    drop_source: str
    first_drop_at: datetime | None
    last_drop_at: datetime | None
    matching_rules: str
    detail: str


def _observation(row: dict[str, Any]) -> ResponseObservation:
    local = row.get("responder_is_local")
    return ResponseObservation(
        anomaly_id=int(row["anomaly_id"]),
        requester_ip=as_text(row.get("requester_ip")),
        responder_ip=row.get("responder_ip"),
        protocol_family=as_text(row.get("protocol_family")),
        requests=as_int(row.get("requests")) or 0,
        responses=as_int(row.get("responses")) or 0,
        error_responses=as_int(row.get("error_responses")) or 0,
        unmatched=as_int(row.get("unmatched")) or 0,
        unknown_packets=as_int(row.get("unknown_packets")) or 0,
        reverse_packets=as_int(row.get("reverse_packets")) or 0,
        responder_is_local=None if local is None else as_bool(local),
        observation_status=as_text(row.get("observation_status")),
        firewall_status=row.get("firewall_status"),
        last_request_at=as_dt(row.get("last_request_at")),
        last_response_at=as_dt(row.get("last_response_at")),
        counted_from=as_dt(row.get("counted_from")),
        updated_at=as_dt(row.get("updated_at")),
    )


def _action(row: dict[str, Any]) -> MitigationAction:
    return MitigationAction(
        id=int(row["id"]),
        anomaly_id=as_int(row.get("anomaly_id")),
        source_ip=as_text(row.get("source_ip")),
        target_ip=row.get("target_ip"),
        protocol_family=as_text(row.get("protocol_family")),
        method=as_text(row.get("method")),
        rule_name=as_text(row.get("rule_name")),
        note=as_text(row.get("note")),
        applied_at=as_dt(row.get("applied_at")),
        recorded_by=as_int(row.get("recorded_by")),
        recorded_at=as_dt(row.get("recorded_at")),
        status=as_text(row.get("status")),
        status_detail=as_text(row.get("status_detail")),
        post_requests=as_int(row.get("post_requests")),
        post_responses=as_int(row.get("post_responses")),
        post_unmatched=as_int(row.get("post_unmatched")),
        firewall_status=row.get("firewall_status"),
        verified_at=as_dt(row.get("verified_at")),
    )


def _evidence(row: dict[str, Any]) -> FirewallEvidenceRecord:
    return FirewallEvidenceRecord(
        id=int(row["id"]),
        collected_at=as_dt(row.get("collected_at")),
        anomaly_id=as_int(row.get("anomaly_id")),
        mitigation_action_id=as_int(row.get("mitigation_action_id")),
        source_ip=as_text(row.get("source_ip")),
        target_ip=row.get("target_ip"),
        protocol_family=as_text(row.get("protocol_family")),
        block_status=as_text(row.get("block_status")),
        drop_events=as_int(row.get("drop_events")),
        drop_source=as_text(row.get("drop_source")),
        first_drop_at=as_dt(row.get("first_drop_at")),
        last_drop_at=as_dt(row.get("last_drop_at")),
        matching_rules=as_text(row.get("matching_rules")),
        detail=as_text(row.get("detail")),
    )


class ResponseEvidenceRepository(Repository):
    """Persistence for the three evidence tables."""

    # ------------------------------------------------------------------
    # Response observations
    # ------------------------------------------------------------------
    def upsert_observation(
        self,
        anomaly_id: int,
        *,
        requester_ip: str,
        responder_ip: str | None,
        protocol_family: str,
        counts: Any,
        responder_is_local: bool | None,
        observation_status: str,
        firewall_status: str | None,
        counted_from: datetime | None,
    ) -> None:
        local = None if responder_is_local is None else int(bool(responder_is_local))
        self.db.execute(
            "INSERT INTO anomaly_response_observations (anomaly_id, requester_ip, "
            "responder_ip, protocol_family, requests, responses, error_responses, "
            "unmatched, unknown_packets, reverse_packets, responder_is_local, "
            "observation_status, firewall_status, last_request_at, last_response_at, "
            "counted_from, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "ON DUPLICATE KEY UPDATE requests = VALUES(requests), "
            "responses = VALUES(responses), error_responses = VALUES(error_responses), "
            "unmatched = VALUES(unmatched), unknown_packets = VALUES(unknown_packets), "
            "reverse_packets = VALUES(reverse_packets), "
            "responder_is_local = VALUES(responder_is_local), "
            "observation_status = VALUES(observation_status), "
            "firewall_status = COALESCE(VALUES(firewall_status), firewall_status), "
            "last_request_at = COALESCE(VALUES(last_request_at), last_request_at), "
            "last_response_at = COALESCE(VALUES(last_response_at), last_response_at), "
            "updated_at = VALUES(updated_at)",
            (
                anomaly_id, requester_ip[:45], (responder_ip or None) and responder_ip[:45],
                protocol_family[:16], counts.requests, counts.responses,
                counts.error_responses, counts.unmatched, counts.unknown,
                counts.reverse_packets, local, observation_status[:48],
                firewall_status, to_db(counts.last_request_at) if counts.last_request_at else None,
                to_db(counts.last_response_at) if counts.last_response_at else None,
                to_db(counted_from) if counted_from else None, to_db(utcnow()),
            ),
        )

    def observation_for(self, anomaly_id: int) -> ResponseObservation | None:
        row = self.db.query_one(
            "SELECT * FROM anomaly_response_observations WHERE anomaly_id = %s", (anomaly_id,)
        )
        return _observation(row) if row else None

    def observations_for(self, anomaly_ids: Iterable[int]) -> dict[int, ResponseObservation]:
        ids = sorted({int(i) for i in anomaly_ids if i})
        if not ids:
            return {}
        placeholders = ", ".join(["%s"] * len(ids))
        rows = self.db.query(
            f"SELECT * FROM anomaly_response_observations WHERE anomaly_id IN ({placeholders})",
            tuple(ids),
        )
        return {int(r["anomaly_id"]): _observation(r) for r in rows}

    # ------------------------------------------------------------------
    # Mitigation actions
    # ------------------------------------------------------------------
    def insert_action(
        self,
        *,
        anomaly_id: int | None,
        source_ip: str,
        target_ip: str | None,
        protocol_family: str,
        method: str,
        rule_name: str,
        note: str,
        applied_at: datetime,
        recorded_by: int | None,
        status: str,
        status_detail: str,
    ) -> int:
        return self.db.insert(
            "INSERT INTO mitigation_actions (anomaly_id, source_ip, target_ip, "
            "protocol_family, method, rule_name, note, applied_at, recorded_by, "
            "recorded_at, status, status_detail) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                anomaly_id, source_ip[:45], (target_ip or None) and target_ip[:45],
                protocol_family[:16], method[:48], rule_name[:190], note or None,
                to_db(applied_at), recorded_by, to_db(utcnow()), status[:40], status_detail,
            ),
        )

    def update_action_status(
        self,
        action_id: int,
        *,
        status: str,
        status_detail: str,
        post_requests: int | None,
        post_responses: int | None,
        post_unmatched: int | None,
        firewall_status: str | None,
        verified_at: datetime | None,
    ) -> None:
        self.db.execute(
            "UPDATE mitigation_actions SET status = %s, status_detail = %s, "
            "post_requests = %s, post_responses = %s, post_unmatched = %s, "
            "firewall_status = %s, verified_at = %s WHERE id = %s",
            (
                status[:40], status_detail, post_requests, post_responses, post_unmatched,
                firewall_status, to_db(verified_at) if verified_at else None, action_id,
            ),
        )

    def actions_for(self, anomaly_id: int) -> list[MitigationAction]:
        rows = self.db.query(
            "SELECT * FROM mitigation_actions WHERE anomaly_id = %s ORDER BY applied_at DESC, id DESC",
            (anomaly_id,),
        )
        return [_action(r) for r in rows]

    def latest_actions_for(self, anomaly_ids: Iterable[int]) -> dict[int, MitigationAction]:
        ids = sorted({int(i) for i in anomaly_ids if i})
        if not ids:
            return {}
        placeholders = ", ".join(["%s"] * len(ids))
        rows = self.db.query(
            f"SELECT * FROM mitigation_actions WHERE anomaly_id IN ({placeholders}) "
            "ORDER BY applied_at ASC, id ASC",
            tuple(ids),
        )
        latest: dict[int, MitigationAction] = {}
        for row in rows:
            action = _action(row)
            if action.anomaly_id is not None:
                latest[action.anomaly_id] = action
        return latest

    def recent_actions(self, since: datetime, limit: int = 200) -> list[MitigationAction]:
        rows = self.db.query(
            "SELECT * FROM mitigation_actions WHERE applied_at >= %s "
            "ORDER BY applied_at DESC LIMIT %s",
            (to_db(since), int(limit)),
        )
        return [_action(r) for r in rows]

    def action(self, action_id: int) -> MitigationAction | None:
        row = self.db.query_one("SELECT * FROM mitigation_actions WHERE id = %s", (action_id,))
        return _action(row) if row else None

    # ------------------------------------------------------------------
    # Firewall evidence
    # ------------------------------------------------------------------
    def insert_evidence(
        self,
        *,
        anomaly_id: int | None,
        mitigation_action_id: int | None,
        source_ip: str,
        target_ip: str | None,
        protocol_family: str,
        evidence: Any,
    ) -> int:
        return self.db.insert(
            "INSERT INTO firewall_evidence (collected_at, anomaly_id, mitigation_action_id, "
            "source_ip, target_ip, protocol_family, block_status, drop_events, drop_source, "
            "first_drop_at, last_drop_at, matching_rules, detail) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                to_db(evidence.checked_at), anomaly_id, mitigation_action_id, source_ip[:45],
                (target_ip or None) and target_ip[:45], protocol_family[:16],
                evidence.block_status.value, evidence.drop_events, evidence.drop_source[:64],
                to_db(evidence.first_drop_at) if evidence.first_drop_at else None,
                to_db(evidence.last_drop_at) if evidence.last_drop_at else None,
                "\n".join(evidence.matching_rules) or None,
                "\n".join(evidence.lines()),
            ),
        )

    def latest_evidence(self, anomaly_id: int) -> FirewallEvidenceRecord | None:
        row = self.db.query_one(
            "SELECT * FROM firewall_evidence WHERE anomaly_id = %s "
            "ORDER BY collected_at DESC, id DESC LIMIT 1",
            (anomaly_id,),
        )
        return _evidence(row) if row else None
