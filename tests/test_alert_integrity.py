"""Snort alert and detection integrity seals: every application write keeps the seal valid, and a change
made directly in the database is detected.

Runs on the isolated TEST database. The seal key is a per-test file in a temporary directory.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aethra_sec.database.repositories import AlertRepository
from aethra_sec.models.alert import SnortAlert
from aethra_sec.models.enums import AlertStatus, EvaluationLabel, EvidenceSource, Severity, ThreatCategory
from aethra_sec.models.threat import TrafficAnomaly
from aethra_sec.security.record_seal import RecordSealer

NOW = datetime.now(UTC)


@pytest.fixture
def repo(clean_db, tmp_path):  # noqa: ANN001, ANN201
    repository = AlertRepository(clean_db, sealer=RecordSealer.from_file(tmp_path / "integrity.key"))
    repository.alert_id = repository.insert_alert(SnortAlert(
        alert_time=NOW, received_at=NOW, generator_id=1, signature_id=1000001, revision=1,
        message="TEST FIXTURE - not a real alert", priority=3, severity=Severity.LOW, protocol="ICMP",
        src_ip="10.98.50.1", dst_ip="10.98.50.2", dedup_key="1:1000001:10.98.50.1:10.98.50.2:", created_at=NOW))
    repository.anomaly_id = repository.insert_anomaly(TrafficAnomaly(
        rule_id="RULE-ICMP-RATE", category=ThreatCategory.ICMP_FLOOD, title="TEST FIXTURE - not a real detection",
        observation="fixture", why_it_matters="fixture", what_to_check="fixture", severity=Severity.LOW,
        confidence=60, src_ip="10.98.50.1", dst_ip="10.98.50.2", protocol="ICMP", observed_value=200.0,
        threshold_value=120.0, window_seconds=5, detected_at=NOW, first_seen=NOW - timedelta(seconds=5),
        last_seen=NOW, source=EvidenceSource.PYSHARK, created_at=NOW, evidence={"fixture": True}))
    return repository


def _valid(repo: AlertRepository) -> bool:
    return all(report.is_valid for report in repo.verify_seals().values())


def test_new_rows_are_sealed(repo) -> None:  # noqa: ANN001
    reports = repo.verify_seals()
    assert reports["snort_alerts"].checked == 1 and reports["traffic_anomalies"].checked == 1
    assert _valid(repo)


def test_every_application_write_keeps_the_seal_valid(repo) -> None:  # noqa: ANN001
    a, d = repo.alert_id, repo.anomaly_id
    writes = [
        lambda: repo.increment_duplicate(a, NOW + timedelta(seconds=1)),
        lambda: repo.increment_duplicate(a, NOW + timedelta(seconds=2), NOW + timedelta(seconds=2)),
        lambda: repo.raise_alert_grade(a, 1500.0, Severity.HIGH),
        lambda: repo.set_alert_status(a, AlertStatus.ACKNOWLEDGED),
        lambda: repo.set_alert_evaluation(a, EvaluationLabel.TRUE_POSITIVE, None),
        lambda: repo.raise_anomaly_pps(d, 900.0),
        lambda: repo.record_episode_measurement(d, {"rate": 900.0}, 900.0),
        lambda: repo.update_anomaly_occurrence(d, last_seen=NOW + timedelta(seconds=9), observed_value=900.0),
        lambda: repo.update_anomaly_occurrence(d, last_seen=NOW + timedelta(seconds=12), observed_value=1200.0,
                                               severity=Severity.HIGH),
        lambda: repo.mark_anomaly_reviewed(d, None),
        lambda: repo.set_anomaly_evaluation(d, EvaluationLabel.TRUE_POSITIVE, None),
    ]
    for number, write in enumerate(writes, 1):
        write()
        assert _valid(repo), f"write {number} left a stale seal"


def test_bulk_review_keeps_the_seals_valid(repo) -> None:  # noqa: ANN001
    repo.mark_all_reviewed(None)
    repo.mark_all_anomalies_reviewed(None)
    assert _valid(repo)


@pytest.mark.parametrize("table, column, value", [
    ("snort_alerts", "message", "changed outside the application"),
    ("snort_alerts", "status", "SUPPRESSED"),
    ("traffic_anomalies", "observed_value", 1.0),
    ("traffic_anomalies", "evaluation", "FALSE_POSITIVE"),
    ("traffic_anomalies", "evidence", "{}"),
])
def test_direct_database_edit_is_detected(repo, table, column, value) -> None:  # noqa: ANN001
    row_id = repo.alert_id if table == "snort_alerts" else repo.anomaly_id
    repo.db.execute(f"UPDATE {table} SET {column} = %s WHERE id = %s", (value, row_id))
    report = repo.verify_seals()[table]
    assert report.altered == (row_id,)


def test_removed_seal_is_detected(repo) -> None:  # noqa: ANN001
    repo.db.execute("UPDATE traffic_anomalies SET integrity_seal = NULL WHERE id = %s", (repo.anomaly_id,))
    assert repo.verify_seals()["traffic_anomalies"].unsealed == (repo.anomaly_id,)


def test_a_seal_cannot_be_moved_between_tables(repo) -> None:  # noqa: ANN001
    row = dict(repo.db.query_one("SELECT * FROM snort_alerts WHERE id = %s", (repo.alert_id,)))
    assert repo.sealer.seal_row("snort_alerts", row) != repo.sealer.seal_row("traffic_anomalies", row)
