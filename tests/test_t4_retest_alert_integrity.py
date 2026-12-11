"""Evidence for the T4 retest (Table 5.10, "Protection of alert records"), 4 November 2026.

The first T4 run (test_cia_evidence_t2_t4.py) found that a standard user could not change alert records
and that an administrator's changes were audited, but that an alert or a detection edited directly in the
database was not detected. This repeats the same steps after the keyed integrity seal was extended to
Snort alerts and detections, and records what happens.

Runs against the isolated TEST database through the real service layer, and writes to its own dated
folder so the first run's evidence is kept as it was.

Evidence: evaluation/test_plan/T4_retest_2026-11-04/
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aethra_sec.analytics.risk_engine import RiskEngine
from aethra_sec.core.errors import PermissionDeniedError, SessionExpiredError
from aethra_sec.core.event_bus import EventBus
from aethra_sec.core.session import SessionManager
from aethra_sec.database.repositories import (
    AlertRepository,
    AuditRepository,
    ErrorRepository,
    HostRepository,
    SettingsRepository,
    UserRepository,
)
from aethra_sec.models.alert import SnortAlert
from aethra_sec.models.enums import AlertStatus, EvaluationLabel, EvidenceSource, Severity, ThreatCategory
from aethra_sec.models.threat import TrafficAnomaly
from aethra_sec.security.audit import AuditService
from aethra_sec.security.authentication import AuthenticationService
from aethra_sec.security.password import PasswordHashService
from aethra_sec.security.rbac import AccessControl
from aethra_sec.security.record_seal import RecordSealer
from aethra_sec.services.log_service import LogService
from aethra_sec.services.settings_service import SettingsService
from aethra_sec.services.snort_service import SnortService

OUT = Path(__file__).resolve().parents[1] / "evaluation" / "test_plan" / "T4_retest_2026-11-04"
NOW = datetime.now(UTC)
PASSWORD = "T4-Retest-Pass!2026"
#: Direct database edits tried, one at a time, on fresh records.
OUTSIDE_EDITS = (
    ("snort_alerts", "message", "changed outside the application"),
    ("snort_alerts", "status", "SUPPRESSED"),
    ("traffic_anomalies", "observed_value", 1.0),
    ("traffic_anomalies", "evaluation", "FALSE_POSITIVE"),
)


def _outcome(call) -> str:  # noqa: ANN001
    try:
        call()
    except SessionExpiredError:
        return "REFUSED - no valid session"
    except PermissionDeniedError:
        return "REFUSED - permission"
    except Exception as exc:  # noqa: BLE001 - recorded, then asserted against
        return f"ERROR - {type(exc).__name__}: {exc}"
    return "ALLOWED"


def test_t4_retest_alert_records(clean_db, app_settings, tmp_path) -> None:  # noqa: ANN001
    db = clean_db
    alerts = AlertRepository(db, sealer=RecordSealer.from_file(tmp_path / "integrity.key"))
    audit = AuditService(AuditRepository(db))
    sessions = SessionManager(60)
    access = AccessControl(sessions, audit)
    settings = SettingsService(SettingsRepository(db), access, audit)
    snort = SnortService(alerts, HostRepository(db), settings, EventBus(), audit, access,
                         app_settings.snort, app_settings.tools, RiskEngine())
    logs = LogService(AuditRepository(db), ErrorRepository(db), audit, access, tmp_path, alerts=alerts)
    users, passwords = UserRepository(db), PasswordHashService(prefer_argon2=False)
    auth = AuthenticationService(users, sessions, passwords, audit)
    ids = {}
    for name, role in (("t4_retest_admin", "ADMIN"), ("t4_retest_user", "USER")):
        hashed = passwords.hash(PASSWORD)
        ids[role] = users.create_user(username=name, password_hash=hashed.hash,
                                      password_algorithm=hashed.algorithm,
                                      role_id=users.get_role_by_name(role).id, full_name=f"T4 retest {role}")
    admin, user = auth.login("t4_retest_admin", PASSWORD).session, auth.login("t4_retest_user", PASSWORD).session

    def alert(n: int) -> int:
        return alerts.insert_alert(SnortAlert(
            alert_time=NOW, received_at=NOW, generator_id=1, signature_id=1000000 + n, revision=1,
            message=f"TEST FIXTURE {n} - not a real alert", priority=3, severity=Severity.LOW, protocol="ICMP",
            src_ip="10.98.60.1", dst_ip="10.98.60.2", dedup_key=f"1:{1000000 + n}:10.98.60.1:10.98.60.2:",
            created_at=NOW))

    def detection(n: int) -> int:
        return alerts.insert_anomaly(TrafficAnomaly(
            rule_id="RULE-ICMP-RATE", category=ThreatCategory.ICMP_FLOOD,
            title=f"TEST FIXTURE {n} - not a real detection", observation="fixture", why_it_matters="fixture",
            what_to_check="fixture", severity=Severity.LOW, confidence=60, src_ip=f"10.98.60.{10 + n}",
            dst_ip="10.98.60.2", protocol="ICMP", observed_value=200.0, threshold_value=120.0, window_seconds=5,
            detected_at=NOW, first_seen=NOW - timedelta(seconds=5), last_seen=NOW,
            source=EvidenceSource.PYSHARK, created_at=NOW, evidence={"fixture": True}))

    alert_id, anomaly_id = alert(0), detection(0)
    attempts = [
        ("Change a Snort alert's status", lambda x: snort.set_status(x, alert_id, AlertStatus.REVIEWED)),
        ("Classify a Snort alert", lambda x: snort.classify(x, alert_id, EvaluationLabel.TRUE_POSITIVE)),
        ("Classify an AETHRA-SEC detection",
         lambda x: snort.classify_anomaly(x, anomaly_id, EvaluationLabel.TRUE_POSITIVE)),
        ("Mark a detection reviewed", lambda x: snort.review_anomaly(x, anomaly_id)),
    ]
    before = (dict(db.query_one("SELECT * FROM snort_alerts WHERE id = %s", (alert_id,))),
              dict(db.query_one("SELECT * FROM traffic_anomalies WHERE id = %s", (anomaly_id,))))
    by_user = [{"action": a, "actual": _outcome(lambda c=c: c(user))} for a, c in attempts]
    after_user = (dict(db.query_one("SELECT * FROM snort_alerts WHERE id = %s", (alert_id,))),
                  dict(db.query_one("SELECT * FROM traffic_anomalies WHERE id = %s", (anomaly_id,))))
    by_admin = [{"action": a, "actual": _outcome(lambda c=c: c(admin))} for a, c in attempts]
    admin_audit = db.query("SELECT action, target_type, target_id, result FROM audit_logs WHERE user_id = %s "
                           "AND action NOT IN ('LOGIN_SUCCESS') ORDER BY id", (ids["ADMIN"],))
    clean_report = logs.verify_integrity(admin)

    targets = {"snort_alerts": [alert(n) for n in (1, 2)], "traffic_anomalies": [detection(n) for n in (1, 2)]}
    edited, outside = [], []
    for (table, column, value), row_id in zip(OUTSIDE_EDITS, targets["snort_alerts"] + targets["traffic_anomalies"]):
        db.execute(f"UPDATE {table} SET {column} = %s WHERE id = %s", (value, row_id))
        edited.append((table, row_id))
        report = logs.verify_integrity(admin)
        flagged = sorted((("snort_alerts" if i.kind.startswith("ALERT") else "traffic_anomalies"), i.record_id)
                         for i in report.issues if i.kind.startswith(("ALERT_", "DETECTION_")))
        outside.append({"table": table, "column_changed": column, "record_id": row_id,
                        "records_edited_so_far": sorted(edited), "records_reported": flagged,
                        "detected": (table, row_id) in flagged})

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "T4_retest_summary.json").write_text(json.dumps({
        "checked_on": datetime.now(UTC).isoformat(), "database": "aethra_sec_test (isolated)",
        "standard_user_attempts": by_user,
        "records_unchanged_after_user_attempts": after_user == before,
        "administrator_actions": by_admin,
        "administrator_actions_written_to_audit_log": admin_audit,
        "verification_after_application_changes": {"issues": len(clean_report.issues),
                                                     "summary": clean_report.summary},
        "changes_made_outside_the_application": outside,
    }, indent=1, default=str), encoding="utf-8")

    assert all(r["actual"] == "REFUSED - permission" for r in by_user), by_user
    assert after_user == before
    assert all(r["actual"] == "ALLOWED" for r in by_admin), by_admin
    assert admin_audit
    assert clean_report.is_valid, clean_report.issues
    assert all(o["detected"] and o["records_reported"] == o["records_edited_so_far"] for o in outside), outside
