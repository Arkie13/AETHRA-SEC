"""Evidence for the T3 retest (manuscript Table 5.10, "Protection of scan outputs"), 3 November 2026.

The first T3 run (test_cia_evidence_t2_t4.py) found two gaps: a standard user
could mark a finding resolved, and a finding edited directly in the database
was not detected. This repeats the same steps after both were addressed
(``finding.manage`` and the keyed finding seal) and records what happens.

Runs against the isolated TEST database through the real service layer.
Writes to its own dated folder so the first run's evidence is kept as it was.

Evidence: evaluation/test_plan/T3_retest_2026-11-03/
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aethra_sec.analytics.risk_engine import RiskEngine
from aethra_sec.core.errors import PermissionDeniedError, SessionExpiredError
from aethra_sec.core.event_bus import EventBus
from aethra_sec.core.session import SessionManager
from aethra_sec.database.repositories import (
    AuditRepository,
    ErrorRepository,
    HostRepository,
    ScanRepository,
    UserRepository,
)
from aethra_sec.models.scan import Scan, ScanFinding
from aethra_sec.security.audit import AuditService
from aethra_sec.security.authentication import AuthenticationService
from aethra_sec.security.password import PasswordHashService
from aethra_sec.security.rbac import AccessControl
from aethra_sec.security.record_seal import RecordSealer
from aethra_sec.services.log_service import LogService
from aethra_sec.services.nmap_service import NmapService

OUT = Path(__file__).resolve().parents[1] / "evaluation" / "test_plan" / "T3_retest_2026-11-03"
NOW = datetime.now(UTC)
PASSWORD = "T3-Retest-Pass!2026"
FINDING_FIELDS = ("scan_id", "ip_address", "port", "protocol", "service", "title",
                  "observation", "evidence", "risk_level")
#: Direct database edits tried, one at a time, each on a fresh finding.
OUTSIDE_EDITS = (
    ("evidence", "changed outside the application"),
    ("risk_level", "LOW"),
    ("title", "changed outside the application"),
    ("resolved_at", "2026-11-03 12:00:00"),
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


def test_t3_retest_scan_records(clean_db, app_settings, tmp_path) -> None:  # noqa: ANN001
    db = clean_db
    sealer = RecordSealer.from_file(tmp_path / "integrity.key")
    scans = ScanRepository(db, sealer=sealer)
    audit = AuditService(AuditRepository(db))
    sessions = SessionManager(60)
    access = AccessControl(sessions, audit)
    nmap = NmapService(scans, HostRepository(db), EventBus(), audit, access, app_settings.tools,
                       app_settings.authorization, RiskEngine(), timeout_provider=lambda: 1800)
    logs = LogService(AuditRepository(db), ErrorRepository(db), audit, access, tmp_path, scans=scans)
    users, passwords = UserRepository(db), PasswordHashService(prefer_argon2=False)
    auth = AuthenticationService(users, sessions, passwords, audit)
    ids = {}
    for name, role in (("t3_retest_admin", "ADMIN"), ("t3_retest_user", "USER")):
        hashed = passwords.hash(PASSWORD)
        ids[role] = users.create_user(username=name, password_hash=hashed.hash,
                                      password_algorithm=hashed.algorithm,
                                      role_id=users.get_role_by_name(role).id,
                                      full_name=f"T3 retest {role}")
    admin = auth.login("t3_retest_admin", PASSWORD).session
    user = auth.login("t3_retest_user", PASSWORD).session

    scan_id = scans.create_scan(Scan(target="10.98.40.2", target_kind="host", profile="fixture",
                                     created_at=NOW))
    scans.add_findings([
        ScanFinding(scan_id=scan_id, ip_address="10.98.40.2", port=20 + i, protocol="tcp",
                    service="ssh", title=f"TEST FIXTURE {i} - service exposed",
                    observation=f"{20 + i}/tcp open", evidence="fixture evidence")
        for i in range(len(OUTSIDE_EDITS) + 1)])
    finding_ids = [int(r["id"]) for r in db.query(
        "SELECT id FROM scan_findings WHERE scan_id = %s ORDER BY id", (scan_id,))]
    first = finding_ids[0]

    # 1. A standard user tries to change a finding's state.
    before = dict(db.query_one("SELECT * FROM scan_findings WHERE id = %s", (first,)))
    user_view = _outcome(lambda: nmap.findings(user))
    user_resolve = _outcome(lambda: nmap.resolve_finding(user, first))
    after_user = dict(db.query_one("SELECT * FROM scan_findings WHERE id = %s", (first,)))
    denied = db.query("SELECT action, target_id, result FROM audit_logs WHERE user_id = %s "
                      "AND action = 'PERMISSION_DENIED'", (ids["USER"],))

    # 2. An administrator resolves it; the change is audited and the seal follows.
    admin_resolve = _outcome(lambda: nmap.resolve_finding(admin, first))
    resolved_audit = db.query("SELECT action, target_id, result FROM audit_logs WHERE user_id = %s "
                              "AND action = 'FINDING_RESOLVED'", (ids["ADMIN"],))
    after_admin = dict(db.query_one("SELECT * FROM scan_findings WHERE id = %s", (first,)))
    clean_report = logs.verify_integrity(admin)

    # 3. Changes made outside the application, straight in the test database.
    # Each edit is left in place, so every verification should report the
    # findings edited so far and no others.
    outside = []
    for (column, value), finding_id in zip(OUTSIDE_EDITS, finding_ids[1:]):
        db.execute(f"UPDATE scan_findings SET {column} = %s WHERE id = %s", (value, finding_id))
        report = logs.verify_integrity(admin)
        flagged = sorted(i.record_id for i in report.issues if i.kind.startswith("FINDING_"))
        outside.append({"column_changed": column, "finding_id": finding_id,
                        "findings_edited_so_far": [o["finding_id"] for o in outside] + [finding_id],
                        "findings_reported": flagged, "detected": finding_id in flagged})

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "T3_retest_summary.json").write_text(json.dumps({
        "checked_on": datetime.now(UTC).isoformat(), "database": "aethra_sec_test (isolated)",
        "standard_user_view_findings": user_view,
        "standard_user_mark_finding_resolved": user_resolve,
        "permission_required_to_mark_resolved": "finding.manage (administrator only)",
        "finding_unchanged_after_standard_user_attempt": after_user == before,
        "standard_user_refusal_written_to_audit_log": denied,
        "administrator_mark_finding_resolved": admin_resolve,
        "administrator_resolve_written_to_audit_log": resolved_audit,
        "finding_evidence_fields_unchanged_by_resolve": all(
            after_admin[f] == before[f] for f in FINDING_FIELDS),
        "verification_after_application_changes": {
            "issues": len(clean_report.issues), "summary": clean_report.summary},
        "changes_made_outside_the_application": outside,
    }, indent=1, default=str), encoding="utf-8")

    assert user_view == "ALLOWED"
    assert user_resolve == "REFUSED - permission"
    assert after_user == before
    assert denied, "the refusal must be audited"
    assert admin_resolve == "ALLOWED" and resolved_audit
    assert all(after_admin[f] == before[f] for f in FINDING_FIELDS)
    assert clean_report.is_valid, clean_report.issues
    assert all(o["detected"] and o["findings_reported"] == o["findings_edited_so_far"]
               for o in outside), outside
