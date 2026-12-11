"""Finding integrity: who may resolve a finding, and whether a change made outside the application is detected.

Runs on the isolated TEST database through the real repository and service
layer. The seal key is a per-test file in a temporary directory.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from aethra_sec.core.errors import PermissionDeniedError
from aethra_sec.core.event_bus import EventBus
from aethra_sec.core.permissions import USER_PERMISSIONS, Permission
from aethra_sec.core.session import SessionManager
from aethra_sec.analytics.risk_engine import RiskEngine
from aethra_sec.database.repositories import (
    AuditRepository,
    ErrorRepository,
    HostRepository,
    ScanRepository,
    UserRepository,
)
from aethra_sec.models.enums import EvidenceSource
from aethra_sec.models.scan import Scan, ScanFinding
from aethra_sec.security.audit import AuditService
from aethra_sec.security.authentication import AuthenticationService
from aethra_sec.security.password import PasswordHashService
from aethra_sec.security.rbac import AccessControl
from aethra_sec.security.record_seal import RecordSealer
from aethra_sec.services.log_service import LogService
from aethra_sec.services.nmap_service import NmapService

NOW = datetime.now(UTC)
PASSWORD = "Seal-Test-Pass!2026"


@pytest.fixture
def system(clean_db, app_settings, tmp_path):  # noqa: ANN001, ANN201
    sealer = RecordSealer.from_file(tmp_path / "integrity.key")
    scans = ScanRepository(clean_db, sealer=sealer)
    audit = AuditService(AuditRepository(clean_db))
    sessions = SessionManager(60)
    access = AccessControl(sessions, audit)
    s = type("System", (), {})()
    s.db, s.scans, s.sealer = clean_db, scans, sealer
    s.nmap = NmapService(scans, HostRepository(clean_db), EventBus(), audit, access,
                         app_settings.tools, app_settings.authorization, RiskEngine(),
                         timeout_provider=lambda: 1800)
    s.logs = LogService(AuditRepository(clean_db), ErrorRepository(clean_db), audit, access,
                        tmp_path, scans=scans)
    users, passwords = UserRepository(clean_db), PasswordHashService(prefer_argon2=False)
    auth = AuthenticationService(users, sessions, passwords, audit)
    for name, role in (("seal_admin", "ADMIN"), ("seal_user", "USER")):
        hashed = passwords.hash(PASSWORD)
        users.create_user(username=name, password_hash=hashed.hash, password_algorithm=hashed.algorithm,
                          role_id=users.get_role_by_name(role).id, full_name=f"Seal test {role}")
    s.admin = auth.login("seal_admin", PASSWORD).session
    s.user = auth.login("seal_user", PASSWORD).session
    scan_id = scans.create_scan(Scan(target="10.98.30.2", target_kind="host", profile="fixture",
                                     created_at=NOW))
    scans.add_findings([ScanFinding(scan_id=scan_id, ip_address="10.98.30.2", port=22,
                                    protocol="tcp", service="ssh",
                                    title="TEST FIXTURE - SSH service exposed",
                                    observation="22/tcp open ssh", evidence="fixture evidence")])
    s.scan_id = scan_id
    s.finding_id = int(clean_db.query_value("SELECT id FROM scan_findings WHERE scan_id = %s",
                                            (scan_id,)))
    return s


def test_standard_user_cannot_resolve_a_finding(system) -> None:  # noqa: ANN001
    assert Permission.FINDING_MANAGE not in USER_PERMISSIONS
    with pytest.raises(PermissionDeniedError):
        system.nmap.resolve_finding(system.user, system.finding_id)
    assert system.db.query_value("SELECT resolved_at FROM scan_findings WHERE id = %s",
                                 (system.finding_id,)) is None


def test_administrator_can_resolve_and_the_seal_follows(system) -> None:  # noqa: ANN001
    system.nmap.resolve_finding(system.admin, system.finding_id)
    report = system.scans.verify_finding_seals()
    assert report.checked == 1 and report.is_valid
    system.scans.reopen_finding(system.finding_id)
    assert system.scans.verify_finding_seals().is_valid


def test_new_findings_are_sealed(system) -> None:  # noqa: ANN001
    seal = system.db.query_value("SELECT integrity_seal FROM scan_findings WHERE id = %s",
                                 (system.finding_id,))
    assert seal and len(seal) == 64


def test_superseded_findings_keep_a_valid_seal(system) -> None:  # noqa: ANN001
    host_id = HostRepository(system.db).upsert_observed("10.98.30.2", observed_at=NOW,
                                                        source=EvidenceSource.NMAP)
    system.db.execute("UPDATE scan_findings SET host_id = %s WHERE id = %s", (host_id, system.finding_id))
    system.scans._reseal_findings("id = %s", (system.finding_id,))
    later = system.scans.create_scan(Scan(target="10.98.30.2", target_kind="host", profile="fixture",
                                          created_at=NOW))
    assert system.scans.supersede_host_findings(host_id, later) == 1
    assert system.scans.verify_finding_seals().is_valid


@pytest.mark.parametrize("column, value", [
    ("evidence", "changed outside the application"),
    ("risk_level", "LOW"),
    ("resolved_at", "2026-11-03 12:00:00"),
])
def test_direct_database_edit_is_detected(system, column, value) -> None:  # noqa: ANN001
    assert system.logs.verify_integrity(system.admin).is_valid
    system.db.execute(f"UPDATE scan_findings SET {column} = %s WHERE id = %s", (value, system.finding_id))
    report = system.logs.verify_integrity(system.admin)
    assert [i.kind for i in report.issues] == ["FINDING_ALTERED"]
    assert report.issues[0].record_id == system.finding_id


def test_removed_seal_is_detected(system) -> None:  # noqa: ANN001
    system.db.execute("UPDATE scan_findings SET integrity_seal = NULL WHERE id = %s", (system.finding_id,))
    assert [i.kind for i in system.logs.verify_integrity(system.admin).issues] == ["FINDING_UNSEALED"]


def test_a_seal_from_another_key_does_not_verify(system, tmp_path) -> None:  # noqa: ANN001
    other = RecordSealer.from_file(tmp_path / "other.key")
    row = system.db.query_one("SELECT * FROM scan_findings WHERE id = %s", (system.finding_id,))
    row = dict(row, evidence="forged")
    system.db.execute("UPDATE scan_findings SET evidence = 'forged', integrity_seal = %s WHERE id = %s",
                      (other.seal_finding(row), system.finding_id))
    assert system.scans.verify_finding_seals().altered == (system.finding_id,)
