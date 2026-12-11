"""Evidence for Table 5.10, "Authentication": a formal test of sign-in, wrong passwords and lockout.

Before this test the criterion rested on what the live audit log happened to contain (refused sign-ins
and lockout refusals), so it was reported as observed, not tested. Here every case is run on purpose,
through the real AuthenticationService with Argon2id hashing as in the live system, on the isolated
TEST database, and each outcome is compared with what the design requires. The lock really expires:
the test waits out the first 30-second lock rather than editing timestamps.

Evidence: evaluation/test_plan/T1_authentication_2026-11-04/
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path

from aethra_sec.core.errors import (
    AccountInactiveError,
    AccountLockedError,
    AuthenticationError,
    SessionExpiredError,
)
from aethra_sec.core.permissions import Permission
from aethra_sec.core.session import SessionManager
from aethra_sec.database.repositories import AuditRepository, UserRepository
from aethra_sec.security.audit import AuditService
from aethra_sec.security.authentication import GENERIC_FAILURE_MESSAGE, AuthenticationService
from aethra_sec.security.password import PasswordHashService
from aethra_sec.security.rbac import AccessControl

OUT = Path(__file__).resolve().parents[1] / "evaluation" / "test_plan" / "T1_authentication_2026-11-04"
PASSWORD = "T1-Authentication-Pass!2026"
WRONG = "not-the-password-2026"


ATTEMPTS = {"made": 0}


def _attempt(auth: AuthenticationService, username: str, password: str) -> tuple[str, str]:
    """(outcome, message shown to the operator)."""
    ATTEMPTS["made"] += 1
    try:
        result = auth.login(username, password)
    except AccountLockedError as exc:
        return "LOCKED", exc.user_message
    except AccountInactiveError as exc:
        return "INACTIVE", exc.user_message
    except AuthenticationError as exc:
        return "REFUSED", exc.user_message
    return ("SIGNED IN" if result.authenticated else "NO SESSION"), ""


def test_t1_authentication(clean_db) -> None:  # noqa: ANN001
    db = clean_db
    users, sessions = UserRepository(db), SessionManager(60)
    passwords = PasswordHashService(prefer_argon2=True)
    audit = AuditService(AuditRepository(db))
    auth, access = AuthenticationService(users, sessions, passwords, audit), AccessControl(sessions, audit)
    role = users.get_role_by_name("USER").id
    ids = {}
    for name in ("t1_auth_user", "t1_auth_lock", "t1_auth_inactive"):
        hashed = passwords.hash(PASSWORD)
        ids[name] = users.create_user(username=name, password_hash=hashed.hash,
                                      password_algorithm=hashed.algorithm, role_id=role, full_name=name)
    users.set_active(ids["t1_auth_inactive"], False)

    checks: list[dict] = []

    def check(case: str, expected: str, actual: str, detail: str = "") -> None:
        checks.append({"case": case, "expected": expected, "actual": actual, "passed": expected == actual,
                       "detail": detail, "at": datetime.now(UTC).isoformat(timespec="seconds")})

    stored, algorithm = users.get_password_hash(ids["t1_auth_user"])
    check("Password stored as an Argon2id hash, never in plain text", "argon2id",
          "argon2id" if stored.startswith("$argon2id$") and PASSWORD not in stored else stored[:12],
          f"algorithm column: {algorithm}")

    outcome, _ = _attempt(auth, "t1_auth_user", PASSWORD)
    check("Valid username and password", "SIGNED IN", outcome)

    outcome, wrong_message = _attempt(auth, "t1_auth_user", WRONG)
    check("Valid username, wrong password", "REFUSED", outcome, wrong_message)
    outcome, unknown_message = _attempt(auth, "t1_no_such_user", WRONG)
    check("Unknown username", "REFUSED", outcome, unknown_message)
    check("Same message for an unknown username and a wrong password (no enumeration)",
          GENERIC_FAILURE_MESSAGE, wrong_message if wrong_message == unknown_message else "messages differ")
    outcome, _ = _attempt(auth, "t1_auth_user", "")
    check("Empty password", "REFUSED", outcome)

    outcome, _ = _attempt(auth, "t1_auth_user", PASSWORD)
    check("Correct password after one failure (failure run reset by success)", "SIGNED IN", outcome)

    first, second = _attempt(auth, "t1_auth_lock", WRONG), _attempt(auth, "t1_auth_lock", WRONG)
    check("First and second consecutive failures", "REFUSED REFUSED", f"{first[0]} {second[0]}")
    third = _attempt(auth, "t1_auth_lock", WRONG)
    check("Third consecutive failure locks sign-in", "LOCKED", third[0], third[1])
    outcome, message = _attempt(auth, "t1_auth_lock", PASSWORD)
    check("Correct password during the lock is refused", "LOCKED", outcome, message)

    time.sleep(31)
    outcome, _ = _attempt(auth, "t1_auth_lock", PASSWORD)
    check("Correct password after the 30-second lock expires", "SIGNED IN", outcome, "waited 31 s in real time")

    for _ in range(3):
        outcome, message = _attempt(auth, "t1_auth_lock", WRONG)
    lock_details = [r["detail"] for r in db.query(
        "SELECT detail FROM audit_logs WHERE action = 'LOGIN_LOCKED' AND username = %s ORDER BY id",
        ("t1_auth_lock",))]
    check("Three more failures lock again", "LOCKED", outcome, message)

    outcome, _ = _attempt(auth, "t1_auth_inactive", PASSWORD)
    check("Deactivated account with the correct password", "INACTIVE", outcome)

    session = auth.login("t1_auth_user", PASSWORD).session
    ATTEMPTS["made"] += 1
    before = "ALLOWED"
    try:
        access.require(session, Permission.DASHBOARD_VIEW)
    except SessionExpiredError:
        before = "REFUSED"
    auth.logout(session)
    after = "ALLOWED"
    try:
        access.require(session, Permission.DASHBOARD_VIEW)
    except SessionExpiredError:
        after = "REFUSED"
    check("Session works before sign-out and is refused after it", "ALLOWED REFUSED", f"{before} {after}")

    attempts = db.query_value("SELECT COUNT(*) FROM login_attempts WHERE username IN "
                              "('t1_auth_user', 't1_no_such_user', 't1_auth_lock', 't1_auth_inactive')")
    audited = {r["action"]: r["n"] for r in db.query(
        "SELECT action, COUNT(*) AS n FROM audit_logs WHERE category = 'AUTHENTICATION' GROUP BY action")}
    check("Every sign-in attempt recorded", str(ATTEMPTS["made"]), str(attempts),
          f"login_attempts rows for the {ATTEMPTS['made']} attempts made above")
    chain = AuditService(AuditRepository(db)).verify()
    check("Audit chain intact after the test", "0 issues", f"{len(chain.issues)} issues")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "T1_authentication_summary.json").write_text(json.dumps({
        "checked_on": datetime.now(UTC).isoformat(), "database": "aethra_sec_test (isolated)",
        "password_hashing": "Argon2id (as in the live system)",
        "lockout_rule": "3 consecutive failures lock for 30 s, then 60, 120, 300 s",
        "checks": len(checks), "passed": sum(c["passed"] for c in checks),
        "audit_actions_recorded": audited, "lock_audit_details": lock_details,
        "results": checks,
    }, indent=1, default=str), encoding="utf-8")
    failed = [c for c in checks if not c["passed"]]
    assert not failed, failed
