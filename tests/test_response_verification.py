"""Migration 29, the evidence repository and mitigation verification, on the test database.

Synthetic packets and a stubbed firewall, built here only. The stub replaces
the *commands* (netsh, wevtutil) with fixed text; the parsing and every
decision run unchanged.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from aethra_sec.analytics.anomaly_rules import RULE_ICMP_FLOOD, RULE_UDP_FLOOD
from aethra_sec.analytics.flow_correlation import FlowCorrelator, ObservationStatus, observation_status
from aethra_sec.analytics.mitigation_verification import MitigationStatus
from aethra_sec.database.migrations import LATEST_VERSION, run_migrations
from aethra_sec.database.repositories.alerts import AlertRepository
from aethra_sec.database.repositories.response_evidence import ResponseEvidenceRepository
from aethra_sec.database.repositories.traffic import TrafficRepository
from aethra_sec.integrations.windows_firewall import FirewallEvidenceReader
from aethra_sec.models.threat import TrafficAnomaly
from aethra_sec.models.traffic import CapturedPacket
from aethra_sec.services.response_verification import ResponseVerificationService
from aethra_sec.utils.timeutil import utcnow

ATTACKER, TARGET = "192.168.10.99", "192.168.10.5"

RULES_TEXT = """
Rule Name:                            lab block
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Private,Public
RemoteIP:                             192.168.10.99/32
Protocol:                             ICMPv4
                                      Type    Code
                                      8       Any
Action:                               Block
"""


def profiles_text(log_dropped: bool, log_file: str) -> str:
    state = "Enable" if log_dropped else "Disable"
    return (
        "Private Profile Settings: \n" + "-" * 70 + "\n"
        "State                                 ON\n"
        "Firewall Policy                       BlockInbound,AllowOutbound\n"
        f"LogDroppedConnections                 {state}\n"
        f"FileName                              {log_file}\n"
    )


def fake_firewall(log_dropped: bool = False, log_file: str = "C:\\none.log") -> FirewallEvidenceReader:
    def run(command: list[str]) -> tuple[int, str]:
        joined = " ".join(command)
        if "show rule" in joined:
            return 0, RULES_TEXT
        if "allprofiles" in joined:
            return 0, profiles_text(log_dropped, log_file)
        if "currentprofile" in joined:
            return 0, "Private Profile Settings: \n"
        if "wevtutil" in command[0].lower() or command[1:2] == ["qe"]:
            return 5, "Failed to read events. Access is denied."
        return 1, ""

    return FirewallEvidenceReader(runner=run)


class Access:
    def require(self, session, permission, target=""):  # noqa: ANN001, ANN201
        return session


class Audit:
    def __init__(self) -> None:
        self.records: list[dict] = []

    def record(self, action, **kw):  # noqa: ANN001, ANN201
        self.records.append({"action": action, **kw})


def echo(at: datetime, seq: int, *, reply: bool = False) -> CapturedPacket:
    src, dst = (TARGET, ATTACKER) if reply else (ATTACKER, TARGET)
    return CapturedPacket(captured_at=at, src_ip=src, dst_ip=dst, icmp_type=0 if reply else 8,
                          icmp_code=0, icmp_ident=7, icmp_seq=seq, ip_version=4,
                          layers=("ETH", "IP", "ICMP"), protocol="ICMP", length=98)


def store_anomaly(alerts: AlertRepository, first: datetime, rule: str = RULE_ICMP_FLOOD) -> TrafficAnomaly:
    anomaly = TrafficAnomaly(rule_id=rule, title="ICMP flood", src_ip=ATTACKER, dst_ip=TARGET,
                             protocol="ICMP", observed_value=150.0, threshold_value=120.0,
                             window_seconds=5, first_seen=first, last_seen=first + timedelta(seconds=5),
                             detected_at=first + timedelta(seconds=5))
    anomaly.id = alerts.insert_anomaly(anomaly)
    return anomaly


@pytest.fixture
def stack(clean_db):  # noqa: ANN001, ANN201
    correlator = FlowCorrelator(response_timeout=1)
    repo = ResponseEvidenceRepository(clean_db)
    audit = Audit()

    def build(firewall: FirewallEvidenceReader) -> ResponseVerificationService:
        return ResponseVerificationService(
            correlator, repo, audit, Access(), firewall=firewall,
            local_addresses=lambda: frozenset({TARGET}),
        )

    return SimpleNamespace(db=clean_db, correlator=correlator, repo=repo, audit=audit,
                           alerts=AlertRepository(clean_db), build=build)


class TestMigration:
    def test_latest_version_and_tables(self, db) -> None:  # noqa: ANN001
        assert LATEST_VERSION >= 29
        names = {n.lower() for n in db.table_names()}
        assert {"anomaly_response_observations", "mitigation_actions", "firewall_evidence"} <= names
        column = db.query_one(
            "SELECT is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() "
            "AND table_name = 'traffic_records' AND column_name = 'packet_type'"
        )
        assert column and column["is_nullable"] == "YES"

    def test_upgrade_from_28_keeps_every_row(self, clean_db) -> None:  # noqa: ANN001
        db = clean_db
        traffic = TrafficRepository(db)
        alerts = AlertRepository(db)
        now = utcnow()
        old_row = (now, "eth", ATTACKER, TARGET, None, None, "ICMP", "", 98, 64, None, "", "", "Echo")
        traffic.insert_batch([old_row])
        store_anomaly(alerts, now)
        # Put the schema back to version 28.
        for table in ("firewall_evidence", "anomaly_response_observations", "mitigation_actions"):
            db.execute(f"DROP TABLE IF EXISTS {table}")
        db.execute("ALTER TABLE traffic_records DROP COLUMN packet_type")
        db.execute("DELETE FROM schema_migrations WHERE version = 29")
        before = {t: db.query_value(f"SELECT COUNT(*) FROM {t}") for t in ("traffic_records", "traffic_anomalies")}

        assert run_migrations(db) == [29]

        after = {t: db.query_value(f"SELECT COUNT(*) FROM {t}") for t in ("traffic_records", "traffic_anomalies")}
        assert before == after == {"traffic_records": 1, "traffic_anomalies": 1}
        assert db.query_value("SELECT COUNT(*) FROM traffic_records WHERE packet_type IS NULL") == 1
        assert run_migrations(db) == []  # applied exactly once

    def test_new_rows_store_the_packet_type(self, clean_db) -> None:  # noqa: ANN001
        traffic = TrafficRepository(clean_db)
        row = (utcnow(), "eth", ATTACKER, TARGET, None, None, "ICMP", "", 98, 64, None, "", "", "Echo", "REQUEST")
        traffic.insert_batch([row])
        assert clean_db.query_value("SELECT packet_type FROM traffic_records") == "REQUEST"


class TestEpisodeEvidence:
    def test_unanswered_flood_is_no_response_and_firewall_unverified(self, stack) -> None:  # noqa: ANN001
        start = utcnow() - timedelta(seconds=90)
        for i in range(50):
            stack.correlator.observe(echo(start + timedelta(milliseconds=100 * i), i))
        anomaly = store_anomaly(stack.alerts, start)
        service = stack.build(fake_firewall())
        service.track(anomaly)
        service.step()

        obs = stack.repo.observation_for(anomaly.id)
        assert (obs.requests, obs.responses, obs.unmatched) == (50, 0, 50)
        assert obs.observation_status == ObservationStatus.NO_RESPONSE.value
        assert obs.firewall_status == "UNVERIFIED"
        evidence = stack.repo.latest_evidence(anomaly.id)
        assert evidence.block_status == "UNVERIFIED"
        assert "lab block" in evidence.matching_rules
        # The detection itself is untouched.
        stored = stack.alerts.get_anomaly(anomaly.id) if hasattr(stack.alerts, "get_anomaly") else None
        if stored is not None:
            assert stored.severity == anomaly.severity

    def test_answered_flood_is_response_observed(self, stack) -> None:  # noqa: ANN001
        start = utcnow() - timedelta(seconds=90)
        for i in range(20):
            at = start + timedelta(milliseconds=100 * i)
            stack.correlator.observe(echo(at, i))
            stack.correlator.observe(echo(at + timedelta(milliseconds=1), i, reply=True))
        anomaly = store_anomaly(stack.alerts, start)
        service = stack.build(fake_firewall())
        service.track(anomaly)
        service.step()
        obs = stack.repo.observation_for(anomaly.id)
        assert (obs.requests, obs.responses, obs.unmatched) == (20, 20, 0)
        assert obs.observation_status == ObservationStatus.RESPONSE_OBSERVED.value

    def test_udp_flood_is_unknown(self, stack) -> None:  # noqa: ANN001
        start = utcnow() - timedelta(seconds=90)
        for i in range(30):
            stack.correlator.observe(CapturedPacket(
                captured_at=start + timedelta(milliseconds=50 * i), src_ip=ATTACKER, dst_ip=TARGET,
                src_port=40000 + i, dst_port=9999, transport="UDP", layers=("ETH", "IP", "UDP")))
        anomaly = store_anomaly(stack.alerts, start, RULE_UDP_FLOOD)
        service = stack.build(fake_firewall())
        service.track(anomaly)
        service.step()
        obs = stack.repo.observation_for(anomaly.id)
        assert obs.requests == 0 and obs.unknown_packets == 30
        assert obs.observation_status == ObservationStatus.UNKNOWN.value


class TestMitigationVerification:
    def _apply(self, stack, firewall):  # noqa: ANN001, ANN202
        start = utcnow() - timedelta(seconds=60)
        anomaly = store_anomaly(stack.alerts, start)
        service = stack.build(firewall)
        applied = utcnow() - timedelta(seconds=20)
        action_id = service.record_mitigation(
            SimpleNamespace(user_id=None), anomaly, method="WINDOWS_FIREWALL_RULE",
            rule_name="lab block", note="test", applied_at=applied,
        )
        return service, anomaly, action_id, applied

    def test_recorded_and_audited_without_changing_the_firewall(self, stack) -> None:  # noqa: ANN001
        service, anomaly, action_id, _ = self._apply(stack, fake_firewall())
        action = stack.repo.action(action_id)
        assert action.status == MitigationStatus.APPLIED.value
        assert stack.audit.records and "made no firewall change" in stack.audit.records[-1]["detail"]
        service.step()  # no traffic since: still APPLIED
        assert stack.repo.action(action_id).status == MitigationStatus.APPLIED.value

    def test_no_reply_without_firewall_log_is_inconclusive(self, stack) -> None:  # noqa: ANN001
        service, _a, action_id, applied = self._apply(stack, fake_firewall())
        for i in range(10):
            stack.correlator.observe(echo(applied + timedelta(seconds=1 + i * 0.1), 100 + i))
        stack.correlator.expire(applied + timedelta(seconds=30))
        service.step()
        action = stack.repo.action(action_id)
        assert action.status == MitigationStatus.INCONCLUSIVE.value
        assert action.post_unmatched == 10 and action.firewall_status == "UNVERIFIED"
        assert "UNVERIFIED" in action.status_detail

    def test_replies_after_mitigation_are_not_verified(self, stack) -> None:  # noqa: ANN001
        service, _a, action_id, applied = self._apply(stack, fake_firewall())
        for i in range(5):
            at = applied + timedelta(seconds=1 + i * 0.1)
            stack.correlator.observe(echo(at, 200 + i))
            stack.correlator.observe(echo(at + timedelta(milliseconds=1), 200 + i, reply=True))
        service.step()
        assert stack.repo.action(action_id).status == MitigationStatus.NOT_VERIFIED.value

    def test_firewall_drop_log_verifies(self, stack, tmp_path: Path) -> None:  # noqa: ANN001
        log = tmp_path / "pfirewall.log"
        local = datetime.now().astimezone()
        lines = ["#Version: 1.5", "#Fields: date time action protocol src-ip dst-ip src-port dst-port size "
                 "tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid"]
        for i in range(10):
            stamp = (local - timedelta(seconds=10 - i)).strftime("%Y-%m-%d %H:%M:%S")
            lines.append(f"{stamp} DROP ICMP {ATTACKER} {TARGET} - - 60 - - - - 8 0 - RECEIVE 4")
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        service, anomaly, action_id, applied = self._apply(stack, fake_firewall(True, str(log)))
        for i in range(10):
            stack.correlator.observe(echo(applied + timedelta(seconds=1 + i * 0.1), 300 + i))
        stack.correlator.expire(applied + timedelta(seconds=30))
        service.step()
        action = stack.repo.action(action_id)
        assert action.status == MitigationStatus.VERIFIED.value
        assert action.firewall_status == "CONFIRMED" and action.verified_at is not None
        evidence = stack.repo.latest_evidence(anomaly.id)
        assert evidence.block_status == "CONFIRMED" and evidence.drop_events == 10


class TestAlertsPresentation:
    """The Alerts cells and detail section, from stored records only."""

    def test_rows_without_a_record_say_so(self) -> None:
        from aethra_sec.ui.screens.alerts import NO_RESPONSE_RECORD, _response_cells

        cells = _response_cells(None)
        assert cells == {"response": NO_RESPONSE_RECORD, "reqresp": "-",
                         "mitigation": "MITIGATION RECOMMENDED"}

    def test_rows_with_evidence_show_counts_and_status(self) -> None:
        from aethra_sec.services.response_verification import EpisodeEvidence
        from aethra_sec.ui.screens.alerts import _response_cells

        observation = SimpleNamespace(observation_status="NO CORRESPONDING RESPONSE OBSERVED",
                                      requests=1200, responses=0, error_responses=0, unmatched=1180)
        action = SimpleNamespace(status="VERIFICATION INCONCLUSIVE")
        cells = _response_cells(EpisodeEvidence(observation=observation, action=action, firewall=None))
        assert cells == {"response": "NO CORRESPONDING RESPONSE OBSERVED",
                         "reqresp": "1,200 / 0 / 1,180", "mitigation": "VERIFICATION INCONCLUSIVE"}

    def test_plain_udp_row_shows_the_packets_it_could_not_judge(self) -> None:
        from aethra_sec.services.response_verification import EpisodeEvidence
        from aethra_sec.ui.screens.alerts import _response_cells

        observation = SimpleNamespace(observation_status=ObservationStatus.UNKNOWN.value, requests=0,
                                      responses=0, error_responses=0, unmatched=0, unknown_packets=31888)
        cells = _response_cells(EpisodeEvidence(observation=observation, action=None, firewall=None))
        assert cells["reqresp"] == "31,888 pkts / 0 / n/a"
        assert cells["response"] == ObservationStatus.UNKNOWN.value

    def test_mixed_row_keeps_request_counts_and_adds_the_packets(self) -> None:
        from aethra_sec.services.response_verification import EpisodeEvidence
        from aethra_sec.ui.screens.alerts import _response_cells

        observation = SimpleNamespace(observation_status=ObservationStatus.RESPONSE_OBSERVED.value, requests=40,
                                      responses=30, error_responses=2, unmatched=8, unknown_packets=120)
        cells = _response_cells(EpisodeEvidence(observation=observation, action=None, firewall=None))
        assert cells["reqresp"] == "40 / 32 / 8 + 120 pkts not judgeable"

    def test_detail_section_never_claims_a_block_without_firewall_evidence(self) -> None:
        from aethra_sec.services.response_verification import EpisodeEvidence
        from aethra_sec.ui.screens.alerts import _response_section

        anomaly = SimpleNamespace(rule_id=RULE_ICMP_FLOOD, id=5, incident_id=None)
        observation = SimpleNamespace(
            observation_status="NO CORRESPONDING RESPONSE OBSERVED", requests=10, responses=0,
            error_responses=0, unmatched=10, unknown_packets=0, responder_is_local=True,
            counted_from=None, last_request_at=None, last_response_at=None)
        section = _response_section(anomaly, EpisodeEvidence(observation=observation, action=None, firewall=None))
        rows = dict(section.rows)
        assert rows["Firewall block status"] == "UNVERIFIED"
        assert rows["Mitigation status"].startswith("MITIGATION RECOMMENDED")
        assert rows["Episode ID"] == "detection 5"


class TestIcmpErrorsCountAgainstTheQuotedProtocol:
    """A port-unreachable quotes the UDP header it answers; TShark reports its ports."""

    NOW = datetime(2026, 11, 2, 14, 0, tzinfo=UTC)

    def packet(self, src: str, dst: str, **fields) -> CapturedPacket:
        return CapturedPacket(captured_at=self.NOW, interface="test", src_ip=src, dst_ip=dst, ip_version=4, **fields)

    def flood_then_unreachable(self, **error_fields) -> FlowCorrelator:
        correlator = FlowCorrelator()
        correlator.observe(self.packet(ATTACKER, TARGET, transport="UDP", protocol="UDP", src_port=40000, dst_port=9999))
        correlator.observe(self.packet(TARGET, ATTACKER, protocol="ICMP", icmp_type=3, icmp_code=3, **error_fields))
        return correlator

    def test_port_unreachable_for_udp_counts_against_udp(self) -> None:
        correlator = self.flood_then_unreachable(transport="UDP", src_port=40000, dst_port=9999)
        counts = correlator.pair_counts(ATTACKER, TARGET, ("UDP",))
        assert (counts.requests, counts.error_responses, counts.unknown, counts.reverse_packets) == (0, 1, 1, 1)
        assert correlator.pair_counts(ATTACKER, TARGET, ("ICMP",)).error_responses == 0
        assert observation_status(counts, responder_is_local=True) == ObservationStatus.RESPONSE_OBSERVED.value

    def test_error_quoting_nothing_stays_under_icmp(self) -> None:
        correlator = self.flood_then_unreachable()
        assert correlator.pair_counts(ATTACKER, TARGET, ("ICMP",)).error_responses == 1
        counts = correlator.pair_counts(ATTACKER, TARGET, ("UDP",))
        assert counts.error_responses == 0
        assert observation_status(counts, responder_is_local=True) == ObservationStatus.UNKNOWN.value
