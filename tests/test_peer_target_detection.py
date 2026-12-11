"""Attacks on other hosts are detected whenever their packets reach the capture point.

The rules are per-source: nothing in the engine requires the monitoring host to be the destination. So when the
network delivers another device's traffic (a mirrored/SPAN port, a TAP, or AETHRA-SEC acting as the hotspot or
gateway), an attack on that device raises the same detection, naming that device as the destination. These tests
drive the real rule engine with TRANSIT packets: attacker 192.168.1.24 -> victim 192.168.1.50, while the monitoring
host is 192.168.1.27 and appears in none of them.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from aethra_sec.analytics.anomaly_rules import AnomalyRuleEngine

ATTACKER, VICTIM, MONITOR = "192.168.1.24", "192.168.1.50", "192.168.1.27"
START = datetime(2026, 11, 11, 8, 0, 0, tzinfo=UTC)


def _run(packets):
    from aethra_sec.models.traffic import CapturedPacket

    engine = AnomalyRuleEngine()
    fired = []
    for i, fields in enumerate(packets):
        base = {"captured_at": START + timedelta(milliseconds=i), "src_ip": ATTACKER, "dst_ip": VICTIM,
                "length": 60, "interface": "mirror", "direction": "TRANSIT"}
        base.update(fields)
        assert MONITOR not in (base["src_ip"], base["dst_ip"])
        fired.extend(engine.evaluate(CapturedPacket(**base)) or [])
    return [a for a in fired if not getattr(a, "measurement_only", False)]


def _rules(fired):
    return {(a.rule_id, a.src_ip, a.dst_ip) for a in fired}


def test_icmp_flood_on_another_host_is_detected() -> None:
    fired = _run([{"protocol": "ICMP"}] * 3000)
    assert any(r[0] == "RULE-ICMP-RATE" and r[1:] == (ATTACKER, VICTIM) for r in _rules(fired))


def test_udp_flood_on_another_host_is_detected() -> None:
    fired = _run([{"protocol": "UDP", "src_port": 40000 + i % 1000, "dst_port": 9999} for i in range(3000)])
    assert any(r[0] == "RULE-UDP-RATE" and r[1:] == (ATTACKER, VICTIM) for r in _rules(fired))


def test_syn_flood_on_another_host_is_detected() -> None:
    fired = _run([{"protocol": "TCP", "src_port": 1024 + i % 60000, "dst_port": 80, "tcp_flags": 0x002}
                  for i in range(3000)])
    assert any(r[0] == "RULE-TCP-SYN-RATE" and r[1:] == (ATTACKER, VICTIM) for r in _rules(fired))


def test_port_scan_of_another_host_is_detected() -> None:
    fired = _run([{"protocol": "TCP", "src_port": 55000, "dst_port": port, "tcp_flags": 0x002}
                  for port in range(1, 1001)])
    assert any(r[0] == "RULE-PORT-SCAN" and r[1] == ATTACKER for r in _rules(fired))
