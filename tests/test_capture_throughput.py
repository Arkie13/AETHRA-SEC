"""Capture throughput under a flood: the driver buffer, and the analyzer's cardinality trim.

A flood with random source ports filled a one-second bucket past its key cap, and the trim then sorted
the whole counter on every packet. Measured on a 15 October 2026 flood capture, that held the worker to
about 8,500 packets/s (evaluation/capture_throughput_2026-11-04).
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from queue import Queue

from aethra_sec.analytics.traffic_analyzer import MAX_KEYS_PER_BUCKET, TRIM_SLACK, TrafficAnalyzer
from aethra_sec.config.defaults import ALL_SETTING_SPECS
from aethra_sec.integrations.pyshark_capture.field_reader import FieldCaptureReader
from aethra_sec.models.traffic import CapturedPacket

START = datetime(2026, 10, 15, 14, 13, 22, tzinfo=UTC)


def _flood(count: int, second_offset: float = 0.0) -> list[CapturedPacket]:
    """A SYN flood from one attacker with a new source port on every packet."""
    return [CapturedPacket(captured_at=START + timedelta(seconds=second_offset + i / (count * 2)),
                           src_ip="192.168.1.21", dst_ip="192.168.1.26", src_port=1024 + i, dst_port=80,
                           protocol="TCP", length=54, tcp_flags=0x002)
            for i in range(count)]


class TestKernelBuffer:
    def test_buffer_is_passed_to_tshark(self) -> None:
        command = FieldCaptureReader("eth0", Queue(), kernel_buffer_mb=64)._command()
        assert command[command.index("-B") + 1] == "64"
        assert command.index("-B") < command.index("-T")

    def test_zero_keeps_tsharks_default(self) -> None:
        assert "-B" not in FieldCaptureReader("eth0", Queue())._command()

    def test_setting_defaults_to_64_mb(self) -> None:
        spec = next(s for s in ALL_SETTING_SPECS if s.key == "capture.kernel_buffer_mb")
        assert spec.default == 64


class TestBucketTrim:
    def test_cardinality_stays_bounded(self) -> None:
        analyzer = TrafficAnalyzer()
        for packet in _flood(3 * MAX_KEYS_PER_BUCKET):
            analyzer.observe(packet)
        for bucket in analyzer._buckets.values():  # noqa: SLF001 - the bound is the point
            assert len(bucket.src_ports) <= MAX_KEYS_PER_BUCKET + TRIM_SLACK
            assert len(bucket.conversations) <= MAX_KEYS_PER_BUCKET + TRIM_SLACK

    def test_trim_does_not_sort_on_every_packet(self, monkeypatch) -> None:  # noqa: ANN001
        sorts = 0
        original = Counter.most_common

        def counting(self, n=None):  # noqa: ANN001, ANN202
            nonlocal sorts
            sorts += 1
            return original(self, n)

        monkeypatch.setattr(Counter, "most_common", counting)
        analyzer = TrafficAnalyzer()
        packets = _flood(3 * MAX_KEYS_PER_BUCKET)
        for packet in packets:
            analyzer.observe(packet)
        # One sort per TRIM_SLACK new keys per counter, not one per packet.
        assert sorts < len(packets) // 50

    def test_heaviest_talker_survives_the_trim(self) -> None:
        analyzer = TrafficAnalyzer()
        # Port 999 lies below the flood's source ports (1024 upwards).
        heavy = CapturedPacket(captured_at=START, src_ip="192.168.1.99", dst_ip="192.168.1.26", src_port=999,
                               dst_port=80, protocol="TCP", length=54)
        for _ in range(500):
            analyzer.observe(heavy)
        for packet in _flood(2 * MAX_KEYS_PER_BUCKET):
            analyzer.observe(packet)
        bucket = analyzer._buckets[int(START.timestamp())]  # noqa: SLF001
        assert bucket.src_ports[(999, "TCP")] == 500
