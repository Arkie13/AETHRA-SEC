"""Request/response classification and flow correlation (Major Improvement, Parts 1-2).

Synthetic packets, built here only: these test the rules, not traffic.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aethra_sec.analytics.flow_correlation import (
    Correlation,
    FlowCorrelator,
    ObservationStatus,
    PairCounts,
    observation_status,
)
from aethra_sec.analytics.packet_classification import PacketType, classify, flow_key
from aethra_sec.models.traffic import CapturedPacket

T0 = datetime(2026, 10, 31, 8, 0, 0, tzinfo=UTC)
A, B = "192.168.10.99", "192.168.10.5"


def pkt(at: float = 0.0, **fields) -> CapturedPacket:
    base = dict(captured_at=T0 + timedelta(seconds=at), src_ip=A, dst_ip=B, length=60)
    base.update(fields)
    return CapturedPacket(**base)


def tcp(flags: int, at: float = 0.0, *, reverse: bool = False, **extra) -> CapturedPacket:
    src, dst, sport, dport = (B, A, 80, 50000) if reverse else (A, B, 50000, 80)
    return pkt(at, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
               transport="TCP", tcp_flags=flags, layers=("ETH", "IP", "TCP"), **extra)


def echo(kind: int, at: float = 0.0, *, reverse: bool = False, ident=1, seq=1) -> CapturedPacket:
    src, dst = (B, A) if reverse else (A, B)
    return pkt(at, src_ip=src, dst_ip=dst, icmp_type=kind, icmp_code=0, icmp_ident=ident,
               icmp_seq=seq, ip_version=4, layers=("ETH", "IP", "ICMP"), protocol="ICMP")


class TestClassify:
    @pytest.mark.parametrize("flags, expected", [
        (0x02, PacketType.CONNECTION_INITIATION),
        (0x12, PacketType.CONNECTION_ACCEPTANCE),
        (0x04, PacketType.CONNECTION_RESET),
        (0x14, PacketType.CONNECTION_RESET),
        (0x11, PacketType.CONNECTION_TERMINATION),
        (0x10, PacketType.ACKNOWLEDGEMENT),
        (0x18, PacketType.OTHER),
    ])
    def test_tcp_flags(self, flags, expected) -> None:
        result = classify(tcp(flags))
        assert result.packet_type is expected
        assert "TCP flags" in result.basis

    def test_tcp_without_flags_is_unknown(self) -> None:
        assert classify(pkt(transport="TCP", src_port=1, dst_port=2)).packet_type is PacketType.UNKNOWN

    @pytest.mark.parametrize("icmp_type, expected", [
        (8, PacketType.REQUEST), (0, PacketType.REPLY), (3, PacketType.ERROR_RESPONSE),
        (11, PacketType.ERROR_RESPONSE), (5, PacketType.OTHER),
    ])
    def test_icmp_types(self, icmp_type, expected) -> None:
        assert classify(echo(icmp_type)).packet_type is expected

    @pytest.mark.parametrize("icmp_type, expected", [
        (128, PacketType.REQUEST), (129, PacketType.REPLY), (1, PacketType.ERROR_RESPONSE),
        (135, PacketType.OTHER), (136, PacketType.OTHER),
    ])
    def test_icmpv6_types(self, icmp_type, expected) -> None:
        packet = pkt(src_ip="fe80::1", dst_ip="fe80::2", icmp_type=icmp_type, ip_version=6,
                     layers=("ETH", "IPV6", "ICMPV6"))
        assert classify(packet).packet_type is expected

    def test_http_request_and_response(self) -> None:
        request = tcp(0x18, http_method="GET")
        request.layers = ("ETH", "IP", "TCP", "HTTP")
        response = tcp(0x18, reverse=True, http_status=200)
        response.layers = ("ETH", "IP", "TCP", "HTTP")
        assert classify(request).packet_type is PacketType.REQUEST
        assert classify(response).packet_type is PacketType.RESPONSE

    def test_http_fields_without_http_layer_are_not_trusted(self) -> None:
        # SSDP fills HTTP-style fields; without an HTTP layer it is not HTTP.
        assert classify(tcp(0x18, http_method="M-SEARCH")).packet_type is PacketType.OTHER

    def test_dns_query_and_response(self) -> None:
        query = pkt(transport="UDP", src_port=53000, dst_port=53, dns_id=0x1A2B, dns_response=False)
        answer = pkt(transport="UDP", src_port=53, dst_port=53000, dns_id=0x1A2B, dns_response=True)
        assert classify(query).packet_type is PacketType.REQUEST
        assert classify(answer).packet_type is PacketType.RESPONSE

    def test_udp_without_protocol_evidence_is_unknown(self) -> None:
        result = classify(pkt(transport="UDP", src_port=40000, dst_port=9999))
        assert result.packet_type is PacketType.UNKNOWN

    def test_dns_flag_without_transaction_id_is_unknown(self) -> None:
        packet = pkt(transport="UDP", src_port=5, dst_port=53, dns_response=False)
        assert classify(packet).packet_type is PacketType.UNKNOWN

    def test_arp(self) -> None:
        assert classify(pkt(arp_opcode=1)).packet_type is PacketType.REQUEST
        assert classify(pkt(arp_opcode=2)).packet_type is PacketType.REPLY

    def test_tls_is_never_called_request_or_response(self) -> None:
        packet = tcp(0x18, tls_handshake_type=1)
        packet.layers = ("ETH", "IP", "TCP", "TLS")
        assert classify(packet).packet_type is PacketType.OTHER


class TestFlowKey:
    def test_both_directions_share_a_key(self) -> None:
        assert flow_key(tcp(0x02)) == flow_key(tcp(0x12, reverse=True))

    def test_different_ports_are_different_flows(self) -> None:
        other = tcp(0x02)
        other.src_port = 50001
        assert flow_key(tcp(0x02)) != flow_key(other)

    def test_no_endpoints_no_key(self) -> None:
        assert flow_key(CapturedPacket(captured_at=T0)) is None


class TestCorrelation:
    def test_echo_request_answered(self) -> None:
        c = FlowCorrelator()
        request, reply = echo(8), echo(0, 0.001, reverse=True)
        c.observe(request)
        assert request.correlation == Correlation.AWAITING_RESPONSE.value
        c.observe(reply)
        # The outcome is written back onto the request itself.
        assert request.correlation == Correlation.RESPONSE_OBSERVED.value
        assert reply.correlation == Correlation.RESPONSE_TO_REQUEST.value
        assert request.flow_id == reply.flow_id != ""
        counts = c.pair_counts(A, B, ["ICMP"])
        assert (counts.requests, counts.responses, counts.unmatched) == (1, 1, 0)

    def test_reply_with_other_sequence_does_not_match(self) -> None:
        c = FlowCorrelator()
        c.observe(echo(8, seq=1))
        reply = echo(0, 0.001, reverse=True, seq=2)
        c.observe(reply)
        assert reply.correlation == Correlation.NO_OBSERVED_REQUEST.value

    def test_unanswered_requests_become_unmatched_after_timeout(self) -> None:
        c = FlowCorrelator(response_timeout=3)
        for i in range(10):
            c.observe(echo(8, i * 0.1, seq=i))
        requests = [echo(8, 0.05, seq=99)]
        c.observe(requests[0])
        assert c.expire(T0 + timedelta(seconds=2)) == 0
        assert c.expire(T0 + timedelta(seconds=10)) == 11
        assert requests[0].correlation == Correlation.NO_RESPONSE.value
        counts = c.pair_counts(A, B, ["ICMP"])
        assert (counts.requests, counts.responses, counts.unmatched) == (11, 0, 11)
        assert c.statistics().unmatched == 11

    def test_syn_answered_by_syn_ack_or_rst(self) -> None:
        c = FlowCorrelator()
        c.observe(tcp(0x02))
        accept = tcp(0x12, 0.01, reverse=True)
        c.observe(accept)
        assert accept.correlation == Correlation.RESPONSE_TO_REQUEST.value
        c2 = FlowCorrelator()
        c2.observe(tcp(0x02))
        reset = tcp(0x14, 0.01, reverse=True)
        c2.observe(reset)
        assert reset.correlation == Correlation.RESPONSE_TO_REQUEST.value

    def test_dns_paired_by_transaction_id(self) -> None:
        c = FlowCorrelator()
        q = pkt(transport="UDP", src_port=53000, dst_port=53, dns_id=7, dns_response=False)
        wrong = pkt(0.01, src_ip=B, dst_ip=A, transport="UDP", src_port=53, dst_port=53000,
                    dns_id=8, dns_response=True)
        right = pkt(0.02, src_ip=B, dst_ip=A, transport="UDP", src_port=53, dst_port=53000,
                    dns_id=7, dns_response=True)
        for p in (q, wrong, right):
            c.observe(p)
        assert wrong.correlation == Correlation.NO_OBSERVED_REQUEST.value
        assert right.correlation == Correlation.RESPONSE_TO_REQUEST.value

    def test_plain_udp_is_never_correlated(self) -> None:
        c = FlowCorrelator()
        out = pkt(transport="UDP", src_port=40000, dst_port=9999)
        back = pkt(0.01, src_ip=B, dst_ip=A, transport="UDP", src_port=9999, dst_port=40000)
        c.observe(out)
        c.observe(back)
        assert out.packet_type == back.packet_type == PacketType.UNKNOWN.value
        assert out.correlation == back.correlation == Correlation.NOT_CORRELATED.value
        counts = c.pair_counts(A, B, ["UDP"])
        assert counts.requests == 0 and counts.unknown == 1

    def test_counts_since_a_moment(self) -> None:
        c = FlowCorrelator()
        for i in range(5):
            c.observe(echo(8, i, seq=i))
        since = c.pair_counts(A, B, ["ICMP"], since=T0 + timedelta(seconds=3))
        assert since.requests == 2

    def test_bounds_shed_and_count(self) -> None:
        c = FlowCorrelator(max_pending=5, max_flows=3)
        for i in range(10):
            p = echo(8, i * 0.01, seq=i)
            p.dst_ip = f"10.0.0.{i}"
            c.observe(p)
        stats = c.statistics()
        assert stats.pending == 5 and stats.flows == 3
        assert sum(stats.dropped.values()) == 5 + 7
        # Evicted requests were never judged, so they are not unmatched.
        c.expire(T0 + timedelta(seconds=60))
        assert c.statistics().unmatched == 5


class TestObservationStatus:
    def test_answered(self) -> None:
        assert observation_status(PairCounts(requests=5, responses=5), responder_is_local=True) \
            == ObservationStatus.RESPONSE_OBSERVED.value

    def test_local_target_silent(self) -> None:
        assert observation_status(PairCounts(requests=5, unmatched=5), responder_is_local=True) \
            == ObservationStatus.NO_RESPONSE.value

    def test_remote_target_never_seen_is_unknown(self) -> None:
        assert observation_status(PairCounts(requests=5, unmatched=5), responder_is_local=False) \
            == ObservationStatus.UNKNOWN.value

    def test_remote_target_seen_replying_elsewhere_counts(self) -> None:
        counts = PairCounts(requests=5, unmatched=5, reverse_packets=3)
        assert observation_status(counts, responder_is_local=False) == ObservationStatus.NO_RESPONSE.value

    def test_udp_only_is_unknown(self) -> None:
        assert observation_status(PairCounts(unknown=50), responder_is_local=True) \
            == ObservationStatus.UNKNOWN.value

    def test_never_claims_a_firewall_block(self) -> None:
        for counts in (PairCounts(requests=9, unmatched=9), PairCounts(requests=1)):
            for local in (True, False, None):
                assert observation_status(counts, responder_is_local=local) not in (
                    ObservationStatus.FIREWALL_BLOCK_CONFIRMED.value,
                    ObservationStatus.MITIGATION_VERIFIED.value,
                )
