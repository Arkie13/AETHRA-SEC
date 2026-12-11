"""Pair requests with the replies that answer them, and count the ones nothing answered.

Why this exists
---------------
Npcap captures at the network adapter, *before* Windows Defender Firewall
decides whether to drop a packet. An attack blocked by the firewall therefore
keeps arriving in the capture exactly as an unblocked one does. What changes
is the other half of the conversation: a blocked echo request gets no echo
reply, a blocked SYN gets no SYN-ACK. This module records that half.

What is paired, and on what evidence
------------------------------------
=====================  =====================================================
ICMP / ICMPv6 echo     reply from the target with the same identifier and
                       sequence number
TCP SYN                SYN-ACK or RST from the target on the reversed ports
DNS query              response on the reversed ports with the same
                       transaction ID
HTTP request           HTTP status line on the reversed ports (in order)
ARP request            ARP reply from the address that was asked about
=====================  =====================================================

An ICMP error from the target (unreachable, time exceeded) is counted as an
*error response* for the pair, under the protocol of the packet it quotes:
TShark reports the quoted header's ports, so a port-unreachable for a UDP flood
counts against UDP, not ICMP. Those ports do not identify one request, so it
does not resolve a pending request, but it does prove the target answered
something.

A request with no answer within the timeout becomes UNMATCHED: "no
corresponding response observed". That is a statement about this capture
point, not a verdict. It is consistent with a firewall drop, and equally with
a host that is down, a service that ignores the request, or a reply that left
by a path this adapter does not see. Only firewall-side evidence can tell
those apart; see :mod:`aethra_sec.integrations.windows_firewall`.

Bounds
------
Every table is bounded. When a bound sheds an entry it is counted by reason
(``dropped``) - a pending request evicted for space was never judged, and is
*not* counted as unmatched.
"""

from __future__ import annotations

import threading
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from aethra_sec.analytics.packet_classification import (
    ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST,
    PacketType,
    classify,
    flow_key,
    icmp_family,
    protocol_family,
)
from aethra_sec.models.enums import StrEnum


class Correlation(StrEnum):
    """Correlation state written onto each packet when it is processed."""

    AWAITING_RESPONSE = "AWAITING RESPONSE"
    #: Written back onto a request once its answer arrives, or once its
    #: timeout passes with none.
    RESPONSE_OBSERVED = "RESPONSE OBSERVED"
    NO_RESPONSE = "NO RESPONSE OBSERVED"
    RESPONSE_TO_REQUEST = "RESPONSE TO OBSERVED REQUEST"
    NO_OBSERVED_REQUEST = "NO OBSERVED REQUEST"
    ERROR_RESPONSE = "ERROR RESPONSE"
    NOT_CORRELATED = "NOT CORRELATED"
    NOT_APPLICABLE = "NOT APPLICABLE"


class ObservationStatus(StrEnum):
    """What the capture can say about a stream of requests (Part 1 vocabulary)."""

    OBSERVED = "OBSERVED"
    RESPONSE_OBSERVED = "RESPONSE OBSERVED"
    NO_RESPONSE = "NO CORRESPONDING RESPONSE OBSERVED"
    FIREWALL_BLOCK_CONFIRMED = "FIREWALL BLOCK CONFIRMED"
    UNKNOWN = "DELIVERY OR CONNECTION STATUS UNKNOWN"
    MITIGATION_VERIFIED = "MITIGATION VERIFIED"


#: Seconds a request waits for its answer before it is counted unmatched. A LAN
#: echo reply takes about a millisecond; three seconds leaves room for a busy
#: target without letting a dropped request linger as "awaiting".
DEFAULT_RESPONSE_TIMEOUT = 3.0

MAX_PENDING = 50_000
MAX_FLOWS = 10_000
MAX_PAIRS = 4_096
#: Per-second history kept per pair, so counts "since time T" (an episode's
#: first sighting, the moment a mitigation was applied) can be answered.
BUCKET_SECONDS = 900
#: How far the capture worker may run behind the wire before the wall clock is
#: allowed to expire requests. Expiry normally follows the packet clock, so a
#: worker that is behind does not call requests unanswered while their replies
#: are still queued (measured lag during floods: up to 27 s). When traffic
#: stops altogether the packet clock stops too, and without this a request
#: sent just before an attack ended would wait forever.
WALL_CLOCK_LAG_ALLOWANCE = 30.0


@dataclass(slots=True)
class PairCounts:
    """Counts for one requester -> responder pair in one protocol family."""

    requests: int = 0
    responses: int = 0
    error_responses: int = 0
    unmatched: int = 0
    unknown: int = 0
    #: Any packet at all from the responder back to the requester. Zero means
    #: this adapter has never seen that direction, and a missing reply proves
    #: nothing about delivery.
    reverse_packets: int = 0
    last_request_at: datetime | None = None
    last_response_at: datetime | None = None

    def add(self, other: "PairCounts") -> None:
        self.requests += other.requests
        self.responses += other.responses
        self.error_responses += other.error_responses
        self.unmatched += other.unmatched
        self.unknown += other.unknown
        self.reverse_packets += other.reverse_packets
        for name in ("last_request_at", "last_response_at"):
            mine, theirs = getattr(self, name), getattr(other, name)
            if theirs is not None and (mine is None or theirs > mine):
                setattr(self, name, theirs)

    def minus(self, other: "PairCounts") -> "PairCounts":
        return PairCounts(
            requests=max(0, self.requests - other.requests),
            responses=max(0, self.responses - other.responses),
            error_responses=max(0, self.error_responses - other.error_responses),
            unmatched=max(0, self.unmatched - other.unmatched),
            unknown=max(0, self.unknown - other.unknown),
            reverse_packets=max(0, self.reverse_packets - other.reverse_packets),
            last_request_at=self.last_request_at,
            last_response_at=self.last_response_at,
        )

    def copy(self) -> "PairCounts":
        result = PairCounts()
        result.add(self)
        return result


@dataclass(slots=True)
class _Pair:
    total: PairCounts = field(default_factory=PairCounts)
    #: (epoch second, counts in that second), oldest first.
    buckets: deque = field(default_factory=lambda: deque(maxlen=BUCKET_SECONDS))

    def bucket(self, second: int) -> PairCounts:
        if self.buckets and self.buckets[-1][0] == second:
            return self.buckets[-1][1]
        if self.buckets and self.buckets[-1][0] > second:
            # A late arrival (unmatched expiry for an older request): find its
            # second if it is still held, otherwise fold into the oldest.
            for held_second, counts in reversed(self.buckets):
                if held_second <= second:
                    return counts
            return self.buckets[0][1]
        counts = PairCounts()
        self.buckets.append((second, counts))
        return counts


@dataclass(slots=True)
class FlowRecord:
    """One bidirectional conversation, as the capture saw it."""

    flow_id: str
    family: str
    endpoint_a: tuple[str, int | None]
    endpoint_b: tuple[str, int | None]
    first_seen: datetime
    last_seen: datetime
    packets_a_to_b: int = 0
    packets_b_to_a: int = 0
    bytes_total: int = 0
    requests: int = 0
    answers: int = 0
    unmatched: int = 0
    unknown: int = 0
    last_type: str = ""

    def describe(self) -> str:
        def side(endpoint: tuple[str, int | None]) -> str:
            ip, port = endpoint
            return f"{ip}:{port}" if port is not None else ip

        return f"{self.family} {side(self.endpoint_a)} <-> {side(self.endpoint_b)}"

    def status(self) -> str:
        """The flow's request/response status, from its own counts."""
        if self.requests == 0 and self.answers == 0:
            return ObservationStatus.UNKNOWN.value if self.unknown else ObservationStatus.OBSERVED.value
        if self.answers:
            return ObservationStatus.RESPONSE_OBSERVED.value
        if self.unmatched:
            return ObservationStatus.NO_RESPONSE.value
        return ObservationStatus.OBSERVED.value


@dataclass(slots=True)
class _Pending:
    at: datetime
    requester: str
    responder: str
    family: str
    flow_id: str
    #: The request itself, so its outcome can be written back onto it. Held
    #: only while pending (bounded by MAX_PENDING and the timeout).
    packet: Any = None


@dataclass(frozen=True)
class CorrelatorStatistics:
    """Session counts, for the classification summary and System Health."""

    requests: int = 0
    responses: int = 0
    replies: int = 0
    errors: int = 0
    unmatched: int = 0
    unknown: int = 0
    other: int = 0
    pending: int = 0
    flows: int = 0
    dropped: dict[str, int] = field(default_factory=dict)
    by_type: dict[str, int] = field(default_factory=dict)


def observation_status(counts: PairCounts, *, responder_is_local: bool | None) -> str:
    """The Part 1 status for a stream of requests, from counts alone.

    Firewall evidence and mitigation are layered on top by the caller; this
    never returns FIREWALL BLOCK CONFIRMED or MITIGATION VERIFIED, because the
    capture alone cannot establish either.
    """
    if counts.responses or counts.error_responses:
        return ObservationStatus.RESPONSE_OBSERVED.value
    if counts.requests == 0:
        if counts.unknown:
            return ObservationStatus.UNKNOWN.value
        return ObservationStatus.OBSERVED.value
    if not responder_is_local and counts.reverse_packets == 0:
        # The target is another device and nothing from it has ever reached
        # this adapter: its replies, if any, would not be visible here.
        return ObservationStatus.UNKNOWN.value
    if counts.unmatched:
        return ObservationStatus.NO_RESPONSE.value
    return ObservationStatus.OBSERVED.value


class FlowCorrelator:
    """Classifies packets, tracks flows and pairs requests with responses.

    Driven by the capture worker (one thread). The read methods take the same
    lock, so a screen can ask for a flow or a summary from the Tk thread.
    """

    def __init__(
        self,
        *,
        response_timeout: float = DEFAULT_RESPONSE_TIMEOUT,
        max_pending: int = MAX_PENDING,
        max_flows: int = MAX_FLOWS,
        max_pairs: int = MAX_PAIRS,
    ) -> None:
        self._timeout = timedelta(seconds=max(0.1, float(response_timeout)))
        self._max_pending = max(1, max_pending)
        self._max_flows = max(1, max_flows)
        self._max_pairs = max(1, max_pairs)
        self._lock = threading.Lock()
        self._pending: OrderedDict[tuple[Any, ...], _Pending] = OrderedDict()
        #: HTTP requests per reversed key, answered in order.
        self._http: dict[tuple[Any, ...], deque] = {}
        self._flows: OrderedDict[tuple[Any, ...], FlowRecord] = OrderedDict()
        self._flow_ids: dict[str, tuple[Any, ...]] = {}
        self._pairs: OrderedDict[tuple[str, str, str], _Pair] = OrderedDict()
        self._next_flow = 0
        self._by_type: dict[str, int] = {}
        self._unmatched = 0
        self._dropped: dict[str, int] = {}
        #: Latest packet time seen; expiry is judged on the packet clock so a
        #: worker running behind the wire does not expire requests early.
        self._clock: datetime | None = None

    # ------------------------------------------------------------------
    # Worker side
    # ------------------------------------------------------------------
    def reset(self) -> None:
        """Forget the previous session's flows and counts."""
        with self._lock:
            self._pending.clear()
            self._http.clear()
            self._flows.clear()
            self._flow_ids.clear()
            self._pairs.clear()
            self._by_type.clear()
            self._unmatched = 0
            self._dropped.clear()
            self._clock = None

    def observe(self, packet: Any) -> None:
        """Classify ``packet`` and record it. Writes packet_type, type_basis,
        flow_id and correlation onto the packet."""
        icmp = icmp_family(packet)
        family = protocol_family(packet, icmp=icmp)
        result = classify(packet, icmp=icmp)
        kind = result.packet_type.value
        packet.packet_type = kind
        packet.type_basis = result.basis
        at = packet.captured_at
        with self._lock:
            if self._clock is None or at > self._clock:
                self._clock = at
            self._by_type[kind] = self._by_type.get(kind, 0) + 1
            key = flow_key(packet, family)
            flow = self._flow(key, packet, at) if key is not None else None
            packet.flow_id = flow.flow_id if flow else ""
            if flow is not None:
                flow.last_type = kind
                flow.bytes_total += int(packet.length or 0)
            packet.correlation = self._correlate(packet, kind, at, flow, family, icmp)

    def expire(self, now: datetime | None = None) -> int:
        """Count requests whose timeout has passed as unmatched. Returns how many."""
        with self._lock:
            reference = now
            if reference is None:
                reference = self._clock
                floor = datetime.now(timezone.utc) - timedelta(seconds=WALL_CLOCK_LAG_ALLOWANCE)
                if reference is not None and floor > reference:
                    reference = floor
            if reference is None:
                return 0
            limit = reference - self._timeout
            expired = 0
            while self._pending:
                key, pending = next(iter(self._pending.items()))
                if pending.at > limit:
                    break
                self._pending.popitem(last=False)
                self._mark_unmatched(pending)
                expired += 1
            for key in list(self._http):
                queue = self._http[key]
                while queue and queue[0].at <= limit:
                    self._mark_unmatched(queue.popleft())
                    expired += 1
                if not queue:
                    del self._http[key]
            return expired

    # ------------------------------------------------------------------
    # Readers - any thread
    # ------------------------------------------------------------------
    def statistics(self) -> CorrelatorStatistics:
        with self._lock:
            by_type = dict(self._by_type)
            pending = len(self._pending) + sum(len(q) for q in self._http.values())
            flows = len(self._flows)
            dropped = dict(self._dropped)
            unmatched = self._unmatched
        requests = by_type.get(PacketType.REQUEST.value, 0) + by_type.get(
            PacketType.CONNECTION_INITIATION.value, 0
        )
        responses = sum(
            by_type.get(t.value, 0)
            for t in (
                PacketType.RESPONSE,
                PacketType.CONNECTION_ACCEPTANCE,
                PacketType.CONNECTION_RESET,
            )
        )
        return CorrelatorStatistics(
            requests=requests,
            responses=responses,
            replies=by_type.get(PacketType.REPLY.value, 0),
            errors=by_type.get(PacketType.ERROR_RESPONSE.value, 0),
            unmatched=unmatched,
            unknown=by_type.get(PacketType.UNKNOWN.value, 0),
            other=sum(
                by_type.get(t.value, 0)
                for t in (
                    PacketType.OTHER,
                    PacketType.ACKNOWLEDGEMENT,
                    PacketType.CONNECTION_TERMINATION,
                )
            ),
            pending=pending,
            flows=flows,
            dropped=dropped,
            by_type=by_type,
        )

    def flow(self, flow_id: str) -> FlowRecord | None:
        """A copy of one flow, or None once it has aged out of the table."""
        with self._lock:
            key = self._flow_ids.get(flow_id)
            record = self._flows.get(key) if key is not None else None
            if record is None:
                return None
            return FlowRecord(**{name: getattr(record, name) for name in record.__slots__})

    def pair_counts(
        self,
        requester: str,
        responder: str | None,
        families: Iterable[str],
        *,
        since: datetime | None = None,
    ) -> PairCounts:
        """Counts for ``requester`` -> ``responder`` (any responder when None).

        With ``since``, only seconds at or after it are summed - from the
        per-second history, which reaches back :data:`BUCKET_SECONDS`.
        """
        wanted = set(families)
        result = PairCounts()
        threshold = int(since.timestamp()) if since is not None else None
        with self._lock:
            for (src, dst, family), pair in self._pairs.items():
                if src != requester or family not in wanted:
                    continue
                if responder is not None and dst != responder:
                    continue
                if threshold is None:
                    result.add(pair.total)
                    continue
                for second, counts in pair.buckets:
                    if second >= threshold:
                        result.add(counts)
        return result

    def history_seconds(self) -> int:
        return BUCKET_SECONDS

    # ------------------------------------------------------------------
    # Internals (lock held)
    # ------------------------------------------------------------------
    def _drop(self, reason: str) -> None:
        self._dropped[reason] = self._dropped.get(reason, 0) + 1

    def _flow(self, key: tuple[Any, ...], packet: Any, at: datetime) -> FlowRecord:
        record = self._flows.get(key)
        if record is None:
            self._next_flow += 1
            family, first, second = key
            record = FlowRecord(
                flow_id=f"F{self._next_flow}",
                family=family,
                endpoint_a=first,
                endpoint_b=second,
                first_seen=at,
                last_seen=at,
            )
            self._flows[key] = record
            self._flow_ids[record.flow_id] = key
            if len(self._flows) > self._max_flows:
                _old_key, old = self._flows.popitem(last=False)
                self._flow_ids.pop(old.flow_id, None)
                self._drop("flow table full (oldest flow forgotten)")
        else:
            self._flows.move_to_end(key)
            if at > record.last_seen:
                record.last_seen = at
        src = (packet.src_ip, packet.src_port if key[0] in ("TCP", "UDP") else None)
        if src == record.endpoint_a:
            record.packets_a_to_b += 1
        else:
            record.packets_b_to_a += 1
        return record

    def _pair(self, requester: str, responder: str, family: str) -> _Pair:
        key = (requester, responder, family)
        pair = self._pairs.get(key)
        if pair is None:
            pair = _Pair()
            self._pairs[key] = pair
            if len(self._pairs) > self._max_pairs:
                self._pairs.popitem(last=False)
                self._drop("pair table full (oldest pair forgotten)")
        else:
            self._pairs.move_to_end(key)
        return pair

    def _count(self, requester: str, responder: str, family: str, at: datetime, **fields: int) -> None:
        pair = self._pair(requester, responder, family)
        bucket = pair.bucket(int(at.timestamp()))
        for name, amount in fields.items():
            setattr(pair.total, name, getattr(pair.total, name) + amount)
            setattr(bucket, name, getattr(bucket, name) + amount)
        if fields.get("requests"):
            pair.total.last_request_at = at
        if fields.get("responses") or fields.get("error_responses"):
            pair.total.last_response_at = at

    def _mark_unmatched(self, pending: _Pending) -> None:
        self._unmatched += 1
        if pending.packet is not None:
            pending.packet.correlation = Correlation.NO_RESPONSE.value
        self._count(pending.requester, pending.responder, pending.family, pending.at, unmatched=1)
        key = self._flow_ids.get(pending.flow_id)
        record = self._flows.get(key) if key is not None else None
        if record is not None:
            record.unmatched += 1

    def _add_pending(self, key: tuple[Any, ...], pending: _Pending) -> None:
        if key in self._pending:
            # A retransmission of the same request: the earlier one keeps its
            # place and its clock. Counted once.
            return
        self._pending[key] = pending
        if len(self._pending) > self._max_pending:
            self._pending.popitem(last=False)
            self._drop("pending table full (request evicted unjudged)")

    def _correlate(
        self, packet: Any, kind: str, at: datetime, flow: FlowRecord | None,
        family: str, icmp: int | None,
    ) -> str:
        src, dst = packet.src_ip, packet.dst_ip
        if not src or not dst:
            return Correlation.NOT_APPLICABLE.value
        flow_id = flow.flow_id if flow else ""
        # Anything travelling responder -> requester proves that direction is
        # visible from here, whatever it is.
        reverse = self._pairs.get((dst, src, family))
        if reverse is not None:
            reverse.total.reverse_packets += 1
            reverse.bucket(int(at.timestamp())).reverse_packets += 1

        if icmp is not None:
            signature = (icmp, int(packet.icmp_type))
            ident, seq = packet.icmp_ident, packet.icmp_seq
            if signature in ICMP_ECHO_REQUEST:
                self._request(packet, family, at, flow)
                if ident is None or seq is None:
                    return Correlation.NOT_CORRELATED.value
                self._add_pending(
                    ("ICMP", src, dst, ident, seq), _Pending(at, src, dst, family, flow_id, packet)
                )
                return Correlation.AWAITING_RESPONSE.value
            if signature in ICMP_ECHO_REPLY:
                if ident is None or seq is None:
                    return Correlation.NOT_CORRELATED.value
                return self._answer(("ICMP", dst, src, packet.icmp_ident, packet.icmp_seq), packet, family, at, flow)
            if kind == PacketType.ERROR_RESPONSE.value:
                quoted = (packet.transport or "").upper()
                if quoted in ("TCP", "UDP"):
                    self._count(dst, src, quoted, at, error_responses=1, reverse_packets=1)
                else:
                    self._count(dst, src, family, at, error_responses=1)
                if flow is not None:
                    flow.answers += 1
                return Correlation.ERROR_RESPONSE.value
            return Correlation.NOT_APPLICABLE.value

        if family == "TCP":
            sport, dport = packet.src_port, packet.dst_port
            if kind == PacketType.CONNECTION_INITIATION.value:
                self._request(packet, family, at, flow)
                self._add_pending(("TCP", src, sport, dst, dport), _Pending(at, src, dst, family, flow_id, packet))
                return Correlation.AWAITING_RESPONSE.value
            if kind in (PacketType.CONNECTION_ACCEPTANCE.value, PacketType.CONNECTION_RESET.value):
                key = ("TCP", dst, dport, src, sport)
                if key in self._pending:
                    return self._answer(key, packet, family, at, flow)
                # A reset that answers no SYN we saw (mid-connection abort).
                return Correlation.NO_OBSERVED_REQUEST.value
            if kind == PacketType.REQUEST.value:  # HTTP request line
                self._request(packet, family, at, flow)
                queue = self._http.setdefault(("HTTP", src, sport, dst, dport), deque(maxlen=256))
                if len(queue) == queue.maxlen:
                    self._drop("HTTP pipeline queue full (request evicted unjudged)")
                queue.append(_Pending(at, src, dst, family, flow_id, packet))
                return Correlation.AWAITING_RESPONSE.value
            if kind == PacketType.RESPONSE.value:  # HTTP status line
                queue = self._http.get(("HTTP", dst, dport, src, sport))
                if queue:
                    answered = queue.popleft()
                    if answered.packet is not None:
                        answered.packet.correlation = Correlation.RESPONSE_OBSERVED.value
                    self._count(dst, src, family, at, responses=1)
                    if flow is not None:
                        flow.answers += 1
                    return Correlation.RESPONSE_TO_REQUEST.value
                return Correlation.NO_OBSERVED_REQUEST.value
            return Correlation.NOT_APPLICABLE.value

        if family == "UDP":
            dns_id = packet.dns_id
            if kind == PacketType.REQUEST.value and dns_id is not None:
                self._request(packet, family, at, flow)
                self._add_pending(
                    ("DNS", src, packet.src_port, dst, packet.dst_port, dns_id),
                    _Pending(at, src, dst, family, flow_id, packet),
                )
                return Correlation.AWAITING_RESPONSE.value
            if kind == PacketType.RESPONSE.value and dns_id is not None:
                return self._answer(
                    ("DNS", dst, packet.dst_port, src, packet.src_port, dns_id), packet, family, at, flow
                )
            self._count(src, dst, family, at, unknown=1)
            if flow is not None:
                flow.unknown += 1
            return Correlation.NOT_CORRELATED.value

        if family == "ARP":
            if kind == PacketType.REQUEST.value:
                self._request(packet, family, at, flow)
                self._add_pending(("ARP", src, dst), _Pending(at, src, dst, family, flow_id, packet))
                return Correlation.AWAITING_RESPONSE.value
            if kind == PacketType.REPLY.value:
                return self._answer(("ARP", dst, src), packet, family, at, flow)
        return Correlation.NOT_APPLICABLE.value

    def _request(self, packet: Any, family: str, at: datetime, flow: FlowRecord | None) -> None:
        self._count(packet.src_ip, packet.dst_ip, family, at, requests=1)
        if flow is not None:
            flow.requests += 1

    def _answer(
        self, key: tuple[Any, ...], packet: Any, family: str, at: datetime, flow: FlowRecord | None
    ) -> str:
        pending = self._pending.pop(key, None)
        if pending is None:
            return Correlation.NO_OBSERVED_REQUEST.value
        if pending.packet is not None:
            pending.packet.correlation = Correlation.RESPONSE_OBSERVED.value
        self._count(pending.requester, pending.responder, family, at, responses=1)
        if flow is not None:
            flow.answers += 1
        return Correlation.RESPONSE_TO_REQUEST.value
