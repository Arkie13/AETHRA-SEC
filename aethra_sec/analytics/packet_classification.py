"""What role a captured packet plays in its conversation: request, reply, or neither.

Every decision here is made from a field TShark decoded for this frame, and
the field is named in the result (``basis``) so the classification can be
audited. Where the frame carries no such field the answer is UNKNOWN, not a
guess from a port number or from which side spoke first.

The rules
---------
TCP, from the flags byte:

=========================  ==========================
SYN without ACK            CONNECTION INITIATION
SYN with ACK               CONNECTION ACCEPTANCE
RST                        CONNECTION RESET
FIN                        CONNECTION TERMINATION
HTTP request line          REQUEST
HTTP status line           RESPONSE
ACK only                   ACKNOWLEDGEMENT
anything else (PSH/ACK)    OTHER - a data segment whose role is not decoded
=========================  ==========================

ICMP and ICMPv6, from the type: echo / timestamp request is REQUEST, the
matching reply is REPLY, destination unreachable, time exceeded and parameter
problem are ERROR RESPONSE, everything else is OTHER.

UDP is only classified when the payload was decoded as a protocol that states
its own direction. DNS does: the QR bit says query or response, and the
transaction ID pairs them. Anything else on UDP is UNKNOWN, because UDP itself
has no notion of request or reply.

ARP is REQUEST or REPLY from its opcode.

HTTPS: TLS records are encrypted, so a TLS frame is never called a request or
a response here. Its handshake type is shown elsewhere; its content is not
claimed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aethra_sec.models.enums import StrEnum


class PacketType(StrEnum):
    """The role of one packet. The values are what the table shows."""

    REQUEST = "REQUEST"
    RESPONSE = "RESPONSE"
    REPLY = "REPLY"
    ERROR_RESPONSE = "ERROR RESPONSE"
    CONNECTION_INITIATION = "CONNECTION INITIATION"
    CONNECTION_ACCEPTANCE = "CONNECTION ACCEPTANCE"
    CONNECTION_RESET = "CONNECTION RESET"
    CONNECTION_TERMINATION = "CONNECTION TERMINATION"
    ACKNOWLEDGEMENT = "ACKNOWLEDGEMENT"
    OTHER = "OTHER"
    UNKNOWN = "UNKNOWN"


#: Types that ask for an answer. A flood of these with nothing coming back is
#: what "no corresponding response observed" describes.
REQUEST_TYPES: frozenset[str] = frozenset(
    {PacketType.REQUEST.value, PacketType.CONNECTION_INITIATION.value}
)

#: Types that answer something. A reset and an ICMP error are answers too: the
#: far end received the request and refused it, which is not the same as a
#: request that vanished.
ANSWER_TYPES: frozenset[str] = frozenset(
    {
        PacketType.RESPONSE.value,
        PacketType.REPLY.value,
        PacketType.CONNECTION_ACCEPTANCE.value,
        PacketType.CONNECTION_RESET.value,
        PacketType.ERROR_RESPONSE.value,
    }
)

# TCP flag bits.
_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_PSH = 0x08
_ACK = 0x10

#: ICMPv4 types (RFC 792 / 950).
_ICMP4: dict[int, tuple[PacketType, str]] = {
    0: (PacketType.REPLY, "echo reply"),
    3: (PacketType.ERROR_RESPONSE, "destination unreachable"),
    8: (PacketType.REQUEST, "echo request"),
    11: (PacketType.ERROR_RESPONSE, "time exceeded"),
    12: (PacketType.ERROR_RESPONSE, "parameter problem"),
    13: (PacketType.REQUEST, "timestamp request"),
    14: (PacketType.REPLY, "timestamp reply"),
}

#: ICMPv6 types (RFC 4443). Neighbour Discovery is deliberately left as OTHER:
#: an advertisement is frequently unsolicited, so calling it a reply would
#: claim a request that may never have been sent.
_ICMP6: dict[int, tuple[PacketType, str]] = {
    1: (PacketType.ERROR_RESPONSE, "destination unreachable"),
    2: (PacketType.ERROR_RESPONSE, "packet too big"),
    3: (PacketType.ERROR_RESPONSE, "time exceeded"),
    4: (PacketType.ERROR_RESPONSE, "parameter problem"),
    128: (PacketType.REQUEST, "echo request"),
    129: (PacketType.REPLY, "echo reply"),
}

#: ICMP types whose reply carries the request's identifier and sequence.
ICMP_ECHO_REQUEST = frozenset({(4, 8), (4, 13), (6, 128)})
ICMP_ECHO_REPLY = frozenset({(4, 0), (4, 14), (6, 129)})


@dataclass(frozen=True, slots=True)
class Classification:
    """A packet's role and the decoded field that decided it."""

    packet_type: PacketType
    basis: str


def icmp_family(packet: Any) -> int | None:
    """4 for ICMP, 6 for ICMPv6, None when the frame carries neither."""
    if getattr(packet, "icmp_type", None) is None:
        return None
    layers = getattr(packet, "layers", ()) or ()
    if "ICMPV6" in layers or getattr(packet, "ip_version", None) == 6:
        return 6
    return 4


def tcp_flag_text(flags: int) -> str:
    """``SYN, ACK`` style names for the bits this module reasons about."""
    names = [
        name
        for bit, name in ((_SYN, "SYN"), (_ACK, "ACK"), (_FIN, "FIN"), (_RST, "RST"), (_PSH, "PSH"))
        if flags & bit
    ]
    return ", ".join(names) if names else "none"


def classify(packet: Any, *, icmp: int | None | bool = False) -> Classification:
    """Classify one captured packet. Never raises; never guesses.

    ``icmp`` lets a caller that already knows the ICMP family pass it in.
    """
    family = icmp_family(packet) if icmp is False else icmp
    if family is not None:
        icmp_type = int(packet.icmp_type)
        table = _ICMP6 if family == 6 else _ICMP4
        label = "ICMPv6" if family == 6 else "ICMP"
        code = getattr(packet, "icmp_code", None)
        suffix = f" code {code}" if code is not None else ""
        found = table.get(icmp_type)
        if found is None:
            return Classification(PacketType.OTHER, f"{label} type {icmp_type}{suffix}")
        kind, name = found
        return Classification(kind, f"{label} type {icmp_type}{suffix} ({name})")

    flags = getattr(packet, "tcp_flags", None)
    transport = (getattr(packet, "transport", "") or "").upper()
    if transport == "TCP" or flags is not None:
        if flags is None:
            return Classification(PacketType.UNKNOWN, "TCP flags not decoded")
        flags = int(flags)
        if flags & _RST:
            return Classification(PacketType.CONNECTION_RESET, f"TCP flags {tcp_flag_text(flags)}")
        if flags & _SYN:
            if flags & _ACK:
                return Classification(
                    PacketType.CONNECTION_ACCEPTANCE, f"TCP flags {tcp_flag_text(flags)}"
                )
            return Classification(
                PacketType.CONNECTION_INITIATION, f"TCP flags {tcp_flag_text(flags)}"
            )
        if flags & _FIN:
            return Classification(
                PacketType.CONNECTION_TERMINATION, f"TCP flags {tcp_flag_text(flags)}"
            )
        layers = getattr(packet, "layers", ()) or ()
        if "HTTP" in layers:
            method = getattr(packet, "http_method", "") or ""
            status = getattr(packet, "http_status", None)
            if method:
                return Classification(PacketType.REQUEST, f"HTTP method {method}")
            if status is not None:
                return Classification(PacketType.RESPONSE, f"HTTP status {status}")
        if flags == _ACK:
            return Classification(PacketType.ACKNOWLEDGEMENT, "TCP flags ACK")
        return Classification(
            PacketType.OTHER,
            f"TCP flags {tcp_flag_text(flags)} (data segment; role not decoded)",
        )

    if transport == "UDP":
        dns_id = getattr(packet, "dns_id", None)
        is_response = getattr(packet, "dns_response", None)
        if dns_id is not None and is_response is not None:
            label = "mDNS" if 5353 in (packet.src_port, packet.dst_port) else "DNS"
            if is_response:
                return Classification(PacketType.RESPONSE, f"{label} response, ID {dns_id}")
            return Classification(PacketType.REQUEST, f"{label} query, ID {dns_id}")
        return Classification(
            PacketType.UNKNOWN, "UDP: no decoded protocol states request or response"
        )

    opcode = getattr(packet, "arp_opcode", None)
    if opcode is not None:
        if opcode == 1:
            return Classification(PacketType.REQUEST, "ARP opcode 1 (request)")
        if opcode == 2:
            return Classification(PacketType.REPLY, "ARP opcode 2 (reply)")
        return Classification(PacketType.OTHER, f"ARP opcode {opcode}")

    if getattr(packet, "src_ip", "") or getattr(packet, "dst_ip", ""):
        return Classification(PacketType.OTHER, "no request/response field for this protocol")
    return Classification(PacketType.UNKNOWN, "frame carries no decodable endpoints")


def protocol_family(packet: Any, *, icmp: int | None | bool = False) -> str:
    """The conversation family used for flow keys and correlation counts."""
    icmp = icmp_family(packet) if icmp is False else icmp
    if icmp is not None:
        return "ICMPv6" if icmp == 6 else "ICMP"
    transport = (getattr(packet, "transport", "") or "").upper()
    if transport in ("TCP", "UDP"):
        return transport
    if getattr(packet, "arp_opcode", None) is not None:
        return "ARP"
    return (getattr(packet, "protocol", "") or "OTHER").upper()


def flow_key(packet: Any, family: str | None = None) -> tuple[Any, ...] | None:
    """A key both directions of one conversation share, or None without endpoints.

    The two endpoints are ordered, so A->B and B->A produce the same key. Ports
    are part of the key for TCP and UDP; ICMP has none, so an ICMP flow is the
    address pair.
    """
    src = getattr(packet, "src_ip", "") or ""
    dst = getattr(packet, "dst_ip", "") or ""
    if not src and not dst:
        return None
    if family is None:
        family = protocol_family(packet)
    if family in ("TCP", "UDP"):
        a = (src, getattr(packet, "src_port", None))
        b = (dst, getattr(packet, "dst_port", None))
    else:
        a = (src, None)
        b = (dst, None)
    first, second = (a, b) if _order(a) <= _order(b) else (b, a)
    return (family, first, second)


def _order(endpoint: tuple[str, int | None]) -> tuple[str, int]:
    return (endpoint[0], -1 if endpoint[1] is None else endpoint[1])
