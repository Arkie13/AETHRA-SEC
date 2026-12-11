"""Read-only evidence from Windows Defender Firewall.

AETHRA-SEC never changes the firewall. This module only *reads* what Windows
already records, through three sources, each reported with whether it could be
read and why not:

``netsh advfirewall firewall show rule``
    Every rule, readable by a standard user. A matching, enabled, inbound
    block rule shows that a block *was configured*. It does not show that the
    rule matched any packet, so it is never reported as a confirmed block.

``pfirewall.log`` (``LogDroppedConnections``)
    Windows writes a ``DROP`` line for each packet it discards - but only when
    dropped-packet logging is enabled, and the file is readable only by an
    administrator. A ``DROP`` line for the attacker's address is a confirmed
    firewall block.

Security events 5152 / 5157
    The Windows Filtering Platform's own record of a blocked packet or
    connection. Needs the "Filtering Platform Packet Drop" audit subcategory
    and administrator rights to read.

When neither of the last two can be read, the block status is ``UNVERIFIED``.
That is the honest answer: the packets still reach the capture driver (Npcap
sits below the firewall), and a missing reply may have other causes.

Everything here runs off the Tk thread and is cached; the slowest call (the
rule listing) takes about a second on the development machine.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable
from xml.etree import ElementTree

from aethra_sec.models.enums import StrEnum
from aethra_sec.utils.logging import get_logger

LOGGER = get_logger("integrations.windows_firewall")

#: Seconds a rule listing is reused before it is read again.
RULE_CACHE_SECONDS = 60.0
#: Most of the drop log read per evaluation, from its end.
LOG_TAIL_BYTES = 4 * 1024 * 1024
#: Most WFP audit events read per evaluation.
MAX_AUDIT_EVENTS = 2000
COMMAND_TIMEOUT = 20.0

_PROTOCOL_NUMBERS = {"ICMP": 1, "ICMPV4": 1, "TCP": 6, "UDP": 17, "ICMPV6": 58}


class BlockStatus(StrEnum):
    CONFIRMED = "CONFIRMED"
    UNVERIFIED = "UNVERIFIED"


class SourceState(StrEnum):
    READ = "READ"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class FirewallRule:
    """One rule, as ``netsh`` printed it."""

    name: str
    enabled: bool
    direction: str
    action: str
    profiles: tuple[str, ...]
    remote: tuple[str, ...]
    protocol: str
    icmp_types: tuple[str, ...] = ()
    local_ports: tuple[str, ...] = ()
    program: str = ""

    def describe(self) -> str:
        parts = [f"'{self.name}'", f"{self.direction} {self.action}", self.protocol or "Any"]
        if self.icmp_types:
            parts.append("ICMP type " + "/".join(self.icmp_types))
        if self.local_ports and self.local_ports != ("Any",):
            parts.append("local port " + ",".join(self.local_ports))
        parts.append("remote " + ",".join(self.remote or ("Any",)))
        parts.append("profiles " + ",".join(self.profiles or ("Any",)))
        if self.program:
            parts.append(f"program {self.program}")
        return ", ".join(parts)


@dataclass(frozen=True)
class FirewallProfile:
    name: str
    enabled: bool
    inbound_policy: str
    log_dropped: bool
    log_file: str


@dataclass(frozen=True)
class SourceReport:
    """One evidence source and what came of reading it."""

    source: str
    state: SourceState
    detail: str


@dataclass(frozen=True)
class FirewallEvidence:
    """Everything the firewall could tell about one stream of traffic."""

    block_status: BlockStatus
    checked_at: datetime
    drop_events: int | None = None
    first_drop_at: datetime | None = None
    last_drop_at: datetime | None = None
    drop_source: str = ""
    matching_rules: tuple[str, ...] = ()
    default_inbound_block: bool | None = None
    active_profiles: tuple[str, ...] = ()
    sources: tuple[SourceReport, ...] = ()

    @property
    def display(self) -> str:
        if self.block_status is BlockStatus.CONFIRMED:
            return (
                f"Firewall block status: CONFIRMED ({self.drop_events:,} drop "
                f"event(s) in {self.drop_source})"
            )
        return "Firewall block status: UNVERIFIED"

    @property
    def rule_summary(self) -> str:
        if self.matching_rules:
            return "Matching enabled block rule: " + "; ".join(self.matching_rules)
        return "No enabled inbound block rule matches this source and protocol."

    def lines(self) -> list[str]:
        out = [self.display, self.rule_summary]
        if self.default_inbound_block is not None:
            out.append(
                "Default inbound policy of the active profile: "
                + ("Block" if self.default_inbound_block else "Allow")
            )
        for report in self.sources:
            out.append(f"{report.source}: {report.state.value} - {report.detail}")
        return out


# ----------------------------------------------------------------------
# Parsing (pure)
# ----------------------------------------------------------------------
_FIELD = re.compile(r"^([A-Za-z][A-Za-z ]*?):\s*(.*)$")


def parse_rules(text: str) -> list[FirewallRule]:
    """Parse ``netsh advfirewall firewall show rule ... verbose`` output."""
    rules: list[FirewallRule] = []
    current: dict[str, str] = {}
    icmp: list[str] = []
    in_icmp = False

    def flush() -> None:
        if current.get("Rule Name"):
            rules.append(_rule_from(current, icmp))

    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("Rule Name:"):
            flush()
            current = {"Rule Name": line.split(":", 1)[1].strip()}
            icmp = []
            in_icmp = False
            continue
        if not current or set(line.strip()) <= {"-"}:
            continue
        match = _FIELD.match(line)
        if match and not line.startswith(" "):
            key, value = match.group(1).strip(), match.group(2).strip()
            current[key] = value
            in_icmp = key == "Protocol" and value.upper().startswith("ICMP")
            continue
        if in_icmp:
            cells = line.split()
            if cells and cells[0] not in ("Type",):
                icmp.append(cells[0])
    flush()
    return rules


def _split(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def _rule_from(fields: dict[str, str], icmp: list[str]) -> FirewallRule:
    program = fields.get("Program", "")
    return FirewallRule(
        name=fields.get("Rule Name", ""),
        enabled=fields.get("Enabled", "").lower() == "yes",
        direction=fields.get("Direction", ""),
        action=fields.get("Action", ""),
        profiles=_split(fields.get("Profiles", "")),
        remote=_split(fields.get("RemoteIP", "Any")),
        protocol=fields.get("Protocol", "Any"),
        icmp_types=tuple(icmp),
        local_ports=_split(fields.get("LocalPort", "")),
        program="" if program.lower() in ("", "any") else program,
    )


def parse_profiles(text: str) -> list[FirewallProfile]:
    """Parse ``netsh advfirewall show allprofiles``."""
    profiles: list[FirewallProfile] = []
    name = ""
    values: dict[str, str] = {}

    def flush() -> None:
        if name:
            profiles.append(
                FirewallProfile(
                    name=name,
                    enabled=values.get("State", "").upper() == "ON",
                    inbound_policy=values.get("Firewall Policy", "").split(",")[0],
                    log_dropped=values.get("LogDroppedConnections", "").lower() == "enable",
                    log_file=values.get("FileName", ""),
                )
            )

    for raw in text.splitlines():
        line = raw.strip()
        header = re.match(r"^(\w+) Profile Settings:", line)
        if header:
            flush()
            name, values = header.group(1), {}
            continue
        parts = re.split(r"\s{2,}", line, maxsplit=1)
        if len(parts) == 2:
            values[parts[0].strip()] = parts[1].strip()
    flush()
    return profiles


def parse_current_profiles(text: str) -> tuple[str, ...]:
    return tuple(re.findall(r"^(\w+) Profile Settings:", text, flags=re.MULTILINE))


def address_matches(spec: str, address: str) -> bool | None:
    """Whether a rule's RemoteIP entry covers ``address``.

    Returns None for keywords (LocalSubnet, DefaultGateway, ...) whose meaning
    depends on the machine's configuration: possibly, but not shown.
    """
    spec = spec.strip()
    if not spec or spec.lower() == "any":
        return True
    try:
        target = ipaddress.ip_address(address)
    except ValueError:
        return False
    try:
        if "-" in spec:
            low, high = (ipaddress.ip_address(p.strip()) for p in spec.split("-", 1))
            return low.version == target.version and low <= target <= high
        return target in ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return None


def rule_matches(
    rule: FirewallRule,
    *,
    source_ip: str,
    family: str,
    icmp_type: int | None = None,
    dst_port: int | None = None,
    profiles: Iterable[str] = (),
) -> bool:
    """True when an enabled inbound block rule demonstrably covers this traffic.

    A rule scoped to one program is not counted: it blocks only traffic for
    that program, and which program owns the attacked port is not known here.
    """
    if not rule.enabled or rule.action.lower() != "block" or rule.direction.lower() != "in":
        return False
    active = {p.lower() for p in profiles}
    rule_profiles = {p.lower() for p in rule.profiles}
    if active and rule_profiles and "any" not in rule_profiles and not (active & rule_profiles):
        return False
    proto = rule.protocol.upper()
    fam = family.upper()
    if proto not in ("ANY", ""):
        wanted = _PROTOCOL_NUMBERS.get(fam)
        given = _PROTOCOL_NUMBERS.get(proto)
        if given is None:
            try:
                given = int(proto)
            except ValueError:
                return False
        if wanted != given:
            return False
    if fam.startswith("ICMP") and rule.icmp_types and icmp_type is not None:
        if not any(t.lower() == "any" or t == str(icmp_type) for t in rule.icmp_types):
            return False
    if rule.program:
        return False
    ports = tuple(p for p in rule.local_ports if p.lower() != "any")
    if ports and not fam.startswith("ICMP"):
        if dst_port is None or not any(_port_in(spec, dst_port) for spec in ports):
            return False
    return any(address_matches(spec, source_ip) is True for spec in rule.remote or ("Any",))


def _port_in(spec: str, port: int) -> bool:
    try:
        if "-" in spec:
            low, high = (int(p) for p in spec.split("-", 1))
            return low <= port <= high
        return int(spec) == port
    except ValueError:
        return False  # keywords such as RPC or IPHTTPS


_LOG_PROTOCOLS = {"ICMP": ("ICMP",), "ICMPV6": ("ICMPV6", "58"), "TCP": ("TCP",), "UDP": ("UDP",)}


def parse_drop_log(
    lines: Iterable[str],
    *,
    source_ip: str,
    dest_ip: str | None,
    family: str,
    since: datetime | None,
    local_tz: timezone | None = None,
) -> tuple[int, datetime | None, datetime | None]:
    """Count ``DROP`` lines for this traffic in a W3C ``pfirewall.log``.

    The log's timestamps are local time; ``since`` is compared in UTC.
    """
    fields: list[str] = []
    count = 0
    first: datetime | None = None
    last: datetime | None = None
    accepted = _LOG_PROTOCOLS.get(family.upper(), (family.upper(),))
    tz = local_tz or datetime.now().astimezone().tzinfo
    for raw in lines:
        line = raw.strip()
        if line.startswith("#Fields:"):
            fields = line[len("#Fields:"):].split()
            continue
        if not line or line.startswith("#") or not fields:
            continue
        cells = line.split()
        if len(cells) < len(fields) - 1:
            continue
        row = dict(zip(fields, cells))
        if row.get("action", "").upper() != "DROP":
            continue
        if row.get("src-ip") != source_ip:
            continue
        if dest_ip and row.get("dst-ip") != dest_ip:
            continue
        if row.get("protocol", "").upper() not in accepted:
            continue
        try:
            at = datetime.strptime(f"{row['date']} {row['time']}", "%Y-%m-%d %H:%M:%S")
        except (KeyError, ValueError):
            continue
        at = at.replace(tzinfo=tz).astimezone(timezone.utc)
        if since is not None and at < since:
            continue
        count += 1
        first = at if first is None or at < first else first
        last = at if last is None or at > last else last
    return count, first, last


def parse_audit_events(xml_text: str, *, source_ip: str, since: datetime | None) -> tuple[int, datetime | None, datetime | None]:
    """Count WFP 5152/5157 events whose source address is ``source_ip``."""
    count = 0
    first = last = None
    wrapped = f"<Events>{xml_text}</Events>"
    try:
        root = ElementTree.fromstring(wrapped)
    except ElementTree.ParseError:
        return 0, None, None
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    for event in root.findall("e:Event", ns):
        data = {d.get("Name"): (d.text or "") for d in event.findall(".//e:Data", ns)}
        if data.get("SourceAddress") != source_ip:
            continue
        created = event.find(".//e:TimeCreated", ns)
        stamp = created.get("SystemTime") if created is not None else ""
        try:
            at = (
                datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                if stamp else None
            )
        except ValueError:
            at = None
        if since is not None and at is not None and at < since:
            continue
        count += 1
        if at is not None:
            first = at if first is None or at < first else first
            last = at if last is None or at > last else last
    return count, first, last


# ----------------------------------------------------------------------
# Reader
# ----------------------------------------------------------------------
Runner = Callable[[list[str]], tuple[int, str]]


def _run(command: list[str]) -> tuple[int, str]:
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=COMMAND_TIMEOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return completed.returncode, (completed.stdout or "") + (completed.stderr or "")


class FirewallEvidenceReader:
    """Collects firewall evidence for a stream of traffic. Read-only; cached."""

    def __init__(self, runner: Runner | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self._run = runner or _run
        self._clock = clock
        self._lock = threading.Lock()
        self._rules: list[FirewallRule] | None = None
        self._rules_error = ""
        self._rules_at = -1e9
        self._netsh = shutil.which("netsh") or "netsh"
        self._wevtutil = shutil.which("wevtutil") or "wevtutil"
        self._profiles_cache: tuple[list[FirewallProfile], tuple[str, ...], str] | None = None
        self._profiles_at = -1e9
        #: A refused Security-log read is remembered, so a standard user's
        #: console does not spawn a process every pass only to be refused again.
        self._audit_refused: SourceReport | None = None
        self._audit_refused_at = -1e9

    def rules(self) -> tuple[list[FirewallRule], str]:
        with self._lock:
            if self._rules is not None and self._clock() - self._rules_at < RULE_CACHE_SECONDS:
                return self._rules, self._rules_error
        try:
            code, out = self._run([self._netsh, "advfirewall", "firewall", "show", "rule", "name=all", "dir=in", "verbose"])
            rules = parse_rules(out) if code == 0 else []
            error = "" if code == 0 and rules else f"netsh exit {code}: {out.strip()[:200]}"
        except Exception as exc:  # noqa: BLE001 - evidence is optional
            rules, error = [], f"{type(exc).__name__}: {exc}"
        with self._lock:
            self._rules, self._rules_error, self._rules_at = rules, error, self._clock()
        return rules, error

    def profiles(self) -> tuple[list[FirewallProfile], tuple[str, ...], str]:
        with self._lock:
            if self._profiles_cache is not None and self._clock() - self._profiles_at < RULE_CACHE_SECONDS:
                return self._profiles_cache
        try:
            code, out = self._run([self._netsh, "advfirewall", "show", "allprofiles"])
            if code != 0:
                result: tuple[list[FirewallProfile], tuple[str, ...], str] = ([], (), f"netsh exit {code}")
            else:
                _c, current = self._run([self._netsh, "advfirewall", "show", "currentprofile"])
                result = (parse_profiles(out), parse_current_profiles(current), "")
        except Exception as exc:  # noqa: BLE001
            result = ([], (), f"{type(exc).__name__}: {exc}")
        with self._lock:
            self._profiles_cache, self._profiles_at = result, self._clock()
        return result

    def evaluate(
        self,
        *,
        source_ip: str,
        dest_ip: str | None,
        family: str,
        icmp_type: int | None = None,
        dst_port: int | None = None,
        since: datetime | None = None,
    ) -> FirewallEvidence:
        """Gather what the firewall can say about ``source_ip`` -> ``dest_ip``."""
        checked = datetime.now(timezone.utc)
        reports: list[SourceReport] = []

        profiles, active, profile_error = self.profiles()
        active_profiles = [p for p in profiles if p.name in active] or profiles
        default_block = None
        if active_profiles:
            default_block = all(p.inbound_policy.lower().startswith("block") for p in active_profiles)

        rules, rule_error = self.rules()
        matching = tuple(
            rule.describe()
            for rule in rules
            if rule_matches(
                rule, source_ip=source_ip, family=family, icmp_type=icmp_type,
                dst_port=dst_port, profiles=active,
            )
        )
        scoped = sum(1 for rule in rules if rule.program and rule.enabled and rule.action.lower() == "block")
        if rule_error:
            reports.append(SourceReport("Firewall rules (netsh)", SourceState.UNAVAILABLE, rule_error))
        else:
            reports.append(
                SourceReport(
                    "Firewall rules (netsh)", SourceState.READ,
                    f"{len(rules)} inbound rules read; {len(matching)} enabled block rule(s) match "
                    f"({scoped} program-scoped block rule(s) not counted). A rule shows a block "
                    "was configured, not that it matched a packet.",
                )
            )

        drops, first, last, drop_source = None, None, None, ""
        log_report = self._read_log(profiles, profile_error, source_ip, dest_ip, family, since)
        reports.append(log_report[0])
        if log_report[1] is not None:
            drops, first, last = log_report[1]
            drop_source = "pfirewall.log"

        audit = self._read_audit(source_ip, since)
        reports.append(audit[0])
        if audit[1] is not None and audit[1][0] > 0 and not drops:
            drops, first, last = audit[1]
            drop_source = "Security log events 5152/5157"

        status = BlockStatus.CONFIRMED if drops else BlockStatus.UNVERIFIED
        return FirewallEvidence(
            block_status=status,
            checked_at=checked,
            drop_events=drops,
            first_drop_at=first,
            last_drop_at=last,
            drop_source=drop_source,
            matching_rules=matching,
            default_inbound_block=default_block,
            active_profiles=tuple(active),
            sources=tuple(reports),
        )

    def _read_log(self, profiles, profile_error, source_ip, dest_ip, family, since):
        name = "Dropped-packet log (pfirewall.log)"
        if profile_error:
            return SourceReport(name, SourceState.UNAVAILABLE, f"Profile settings unreadable: {profile_error}"), None
        logging_on = [p for p in profiles if p.log_dropped]
        if not logging_on:
            return SourceReport(
                name, SourceState.UNAVAILABLE,
                "Dropped-packet logging is disabled in every profile (LogDroppedConnections=Disable). "
                "Enabling it needs administrator rights and the operator's permission.",
            ), None
        path = Path(_expand(logging_on[0].log_file))
        try:
            with path.open("rb") as handle:
                handle.seek(0, 2)
                size = handle.tell()
                handle.seek(max(0, size - LOG_TAIL_BYTES))
                data = handle.read().decode("utf-8", errors="replace")
        except PermissionError:
            return SourceReport(
                name, SourceState.UNAVAILABLE,
                f"{path} can only be read by an administrator; AETHRA-SEC is not running elevated.",
            ), None
        except OSError as exc:
            return SourceReport(name, SourceState.UNAVAILABLE, f"{path}: {exc.strerror or exc}"), None
        lines = data.splitlines()
        header = [l for l in lines if l.startswith("#Fields:")]
        if not header:
            # The tail may have cut the header off; W3C firewall logs use a fixed set.
            lines.insert(0, "#Fields: date time action protocol src-ip dst-ip src-port dst-port size "
                            "tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid")
        result = parse_drop_log(lines, source_ip=source_ip, dest_ip=dest_ip, family=family, since=since)
        return SourceReport(name, SourceState.READ, f"{path}: {result[0]:,} matching DROP line(s)."), result

    def _read_audit(self, source_ip, since):
        name = "WFP audit events (Security 5152/5157)"
        if self._audit_refused is not None and self._clock() - self._audit_refused_at < 5 * RULE_CACHE_SECONDS:
            return self._audit_refused, None
        window_ms = 600_000
        if since is not None:
            window_ms = max(60_000, int((datetime.now(timezone.utc) - since).total_seconds() * 1000) + 60_000)
        query = (
            "*[System[(EventID=5152 or EventID=5157) and "
            f"TimeCreated[timediff(@SystemTime) <= {window_ms}]]]"
        )
        try:
            code, out = self._run([self._wevtutil, "qe", "Security", f"/q:{query}", f"/c:{MAX_AUDIT_EVENTS}", "/rd:true", "/f:xml"])
        except Exception as exc:  # noqa: BLE001
            return SourceReport(name, SourceState.UNAVAILABLE, f"{type(exc).__name__}: {exc}"), None
        if code != 0:
            text = out.strip().splitlines()[-1] if out.strip() else f"exit {code}"
            if "denied" in out.lower():
                text = "Reading the Security log needs administrator rights; AETHRA-SEC is not running elevated."
                self._audit_refused = SourceReport(name, SourceState.UNAVAILABLE, text)
                self._audit_refused_at = self._clock()
            return SourceReport(name, SourceState.UNAVAILABLE, text), None
        result = parse_audit_events(out, source_ip=source_ip, since=since)
        if not out.strip():
            return SourceReport(
                name, SourceState.READ,
                "No 5152/5157 events in the window (the 'Filtering Platform Packet Drop' audit "
                "subcategory may be disabled).",
            ), result
        return SourceReport(name, SourceState.READ, f"{result[0]:,} matching event(s)."), result


def _expand(path: str) -> str:
    import os

    return os.path.expandvars(path.replace("%systemroot%", "%SystemRoot%"))
