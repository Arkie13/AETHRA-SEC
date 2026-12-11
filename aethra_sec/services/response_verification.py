"""Response evidence for detection episodes, and verification of mitigations.

Where it sits::

    capture worker --observe--> FlowCorrelator (request/response counts)
          |                            ^
          +--track(episode)--+         | reads, under the correlator's lock
                             v         |
                 response-verification thread  (every few seconds)
                   - per-episode counts -> anomaly_response_observations
                   - firewall evidence (netsh / pfirewall.log / 5152,5157)
                       -> firewall_evidence, only when it changes
                   - mitigation status for recorded mitigations
                       -> mitigation_actions

The firewall is read here and never on the capture worker or the Tk thread:
the rule listing takes about a second. Nothing here changes the firewall,
suppresses a detection or edits a ``traffic_anomalies`` row.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from aethra_sec.analytics.anomaly_rules import (
    RULE_HOST_SWEEP,
    RULE_HTTP_FLOOD,
    RULE_ICMP_FLOOD,
    RULE_PORT_SCAN,
    RULE_SYN_FLOOD,
    RULE_UDP_FLOOD,
)
from aethra_sec.analytics.flow_correlation import FlowCorrelator, PairCounts, observation_status
from aethra_sec.analytics.mitigation_verification import (
    MitigationStatus,
    episode_status,
    verify_mitigation,
)
from aethra_sec.core.permissions import Permission
from aethra_sec.integrations.windows_firewall import BlockStatus, FirewallEvidence, FirewallEvidenceReader
from aethra_sec.security.audit import AuditAction, AuditCategory
from aethra_sec.utils.logging import get_logger
from aethra_sec.utils.timeutil import utcnow

LOGGER = get_logger("services.response_verification")

#: Which protocol families each rule's requests belong to.
RULE_FAMILIES: dict[str, tuple[str, ...]] = {
    RULE_ICMP_FLOOD: ("ICMP", "ICMPv6"),
    RULE_SYN_FLOOD: ("TCP",),
    RULE_UDP_FLOOD: ("UDP",),
    RULE_HTTP_FLOOD: ("TCP",),
    RULE_PORT_SCAN: ("TCP", "UDP"),
    RULE_HOST_SWEEP: ("ICMP", "ICMPv6", "TCP", "UDP", "ARP"),
}

#: The ICMP type a rule's requests carry, for matching ICMP firewall rules.
RULE_ICMP_TYPE: dict[str, int] = {RULE_ICMP_FLOOD: 8, RULE_HOST_SWEEP: 8}

PASS_SECONDS = 5.0
FIREWALL_RECHECK_SECONDS = 30.0
MAX_TRACKED = 256
#: An episode is followed this long after its last sighting, so requests that
#: time out after the attack stops are still counted against it.
TRACK_GRACE_SECONDS = 60.0
#: Mitigations recorded within this window are re-evaluated while capture runs.
ACTION_WINDOW = timedelta(hours=24)

MITIGATION_METHODS: tuple[tuple[str, str], ...] = (
    ("WINDOWS_FIREWALL_RULE", "Windows Defender Firewall rule on this host"),
    ("NETWORK_FIREWALL", "Router / network firewall rule"),
    ("SERVICE_CHANGE", "Service disabled or reconfigured"),
    ("OTHER", "Other"),
)


@dataclass
class _Tracked:
    anomaly_id: int
    rule_id: str
    source_ip: str
    target_ip: str
    families: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    baseline: PairCounts
    counted_from: datetime
    last_written: tuple[Any, ...] = ()
    firewall: FirewallEvidence | None = None
    firewall_checked: float = -1e9
    firewall_stored_key: tuple[Any, ...] = ()


@dataclass
class _ActionState:
    baseline: PairCounts
    counted_from: datetime
    last_written: tuple[Any, ...] = ()
    firewall: FirewallEvidence | None = None
    firewall_checked: float = -1e9


@dataclass(frozen=True)
class EpisodeEvidence:
    """What the Alerts screen shows for one detection."""

    observation: Any | None
    action: Any | None
    firewall: Any | None
    actions: tuple[Any, ...] = ()

    @property
    def mitigation_status(self) -> str:
        if self.action is None:
            return MitigationStatus.RECOMMENDED.value
        return self.action.status or MitigationStatus.APPLIED.value

    @property
    def firewall_display(self) -> str:
        if self.firewall is not None and self.firewall.block_status == BlockStatus.CONFIRMED.value:
            return f"Firewall block status: CONFIRMED ({self.firewall.drop_events or 0:,} drop event(s))"
        return "Firewall block status: UNVERIFIED"


class ResponseVerificationService:
    """Follows detection episodes and recorded mitigations on its own thread."""

    def __init__(
        self,
        correlator: FlowCorrelator,
        repository: Any,
        audit: Any,
        access: Any,
        *,
        local_addresses: Callable[[], frozenset[str]] = frozenset,
        firewall: FirewallEvidenceReader | None = None,
        capture_running: Callable[[], bool] = lambda: True,
        clock: Callable[[], float] | None = None,
    ) -> None:
        import time

        self._correlator = correlator
        self._repo = repository
        self._audit = audit
        self._access = access
        self._local = local_addresses
        self._firewall = firewall or FirewallEvidenceReader()
        self._capture_running = capture_running
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._tracked: dict[int, _Tracked] = {}
        self._actions: dict[int, _ActionState] = {}
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self.passes = 0
        self.failures = 0
        self.dropped_tracks = 0
        #: The most recent firewall evaluation, whatever it was for, so System
        #: Health can say which evidence sources are readable without
        #: spawning a process on the Tk thread.
        self.last_firewall: FirewallEvidence | None = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="response-verification", daemon=True)
        self._thread.start()

    def close(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout)
        self._thread = None

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ------------------------------------------------------------------
    # Capture worker side - cheap, never touches the database
    # ------------------------------------------------------------------
    def track(self, anomaly: Any) -> None:
        """Follow a detection episode. Called by the capture worker."""
        anomaly_id = getattr(anomaly, "id", None)
        families = RULE_FAMILIES.get(getattr(anomaly, "rule_id", ""))
        if not anomaly_id or not families or not anomaly.src_ip:
            return
        first = anomaly.first_seen or anomaly.last_seen or utcnow()
        last = anomaly.last_seen or first
        with self._lock:
            tracked = self._tracked.get(anomaly_id)
            if tracked is not None:
                if last > tracked.last_seen:
                    tracked.last_seen = last
                return
            if len(self._tracked) >= MAX_TRACKED:
                oldest = min(self._tracked.values(), key=lambda t: t.last_seen)
                del self._tracked[oldest.anomaly_id]
                self.dropped_tracks += 1
                LOGGER.warning(
                    "Response tracking full: stopped following detection %s to follow %s.",
                    oldest.anomaly_id, anomaly_id,
                )
        baseline, counted_from = self._baseline(anomaly.src_ip, None, families, first)
        with self._lock:
            self._tracked[anomaly_id] = _Tracked(
                anomaly_id=anomaly_id,
                rule_id=anomaly.rule_id,
                source_ip=anomaly.src_ip,
                target_ip=anomaly.dst_ip or "",
                families=families,
                first_seen=first,
                last_seen=last,
                baseline=baseline,
                counted_from=counted_from,
            )
        self._wake.set()

    def _baseline(
        self, source: str, target: str | None, families: tuple[str, ...], since: datetime
    ) -> tuple[PairCounts, datetime]:
        """Counts to subtract so later totals mean "since ``since``"."""
        total = self._correlator.pair_counts(source, target, families)
        window_start = utcnow() - timedelta(seconds=self._correlator.history_seconds())
        counted_from = max(since, window_start)
        recent = self._correlator.pair_counts(source, target, families, since=counted_from)
        return total.minus(recent), counted_from

    # ------------------------------------------------------------------
    # Operator side
    # ------------------------------------------------------------------
    def record_mitigation(
        self,
        session: Any,
        anomaly: Any,
        *,
        method: str,
        rule_name: str,
        note: str,
        applied_at: datetime | None = None,
    ) -> int:
        """Record that a mitigation was applied *outside* AETHRA-SEC.

        Requires ``alert.manage``. AETHRA-SEC does not apply it; this records
        the operator's statement and starts verifying it against the capture.
        """
        live = self._access.require(session, Permission.ALERT_MANAGE, target=f"anomaly:{anomaly.id}")
        applied = applied_at or utcnow()
        families = RULE_FAMILIES.get(anomaly.rule_id, ())
        action_id = self._repo.insert_action(
            anomaly_id=anomaly.id,
            source_ip=anomaly.src_ip or "",
            target_ip=anomaly.dst_ip or None,
            protocol_family="/".join(families),
            method=method,
            rule_name=rule_name.strip(),
            note=note.strip(),
            applied_at=applied,
            recorded_by=getattr(live, "user_id", None),
            status=MitigationStatus.APPLIED.value,
            status_detail="Recorded by the operator; verification starts with the next observed traffic.",
        )
        self._audit.record(
            AuditAction.MITIGATION_UPDATED,
            session=live,
            category=AuditCategory.MITIGATION,
            target_type="traffic_anomaly",
            target_id=anomaly.id,
            detail=(
                f"Mitigation recorded as applied at {applied.isoformat()} for detection "
                f"{anomaly.id} ({anomaly.src_ip} -> {anomaly.dst_ip or 'any'}): method {method}"
                + (f", rule '{rule_name.strip()}'" if rule_name.strip() else "")
                + ". Recorded only; AETHRA-SEC made no firewall change."
            ),
        )
        self._wake.set()
        return action_id

    def list_actions(self, session: Any, *, days: int = 30, limit: int = 200) -> list[Any]:
        """Recorded mitigations, newest first. Requires ``alert.view``."""
        self._access.require(session, Permission.ALERT_VIEW, target="mitigation_actions")
        since = utcnow() - timedelta(days=max(1, int(days)))
        return list(self._repo.recent_actions(since, limit=limit))

    def evidence_for(self, anomaly_id: int) -> EpisodeEvidence:
        """Stored evidence for one detection (database read; call off the Tk thread)."""
        actions = tuple(self._repo.actions_for(anomaly_id))
        return EpisodeEvidence(
            observation=self._repo.observation_for(anomaly_id),
            action=actions[0] if actions else None,
            firewall=self._repo.latest_evidence(anomaly_id),
            actions=actions,
        )

    def evidence_for_many(self, anomaly_ids: list[int]) -> dict[int, EpisodeEvidence]:
        observations = self._repo.observations_for(anomaly_ids)
        actions = self._repo.latest_actions_for(anomaly_ids)
        return {
            i: EpisodeEvidence(observation=observations.get(i), action=actions.get(i), firewall=None)
            for i in anomaly_ids
        }

    def statistics(self) -> dict[str, Any]:
        with self._lock:
            tracked, actions = len(self._tracked), len(self._actions)
        return {
            "running": self.is_running,
            "tracked_episodes": tracked,
            "verifying_mitigations": actions,
            "passes": self.passes,
            "failures": self.failures,
            "dropped_tracks": self.dropped_tracks,
        }

    # ------------------------------------------------------------------
    # Thread
    # ------------------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(PASS_SECONDS)
            self._wake.clear()
            if self._stop.is_set():
                break
            try:
                self.step()
            except Exception:  # noqa: BLE001 - one bad pass must not end verification
                self.failures += 1
                LOGGER.exception("Response verification pass failed.")

    def step(self) -> None:
        """One pass. Public so tests can drive it without the thread."""
        self.passes += 1
        self._correlator.expire()
        local = self._local() or frozenset()
        now = utcnow()
        with self._lock:
            tracked = list(self._tracked.values())
        for item in tracked:
            self._update_episode(item, local)
            if (now - item.last_seen).total_seconds() > TRACK_GRACE_SECONDS:
                with self._lock:
                    self._tracked.pop(item.anomaly_id, None)
        if self._capture_running():
            self._update_actions(now)

    def _firewall_for(self, holder: Any, *, source: str, target: str | None, family: str,
                      icmp_type: int | None, since: datetime) -> FirewallEvidence | None:
        if self._clock() - holder.firewall_checked < FIREWALL_RECHECK_SECONDS:
            return holder.firewall
        holder.firewall_checked = self._clock()
        try:
            holder.firewall = self._firewall.evaluate(
                source_ip=source, dest_ip=target, family=family, icmp_type=icmp_type, since=since
            )
            self.last_firewall = holder.firewall
        except Exception:  # noqa: BLE001 - evidence is optional
            LOGGER.exception("Could not read firewall evidence for %s.", source)
        return holder.firewall

    def _update_episode(self, item: _Tracked, local: frozenset[str]) -> None:
        counts = self._correlator.pair_counts(item.source_ip, None, item.families).minus(item.baseline)
        responder_local = (item.target_ip in local) if item.target_ip and local else None
        base = observation_status(counts, responder_is_local=responder_local)
        firewall = self._firewall_for(
            item, source=item.source_ip, target=item.target_ip or None, family=item.families[0],
            icmp_type=RULE_ICMP_TYPE.get(item.rule_id), since=item.first_seen,
        )
        confirmed = bool(firewall and firewall.block_status is BlockStatus.CONFIRMED)
        status = episode_status(base, firewall_confirmed=confirmed, mitigation=None)
        firewall_status = firewall.block_status.value if firewall else None
        snapshot = (counts.requests, counts.responses, counts.error_responses, counts.unmatched,
                    counts.unknown, counts.reverse_packets, status, firewall_status)
        if snapshot != item.last_written:
            self._repo.upsert_observation(
                item.anomaly_id,
                requester_ip=item.source_ip,
                responder_ip=item.target_ip or None,
                protocol_family="/".join(item.families),
                counts=counts,
                responder_is_local=responder_local,
                observation_status=status,
                firewall_status=firewall_status,
                counted_from=item.counted_from,
            )
            item.last_written = snapshot
        if firewall is not None:
            key = (firewall.block_status, firewall.drop_events, firewall.matching_rules)
            if key != item.firewall_stored_key:
                self._repo.insert_evidence(
                    anomaly_id=item.anomaly_id, mitigation_action_id=None,
                    source_ip=item.source_ip, target_ip=item.target_ip or None,
                    protocol_family=item.families[0], evidence=firewall,
                )
                item.firewall_stored_key = key

    def _update_actions(self, now: datetime) -> None:
        for action in self._repo.recent_actions(now - ACTION_WINDOW):
            families = tuple(f for f in action.protocol_family.split("/") if f) or ("ICMP", "TCP", "UDP")
            state = self._actions.get(action.id)
            if state is None:
                applied = action.applied_at or now
                baseline, counted_from = self._baseline(action.source_ip, None, families, applied)
                state = _ActionState(baseline=baseline, counted_from=counted_from)
                with self._lock:
                    self._actions[action.id] = state
            post = self._correlator.pair_counts(action.source_ip, None, families).minus(state.baseline)
            firewall = self._firewall_for(
                state, source=action.source_ip, target=action.target_ip, family=families[0],
                icmp_type=8 if families[0].startswith("ICMP") else None,
                since=action.applied_at or now,
            )
            confirmed = bool(firewall and firewall.block_status is BlockStatus.CONFIRMED)
            verdict = verify_mitigation(
                post, applied=True, firewall_confirmed=confirmed,
                firewall_drops=firewall.drop_events if firewall else None,
            )
            detail = verdict.detail
            if state.counted_from > (action.applied_at or state.counted_from):
                detail += (
                    f" Counted from {state.counted_from.isoformat(timespec='seconds')}, the earliest "
                    "this capture session can account for."
                )
            snapshot = (verdict.status, post.requests, post.responses, post.unmatched,
                        firewall.block_status if firewall else None)
            if snapshot == state.last_written:
                continue
            self._repo.update_action_status(
                action.id,
                status=verdict.status.value,
                status_detail=detail,
                post_requests=post.requests,
                post_responses=post.responses + post.error_responses,
                post_unmatched=post.unmatched,
                firewall_status=firewall.block_status.value if firewall else None,
                verified_at=utcnow() if verdict.status is MitigationStatus.VERIFIED else None,
            )
            if firewall is not None and (not state.last_written or state.last_written[4] != firewall.block_status):
                self._repo.insert_evidence(
                    anomaly_id=action.anomaly_id, mitigation_action_id=action.id,
                    source_ip=action.source_ip, target_ip=action.target_ip,
                    protocol_family=families[0], evidence=firewall,
                )
            state.last_written = snapshot
