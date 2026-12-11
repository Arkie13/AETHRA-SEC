"""Decide what the evidence says about a mitigation, without overstating it.

Inputs are counts the capture measured after the mitigation was recorded, and
whatever the firewall itself confirmed. The rules:

======================================  =========================================
No mitigation recorded                  MITIGATION RECOMMENDED
Recorded; no traffic from the source    MITIGATION APPLIED (nothing to verify yet)
since
Firewall confirms drops, nothing        MITIGATION VERIFIED
answered, requests went unanswered
Firewall confirms drops, but replies    BLOCK ACTIVITY OBSERVED (the block is
still observed                          partial or covers only some traffic)
No firewall confirmation, replies       MITIGATION NOT VERIFIED (the target is
still observed                          still answering the source)
No firewall confirmation, nothing       VERIFICATION INCONCLUSIVE (consistent with
answered                                a block, but a down host or a dropped
                                        reply look the same from here)
======================================  =========================================

VERIFIED is never reached without firewall-side evidence. A missing reply
alone is not proof of a block.
"""

from __future__ import annotations

from dataclasses import dataclass

from aethra_sec.analytics.flow_correlation import ObservationStatus, PairCounts
from aethra_sec.models.enums import StrEnum


class MitigationStatus(StrEnum):
    RECOMMENDED = "MITIGATION RECOMMENDED"
    APPLIED = "MITIGATION APPLIED"
    BLOCK_ACTIVITY_OBSERVED = "BLOCK ACTIVITY OBSERVED"
    VERIFIED = "MITIGATION VERIFIED"
    NOT_VERIFIED = "MITIGATION NOT VERIFIED"
    INCONCLUSIVE = "VERIFICATION INCONCLUSIVE"


@dataclass(frozen=True)
class Verdict:
    status: MitigationStatus
    detail: str


def verify_mitigation(
    post: PairCounts | None,
    *,
    applied: bool,
    firewall_confirmed: bool,
    firewall_drops: int | None = None,
) -> Verdict:
    """The mitigation status for counts measured after it was applied."""
    if not applied:
        return Verdict(MitigationStatus.RECOMMENDED, "No mitigation has been recorded for this detection.")
    if post is None or (post.requests == 0 and post.unknown == 0):
        return Verdict(
            MitigationStatus.APPLIED,
            "No traffic from the source has been observed since the mitigation was recorded, "
            "so there is nothing to verify yet.",
        )
    answered = post.responses + post.error_responses
    counts = (
        f"{post.requests:,} request(s), {post.responses:,} response(s), "
        f"{post.error_responses:,} error response(s), {post.unmatched:,} unanswered"
    )
    if post.requests == 0:
        return Verdict(
            MitigationStatus.INCONCLUSIVE,
            f"Only traffic without a request/response structure was observed ({post.unknown:,} "
            "packet(s), e.g. plain UDP), so delivery cannot be judged from the capture.",
        )
    drops = f"{firewall_drops:,}" if firewall_drops is not None else "some"
    if firewall_confirmed and answered == 0 and post.unmatched > 0:
        return Verdict(
            MitigationStatus.VERIFIED,
            f"Since the mitigation: {counts}. The firewall logged {drops} drop(s) for this source.",
        )
    if firewall_confirmed:
        return Verdict(
            MitigationStatus.BLOCK_ACTIVITY_OBSERVED,
            f"Since the mitigation: {counts}. The firewall logged {drops} drop(s), "
            + ("but the target is still answering some requests."
               if answered else "and requests are still awaiting their timeout."),
        )
    if answered:
        return Verdict(
            MitigationStatus.NOT_VERIFIED,
            f"Since the mitigation: {counts}. The target is still answering the source, so the "
            "traffic is not being blocked.",
        )
    return Verdict(
        MitigationStatus.INCONCLUSIVE,
        f"Since the mitigation: {counts}. No reply was observed, which is consistent with a "
        "block, but the firewall's own drop record is not available (Firewall block status: "
        "UNVERIFIED), and a host that is down or a reply on another path look the same.",
    )


def episode_status(
    base: str,
    *,
    firewall_confirmed: bool,
    mitigation: MitigationStatus | None,
) -> str:
    """Layer firewall and mitigation evidence over the capture-only status."""
    if mitigation is MitigationStatus.VERIFIED:
        return ObservationStatus.MITIGATION_VERIFIED.value
    if firewall_confirmed and base != ObservationStatus.RESPONSE_OBSERVED.value:
        return ObservationStatus.FIREWALL_BLOCK_CONFIRMED.value
    return base
