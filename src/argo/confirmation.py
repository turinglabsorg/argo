"""How a confirmed web finding was confirmed, and what the retest lanes did.

Reports must not present a finding the authoring session re-checked itself in
the same light as one a frozen replay or an isolated session confirmed.
"""

CLEAN = "clean_room_replay"
REVIEWER = "reviewer_only"
NONE = "inconclusive"

LABELS = {
    CLEAN: "Confirmed by clean-room replay",
    REVIEWER: "Confirmed by reviewer only",
    NONE: "Inconclusive",
}
CONFIRMED = {"reproduced", "fixed"}


def latest_retest(finding):
    retests = ((finding.get("verification") or {}).get("retests") or [])
    return retests[-1] if retests else None


def _approved(finding, verdict):
    reviews = (finding.get("verification") or {}).get("reviews") or []
    return any(entry.get("status") == "complete" and entry.get("decision") == "agree"
               and entry.get("proposed_verdict") == verdict for entry in reviews)


def confirmation_of(finding):
    """CLEAN, REVIEWER or NONE; None when the finding carries no verification at all."""
    verification = finding.get("verification") or {}
    retest = latest_retest(finding)
    if not verification and not retest:
        return None
    state = str(verification.get("state") or "").lower()
    confirmed = state in CONFIRMED or str(finding.get("status") or "").lower() == "confirmed"
    if not confirmed:
        return NONE
    if (retest or {}).get("replay", {}).get("passed"):
        return CLEAN
    verdict = state if state in CONFIRMED else "reproduced"
    return REVIEWER if _approved(finding, verdict) else NONE


def describe(finding):
    """Short evidence of what each lane did, for the report text."""
    retest = latest_retest(finding)
    parts = []
    verification = finding.get("verification") or {}
    if retest:
        replay = retest.get("replay") or {}
        if replay.get("applicable"):
            rounds = replay.get("rounds") or []
            parts.append(f"clean-room replay {'passed' if replay.get('passed') else 'failed'} "
                         f"({sum(1 for entry in rounds if entry.get('passed'))}/{len(rounds)} rounds)")
        isolated = retest.get("isolated") or {}
        if isolated.get("applicable"):
            parts.append(f"isolated assessment {isolated.get('decision')} on {isolated.get('exchange')}")
    state = str(verification.get("state") or "").lower()
    if state and _approved(finding, state):
        parts.append("reviewer agreed")
    return "; ".join(parts)
