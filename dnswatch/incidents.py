"""Alert transitions and notification priority shared by the worker and Web API."""

from typing import NamedTuple


ALERT_RANK = {"low": 1, "fault": 2, "medium": 3, "high": 4}
SEVERITIES = frozenset((*ALERT_RANK, "normal", "unknown"))
DEFAULT_CONFIRMATIONS = 2
HIGH_RECOVERY_REFERENCES = 2


class Transition(NamedTuple):
    action: str
    signature: str | None
    count: int


def advance_alert(severity, signature, previous_signature, previous_count,
                  peak_severity, reference_count, confirmations):
    """Determine the next incident action without touching storage."""
    if severity == "unknown":
        return Transition("wait", None, 0)
    if severity == "normal":
        if peak_severity is None or (peak_severity == "high" and reference_count < HIGH_RECOVERY_REFERENCES):
            return Transition("wait", None, 0)
        count = previous_count + 1 if previous_signature == "recovery" else 1
        if count >= confirmations:
            return Transition("recover", None, 0)
        return Transition("wait", "recovery", count)

    count = previous_count + 1 if previous_signature == signature else 1
    if severity != "high" and count < confirmations:
        return Transition("wait", signature, count)
    if peak_severity is None:
        return Transition("open", signature, count)
    if ALERT_RANK[severity] > ALERT_RANK[peak_severity]:
        return Transition("escalate", signature, count)
    return Transition("update", signature, count)
