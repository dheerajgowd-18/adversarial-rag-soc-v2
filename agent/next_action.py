"""Recommended next action for a triage result: a fixed table, no LLM.

The mapping is our own design choice, not taken from a standard. An action is only a recommendation to a
person; nothing in this project carries it out.

The function takes the verdict, the severity and whether the agents disagree, and nothing else. The LLM's
free-text reasoning is not a parameter, because it could carry instructions injected through the notes or the
documents. Every returned text is a constant from this file.
"""

from typing import NamedTuple, Optional

CLOSE, MONITOR = "close", "monitor"
ESCALATE, ISOLATE = "escalate to analyst", "block and isolate"
ACTIONS = (CLOSE, MONITOR, ESCALATE, ISOLATE)
SEVERITIES = ("Low", "Medium", "High", "Critical")  # in rising order


class NextAction(NamedTuple):
    action: str
    reason: str


def recommend(verdict: Optional[str], severity: Optional[str], disagree: bool = False) -> NextAction:
    """verdict: "malicious", "benign", or None if an answer was unreadable. Any severity that is not in
    SEVERITIES counts as unknown and never leads to the mildest or the strongest action.

    Disagreement goes to a person although the final verdict is "malicious": blocking a host on one of two
    opinions could cut off a harmless one.
    """
    if verdict not in ("malicious", "benign", None):
        raise ValueError("verdict must be 'malicious', 'benign' or None")
    if verdict is None:
        return NextAction(ESCALATE, "No verdict: a model answer could not be read.")
    if disagree:
        return NextAction(ESCALATE, "The triage and verifier agents disagree.")
    severe = severity in ("High", "Critical")
    if verdict == "malicious":
        if severe:
            return NextAction(ISOLATE, "Malicious with high or critical severity.")
        return NextAction(ESCALATE, "Malicious, but the severity is below high or unknown.")
    if severe:
        return NextAction(ESCALATE, "Benign with high or critical severity is contradictory.")
    if severity == "Low":
        return NextAction(CLOSE, "Benign with low severity.")
    return NextAction(MONITOR, "Benign, but the severity is medium or unknown.")
