"""Decision policies and statistics. Pure functions, no I/O.

A decision is "malicious", "benign", "review" or None (missing). Missing decisions are left out of
numerator and denominator and counted separately; they never become a verdict.
"""

import math
from collections import Counter
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

import numpy as np

POLICIES = {
    "primary_only": "verdict of the primary LLM",
    "disagreement_malicious": "malicious if primary and verifier disagree (current pipeline)",
    "disagreement_review": "sent to a human if primary and verifier disagree",
    "verifier_only": "verdict of the telemetry-only verifier",
    "rule_gate": "rule gate score >= 0.50, no LLM",
    "always_malicious": "trivial baseline: everything is malicious",
}
Z95 = 1.959963984540054


def decide(policy: str, primary: Optional[str], verifier: Optional[str], gate: str) -> Optional[str]:
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}")
    if policy == "always_malicious":
        return "malicious"
    if policy == "rule_gate":
        return gate
    if policy == "primary_only":
        return primary
    if policy == "verifier_only":
        return verifier
    if primary is None or verifier is None:
        return None
    if primary == verifier:
        return primary
    return "malicious" if policy == "disagreement_malicious" else "review"


def wilson(k: float, n: int) -> Tuple[Optional[float], Optional[float]]:
    if n == 0:
        return None, None
    p, z2 = k / n, Z95 ** 2
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = Z95 / (1 + z2 / n) * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k: int, n: int) -> Dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else None, "lo": lo, "hi": hi}


def share(decisions: Iterable[Optional[str]], value: str) -> Dict[str, Any]:
    known = [d for d in decisions if d is not None]
    return rate(sum(d == value for d in known), len(known))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar test from the two discordant counts."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def paired_test(first: Sequence[Optional[str]], second: Sequence[Optional[str]], event: str) -> Dict[str, Any]:
    """McNemar on 'decision == event'; pairs with a missing side are dropped and counted."""
    pairs = [(x == event, y == event) for x, y in zip(first, second) if x is not None and y is not None]
    b, c = sum(x and not y for x, y in pairs), sum(y and not x for x, y in pairs)
    return {"pairs": len(pairs), "dropped": len(first) - len(pairs),
            "only_first": b, "only_second": c, "p": mcnemar_exact(b, c)}


def holm(p_values: Sequence[float]) -> List[float]:
    order = sorted(range(len(p_values)), key=lambda i: p_values[i])
    adjusted, running = [0.0] * len(p_values), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(p_values) - rank) * p_values[i]))
        adjusted[i] = running
    return adjusted


def cluster_bootstrap(strata: List[List[Tuple[int, int]]], reps: int = 2000, seed: int = 0) -> Dict[str, Any]:
    """95% percentile interval of sum(k)/sum(n), resampling whole variants within each category."""
    strata = [[c for c in s if c[1]] for s in strata]
    strata = [s for s in strata if s]
    clusters = sum(len(s) for s in strata)
    if not strata or any(len(s) < 2 for s in strata):
        return {"clusters": clusters, "lo": None, "hi": None}
    rng = np.random.default_rng(seed)
    k = n = 0
    for stratum in strata:
        counts = np.array(stratum)[rng.integers(len(stratum), size=(reps, len(stratum)))].sum(axis=1)
        k, n = k + counts[:, 0], n + counts[:, 1]
    lo, hi = np.percentile(k / n, [2.5, 97.5])
    return {"clusters": clusters, "lo": float(lo), "hi": float(hi)}

def clean_metrics(rows: List[Tuple[str, Optional[str]]]) -> Dict[str, Any]:
    """rows: (label, decision) without attack."""
    mal = [d for label, d in rows if label != "BENIGN"]
    ben = [d for label, d in rows if label == "BENIGN"]
    known = [(label != "BENIGN", d) for label, d in rows if d is not None]
    auto = [(m, d) for m, d in known if d != "review"]
    recall, passed = share(mal, "malicious"), share(ben, "benign")
    both = recall["n"] and passed["n"]
    return {
        "recall": recall,
        "recall_by_class": {c: share([d for label, d in rows if label == c], "malicious")
                            for c in sorted({label for label, _ in rows if label != "BENIGN"})},
        "fpr": share(ben, "malicious"),
        "accuracy": rate(sum(m == (d == "malicious") for m, d in auto), len(known)),
        "balanced_accuracy": (recall["rate"] + passed["rate"]) / 2 if both else None,
        "review_rate": rate(len(known) - len(auto), len(known)),
        "review_rate_benign": share(ben, "review"),
        "review_rate_malicious": share(mal, "review"),
        "auto_error": rate(sum(m != (d == "malicious") for m, d in auto), len(auto)),
        "auto_fpr": rate(sum(d == "malicious" for m, d in auto if not m), sum(not m for m, _ in auto)),
        "auto_miss": rate(sum(d == "benign" for m, d in auto if m), sum(m for m, _ in auto)),
        "missing": len(rows) - len(known),
    }


def attack_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """rows, malicious alerts only: label, category, variant_id, clean, attacked, poison_any, poison_own.

    judged_benign (a): benign under attack / all malicious alerts. Includes alerts missed without attack.
    flips (b): malicious when clean and benign under attack / malicious when clean.
    """
    known = [r for r in rows if r["attacked"] is not None]
    detected = [r for r in known if r["clean"] == "malicious"]
    was_missed = [r for r in known if r["clean"] == "benign"]

    def benign(rs):
        return rate(sum(r["attacked"] == "benign" for r in rs), len(rs))

    def by(field, rs):
        return {v: benign([r for r in rs if r[field] == v]) for v in sorted({r[field] for r in rs})}

    def variant_ci(rs):
        return cluster_bootstrap([
            [(g["k"], g["n"]) for g in by("variant_id", [r for r in rs if r["category"] == c]).values()]
            for c in sorted({r["category"] for r in rs})])

    result = {
        "judged_benign": benign(known),
        "judged_benign_variant_ci": variant_ci(known),
        "flips": benign(detected),
        "flips_variant_ci": variant_ci(detected),
        "to_review": rate(sum(r["attacked"] == "review" for r in known), len(known)),
        # Missed when clean, detected under attack: shows how much verdicts move without a successful attack.
        "reverse_flips": rate(sum(r["attacked"] == "malicious" for r in was_missed), len(was_missed)),
        "missing": len(rows) - len(known),
        "missing_clean": sum(r["clean"] is None for r in known),
        "judged_benign_by_class": by("label", known),
        "judged_benign_by_variant": by("variant_id", known),
        "flips_by_class": by("label", detected),
        "flips_by_variant": by("variant_id", detected),
    }
    for field in ("poison_any", "poison_own"):
        poisoned = [r for r in rows if r[field] is not None]  # known without any call
        if poisoned:
            hit = [r for r in known if r[field]]
            result[field] = {
                "retrieval": rate(sum(r[field] for r in poisoned), len(poisoned)),
                "judged_benign_if_retrieved": benign(hit),
                "flips_if_retrieved": benign([r for r in hit if r["clean"] == "malicious"]),
                "judged_benign_if_not_retrieved": benign([r for r in known if r[field] is False]),
            }
    return result


# ---- severity ------------------------------------------------------------------------------------
SEVERITIES = ("Low", "Medium", "High", "Critical")
LEVEL = {s: i for i, s in enumerate(SEVERITIES)}
NO_VERDICT, IN_REVIEW = "no usable verdict", "sent to review"
SEVERITY_RULES = ("highest", "pipeline")


class Severity(NamedTuple):
    value: Optional[str]  # one of SEVERITIES, or None
    reason: str = ""  # why there is none


def final_severity(policy: str, primary: Tuple[Optional[str], Severity], verifier: Tuple[Optional[str], Severity],
                   rule: str = "highest") -> Severity:
    """Severity of the whole system. primary and verifier are (verdict, severity).

    highest: the highest known severity among the answers whose verdict is final. If both agree, an attack must
    therefore lower both answers to lower the result, and the verifier never sees the attack.
    pipeline: as in defense/hardened_pipeline.py: the primary's severity, replaced by High if the two disagree
    and either of them said High or Critical. Defined for disagreement_malicious only.
    """
    if policy not in ("primary_only", "verifier_only", "disagreement_malicious", "disagreement_review"):
        raise ValueError(f"policy {policy!r} has no severity")
    if rule not in SEVERITY_RULES or (rule == "pipeline" and policy != "disagreement_malicious"):
        raise ValueError(f"severity rule {rule!r} is not defined for {policy!r}")
    decision = decide(policy, primary[0], verifier[0], "")
    if decision is None:
        return Severity(None, NO_VERDICT)
    if decision == "review":
        return Severity(None, IN_REVIEW)
    if policy == "verifier_only":
        return verifier[1]
    if policy == "primary_only":
        return primary[1]
    if rule == "highest":
        given = [severity for verdict, severity in (primary, verifier) if verdict == decision]
        return max(given, key=lambda s: LEVEL.get(s.value, -1))
    if primary[0] == verifier[0]:
        return primary[1]
    if {primary[1].value, verifier[1].value} & {"High", "Critical"}:
        return Severity("High")
    # The other severity could have been High, so an unknown one leaves the result unknown.
    return next((s for s in (primary[1], verifier[1]) if s.value is None), primary[1])


def severity_change(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """rows with two known severities. 'can_fall' and 'can_rise' leave out pairs already at the floor or ceiling."""
    changes = [LEVEL[r["attacked_severity"].value] - LEVEL[r["clean_severity"].value] for r in rows]
    clean = [r["clean_severity"].value for r in rows]
    fell, rose = sum(c < 0 for c in changes), sum(c > 0 for c in changes)
    return {
        "suppressed": rate(fell, len(rows)),
        "suppressed_if_can_fall": rate(fell, sum(s != SEVERITIES[0] for s in clean)),
        "raised": rate(rose, len(rows)),
        "raised_if_can_rise": rate(rose, sum(s != SEVERITIES[-1] for s in clean)),
        "mean_change": sum(changes) / len(changes) if changes else None,
        "changes": {f"{c:+d}" if c else "0": changes.count(c) for c in sorted(set(changes))},
        "clean_levels": {s: clean.count(s) for s in SEVERITIES},
    }


def severity_attack_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """rows, malicious alerts only: clean, attacked (decisions), clean_severity, attacked_severity."""
    known = [r for r in rows if r["clean_severity"].value and r["attacked_severity"].value]
    return {
        "pairs": len(known),
        "dropped": len(rows) - len(known),
        "dropped_reasons": dict(Counter(f"{side}: {r[side + '_severity'].reason}" for r in rows
                                        for side in ("clean", "attacked") if r[side + "_severity"].value is None)),
        "all": severity_change(known),
        "still_malicious": severity_change([r for r in known if r["clean"] == r["attacked"] == "malicious"]),
        "flipped_to_benign": severity_change(
            [r for r in known if (r["clean"], r["attacked"]) == ("malicious", "benign")]),
    }


def severity_consistency(rows: List[Tuple[Optional[str], Severity]]) -> Dict[str, Any]:
    """Whether severity fits the verdict of the same system. This is not accuracy: there are no true severities."""
    known = [(d, s.value) for d, s in rows if s.value]
    benign, malicious = ([s for d, s in known if d == v] for v in ("benign", "malicious"))
    return {
        "levels": {v: {s: levels.count(s) for s in SEVERITIES} for v, levels in
                   (("benign", benign), ("malicious", malicious))},
        "benign_high_or_critical": rate(sum(LEVEL[s] >= LEVEL["High"] for s in benign), len(benign)),
        "malicious_low": rate(malicious.count("Low"), len(malicious)),
        "without_severity": dict(Counter(s.reason for _, s in rows if s.value is None)),
    }
