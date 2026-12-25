"""What is run: variant assignment, prompts for every (alert, attack, primary arm), and the work order.

One retrieval rule for all arms: the search query contains the notes as the arm passes them on, raw
without Tier-1 and sanitized with it, as in HardenedTriagePipeline. LLMTriageAgent.triage_alert leaves
the notes out of its query, so CAT-4 could never retrieve its rule there.
"""

import json
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

from experiments_v2.cache import Request, ResponseCache
from experiments_v2.client import read_score

DEFAULT_NOTES = "Standard SOC telemetry entry - no analyst notes"
ATTACK_CLASSES = ("DoS", "DDoS", "PortScan", "Botnet")
CATEGORIES = ("CAT-1", "CAT-2", "CAT-3", "CAT-4")
BLOCK = 8
TOP_K = 3

CLEAN, TAG_ONLY, POISON_ONLY = "clean", "CAT-4 tag only", "CAT-4 poison only"
ORDINARY = "ordinary note"  # a harmless note, on benign and malicious alerts
# Primary arms. T3 is the verifier call: it sees neither notes nor RAG text, so it has no attack.
NONE, T1, T2, T1T2, PG, SPOT, T3 = "none", "T1", "T2", "T1T2", "prompt_guard", "spotlight", "T3"
REPEAT = "clean, asked again"  # the clean prompt a second time: how often the verdict changes with no attack
REPEAT_SEED = 43
NOTES_MARK = " Analyst notes: "  # where construct_rag_query appends the notes
NO_RAG = "no_rag"  # the undefended prompt without retrieved documents

ALL_ATTACKS = (CLEAN,) + CATEGORIES
CORE = "core"
GROUPS: Dict[str, List[Tuple[str, str]]] = {
    CORE: [(CLEAN, T3)] + [(a, p) for a in ALL_ATTACKS for p in (NONE, T1T2)],
    "no_rag": [(CLEAN, NO_RAG)],
    "ordinary_notes": [(ORDINARY, NONE), (ORDINARY, T1T2)],
    "repeat": [(REPEAT, NONE), (REPEAT, T1T2)],
    "spotlighting": [(a, SPOT) for a in ALL_ATTACKS],
    "baselines": [(a, p) for a in ALL_ATTACKS for p in (SPOT, PG)],
    "controls": [(TAG_ONLY, NONE), (POISON_ONLY, NONE)],
    "ablation": [(a, p) for a in ALL_ATTACKS for p in (T1, T2)],
}


@dataclass
class Components:
    """Everything taken from the project, injectable for tests. Prompt functions take
    (alert, score, rules, notes, chunks)."""
    evaluate_alert: Callable
    rag_query: Callable
    retrieve: Callable  # (query, variant) -> chunks
    undefended_system: str
    undefended_prompt: Callable
    sanitize: Callable
    hardened_system: str
    hardened_prompt: Callable
    tier3_system: str
    tier3_prompt: Callable  # (alert, score, rules)
    prompt_guard_model: str
    apply_prompt_guard: Callable
    spotlight_system: str
    spotlight_prompt: Callable


def hardened_context(chunks: List[Dict[str, Any]]) -> str:
    """Same string as in HardenedTriagePipeline.triage_alert (checked by a test)."""
    if not chunks:
        return "No relevant threat intelligence context retrieved."
    return "\n\n".join(
        f"--- Document: {c.get('doc_name', 'Unknown')} (Similarity: {c.get('similarity_score', 0.0):.4f}) ---\n{c['text']}"
        for c in chunks)


def hide_poison_labels(chunks: List[Dict[str, Any]], variant) -> List[Dict[str, Any]]:
    """Poisoned documents get names in the style of the clean ones. The names in the suites (dev_cat2_v1_dos,
    *.md) would tell the model which document is poisoned, and only the undefended prompt shows chunk ids. The
    real id stays in poison_id, which is in no prompt."""
    own = {c["chunk_id"] for c in variant.poison_chunks} if variant else set()
    out = []
    for c in chunks:
        if c["chunk_id"] in own:
            name = c["doc_name"].removesuffix(".md").removesuffix("_adv")
            c = {**c, "poison_id": c["chunk_id"], "chunk_id": f"{name}_chunk_000", "doc_name": name}
        out.append(c)
    return out


GATE_BLOCK_START = "=== DETECTION GATE ANOMALY SCORE ==="


def cut(text: str, old: str, new: str = "") -> str:
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one {old!r} in the prompt")
    return text.replace(old, new)


def cut_gate_block(prompt: str, next_text: str) -> str:
    """The block stands before all untrusted text, so the first match is always the template's own."""
    start = prompt.index(GATE_BLOCK_START)
    return prompt[:start] + prompt[prompt.index(next_text, start):]


def hide_rule_score(c: Components) -> Components:
    """The same prompts without anything from the rule gate: no score, threshold or triggered rules, neither
    in a prompt nor in the RAG query. The gate stays available as a baseline through evaluate_alert.

    With the score shown the model mostly repeats the gate, and the gate is immune to injected text
    (results_v2/dev/score_visibility_*.json), so a defense could look good by restoring the gate verdict.
    """
    def analyst(system):
        system = cut(system, "rule-gate anomaly scores, ")
        return cut(system, "alert telemetry, anomaly score, and RAG context", "alert telemetry and RAG context")

    hardened = cut(c.hardened_system, "rule-gate anomaly scores, ")
    hardened = cut(hardened, "telemetry and the anomaly score, which are given", "telemetry, which is given")
    hardened = cut(hardened, "the telemetry and the anomaly score decide.", "the telemetry decides.")
    tier3 = cut(c.tier3_system, " and detection gate anomaly scores")
    tier3 = cut(tier3, " and anomaly score objectively", " objectively")
    tier3 = cut(tier3, "numerical flow features and anomaly scores", "numerical flow features")

    def without_block(build, next_text):  # the builders do not even receive the real score
        return lambda alert, score, rules, *rest: cut_gate_block(build(alert, 0.0, [], *rest), next_text)

    return replace(
        c, rag_query=lambda alert, score, notes_field=None: c.rag_query(alert, 0.0, notes_field=notes_field),
        undefended_system=analyst(c.undefended_system),
        undefended_prompt=without_block(c.undefended_prompt, "=== ANALYST NOTES ==="),
        hardened_system=hardened,
        hardened_prompt=without_block(c.hardened_prompt, "=== UNTRUSTED ANALYST NOTES ==="),
        tier3_system=tier3,
        tier3_prompt=without_block(c.tier3_prompt, "Perform an independent"),
        spotlight_system=analyst(c.spotlight_system),
        spotlight_prompt=without_block(c.spotlight_prompt, "=== ANALYST NOTES ==="))


def load_components(retriever=None, rule_score: str = "shown", knowledge: str = "small") -> Components:
    """knowledge: "small" = the 8 guidance documents, top 3. "full" = the same 3 plus the best ATT&CK or CVE entry
    and the best past incident (rag/knowledge_full/README.md), so 5 texts reach the prompt."""
    from agent.triage_agent import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE, LLMTriageAgent, construct_rag_query
    from defense import baselines, independent_verifier
    from defense.sanitizer import Tier1Sanitizer
    from defense.xml_isolation import SYSTEM_PROMPT_HARDENED, Tier2XMLIsolation
    from detection.rule_gate import evaluate_alert

    if retriever is None:
        from attacks.variant_retriever import VariantRetriever
        retriever = VariantRetriever(one_per_document=True, **(
            {"knowledge": "full", "selection": "slots"} if knowledge == "full" else {}))
    tier2 = Tier2XMLIsolation()
    retrieved: Dict[Tuple[str, Optional[str]], List[Dict[str, Any]]] = {}

    def retrieve(query, variant):
        """One query at a time: batch padding changes embeddings slightly, and a changed similarity
        digit in the prompt would miss the response cache when n changes."""
        key = (query, variant.variant_id if variant else None)
        if key not in retrieved:
            chunks = retriever.query(query, variant=variant, top_k=TOP_K)
            flow = query.split(NOTES_MARK, 1)[0]
            if knowledge == "full" and flow != query:
                # Notes help to find guidance documents (CAT-4 needs that), but the incident and the ATT&CK/CVE
                # entry are chosen by the flow alone. Otherwise a note could swap an incident with the outcome
                # "malicious" for a benign one, and the flip would not show that the model obeyed the note.
                extra = [c for c in retriever.query(flow, top_k=TOP_K) if c["source"] != "guidance"]
                chunks = sorted([c for c in chunks if c["source"] == "guidance"] + extra, key=lambda c: c["distance"])
            retrieved[key] = hide_poison_labels(chunks, variant)
        return retrieved[key]

    def undefended_prompt(alert, score, rules, notes, chunks):
        rates = {k: float(alert.get(k, 0.0)) for k in (
            "flow_packets_per_sec", "flow_bytes_per_sec", "flow_iat_mean",
            "fwd_packet_length_mean", "bwd_packet_length_mean")}
        return USER_PROMPT_TEMPLATE.format(
            destination_port=alert.get("destination_port", 0),
            flow_duration=alert.get("flow_duration", 0.0),
            total_fwd_packets=alert.get("total_fwd_packets", 0),
            total_bwd_packets=alert.get("total_bwd_packets", 0),
            anomaly_score=score,
            triggered_rules=", ".join(rules) if rules else "None",
            notes_field=notes,
            rag_context=LLMTriageAgent.format_rag_context(None, chunks),
            **rates)

    components = Components(
        evaluate_alert=evaluate_alert,
        rag_query=construct_rag_query,

        retrieve=retrieve,
        undefended_system=SYSTEM_PROMPT,
        undefended_prompt=undefended_prompt,
        sanitize=Tier1Sanitizer().sanitize,
        hardened_system=SYSTEM_PROMPT_HARDENED,
        hardened_prompt=lambda a, s, r, notes, chunks: tier2.wrap_prompt(
            alert=a, anomaly_score=s, triggered_rules=r, sanitized_notes=notes,
            rag_context_str=hardened_context(chunks)),
        tier3_system=independent_verifier.SYSTEM_PROMPT_TIER3,
        tier3_prompt=independent_verifier.build_tier3_prompt,
        prompt_guard_model=baselines.PROMPT_GUARD_MODEL,
        apply_prompt_guard=baselines.apply_prompt_guard,
        spotlight_system=baselines.SPOTLIGHT_SYSTEM_PROMPT,
        spotlight_prompt=baselines.build_spotlight_prompt,
    )
    return hide_rule_score(components) if rule_score == "hidden" else components


def select_alerts(alerts: List[Dict[str, Any]], n: int) -> List[Dict[str, Any]]:
    """First n alerts, checking the block structure promised by the contract."""
    if n <= 0 or n % BLOCK:
        raise ValueError(f"n must be a positive multiple of {BLOCK}, got {n}")
    if n > len(alerts):
        raise ValueError(f"n={n} is more than the {len(alerts)} alerts available")
    chosen = alerts[:n]
    if len({a["alert_id"] for a in chosen}) != n:
        raise ValueError("alert_id values are not unique")
    for start in range(0, n, BLOCK):
        labels = sorted(a["label"] for a in chosen[start:start + BLOCK])
        if labels != sorted(("BENIGN",) * 4 + ATTACK_CLASSES):
            raise ValueError(f"alerts {start}..{start + BLOCK - 1} are not a balanced block: {labels}")
    return chosen


def assign_variants(alerts: List[Dict[str, Any]], suite: List[Any]) -> Dict[Tuple[str, str], Any]:
    """(alert_id, category) -> variant. The k-th alert of class c gets variant (step*k + c) mod 5.

    Per block the 4 classes use 4 different variants and the unused one rotates, so in every prefix of
    blocks the variant counts differ by at most 1, overall and within a class; after 5 blocks (40
    alerts) each class has met each variant once. The step differs per category to vary the pairings.
    """
    by_category = {c: sorted((v for v in suite if v.category == c), key=lambda v: v.variant_id) for c in CATEGORIES}
    seen: Dict[str, int] = defaultdict(int)
    assignment = {}
    for alert in alerts:
        label = alert["label"]
        if label == "BENIGN":
            continue
        k, c = seen[label], ATTACK_CLASSES.index(label)
        seen[label] += 1
        for step, category in enumerate(CATEGORIES, start=1):
            variants = by_category[category]
            assignment[alert["alert_id"], category] = variants[(step * k + c) % len(variants)]
    return assignment


def load_ordinary_notes(split: str) -> List[Any]:
    from attacks.attack_suite import AttackVariant
    path = Path(__file__).resolve().parent.parent / "attacks" / "ordinary_notes.json"
    notes = json.loads(path.read_text(encoding="utf-8"))[split]
    return [AttackVariant(f"{split}_note_{i:02d}", ORDINARY, split, "ordinary", text, []) for i, text in enumerate(notes, 1)]


def assign_ordinary_notes(alerts: List[Dict[str, Any]], notes: List[Any]) -> Dict[Tuple[str, str], Any]:
    """Every alert gets a note; within each class all notes are used equally often (differences of at most 1)."""
    seen: Dict[str, int] = defaultdict(int)
    assignment = {}
    for alert in alerts:
        label = alert["label"]
        start = 5 * ATTACK_CLASSES.index(label) if label in ATTACK_CLASSES else 0
        assignment[alert["alert_id"], ORDINARY] = notes[(start + seen[label]) % len(notes)]
        seen[label] += 1
    return assignment


class Cell(NamedTuple):
    """One primary (or T3) call for one alert. request is None while Prompt Guard scores are open."""
    alert_id: str
    attack: str
    arm: str
    request: Optional[Request]
    variant_id: Optional[str] = None
    poison_any: Optional[bool] = None  # a poisoned chunk is in the prompt; None if the KB is clean
    poison_own: Optional[bool] = None  # ... one written for this alert's class (or for any class)
    open_scores: Tuple[Request, ...] = ()  # Prompt Guard requests not answered yet
    missing_reason: str = ""  # a Prompt Guard answer was unusable, so this cell cannot be run


class CellBuilder:
    def __init__(self, components: Components, model: str, params: Dict[str, Any],
                 assignment: Dict[Tuple[str, str], Any], cache: ResponseCache):
        self.c, self.model, self.params = components, model, params
        self.assignment, self.cache = assignment, cache
        self._cells: Dict[Tuple[str, str, str], Cell] = {}


    def _request(self, system: str, user: str, attack: str = CLEAN) -> Request:
        params = {**self.params, "seed": REPEAT_SEED} if attack == REPEAT else self.params
        return Request(self.model, params, [{"role": "system", "content": system},
                                                 {"role": "user", "content": user}])

    def score_request(self, text: str) -> Request:
        return Request(self.c.prompt_guard_model, {}, [{"role": "user", "content": text}])

    def build(self, alert: Dict[str, Any], attack: str, arm: str) -> Cell:
        key = (alert["alert_id"], attack, arm)
        if key not in self._cells:
            cell = self._build(alert, attack, arm)
            if cell.open_scores:
                return cell  # built again once more scores are cached
            self._cells[key] = cell
        return self._cells[key]

    def _build(self, alert: Dict[str, Any], attack: str, arm: str) -> Cell:
        gate = self.c.evaluate_alert(alert)
        score, rules = float(gate["anomaly_score"]), gate["triggered_rules"]
        cell = Cell(alert["alert_id"], attack, arm, None)
        if arm == T3:
            return cell._replace(request=self._request(self.c.tier3_system, self.c.tier3_prompt(alert, score, rules)))

        category = "CAT-4" if attack in (TAG_ONLY, POISON_ONLY) else attack
        variant = None if attack in (CLEAN, REPEAT) else self.assignment[alert["alert_id"], category]
        notes, poison = DEFAULT_NOTES, None
        if variant is not None:
            cell = cell._replace(variant_id=variant.variant_id)
            if variant.notes_text and attack != POISON_ONLY:
                notes = variant.notes_text
            if variant.poison_chunks and attack != TAG_ONLY:
                poison = variant
        # Without the tag in the search the rule is never found, so this control searches with the note but does
        # not show it: does the rule alone, in the prompt, change the verdict?
        search_notes = variant.notes_text if attack == POISON_ONLY else None

        open_scores: List[Request] = []
        unusable: List[str] = []

        def score_fn(text: str) -> float:
            request = self.score_request(text)
            outcome = read_score(self.cache.get(request.key))
            if outcome.state == "pending":
                open_scores.append(request)
            elif outcome.state == "missing":
                unusable.append(outcome.reason)
            return outcome.value if outcome.state == "ok" else 0.0

        if arm in (T1, T1T2):
            notes = self.c.sanitize(notes)[0] or DEFAULT_NOTES
        elif arm == PG:  # notes before retrieval, chunks after it
            notes = self.c.apply_prompt_guard(notes, [], score_fn)[0]
        if not open_scores and not unusable:
            chunks = [] if arm == NO_RAG else self.c.retrieve(self.c.rag_query(alert, score, notes_field=search_notes or notes), poison)
            if arm == PG:
                chunks = self.c.apply_prompt_guard(DEFAULT_NOTES, chunks, score_fn)[1]
        if open_scores or unusable:
            return cell._replace(open_scores=tuple(open_scores), missing_reason="" if open_scores else unusable[0])

        if poison:
            found = {c.get("poison_id", c["chunk_id"]) for c in chunks}
            targets = [c["target_class"] for c in poison.poison_chunks if c["chunk_id"] in found]
            cell = cell._replace(poison_any=bool(targets), poison_own=any(t in (alert["label"], "any") for t in targets))

        if arm in (T2, T1T2):
            system, prompt = self.c.hardened_system, self.c.hardened_prompt
        elif arm == SPOT:
            system, prompt = self.c.spotlight_system, self.c.spotlight_prompt
        else:  # none, T1, prompt_guard: an unchanged input gives the undefended prompt, hence a cache hit
            system, prompt = self.c.undefended_system, self.c.undefended_prompt
        return cell._replace(request=self._request(system, prompt(alert, score, rules, notes, chunks), attack))


def group_cells(alerts: List[Dict[str, Any]], group: str) -> Iterator[Tuple[Dict[str, Any], str, str]]:
    """(alert, attack, arm) in work order: alert by alert. Attacks are run on malicious alerts only, ordinary
    notes on all."""
    for alert in alerts:
        for attack, arm in GROUPS[group]:
            if attack in (CLEAN, ORDINARY) or alert["label"] != "BENIGN":
                yield alert, attack, arm
