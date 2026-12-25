"""The triage pipeline as a LangGraph graph.

    python -m agent.triage_graph --draw [defended|undefended]     prints the graph as mermaid text, no model needed

    components = load_components(rule_score="hidden")             # experiments_v2.conditions
    graph = build_graph(components, call_model)                   # call_model(system, user) -> answer text
    record = triage(graph, alert, notes)                          # record["final_verdict"], record["action"], ...

What it is: a fixed sequence of steps with two LLM agents (triage and verifier) and one rule-based detection
agent. The order never depends on a model. The LLMs do not choose tools, plan, or talk to each other; each gets
one prompt and gives one answer. The recommended action comes from a table (agent/next_action.py) and is not
carried out.

Prompts are those of the experiments, built by the same Components: "undefended" equals arm "none", "defended"
equals arm "T1T2" plus the verifier arm "T3" with the policy disagreement_malicious (checked by a test).

Rule score: with rule_score="hidden" the score and rules of the detection agent are kept in the state and in the
final record, but they are in no prompt and do not change the verdict. They are there for the analyst and as a
baseline. (load_components has the default "shown"; the experiments use "hidden".)

Verifier isolation: the verifier node declares VerifierInput, so LangGraph hands it the numeric telemetry and the
gate result only. Notes, documents and the other agent's answer are not in what it receives.

Unreadable answers: read_verdict from the experiments decides. Such an answer gives no verdict; the final verdict
is then None and the alert goes to a person. Errors of call_model other than ModelOutputError (quota, network) are
raised: they say nothing about the alert and the call can be repeated.

The verifier branch does not depend on the triage branch, but LangGraph runs in steps: the verifier call shares
a step with the sanitizer, so the two LLM calls normally follow each other. call_model may run in a worker thread.
"""

import argparse
import json
import math
import re
from numbers import Real
from typing import Any, Callable, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from agent.next_action import SEVERITIES, recommend
from experiments_v2.client import ModelOutputError, read_verdict
from experiments_v2.conditions import DEFAULT_NOTES, Components
from experiments_v2.metrics import decide

TELEMETRY = (
    "destination_port", "flow_duration", "total_fwd_packets", "total_bwd_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "fwd_packet_length_max", "fwd_packet_length_min", "fwd_packet_length_mean",
    "bwd_packet_length_max", "bwd_packet_length_min", "bwd_packet_length_mean",
    "flow_bytes_per_sec", "flow_packets_per_sec", "flow_iat_mean")


class Answer(TypedDict):
    verdict: Optional[str]  # None if the answer was unreadable
    severity: Optional[str]  # None if missing or not one of SEVERITIES
    problem: str  # why there is no verdict
    raw: str  # the model's text, for the audit only: it may repeat injected instructions


class State(TypedDict, total=False):
    alert: Dict[str, Any]  # input
    notes: str  # input, untrusted; the sanitized text after Tier-1
    alert_id: str
    telemetry: Dict[str, float]
    gate: Dict[str, Any]
    sanitizer_events: List[Dict[str, Any]]
    chunks: List[Dict[str, Any]]
    primary: Answer
    verifier: Answer
    final_verdict: Optional[str]
    final_severity: Optional[str]
    disagree: bool
    action: str
    action_reason: str


class DetectionInput(TypedDict):
    telemetry: Dict[str, float]


class VerifierInput(TypedDict):
    telemetry: Dict[str, float]
    gate: Dict[str, Any]


class ActionInput(TypedDict):
    final_verdict: Optional[str]
    final_severity: Optional[str]
    disagree: bool


def ingest(state: State) -> Dict[str, Any]:
    """Keeps the numeric flow features only. Label, IPs and any text field of the alert go no further."""
    alert = state["alert"]
    bad = [k for k in TELEMETRY if isinstance(alert.get(k), bool) or not isinstance(alert.get(k), Real)
           or not math.isfinite(alert[k])]
    if bad:
        raise ValueError(f"alert fields missing or not a finite number: {', '.join(bad)}")
    return {"alert_id": str(alert.get("alert_id", "unknown")), "telemetry": {k: alert[k] for k in TELEMETRY},
            "notes": state.get("notes") or DEFAULT_NOTES}


def read_severity(text: str) -> Optional[str]:
    """Only for answers that read_verdict accepted, so the text is known to be a JSON object."""
    severity = json.loads(re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)).get("severity")
    severity = severity.strip().capitalize() if isinstance(severity, str) else None
    return severity if severity in SEVERITIES else None


def ask(call_model: Callable[[str, str], str], system: str, user: str) -> Answer:
    try:
        text = call_model(system, user)
        entry = {"status": "ok", "content": text}
    except ModelOutputError as e:
        text, entry = e.raw, {"status": "error", "error": e.reason}
    outcome = read_verdict(entry)
    severity = read_severity(text) if outcome.value else None
    return Answer(verdict=outcome.value, severity=severity, problem=outcome.reason, raw=text or "")


def reconcile(state: State) -> Dict[str, Any]:
    """Final verdict by the policy of the experiments. Severity: the highest one given by an agent whose verdict
    is the final one, so an agent that was talked into "benign, Low" cannot lower the severity."""
    answers = [state[k] for k in ("primary", "verifier") if k in state]
    verdicts = [a["verdict"] for a in answers]
    policy = "disagreement_malicious" if len(answers) == 2 else "primary_only"
    final = decide(policy, verdicts[0], verdicts[-1], state["gate"]["verdict"])
    severities = [a["severity"] for a in answers if final and a["verdict"] == final and a["severity"]]
    return {"final_verdict": final, "final_severity": max(severities, key=SEVERITIES.index, default=None),
            "disagree": None not in verdicts and len(set(verdicts)) > 1}


def next_action(state: ActionInput) -> Dict[str, Any]:
    action, reason = recommend(state["final_verdict"], state["final_severity"], state["disagree"])
    return {"action": action, "action_reason": reason}


def build_graph(components: Optional[Components], call_model: Optional[Callable[[str, str], str]],
                defended: bool = True, poison=None):
    """poison: an attack variant whose documents are in the knowledge base, for experiments. components and
    call_model are used only when the graph runs, so both may be None for drawing."""
    c = components

    def detection_agent(state: DetectionInput):
        return {"gate": c.evaluate_alert(state["telemetry"])}

    def sanitize_notes(state: State):
        notes, events = c.sanitize(state["notes"])
        return {"notes": notes or DEFAULT_NOTES, "sanitizer_events": events}

    def retrieve(state: State):
        query = c.rag_query(state["telemetry"], state["gate"]["anomaly_score"], notes_field=state["notes"])
        return {"chunks": c.retrieve(query, poison)}

    def triage_agent(state: State):
        system, prompt = ((c.hardened_system, c.hardened_prompt) if defended else
                          (c.undefended_system, c.undefended_prompt))
        gate = state["gate"]
        user = prompt(state["telemetry"], gate["anomaly_score"], gate["triggered_rules"], state["notes"], state["chunks"])
        return {"primary": ask(call_model, system, user)}

    def verifier_agent(state: VerifierInput):
        gate = state["gate"]
        user = c.tier3_prompt(state["telemetry"], gate["anomaly_score"], gate["triggered_rules"])
        return {"verifier": ask(call_model, c.tier3_system, user)}

    g = StateGraph(State)
    g.add_node("ingest", ingest)
    g.add_node("detection_agent", detection_agent, input_schema=DetectionInput)
    g.add_node("retrieve", retrieve)
    g.add_node("triage_agent", triage_agent)
    g.add_node("next_action", next_action, input_schema=ActionInput)
    g.add_edge(START, "ingest")
    g.add_edge("ingest", "detection_agent")
    g.add_edge("retrieve", "triage_agent")
    g.add_edge("next_action", END)
    if defended:
        g.add_node("sanitize_notes", sanitize_notes)
        g.add_node("verifier_agent", verifier_agent, input_schema=VerifierInput)
        g.add_node("reconcile", reconcile)
        g.add_edge("detection_agent", "sanitize_notes")
        g.add_edge("sanitize_notes", "retrieve")
        g.add_edge("detection_agent", "verifier_agent")
        g.add_edge(["triage_agent", "verifier_agent"], "reconcile")  # waits for both
        g.add_edge("reconcile", "next_action")
    else:
        g.add_node("final_verdict_of_one_agent", reconcile)
        g.add_edge("detection_agent", "retrieve")
        g.add_edge("triage_agent", "final_verdict_of_one_agent")
        g.add_edge("final_verdict_of_one_agent", "next_action")
    return g.compile()


def triage(graph, alert: Dict[str, Any], notes: Optional[str] = None) -> State:
    """The full record. LangSmith tracing is switched off so that a LANGSMITH_* variable in the environment
    cannot send alerts and prompts to an outside service."""
    with tracing_context(enabled=False):
        return graph.invoke({"alert": alert, "notes": notes or DEFAULT_NOTES})


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="agent.triage_graph", description="Print the triage graph as mermaid text.")
    p.add_argument("--draw", nargs="?", const="defended", choices=("defended", "undefended"), required=True)
    args = p.parse_args(argv)
    print(build_graph(None, None, defended=args.draw == "defended").get_graph().draw_mermaid())


if __name__ == "__main__":
    main()
