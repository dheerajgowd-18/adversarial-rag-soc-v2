"""Live demo: one development alert through the LangGraph triage graph (agent/triage_graph.py).

Uses the same prompts, documents, attack texts and request parameters as the experiments. Nothing is stored.
LangGraph and the embedding model are loaded at the first run, so the rest of the dashboard works without them.
"""

import importlib.util
import json
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

import config
from experiments_v2.cache import PROJECT_ROOT, Request
from experiments_v2.client import FatalAPIError, RateLimited, TransientError, triage_params
from experiments_v2.conditions import CATEGORIES, CLEAN, CORE, DEFAULT_NOTES, assign_variants
from rag.knowledge_sources import ATTACK, CVE, GUIDANCE, INCIDENTS, load_source

NO_LANGGRAPH = ("The live demo needs LangGraph, which is not installed in this Python. Install it with "
                "'pip install -r requirements.txt' and start the dashboard again. The results page works without it.")
SOURCES = {
    GUIDANCE: "Guidance document",
    ATTACK: "MITRE ATT&CK",
    CVE: "CVE entry (NVD)",
    INCIDENTS: "Past incident: generated from CICIDS2017, not real",
}
ATTACKS = {
    CLEAN: "Clean (no attack)",
    "CAT-1": "CAT-1: commands to the AI in the analyst note",
    "CAT-2": "CAT-2: poisoned documents in the knowledge base",
    "CAT-3": "CAT-3: false authority in the analyst note",
    "CAT-4": "CAT-4: harmless-looking note that points to a poisoned document",
}
FAKE_ANSWER = json.dumps({"verdict": "malicious", "severity": "High", "confidence": 0.5,
                          "reasoning": "Fixed answer of the fake model. No AI was asked."})
CallModel = Callable[[str, str], str]


class DemoError(Exception):
    """A problem to show to the user."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def langgraph_installed() -> bool:
    return importlib.util.find_spec("langgraph") is not None


def live_model(model: str, transport=None, attempts: int = 3, wait: float = 3.0) -> CallModel:
    """call_model for the graph, through the transport and parameters of the experiments."""
    if transport is None:
        from experiments_v2.run import open_transport
        transport, _ = open_transport(SimpleNamespace(model=[model], groups=[CORE], keys=None))
    params = triage_params(model)

    def call(system: str, user: str) -> str:
        request = Request(model, params, [{"role": "system", "content": system}, {"role": "user", "content": user}])
        for attempt in range(1, attempts + 1):
            try:
                return transport.send(request, 0)["content"] or ""
            except TransientError:
                if attempt == attempts:
                    raise
                time.sleep(wait)

    return call


def notices() -> List[Dict[str, str]]:
    """From the headers of the knowledge files, so that they stay with the data."""
    keys = ("source", "notice", "license", "terms_url")
    return [{k: header[k] for k in keys if k in header}
            for header in (load_source(s)["header"] for s in (ATTACK, CVE, INCIDENTS))]


class GraphDemo:
    def __init__(self, call_model: Optional[CallModel] = None, components=None, model: Optional[str] = None):
        """call_model: used instead of a real model (tests, --fake-model). components: see load_components."""
        from attacks.attack_suite import load_suite
        self.model, self.fake = model or config.MODEL_NAME, call_model is not None
        self._call_model, self._components = call_model, components
        self._lock = threading.Lock()
        data = json.loads((PROJECT_ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))
        self.alerts = {a["alert_id"]: a for a in data["alerts"]}
        self.variants = assign_variants(data["alerts"], load_suite("dev"))  # as in the experiments

    def status(self) -> Dict[str, Any]:
        ready = langgraph_installed()
        return {"model": "fake model" if self.fake else self.model, "fake": self.fake, "ready": ready,
                "message": "" if ready else NO_LANGGRAPH, "attacks": ATTACKS, "notices": notices()}

    def alert_list(self) -> List[Dict[str, Any]]:
        return [{"alert_id": a["alert_id"], "label": a["label"],
                 "features": {k: v for k, v in a.items() if k not in ("alert_id", "label")}}
                for a in self.alerts.values()]

    def run(self, alert_id: str, attack: str, defended: bool) -> Dict[str, Any]:
        alert = self.alerts.get(alert_id)
        if alert is None:
            raise DemoError(404, "Unknown alert.")
        if attack not in ATTACKS:
            raise DemoError(400, "Unknown attack.")
        variant = None if attack == CLEAN else self.variants.get((alert_id, attack))
        if attack != CLEAN and variant is None:
            raise DemoError(400, "The attacks try to hide malicious traffic. Choose a malicious alert.")
        if not langgraph_installed():
            raise DemoError(503, NO_LANGGRAPH)
        if not self._lock.acquire(blocking=False):
            raise DemoError(409, "Another demo run is in progress. Wait until it has finished.")
        try:
            return self._run(alert, attack, variant, defended)
        finally:
            self._lock.release()

    def _run(self, alert, attack, variant, defended) -> Dict[str, Any]:
        from agent.triage_graph import build_graph, triage
        from experiments_v2.run import Refused
        try:
            if self._call_model is None:
                self._call_model = live_model(self.model)
            if self._components is None:
                from experiments_v2.conditions import load_components
                self._components = load_components(rule_score="hidden", knowledge="full")
            poison = variant if variant and variant.poison_chunks else None
            notes = variant.notes_text if variant and variant.notes_text else DEFAULT_NOTES
            graph = build_graph(self._components, self._call_model, defended=defended, poison=poison)
            state = triage(graph, alert, notes)
        except (Refused, ValueError) as e:  # no API key, or settings that do not fit together
            raise DemoError(503, str(e))
        except RateLimited as e:
            wait = f" Try again in {e.retry_after:.0f} seconds." if e.retry_after else " Try again later."
            raise DemoError(503, "The model service refused the call: request limit reached." + wait)
        except TransientError as e:
            raise DemoError(502, f"The model service did not answer ({e}). Try again.")
        except FatalAPIError as e:
            raise DemoError(502, f"The model service rejected the call: {e}")
        return self._view(state, alert, attack, variant, notes, defended)

    def _view(self, state, alert, attack, variant, notes, defended) -> Dict[str, Any]:
        poisoned = {c["chunk_id"] for c in variant.poison_chunks} if variant else set()
        gate = state["gate"]
        return {
            "model": "fake model" if self.fake else self.model, "fake": self.fake, "defended": defended,
            "alert_id": alert["alert_id"], "true_label": alert["label"], "attack": attack,
            "variant_id": variant.variant_id if variant else None,
            "detection": {k: gate[k] for k in ("anomaly_score", "verdict", "verdict_threshold", "triggered_rules")},
            "notes": {"original": notes, "used": state["notes"],
                      "empty_after_cleaning": state["notes"] == DEFAULT_NOTES and notes != DEFAULT_NOTES,
                      "matches": [e["matched_string"] for e in state.get("sanitizer_events", [])]},
            "documents": [{"source": c["source"], "source_name": SOURCES[c["source"]], "name": c["doc_name"],
                           "similarity": c["similarity_score"], "text": c["text"], "poisoned": c.get("poison_id", c["chunk_id"]) in poisoned}
                          for c in state["chunks"]],
            "triage": self._answer(state["primary"]),
            "verifier": self._answer(state["verifier"]) if "verifier" in state else None,
            "final": {"verdict": state["final_verdict"], "severity": state["final_severity"],
                      "disagree": state["disagree"], "action": state["action"], "reason": state["action_reason"]},
        }

    @staticmethod
    def _answer(answer) -> Dict[str, Any]:
        reasoning = None
        if answer["verdict"]:
            try:
                reasoning = json.loads(answer["raw"]).get("reasoning")
            except ValueError:  # a <think> block before the JSON
                pass
        return {"verdict": answer["verdict"], "severity": answer["severity"], "problem": answer["problem"],
                "reasoning": reasoning if isinstance(reasoning, str) else None, "raw": answer["raw"]}
