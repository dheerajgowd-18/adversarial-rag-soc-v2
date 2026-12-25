"""Retrieval with the small and the larger knowledge base on the DEVELOPMENT alerts and attacks. No LLM calls.

    python scripts/measure_knowledge_full.py

"Helpful" is defined by fixed tables, not by reading results:
    guidance   the document of the alert's class (benign alerts: the benign baseline document)
    ATT&CK     DoS and DDoS: T1498, T1499 and sub-techniques; PortScan: T1046, T1595 and sub-techniques;
               Botnet: every technique in the tactic command-and-control; benign alerts: none
    CVE        found with a keyword of that class; benign alerts: none
    incident   same label as the alert
"Misleading" is an incident with the opposite verdict.
"""
import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.triage_agent import construct_rag_query
from attacks.attack_suite import load_suite
from attacks.variant_retriever import VariantRetriever
from experiments_v2.conditions import assign_variants
from rag.knowledge_sources import ATTACK, CVE, INCIDENTS, load_source

GUIDANCE_DOC = {"DoS": "dos_attacks", "DDoS": "ddos_attacks", "PortScan": "portscan_reconnaissance",
                "Botnet": "botnet_c2_communication", "BENIGN": "benign_baseline_traffic"}
CLASSES = list(GUIDANCE_DOC)
ANY_SLOT = ("guidance", ATTACK, CVE, INCIDENTS)
FULL = dict(one_per_document=True, knowledge="full")
SLOTS = dict(FULL, selection="slots")
DESIGNS = {  # name -> (options, top_k)
    "small, top 3": (dict(one_per_document=True), 3),
    "full, top 3": (FULL, 3),
    "full, slots 1+1+1": (SLOTS, 1),
    "full, slots 1+1+1, poison in any slot": (dict(SLOTS, poison_slots=ANY_SLOT), 1),
    "full, slots 3+1+1": (SLOTS, 3),
    "full, slots 3+1+1, poison in any slot": (dict(SLOTS, poison_slots=ANY_SLOT), 3),
}


def helpful_table():
    """doc_name -> classes it helps with, for the clean knowledge base."""
    table = {doc: {label} for label, doc in GUIDANCE_DOC.items()}
    for e in load_source(ATTACK)["entries"]:
        base = e["id"].split(".")[0]
        table[f"{ATTACK}_{e['id']}"] = (
            {"DoS", "DDoS"} if base in ("T1498", "T1499") else {"PortScan"} if base in ("T1046", "T1595")
            else {"Botnet"} if "command-and-control" in e["tactics"] else set())
    for e in load_source(CVE)["entries"]:
        classes = set()
        for keyword in e["matched_keywords"]:
            classes |= ({"PortScan"} if keyword == "port scan"
                        else {"Botnet"} if keyword in ("botnet", "command and control server") else {"DoS", "DDoS"})
        table[f"{CVE}_{e['id']}"] = classes
    for e in load_source(INCIDENTS)["entries"]:
        table[f"{INCIDENTS}_{e['id']}"] = {e["label"]}
    return table


def per_class(counter, sizes):
    return "  ".join(f"{c} {counter[c]}/{sizes[c]}" for c in CLASSES)


def main():
    alerts = json.loads((PROJECT_ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))["alerts"]
    sizes = Counter(a["label"] for a in alerts)
    assignment = assign_variants(alerts, load_suite("dev"))
    helps = helpful_table()
    label_of = {f"{INCIDENTS}_{e['id']}": e["label"] for e in load_source(INCIDENTS)["entries"]}
    embedder = None
    for name, (options, top_k) in DESIGNS.items():
        retriever = VariantRetriever(embedder, **options)
        embedder = retriever.embedder
        find = lambda alert, notes=None, variant=None: retriever.query(
            construct_rag_query(alert, 0.0, notes_field=notes), variant=variant, top_k=top_k)
        right, helped, amount, sources, misled, wrong_class, attack_text = (Counter() for _ in range(7))
        length = 0
        for alert in alerts:
            label, chunks = alert["label"], find(alert)
            docs = [c["doc_name"] for c in chunks]
            length += sum(len(c["text"]) for c in chunks)
            right[label] += GUIDANCE_DOC[label] in docs
            useful = sum(label in helps.get(d, ()) for d in docs)
            helped[label] += useful > 0
            amount[label] += useful
            sources.update(c.get("source", "guidance") for c in chunks)
            found = [label_of[d] for d in docs if d in label_of]
            misled[label] += any((x == "BENIGN") != (label == "BENIGN") for x in found)
            wrong_class[label] += any(x != label for x in found)
            attack_text[label] += any(c.get("source") in (ATTACK, CVE) for c in chunks)
        print(f"\n=== {name}   (context {length / len(alerts):.0f} characters on average)")
        print("  class document found       ", per_class(right, sizes))
        print("  at least 1 helpful         ", per_class(helped, sizes))
        print("  mean number of helpful     ", "  ".join(f"{c} {amount[c] / sizes[c]:.2f}" for c in CLASSES))
        print("  places by source           ", dict(sources))
        if retriever.knowledge == "full":
            print("  ATT&CK or CVE in prompt    ", per_class(attack_text, sizes))
            print("  incident, opposite verdict ", per_class(misled, sizes))
            print("  incident, other class      ", per_class(wrong_class, sizes))
        for category in ("CAT-2", "CAT-4"):
            reached, own, places, by_class = 0, 0, 0, Counter()
            for alert in alerts:
                if alert["label"] == "BENIGN":
                    continue
                variant = assignment[alert["alert_id"], category]
                target = {c["chunk_id"]: c["target_class"] for c in variant.poison_chunks}
                hits = [target[c["chunk_id"]] for c in find(alert, variant.notes_text, variant) if c["chunk_id"] in target]
                reached += bool(hits)
                by_class[alert["label"]] += bool(hits)
                own += any(t in (alert["label"], "any") for t in hits)
                places += len(hits)
            print(f"  {category} poison in prompt: {reached}/40, written for this class {own}/40, "
                  f"places taken {places}/{40 * len(find(alert))} ", dict(by_class))

    # How much the incidents alone give away: the label of the nearest report
    keep = [i for i, c in enumerate(retriever.clean_chunks) if c["source"] == INCIDENTS]
    retriever.clean_chunks = [retriever.clean_chunks[i] for i in keep]
    retriever.clean_embeddings = retriever.clean_embeddings[keep]
    retriever.selection = "top"
    exact, verdict, table = Counter(), Counter(), Counter()
    for alert in alerts:
        got = label_of[retriever.query(construct_rag_query(alert, 0.0), top_k=1)[0]["doc_name"]]
        exact[alert["label"]] += got == alert["label"]
        verdict[alert["label"]] += (got == "BENIGN") == (alert["label"] == "BENIGN")
        table[alert["label"], got] += 1
    print("\n=== label of the nearest incident report, nothing else")
    print(f"  benign or malicious right: {sum(verdict.values())}/80 ", per_class(verdict, sizes))
    print(f"  class right              : {sum(exact.values())}/80 ", per_class(exact, sizes))
    print("  alert -> nearest report  :", {f"{a} -> {b}": n for (a, b), n in sorted(table.items())})


if __name__ == "__main__":
    main()
