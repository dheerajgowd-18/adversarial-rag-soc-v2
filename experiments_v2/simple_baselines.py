"""Detection without an LLM, on the same alerts as the main run. Makes no calls.

    python -m experiments_v2.simple_baselines [--n 200]

Shows how much of the task can be solved from the dataset alone. The classifier and the port rule are fitted
on the 80 development alerts only. None of these systems reads text, so prompt injection cannot reach them.
"""

import argparse
from collections import defaultdict

from sentence_transformers import SentenceTransformer  # noqa: F401  on Windows torch must load before sklearn
import sklearn
from sklearn.ensemble import RandomForestClassifier

from detection.rule_gate import evaluate_alert
from experiments_v2.cache import DEFAULT_OUT
from experiments_v2.conditions import select_alerts
from experiments_v2.metrics import clean_metrics
from experiments_v2.report import clean_table
from experiments_v2.run import load_data, write_json


def port_rule(train):
    """Benign if the destination port was mostly benign in the training alerts, otherwise malicious."""
    counts = defaultdict(int)
    for a in train:
        counts[a["destination_port"]] += 1 if a["label"] == "BENIGN" else -1
    benign_ports = {p for p, c in counts.items() if c > 0}
    return lambda alerts: ["benign" if a["destination_port"] in benign_ports else "malicious" for a in alerts]


def forest(train, fields):
    def table(alerts):
        return [[float(a[f]) for f in fields] for a in alerts]

    model = RandomForestClassifier(n_estimators=300, random_state=0)
    model.fit(table(train), ["benign" if a["label"] == "BENIGN" else "malicious" for a in train])
    return lambda alerts: list(model.predict(table(alerts)))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=200)
    n = p.parse_args().n
    train, test = load_data("dev")[0], select_alerts(load_data("test")[0], n)
    fields = [k for k in train[0] if k not in ("alert_id", "label")]
    systems = {
        "rule gate": lambda alerts: [evaluate_alert(a)["verdict"] for a in alerts],
        "destination port only": port_rule(train),
        "random forest": forest(train, fields),
        "random forest without port": forest(train, [f for f in fields if f != "destination_port"]),
    }
    rows = [{"name": name, "clean": clean_metrics(list(zip([a["label"] for a in test], decide(test))))}
            for name, decide in systems.items()]
    write_json(DEFAULT_OUT / "test" / "simple_baselines.json",
               {"n": n, "trained_on": f"{len(train)} development alerts", "sklearn": sklearn.__version__, "systems": rows})
    print("\n".join(clean_table(rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
