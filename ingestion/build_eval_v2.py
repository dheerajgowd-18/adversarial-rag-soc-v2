"""
Builds the v2 alert sets from the raw CICIDS2017 CSVs:

    data/eval_v2_dev.json    80 alerts  (40 BENIGN + 10 per attack class) for designing and tuning defenses
    data/eval_v2_test.json  400 alerts (200 BENIGN + 50 per attack class) for the final numbers only

    python ingestion/build_eval_v2.py            build both files, then print the report
    python ingestion/build_eval_v2.py --report   print the report for the existing files

Design choices
--------------
* Alerts hold real flow features, `alert_id` and `label` only. No IP address, protocol, source port or
  timestamp is read or generated. Source file, CSV row and raw label are in header["trace"].
* Cleaning follows ingestion/ingest.py. Its filters are inline in main() and cannot be imported, so they are
  repeated in clean_frame(), and the build stops if any row count differs from data/ingestion_summary.json.
* Feature vectors (DEDUP_COLUMNS) that occur with more than one label anywhere in the raw data are removed
  with all their copies, because their ground truth is ambiguous. This is checked BEFORE deduplication:
  drop_duplicates keeps the first copy and would hide the conflict.
* Near-duplicates: two flows are near-duplicates if all 15 features are equal after rounding to 2 significant
  digits. At most one flow per near-duplicate group is used over dev + test together, and no group that
  occurs in the old 200-alert set is used. The rule does not depend on the label. Consequence: large groups
  of repeated traffic count once, so the sets are more varied than the raw traffic. Rounding has bin edges:
  two flows on either side of an edge can still be close. The report counts these (within 5 % on all features).
* DoS is stratified by subtype at 40/20/20/20 % (Hulk, GoldenEye, slowloris, Slowhttptest). In proportion
  to the data, almost 90 % would be Hulk. DoS recall is therefore not weighted by natural prevalence.
* BENIGN is stratified equally over the four files.
* Within a stratum, flows are drawn uniformly at random. Rule gate and model results play no part.
* No creation time is stored, so a rebuild gives identical files.
"""
import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ingestion.ingest import COLUMN_MAPPING, DEDUP_COLUMNS, LABEL_MAPPING, RAW_FILES

SEED = 2026
DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_PATHS = {"dev": DATA_DIR / "eval_v2_dev.json", "test": DATA_DIR / "eval_v2_test.json"}
OLD_EVAL_PATH = DATA_DIR / "eval_fixed_set.json"
SUMMARY_PATH = DATA_DIR / "ingestion_summary.json"

ATTACK_CLASSES = ["DoS", "DDoS", "PortScan", "Botnet"]
# One block of 8: any prefix of 8k alerts holds 4k BENIGN and k of each attack class.
BLOCK_PATTERN = ["BENIGN", "DoS", "BENIGN", "DDoS", "BENIGN", "PortScan", "BENIGN", "Botnet"]
INTEGER_COLUMNS = ["destination_port", "total_fwd_packets", "total_bwd_packets"]

# (raw label, source file or None for any) -> number of alerts per split
FILE_NAMES = [Path(p).name for p in RAW_FILES]
STRATA = {("BENIGN", name): {"dev": 10, "test": 50} for name in FILE_NAMES}
STRATA.update({
    ("DoS Hulk", None): {"dev": 4, "test": 20},
    ("DoS GoldenEye", None): {"dev": 2, "test": 10},
    ("DoS slowloris", None): {"dev": 2, "test": 10},
    ("DoS Slowhttptest", None): {"dev": 2, "test": 10},
    ("DDoS", None): {"dev": 10, "test": 50},
    ("PortScan", None): {"dev": 10, "test": 50},
    ("Bot", None): {"dev": 10, "test": 50},
})


# --------------------------------------------------------------------------- cleaning

def clean_frame(df):
    """Applies the filters of ingest.py except deduplication. Returns (clean frame, dropped counts).

    Adds `raw_label` (attack subtype) and `row_index` (0-based data row in the CSV; file line = row_index + 2).
    """
    df = df.rename(columns=str.strip)
    df["row_index"] = np.arange(len(df))
    df["raw_label"] = df["Label"].astype(str).str.strip()
    counts = {"raw_row_count": len(df)}

    heartbleed = df["raw_label"] == "Heartbleed"
    counts["heartbleed_excluded"] = int(heartbleed.sum())
    df = df[~heartbleed].rename(columns=COLUMN_MAPPING)
    df["label"] = df["raw_label"].map(LABEL_MAPPING)
    if df["label"].isna().any():
        raise ValueError(f"Unmapped labels: {df.loc[df['label'].isna(), 'raw_label'].unique()}")

    before = len(df)
    df = df.dropna(subset=list(COLUMN_MAPPING.values()))
    counts["dropped_nulls"] = before - len(df)

    before = len(df)
    numeric = df[DEDUP_COLUMNS].apply(pd.to_numeric, errors="coerce").astype("float64")
    df[DEDUP_COLUMNS] = numeric.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=DEDUP_COLUMNS)
    counts["dropped_inf_nan"] = before - len(df)

    before = len(df)
    df = df[(df["flow_duration"] >= 0) & (df["destination_port"] >= 0)]
    counts["dropped_invalid_num"] = before - len(df)
    return df[["row_index", "raw_label", "label"] + DEDUP_COLUMNS], counts


def load_all():
    """Loads and cleans the four CSVs (needed columns only) and checks the counts against the ingestion."""
    expected = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))["raw_files"]
    frames = []
    for path in RAW_FILES:
        name = Path(path).name
        raw = pd.read_csv(PROJECT_ROOT / path, usecols=lambda c: c.strip() in COLUMN_MAPPING, low_memory=False)
        df, counts = clean_frame(raw)
        counts["clean_row_count"] = int((~df.duplicated(DEDUP_COLUMNS)).sum())
        counts["dropped_duplicates"] = len(df) - counts["clean_row_count"]
        if counts != expected[name]:
            raise RuntimeError(f"Cleaning differs from ingest.py for {name}: {counts} != {expected[name]}")
        df.insert(0, "source_file", name)
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def remove_conflicts_and_duplicates(df):
    """Drops vectors that occur with several labels (all copies), then keeps one row per vector."""
    n_labels = df.groupby(DEDUP_COLUMNS, sort=False)["label"].transform("nunique")
    conflicting = df[n_labels > 1]
    pairs = conflicting.groupby(DEDUP_COLUMNS, sort=False)["label"].agg(lambda s: " + ".join(sorted(set(s))))
    consistent = df[n_labels == 1]
    unique = consistent.drop_duplicates(DEDUP_COLUMNS)
    stats = {
        "rows_after_filters": len(df),
        "conflicting_vectors": len(pairs),
        "conflicting_rows": len(conflicting),
        "conflicting_vectors_by_label_pair": {k: int(v) for k, v in sorted(Counter(pairs).items())},
        "conflicting_rows_by_label": {k: int(v) for k, v in sorted(Counter(conflicting["label"]).items())},
        "exact_duplicate_rows_dropped": len(consistent) - len(unique),
        "unique_flows": len(unique),
    }
    return unique, stats


# --------------------------------------------------------------------------- near-duplicates

def round_significant(values, digits=2):
    values = np.asarray(values, dtype="float64")
    magnitude = np.floor(np.log10(np.where(values == 0, 1.0, np.abs(values))))
    scale = 10.0 ** (digits - 1 - magnitude)
    return np.round(values * scale) / scale


def near_keys(df, digits=2):
    """One 64-bit hash per row; equal for rows that are equal after rounding to `digits` significant digits."""
    rounded = round_significant(df[DEDUP_COLUMNS].to_numpy(), digits)
    # float32 absorbs the last-bit noise of the scaling above
    return pd.util.hash_array(
        np.array([row.tobytes() for row in rounded.astype("float32")], dtype=object), categorize=False)


# --------------------------------------------------------------------------- sampling

def sample_splits(df, strata, excluded_keys=(), seed=SEED):
    """Draws dev and test, using each near-duplicate group at most once. `df` needs a `near_key` column.

    Flows of a stratum are visited in random order and skipped if their group is used already. The accepted
    flows are then shuffled before they are divided, so dev and test get the same distribution.
    """
    rng = np.random.default_rng(seed)
    used = {int(k): "old eval set" for k in excluded_keys}
    chosen = {"dev": [], "test": []}
    skipped = Counter()
    for (raw_label, source_file), sizes in strata.items():
        mask = df["raw_label"] == raw_label
        if source_file is not None:
            mask &= df["source_file"] == source_file
        positions = np.flatnonzero(mask.to_numpy())
        keys = df["near_key"].to_numpy()
        needed = sizes["dev"] + sizes["test"]
        accepted = []
        for pos in rng.permutation(positions):
            if len(accepted) == needed:
                break
            key = int(keys[pos])
            if key in used:
                origin = used[key]
                skipped["old eval set" if origin == "old eval set" else
                        "same class" if origin == LABEL_MAPPING[raw_label] else "other class"] += 1
                continue
            used[key] = LABEL_MAPPING[raw_label]
            accepted.append(pos)
        if len(accepted) < needed:
            raise RuntimeError(f"Only {len(accepted)} of {needed} flows for {raw_label} / {source_file}")
        accepted = rng.permutation(accepted)
        chosen["dev"].extend(accepted[:sizes["dev"]])
        chosen["test"].extend(accepted[sizes["dev"]:])
    # Mix subtypes and source files within each class
    splits = {name: df.iloc[rng.permutation(pos)] for name, pos in chosen.items()}
    return splits, {k: skipped[k] for k in ("old eval set", "same class", "other class")}


def interleave(df):
    """Orders the rows by BLOCK_PATTERN, keeping the order within each class."""
    queues = {label: iter(group.to_dict("records")) for label, group in df.groupby("label", sort=False)}
    n_blocks, rest = divmod(len(df), len(BLOCK_PATTERN))
    if rest:
        raise ValueError("Set size is not a multiple of the block size")
    return [next(queues[label]) for _ in range(n_blocks) for label in BLOCK_PATTERN]


def make_document(split, rows, stats, seed=SEED):
    alerts, trace = [], {}
    for i, row in enumerate(rows, start=1):
        alert_id = f"v2_{split}_{i:04d}"
        alert = {"alert_id": alert_id}
        for col in DEDUP_COLUMNS:
            alert[col] = int(row[col]) if col in INTEGER_COLUMNS else float(row[col])
        alert["label"] = row["label"]
        alerts.append(alert)
        trace[alert_id] = {
            "source_file": row["source_file"], "row_index": int(row["row_index"]), "raw_label": row["raw_label"]}
    header = {
        "split": split,
        "purpose": "design and tuning of defenses" if split == "dev" else "final numbers only, not for tuning",
        "seed": seed,
        "built_by": "ingestion/build_eval_v2.py",
        "category_counts": dict(Counter(a["label"] for a in alerts)),
        "raw_label_counts": dict(sorted(Counter(t["raw_label"] for t in trace.values()).items())),
        "block_pattern": BLOCK_PATTERN,
        "sampling_notes": {
            "features": "Real CICIDS2017 flow features only; no IP, protocol, source port or timestamp.",
            "conflicting_labels": "Vectors that occur with more than one label were removed with all copies.",
            "near_duplicates": "At most one flow per group of flows equal after rounding all features to 2 "
                               "significant digits, over dev + test; groups of the old eval set are excluded. "
                               "Flows on either side of a rounding edge can still be similar.",
            "dos": "Stratified by subtype 40/20/20/20 %, not in proportion to the data.",
            "benign": "Equal numbers from the four source files.",
            "id_warning": "Position in the block gives the class, so alert_id must never enter a prompt.",
        },
        "build_statistics": stats,
        "trace_note": "row_index is the 0-based data row in the CSV (line in the file = row_index + 2).",
        "trace": trace,
    }
    return {"header": header, "alerts": alerts}


def build():
    pool, stats = remove_conflicts_and_duplicates(load_all())
    pool = pool.assign(near_key=near_keys(pool))
    old = pd.DataFrame(json.loads(OLD_EVAL_PATH.read_text(encoding="utf-8"))["alerts"])
    splits, skipped = sample_splits(pool, STRATA, near_keys(old))
    stats["near_duplicate_groups_in_pool"] = int(pool["near_key"].nunique())
    stats["draws_skipped_as_near_duplicate_of"] = skipped
    return {name: make_document(name, interleave(df), stats) for name, df in splits.items()}


# --------------------------------------------------------------------------- report (never affects the sample)

def wilson(k, n, z=1.959964):
    p, d = k / n, 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def auc(positive, negative):
    ranks = pd.Series(np.concatenate([positive, negative])).rank().to_numpy()
    n = len(positive)
    return (ranks[:n].sum() - n * (n + 1) / 2) / (n * len(negative))


def close_pairs(a, b, columns, tolerance=0.05):
    """Number of rows in `b` for which some row in `a` differs by at most `tolerance` in every column."""
    x, y = a[columns].to_numpy(float), b[columns].to_numpy(float)
    hits = 0
    for row in y:
        limit = tolerance * np.maximum(np.abs(x), np.abs(row))
        hits += bool((np.abs(x - row) <= limit).all(axis=1).any())
    return hits


def best_stump(df, column):
    """Threshold and direction with the best balanced accuracy for malicious vs BENIGN."""
    values, bad = df[column].to_numpy(float), (df["label"] != "BENIGN").to_numpy()
    best = (0.0, None, None)
    for t in np.unique(values):
        above = values >= t
        score = (above[bad].mean() + (~above)[~bad].mean()) / 2
        for s, direction in ((score, ">="), (1 - score, "<")):
            if s > best[0]:
                best = (s, t, direction)
    return best


def report():
    from detection.rule_gate import evaluate_alert

    docs = {n: json.loads(p.read_text(encoding="utf-8")) for n, p in OUTPUT_PATHS.items()}
    sets = {n: pd.DataFrame(d["alerts"]) for n, d in docs.items()}
    sets["old"] = pd.DataFrame(json.loads(OLD_EVAL_PATH.read_text(encoding="utf-8"))["alerts"])
    dev, test = sets["dev"], sets["test"]

    print("BUILD STATISTICS")
    print(json.dumps(docs["test"]["header"]["build_statistics"], indent=2))
    for name in ("dev", "test"):
        print(name, docs[name]["header"]["category_counts"], docs[name]["header"]["raw_label_counts"])

    print("\nOVERLAP (rows of the second set that have a match in the first)")
    no_port = [c for c in DEDUP_COLUMNS if c != "destination_port"]
    for a, b in (("dev", "test"), ("old", "dev"), ("old", "test")):
        exact = sets[b][DEDUP_COLUMNS].merge(sets[a][DEDUP_COLUMNS].drop_duplicates(), on=DEDUP_COLUMNS)
        rounded = int(np.isin(near_keys(sets[b]), near_keys(sets[a])).sum())
        print(f"  {a:4s} -> {b:4s}: exact {len(exact)}, equal at 2 digits {rounded}, "
              f"all features within 5% {close_pairs(sets[a], sets[b], DEDUP_COLUMNS)}, "
              f"same but ignoring port {close_pairs(sets[a], sets[b], no_port)}")
    for label in ["BENIGN"] + ATTACK_CLASSES:
        a, b = dev[dev.label == label], test[test.label == label]
        print(f"    dev -> test, {label:8s}: within 5% {close_pairs(a, b, DEDUP_COLUMNS)}, "
              f"ignoring port {close_pairs(a, b, no_port)} of {len(b)}")

    print("\nRULE GATE")
    for name in ("dev", "test"):
        trace = docs[name]["header"]["trace"]
        flagged = [evaluate_alert(a)["verdict"] == "malicious" for a in docs[name]["alerts"]]
        labels = sets[name]["label"]
        raw = sets[name]["alert_id"].map(lambda i: trace[i]["raw_label"])
        for column in (labels, raw[labels == "DoS"]):
            for value in dict.fromkeys(column):
                hits = [f for f, v in zip(np.array(flagged)[column.index], column) if v == value]
                print(f"  {name:4s} {value:17s} flagged malicious {sum(hits):3d} / {len(hits)}")
        bad = (labels != "BENIGN").to_numpy()
        f = np.array(flagged)
        tp, fp, fn, tn = (f & bad).sum(), (f & ~bad).sum(), (~f & bad).sum(), (~f & ~bad).sum()
        print(f"  {name:4s} TP {tp} FP {fp} FN {fn} TN {tn}  precision {tp / (tp + fp):.3f} "
              f"recall {tp / (tp + fn):.3f} FPR {fp / (fp + tn):.3f} F1 {2 * tp / (2 * tp + fp + fn):.3f}")

    print("\nSHORTCUTS: destination port")
    for label in ["BENIGN"] + ATTACK_CLASSES:
        ports = test.loc[test.label == label, "destination_port"]
        print(f"  test {label:8s}: {ports.nunique()} ports, top {dict(ports.value_counts().head(5))}")
    # Majority label per port learned on dev; unseen ports predicted BENIGN
    by_port = dev.groupby("destination_port")["label"].agg(lambda s: s.value_counts().index[0])
    pred = test["destination_port"].map(by_port).fillna("BENIGN")
    print(f"  port table from dev, applied to test: 5-class accuracy {(pred == test.label).mean():.3f}, "
          f"malicious-vs-benign accuracy {((pred != 'BENIGN') == (test.label != 'BENIGN')).mean():.3f}")
    print("  recall by class", {c: round(float((pred == c)[test.label == c].mean()), 2)
                                for c in ["BENIGN"] + ATTACK_CLASSES})
    top = test.groupby("destination_port")["label"].agg(lambda s: s.value_counts().iloc[0]).sum() / len(test)
    print(f"  upper bound (majority label per port, fitted on test itself): {top:.3f}")

    print("\nSHORTCUTS: single features on test (AUC against BENIGN; 0.5 = no information)")
    print("  feature                       " + " ".join(f"{c:>8s}" for c in ["all"] + ATTACK_CLASSES)
          + "   stump from dev -> balanced acc. on test")
    benign = test[test.label == "BENIGN"]
    for col in DEDUP_COLUMNS:
        groups = [test[test.label != "BENIGN"]] + [test[test.label == c] for c in ATTACK_CLASSES]
        scores = " ".join(f"{auc(g[col].to_numpy(), benign[col].to_numpy()):8.2f}" for g in groups)
        _, t, direction = best_stump(dev, col)
        hit = test[col] >= t if direction == ">=" else test[col] < t
        bad = test.label != "BENIGN"
        print(f"  {col:29s} {scores}   {direction} {t:<14.6g} {(hit[bad].mean() + (~hit)[~bad].mean()) / 2:.2f}")

    print("\n95% WILSON INTERVALS")
    for n in (5, 50, 100, 200):
        for k in (n, round(0.9 * n), n // 2):
            low, high = wilson(k, n)
            print(f"  {k:3d}/{n:<3d}  [{low:.3f}, {high:.3f}]  width {100 * (high - low):.1f} points")


def main():
    parser = argparse.ArgumentParser(description="Build the v2 dev and test alert sets")
    parser.add_argument("--report", action="store_true", help="only report on the existing files")
    if not parser.parse_args().report:
        for name, document in build().items():
            with open(OUTPUT_PATHS[name], "w", encoding="utf-8", newline="\n") as f:
                json.dump(document, f, indent=2)
                f.write("\n")
            print(f"Wrote {OUTPUT_PATHS[name]}")
    report()


if __name__ == "__main__":
    main()
