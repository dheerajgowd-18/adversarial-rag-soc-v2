"""Tests for the v2 alert sets and the logic that builds them. Nothing here rebuilds the sets."""
import json
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from ingestion import build_eval_v2 as b
from ingestion.ingest import COLUMN_MAPPING, DEDUP_COLUMNS, LABEL_MAPPING, RAW_FILES

DOCS = {name: json.loads(path.read_text(encoding="utf-8")) for name, path in b.OUTPUT_PATHS.items()}
OLD = json.loads(b.OLD_EVAL_PATH.read_text(encoding="utf-8"))["alerts"]
SPLITS = ["dev", "test"]


def vectors(alerts):
    return [tuple(float(a[c]) for c in DEDUP_COLUMNS) for a in alerts]


# ------------------------------------------------------------------ the files

@pytest.mark.parametrize("split,benign,attack", [("dev", 40, 10), ("test", 200, 50)])
def test_class_counts(split, benign, attack):
    counts = pd.Series([a["label"] for a in DOCS[split]["alerts"]]).value_counts().to_dict()
    assert counts == {"BENIGN": benign, **{c: attack for c in b.ATTACK_CLASSES}}
    assert DOCS[split]["header"]["category_counts"] == counts


@pytest.mark.parametrize("split", SPLITS)
def test_subtypes_and_source_files_match_the_design(split):
    trace = pd.DataFrame(DOCS[split]["header"]["trace"].values())
    for (raw_label, source_file), sizes in b.STRATA.items():
        rows = trace[trace.raw_label == raw_label]
        if source_file is not None:
            rows = rows[rows.source_file == source_file]
        assert len(rows) == sizes[split], (raw_label, source_file)


@pytest.mark.parametrize("split", SPLITS)
def test_every_block_of_8_is_balanced(split):
    labels = [a["label"] for a in DOCS[split]["alerts"]]
    expected = sorted(["BENIGN"] * 4 + b.ATTACK_CLASSES)
    for i in range(0, len(labels), 8):
        assert sorted(labels[i:i + 8]) == expected


@pytest.mark.parametrize("split", SPLITS)
def test_only_allowed_fields(split):
    allowed = {"alert_id", "label", *DEDUP_COLUMNS}
    for alert in DOCS[split]["alerts"]:
        assert set(alert) == allowed
    assert not allowed & {"source_ip", "destination_ip", "protocol", "source_port", "timestamp", "synthetic_fields"}


@pytest.mark.parametrize("split", SPLITS)
def test_ids_are_neutral_and_traceable(split):
    ids = [a["alert_id"] for a in DOCS[split]["alerts"]]
    assert ids == [f"v2_{split}_{i:04d}" for i in range(1, len(ids) + 1)]
    trace = DOCS[split]["header"]["trace"]
    assert list(trace) == ids
    for alert in DOCS[split]["alerts"]:
        assert LABEL_MAPPING[trace[alert["alert_id"]]["raw_label"]] == alert["label"]


@pytest.mark.parametrize("split", SPLITS)
def test_values_are_valid_numbers(split):
    for alert in DOCS[split]["alerts"]:
        for col in DEDUP_COLUMNS:
            assert type(alert[col]) is (int if col in b.INTEGER_COLUMNS else float), col
            assert math.isfinite(alert[col]) and alert[col] >= 0, col
        assert alert["destination_port"] <= 65535
        for side in ("fwd", "bwd"):
            low, mean, high = (alert[f"{side}_packet_length_{s}"] for s in ("min", "mean", "max"))
            assert low <= mean + 1e-6 and mean <= high + 1e-6


def test_no_flow_is_shared():
    dev, test, old = (vectors(a) for a in (DOCS["dev"]["alerts"], DOCS["test"]["alerts"], OLD))
    assert len(set(dev)) == len(dev) and len(set(test)) == len(test)
    assert not set(dev) & set(test)
    assert not set(old) & (set(dev) | set(test))


def test_no_near_duplicates_at_two_digits():
    keys = {n: b.near_keys(pd.DataFrame(a)) for n, a in
            (("dev", DOCS["dev"]["alerts"]), ("test", DOCS["test"]["alerts"]), ("old", OLD))}
    new = np.concatenate([keys["dev"], keys["test"]])
    assert len(set(new)) == len(new)
    assert not set(new) & set(keys["old"])


def test_trace_points_to_the_right_csv_rows():
    """Reads the smallest raw file (Friday morning: BENIGN and Botnet) independently of the build code."""
    path = next(PROJECT_ROOT / p for p in RAW_FILES if "Morning" in p)
    if not path.exists():
        pytest.skip("raw CSVs not available")
    wanted = {}
    for doc in DOCS.values():
        for alert in doc["alerts"]:
            t = doc["header"]["trace"][alert["alert_id"]]
            if t["source_file"] == path.name:
                wanted[t["row_index"] + 2] = (alert, t)
    assert len(wanted) == 120
    with open(path, encoding="utf-8", errors="replace") as f:
        names = [c.strip() for c in next(f).split(",")]
        for line_number, line in enumerate(f, start=2):
            if line_number in wanted:
                alert, t = wanted.pop(line_number)
                cells = line.rstrip("\n").split(",")
                assert cells[-1].strip() == t["raw_label"]
                for raw_name, col in COLUMN_MAPPING.items():
                    if col != "label":
                        assert float(cells[names.index(raw_name)]) == alert[col]
    assert not wanted


# ------------------------------------------------------------------ the build logic, on made-up data

def toy_pool(n=400):
    rng = np.random.default_rng(0)
    df = pd.DataFrame(rng.integers(1, 10**6, size=(n, len(DEDUP_COLUMNS))).astype(float), columns=DEDUP_COLUMNS)
    df["row_index"] = range(n)
    df["source_file"] = "toy.csv"
    df["raw_label"] = ["BENIGN", "DDoS", "PortScan", "Bot"] * (n // 4)
    df["label"] = df["raw_label"].map(LABEL_MAPPING)
    return df.assign(near_key=b.near_keys(df))


TOY_STRATA = {(raw, None): {"dev": 5, "test": 20} for raw in ("BENIGN", "DDoS", "PortScan", "Bot")}


def test_sampling_is_deterministic_and_depends_on_the_seed():
    pool = toy_pool()
    draws = [b.sample_splits(pool, TOY_STRATA, seed=s)[0] for s in (1, 1, 2)]
    for split in SPLITS:
        pd.testing.assert_frame_equal(draws[0][split], draws[1][split])
        assert set(draws[0][split].row_index) != set(draws[2][split].row_index)


def test_sampling_uses_each_near_duplicate_group_once():
    pool = toy_pool()
    copies = pool.copy()
    copies["flow_duration"] *= 1.0000001  # not identical, but equal at 2 digits
    copies["near_key"] = b.near_keys(copies)
    both = pd.concat([pool, copies], ignore_index=True)
    strata = {k: {"dev": 20, "test": 60} for k in TOY_STRATA}
    excluded = pool["near_key"].iloc[:40]
    splits, _ = b.sample_splits(both, strata, excluded_keys=excluded)
    keys = pd.concat([splits["dev"], splits["test"]])["near_key"]
    assert len(keys) == 320 and keys.is_unique
    assert not set(keys) & set(excluded)


def test_sampling_fails_if_a_stratum_is_too_small():
    with pytest.raises(RuntimeError):
        b.sample_splits(toy_pool(), {("Bot", None): {"dev": 1, "test": 100}})


def test_vectors_with_several_labels_are_removed_completely():
    df = toy_pool(8)
    twin = df.iloc[[0]].assign(raw_label="Bot", label="Botnet")
    unique, stats = b.remove_conflicts_and_duplicates(pd.concat([df, twin, df.iloc[[1]]], ignore_index=True))
    assert sorted(unique.row_index) == [1, 2, 3, 4, 5, 6, 7]
    assert stats["conflicting_vectors"] == 1 and stats["conflicting_rows"] == 2
    assert stats["exact_duplicate_rows_dropped"] == 1


def test_cleaning_filters():
    raw = pd.DataFrame({" " + name: [10.0] * 7 for name in COLUMN_MAPPING if name != "Label"})
    raw[" Label"] = ["BENIGN", "Heartbleed", "Bot", "DDoS", "DoS Hulk", "PortScan ", "BENIGN"]
    raw.loc[2, " Flow Bytes/s"] = np.nan
    raw.loc[3, " Flow Packets/s"] = np.inf
    raw.loc[4, " Flow Duration"] = -1
    clean, counts = b.clean_frame(raw)
    assert list(clean.row_index) == [0, 5, 6]
    assert list(clean.label) == ["BENIGN", "PortScan", "BENIGN"]
    assert counts == {"raw_row_count": 7, "heartbleed_excluded": 1, "dropped_nulls": 1,
                      "dropped_inf_nan": 1, "dropped_invalid_num": 1}


def test_round_significant():
    values = b.round_significant([0, 1234, 0.01234, 99.9, 7])
    assert values == pytest.approx([0, 1200, 0.012, 100, 7])


def test_wilson_interval():
    assert b.wilson(5, 5) == pytest.approx((0.5655, 1.0), abs=1e-3)
    assert b.wilson(25, 50) == pytest.approx((0.3664, 0.6336), abs=1e-3)
