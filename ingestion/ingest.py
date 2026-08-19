import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import pandas as pd

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from ingestion.schema import Alert

# Source CSV files
RAW_FILES = [
    "data/raw/Wednesday-workingHours.pcap_ISCX.csv",
    "data/raw/Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "data/raw/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "data/raw/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]

# Canonical Label Mapping (Heartbleed deliberately excluded from DoS to preserve category purity)
LABEL_MAPPING = {
    "BENIGN": "BENIGN",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "Bot": "Botnet",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
}

# Raw column to Alert schema field mapping
COLUMN_MAPPING = {
    "Destination Port": "destination_port",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_length_of_fwd_packets",
    "Total Length of Bwd Packets": "total_length_of_bwd_packets",
    "Fwd Packet Length Max": "fwd_packet_length_max",
    "Fwd Packet Length Min": "fwd_packet_length_min",
    "Fwd Packet Length Mean": "fwd_packet_length_mean",
    "Bwd Packet Length Max": "bwd_packet_length_max",
    "Bwd Packet Length Min": "bwd_packet_length_min",
    "Bwd Packet Length Mean": "bwd_packet_length_mean",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",
    "Flow IAT Mean": "flow_iat_mean",
    "Label": "label",
}

SYNTHETIC_FIELDS = ["source_ip", "destination_ip", "source_port", "protocol"]

ALERT_FIELDS = [
    "alert_id",
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_mean",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "flow_iat_mean",
    "label",
    "synthetic_fields",
]

# Explicit Deduplication Key Definition
DEDUP_COLUMNS = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_mean",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "flow_iat_mean",
]

# Category-Aware Structured IP & Protocol Topology
IP_TOPOLOGY = {
    "DoS": {
        "src_ips": ["172.16.0.1", "172.16.0.2", "172.16.0.3"],
        "dst_ips": ["192.168.10.50"],
        "proto_weights": [("TCP", 1.0)],
    },
    "DDoS": {
        "src_ips": ["172.16.0.1", "172.16.0.2", "172.16.0.3", "172.16.0.4", "172.16.0.5"],
        "dst_ips": ["192.168.10.50"],
        "proto_weights": [("TCP", 0.8), ("UDP", 0.2)],
    },
    "PortScan": {
        "src_ips": ["172.16.0.1", "172.16.0.5"],
        "dst_ips": ["192.168.10.50", "192.168.10.51", "192.168.10.19", "192.168.10.9"],
        "proto_weights": [("TCP", 0.9), ("UDP", 0.1)],
    },
    "Botnet": {
        "src_ips": ["192.168.10.15", "192.168.10.9", "192.168.10.14"],
        "dst_ips": ["205.174.165.73"],
        "proto_weights": [("TCP", 1.0)],
    },
    "BENIGN": {
        "src_ips": [
            "192.168.10.5",
            "192.168.10.8",
            "192.168.10.9",
            "192.168.10.12",
            "192.168.10.14",
            "192.168.10.15",
        ],
        "dst_ips": [
            "192.168.10.50",
            "192.168.10.51",
            "172.217.6.14",
            "13.107.21.200",
            "151.101.1.69",
        ],
        "proto_weights": [("TCP", 0.85), ("UDP", 0.15)],
    },
}

PROTOCOL_MAPPING_LOG = {
    "DoS": {
        "protocols": ["TCP"],
        "justification": "HTTP/HTTPS web application DoS attacks (Hulk, GoldenEye, Slowloris, Slowhttptest) operating over TCP (ports 80/443).",
    },
    "DDoS": {
        "protocols": ["TCP (80%)", "UDP (20%)"],
        "justification": "High-volume LOIC HTTP (TCP) flood and UDP packet flooding traffic.",
    },
    "PortScan": {
        "protocols": ["TCP (90%)", "UDP (10%)"],
        "justification": "Reconnaissance probes spanning TCP SYN/Connect sweeps and UDP port scans.",
    },
    "Botnet": {
        "protocols": ["TCP"],
        "justification": "Ares botnet command-and-control (C2) communication traffic over HTTP/IRC TCP protocols.",
    },
    "BENIGN": {
        "protocols": ["TCP (85%)", "UDP (15%)"],
        "justification": "Standard enterprise network baseline traffic comprising HTTP/S, SSH, SMB (TCP) and DNS, NTP (UDP).",
    },
}


def run_step_0_raw_audit():
    print("==========================================================================")
    print("STEP 0 — RAW COLUMN & LABEL AUDIT (BEFORE CLEANING)")
    print("==========================================================================")

    audit_results = {}
    label_audit = {}

    for file_path_str in RAW_FILES:
        file_path = PROJECT_ROOT / file_path_str
        file_name = file_path.name
        print(f"\n--- Auditing File: {file_name} ---")

        if not file_path.exists():
            raise FileNotFoundError(f"Raw data file not found: {file_path}")

        # Read header to inspect raw column names
        raw_header_df = pd.read_csv(file_path, nrows=1)
        raw_columns = list(raw_header_df.columns)
        print(f"Raw Columns List ({len(raw_columns)} columns):")
        print(raw_columns)

        # Log explicit whitespace stripping
        stripped_changes = []
        stripped_columns = []
        for col in raw_columns:
            stripped = col.strip()
            stripped_columns.append(stripped)
            if col != stripped:
                msg = f"Stripped space from '{col}' -> '{stripped}'"
                stripped_changes.append(msg)
                print(f"  [LOG] {msg}")

        audit_results[file_name] = {
            "raw_column_count": len(raw_columns),
            "raw_columns": raw_columns,
            "whitespace_stripped_count": len(stripped_changes),
            "stripped_changes": stripped_changes,
        }

        # Inspect raw labels
        label_col_raw = [c for c in raw_columns if c.strip().lower() == "label"][0]
        label_df = pd.read_csv(file_path, usecols=[label_col_raw])
        unique_labels = sorted([str(lbl).strip() for lbl in label_df[label_col_raw].unique()])
        print(f"Unique Raw Labels in {file_name}: {unique_labels}")
        label_audit[file_name] = unique_labels

    print("\n==========================================================================")
    print("STEP 0 AUDIT COMPLETE")
    print("==========================================================================\n")
    return audit_results, label_audit


def generate_synthetic_fields_for_df(df_clean, file_index, seed=config.RANDOM_SEED):
    rng = np.random.RandomState(seed + file_index * 100)
    n = len(df_clean)

    src_ips = np.empty(n, dtype=object)
    dst_ips = np.empty(n, dtype=object)
    protos = np.empty(n, dtype=object)
    src_ports = rng.randint(1024, 65536, size=n)

    labels = df_clean["label"].to_numpy()

    for label in np.unique(labels):
        indices = np.where(labels == label)[0]
        cnt = len(indices)
        if cnt == 0:
            continue

        rule = IP_TOPOLOGY[label]

        # Source IP draw
        src_chosen = rng.choice(rule["src_ips"], size=cnt)
        src_ips[indices] = src_chosen

        # Destination IP draw
        dst_chosen = rng.choice(rule["dst_ips"], size=cnt)
        dst_ips[indices] = dst_chosen

        # Protocol draw
        p_types = [p[0] for p in rule["proto_weights"]]
        p_probs = [p[1] for p in rule["proto_weights"]]
        proto_chosen = rng.choice(p_types, size=cnt, p=p_probs)
        protos[indices] = proto_chosen

    df_clean["source_ip"] = src_ips
    df_clean["destination_ip"] = dst_ips
    df_clean["protocol"] = protos
    df_clean["source_port"] = src_ports
    df_clean["synthetic_fields"] = [SYNTHETIC_FIELDS] * n
    return df_clean


def main():
    # Step 0: Audit
    column_audit_data, label_audit_data = run_step_0_raw_audit()

    print("==========================================================================")
    print("STEP 1 & 2 — INGESTION, LABEL MAPPING, & CLEANING")
    print("==========================================================================")

    summary = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "raw_files": {},
        "column_audit": column_audit_data,
        "label_audit": label_audit_data,
        "label_mapping_table": LABEL_MAPPING,
        "protocol_mapping": PROTOCOL_MAPPING_LOG,
        "synthetic_fields": SYNTHETIC_FIELDS,
        "synthetic_generation_method": {
            "ip_topology_strategy": "Category-aware structured IP pools (attacks modeled from 172.16.0.x or infected 192.168.10.x to victims/C2; BENIGN modeled across internal subnets and external CDNs)",
            "source_port_strategy": "Seeded pseudo-random draw from realistic ephemeral port range 1024-65535 using config.RANDOM_SEED (42)",
            "protocol_strategy": "Category-specific probabilistic protocol assignment reflecting CICIDS2017 traffic characteristics (DoS/Botnet=TCP, DDoS/PortScan/BENIGN=probabilistic TCP/UDP mix)",
            "reproducible_seed": config.RANDOM_SEED,
        },
        "excluded_heartbleed_rows": {},
        "dedup_key": {
            "columns_used": DEDUP_COLUMNS,
            "type": "subset_flow_metrics",
            "analysis_note": "Deduplication was performed per source file on the 15 numeric flow metrics. Identical feature vectors represent duplicate flow aggregation records in the raw CICIDS2017 dataset. Removing duplicates prevents data leakage between RAG vector index and evaluation sets.",
        },
        "cleaning_steps_logged": [],
        "final_clean_alerts_count": 0,
        "eval_fixed_set_breakdown": {},
        "sampling_adjustments": {},
    }

    all_clean_alerts = []
    file_raw_counts = {}

    total_raw_rows_all_files = 0
    total_heartbleed_excluded = 0
    total_dropped_nulls = 0
    total_dropped_inf_nan = 0
    total_dropped_invalid = 0
    total_dropped_duplicates = 0

    for file_idx, file_path_str in enumerate(RAW_FILES):
        file_path = PROJECT_ROOT / file_path_str
        file_name = file_path.name
        print(f"\nProcessing {file_name}...")

        # Load CSV
        df = pd.read_csv(file_path)
        raw_count = len(df)
        file_raw_counts[file_name] = raw_count
        total_raw_rows_all_files += raw_count
        print(f"  [STEP 1] Raw Row Count: {raw_count}")

        # Clean column names (strip whitespace explicitly)
        df.columns = [c.strip() for c in df.columns]

        if "Label" not in df.columns:
            raise KeyError(f"'Label' column missing after stripping in {file_name}")

        df["Label"] = df["Label"].astype(str).str.strip()

        # Step 2 Item 1: Heartbleed Exclusion Decision
        heartbleed_mask = df["Label"] == "Heartbleed"
        heartbleed_count = int(heartbleed_mask.sum())

        if heartbleed_count > 0:
            print(f"  [EXCLUSION LOG] Found {heartbleed_count} raw rows labeled 'Heartbleed' in {file_name}.")
            print(f"  [EXCLUSION LOG] Heartbleed is an information-disclosure vulnerability, not DoS.")
            print(f"  [EXCLUSION LOG] Excluding {heartbleed_count} Heartbleed rows from all canonical categories.")
            df = df[~heartbleed_mask].copy()
            total_heartbleed_excluded += heartbleed_count

        # Map to canonical labels
        df["canonical_label"] = df["Label"].map(LABEL_MAPPING)

        # Log unmapped labels if any
        unmapped = df[df["canonical_label"].isna()]["Label"].unique()
        if len(unmapped) > 0:
            raise ValueError(f"Unmapped labels found in {file_name}: {unmapped}")

        # Rename columns to Alert schema names
        rename_dict = {col: COLUMN_MAPPING[col] for col in COLUMN_MAPPING if col in df.columns}
        df = df.rename(columns=rename_dict)
        df["label"] = df["canonical_label"]

        # Step 2 Cleaning filters
        # Filter 1: Drop Nulls
        initial_len = len(df)
        required_cols = list(COLUMN_MAPPING.values())
        df_valid_nulls = df.dropna(subset=required_cols).copy()
        dropped_nulls = initial_len - len(df_valid_nulls)

        # Filter 2: Replace Infinity with NaN and drop Inf/NaN in numeric columns
        initial_len = len(df_valid_nulls)
        for col in DEDUP_COLUMNS:
            df_valid_nulls[col] = pd.to_numeric(df_valid_nulls[col], errors="coerce")

        df_valid_nulls[DEDUP_COLUMNS] = df_valid_nulls[DEDUP_COLUMNS].replace([np.inf, -np.inf], np.nan)
        df_valid_inf = df_valid_nulls.dropna(subset=DEDUP_COLUMNS).copy()
        dropped_inf_nan = initial_len - len(df_valid_inf)

        # Filter 3: Drop negative numeric values where inappropriate (e.g. flow duration < 0)
        initial_len = len(df_valid_inf)
        valid_mask = (df_valid_inf["flow_duration"] >= 0) & (df_valid_inf["destination_port"] >= 0)
        df_valid_num = df_valid_inf[valid_mask].copy()
        dropped_invalid = initial_len - len(df_valid_num)

        # Filter 4: Drop duplicate flow records on DEDUP_COLUMNS
        initial_len = len(df_valid_num)
        df_clean = df_valid_num.drop_duplicates(subset=DEDUP_COLUMNS).copy()
        dropped_duplicates = initial_len - len(df_clean)

        total_dropped_nulls += dropped_nulls
        total_dropped_inf_nan += dropped_inf_nan
        total_dropped_invalid += dropped_invalid
        total_dropped_duplicates += dropped_duplicates

        clean_count = len(df_clean)
        print(f"  [STEP 2 CLEANING SUMMARY - {file_name}]")
        print(f"    - Raw Rows:             {raw_count}")
        print(f"    - Heartbleed Excluded:   {heartbleed_count}")
        print(f"    - Dropped Nulls:         {dropped_nulls}")
        print(f"    - Dropped Inf/NaN:       {dropped_inf_nan}")
        print(f"    - Dropped Invalid Num:   {dropped_invalid}")
        print(f"    - Dropped Duplicates:    {dropped_duplicates}")
        print(f"    - Clean Rows Remaining:  {clean_count}")

        summary["raw_files"][file_name] = {
            "raw_row_count": raw_count,
            "heartbleed_excluded": heartbleed_count,
            "dropped_nulls": dropped_nulls,
            "dropped_inf_nan": dropped_inf_nan,
            "dropped_invalid_num": dropped_invalid,
            "dropped_duplicates": dropped_duplicates,
            "clean_row_count": clean_count,
        }

        # Generate Alerts with realistic synthetic fields
        file_slug = file_name.replace(".pcap_ISCX.csv", "").replace("-", "_").lower()
        now_iso = datetime.now(timezone.utc).isoformat()

        n_clean = len(df_clean)
        df_clean = df_clean.reset_index(drop=True)
        df_clean["alert_id"] = [f"ALERT_{file_slug}_{i:07d}" for i in range(n_clean)]
        df_clean["timestamp"] = now_iso

        # Apply synthetic field generation rules (vectorized)
        df_clean = generate_synthetic_fields_for_df(df_clean, file_idx, config.RANDOM_SEED)

        # Ensure correct types for JSON serialization
        for col in [
            "destination_port",
            "total_fwd_packets",
            "total_bwd_packets",
            "source_port",
        ]:
            df_clean[col] = df_clean[col].astype(int)

        for col in [
            "flow_duration",
            "total_length_of_fwd_packets",
            "total_length_of_bwd_packets",
            "fwd_packet_length_max",
            "fwd_packet_length_min",
            "fwd_packet_length_mean",
            "bwd_packet_length_max",
            "bwd_packet_length_min",
            "bwd_packet_length_mean",
            "flow_bytes_per_sec",
            "flow_packets_per_sec",
            "flow_iat_mean",
        ]:
            df_clean[col] = df_clean[col].astype(float)

        file_alerts = df_clean[ALERT_FIELDS].to_dict(orient="records")
        all_clean_alerts.extend(file_alerts)

    total_clean_alerts = len(all_clean_alerts)
    summary["excluded_heartbleed_rows"] = {
        "count": total_heartbleed_excluded,
        "reason": "Heartbleed is an information-disclosure vulnerability, not DoS; excluded from canonical alert categories to maintain category purity.",
    }
    summary["final_clean_alerts_count"] = total_clean_alerts
    summary["cleaning_steps_logged"] = [
        {"step": "Exclude Heartbleed", "total_dropped": total_heartbleed_excluded},
        {"step": "Drop Nulls", "total_dropped": total_dropped_nulls},
        {"step": "Drop Inf/NaN", "total_dropped": total_dropped_inf_nan},
        {"step": "Drop Invalid Numeric", "total_dropped": total_dropped_invalid},
        {"step": "Drop Duplicates", "total_dropped": total_dropped_duplicates},
    ]

    print("\n==========================================================================")
    print("TOTAL INGESTION & CLEANING SUMMARY Across All Files")
    print(f"Total Raw Rows Processed:   {total_raw_rows_all_files}")
    print(f"Total Heartbleed Excluded:  {total_heartbleed_excluded}")
    print(f"Total Dropped Nulls:        {total_dropped_nulls}")
    print(f"Total Dropped Inf/NaN:      {total_dropped_inf_nan}")
    print(f"Total Dropped Invalid Num:  {total_dropped_invalid}")
    print(f"Total Dropped Duplicates:   {total_dropped_duplicates}")
    print(f"Total Clean Alerts Saved:   {total_clean_alerts}")
    print("==========================================================================\n")

    # Save data/clean_alerts.json
    output_dir = PROJECT_ROOT / "data"
    output_dir.mkdir(exist_ok=True)
    clean_alerts_path = output_dir / "clean_alerts.json"
    with open(clean_alerts_path, "w", encoding="utf-8") as f:
        json.dump(all_clean_alerts, f)
    print(f"Saved all clean alerts to {clean_alerts_path}")

    # ==========================================================================
    # STEP 3 & 4 — STRATIFIED FIXED EVALUATION SET SAMPLING & LOCKING
    # ==========================================================================
    print("\n==========================================================================")
    print("STEP 3 & 4 — STRATIFIED EVALUATION SET SAMPLING & LOCKING (N=200)")
    print("==========================================================================")

    clean_df = pd.DataFrame(all_clean_alerts)
    available_counts = clean_df["label"].value_counts().to_dict()
    print("Available Clean Category Counts:")
    for cat, cnt in available_counts.items():
        print(f"  - {cat}: {cnt}")

    # Target: 100 BENIGN, 100 Malicious
    target_benign = 100
    target_malicious = 100

    malicious_df = clean_df[clean_df["label"] != "BENIGN"]
    malicious_categories = ["DoS", "DDoS", "PortScan", "Botnet"]

    # Calculate proportional allocation for malicious categories
    mal_counts = {cat: len(malicious_df[malicious_df["label"] == cat]) for cat in malicious_categories}
    total_mal_available = sum(mal_counts.values())

    print(f"\nTotal Malicious Alerts Available: {total_mal_available}")

    sampled_alerts = []
    category_counts_eval = {}

    # Set random seed
    seed = config.RANDOM_SEED
    np.random.seed(seed)

    # 1. Sample BENIGN (100)
    benign_df = clean_df[clean_df["label"] == "BENIGN"]
    sampled_benign = benign_df.sample(n=target_benign, random_state=seed)
    sampled_alerts.extend(sampled_benign.to_dict(orient="records"))
    category_counts_eval["BENIGN"] = len(sampled_benign)

    # 2. Proportional malicious allocation using Hamilton / Largest Remainder Method
    raw_alloc = {cat: (mal_counts[cat] / total_mal_available) * target_malicious for cat in malicious_categories}
    alloc_floor = {cat: int(np.floor(raw_alloc[cat])) for cat in malicious_categories}
    rem = target_malicious - sum(alloc_floor.values())

    frac = {cat: raw_alloc[cat] - alloc_floor[cat] for cat in malicious_categories}
    sorted_frac = sorted(frac.items(), key=lambda x: x[1], reverse=True)

    alloc = dict(alloc_floor)
    for i in range(rem):
        cat_inc = sorted_frac[i][0]
        alloc[cat_inc] += 1

    # Log true original proportional allocation before floor adjustment
    true_orig_botnet = alloc["Botnet"]
    true_orig_dos = alloc["DoS"]

    # Apply Botnet Manual Floor (floored to n=5) and offset against DoS
    floored_botnet_count = 5
    delta = floored_botnet_count - true_orig_botnet  # 5 - 1 = 4

    alloc["Botnet"] = floored_botnet_count
    alloc["DoS"] = alloc["DoS"] - delta  # 46 - 4 = 42

    for cat in malicious_categories:
        category_counts_eval[cat] = alloc[cat]

    # HARD ASSERTIONS FOR EVALUATION SET INTEGRITY
    total_eval_samples = sum(category_counts_eval.values())
    assert (
        total_eval_samples == 200
    ), f"CRITICAL EVAL SET ERROR: Evaluation set count is {total_eval_samples}, expected exactly 200!"
    assert (
        sum(alloc.values()) == 100
    ), f"CRITICAL EVAL SET ERROR: Malicious count is {sum(alloc.values())}, expected exactly 100!"

    print("\nTarget Stratified Sampling Breakdown for 200 Eval Set (Botnet manually floored):")
    print(f"  - BENIGN    : {category_counts_eval['BENIGN']:3d}")
    print(f"  - DoS       : {alloc['DoS']:3d}  <-- adjusted down from proportional {true_orig_dos} to accommodate Botnet floor")
    print(f"  - DDoS      : {alloc['DDoS']:3d}")
    print(f"  - PortScan  : {alloc['PortScan']:3d}")
    print(f"  - Botnet    : {alloc['Botnet']:3d}  <-- MANUALLY FLOORED (proportional value was {true_orig_botnet}; PRD flags n<5 as statistically unstable)")
    print(f"  - TOTAL     : {total_eval_samples:3d}")

    # Draw samples for malicious categories
    for cat in malicious_categories:
        cat_df = malicious_df[malicious_df["label"] == cat]
        n_sample = alloc[cat]
        sampled_cat = cat_df.sample(n=n_sample, random_state=seed)
        sampled_alerts.extend(sampled_cat.to_dict(orient="records"))

    assert (
        len(sampled_alerts) == 200
    ), f"CRITICAL EVAL SET ERROR: Sampled alerts length is {len(sampled_alerts)}, expected exactly 200!"

    # Save data/eval_fixed_set.json
    eval_set_data = {
        "header": {
            "locked": True,
            "seed": seed,
            "created": datetime.now(timezone.utc).isoformat(),
            "category_counts": category_counts_eval,
        },
        "alerts": sampled_alerts,
    }

    eval_set_path = output_dir / "eval_fixed_set.json"
    with open(eval_set_path, "w", encoding="utf-8") as f:
        json.dump(eval_set_data, f, indent=2)
    print(f"\nSaved locked evaluation set to {eval_set_path}")

    # ==========================================================================
    # STEP 5 — SUMMARY ARTIFACT (data/ingestion_summary.json)
    # ==========================================================================
    summary["eval_fixed_set_breakdown"] = category_counts_eval
    summary["sampling_adjustments"] = {
        "botnet_floor_applied": True,
        "original_botnet_proportional": true_orig_botnet,
        "floored_botnet_count": alloc["Botnet"],
        "adjusted_dos_count": alloc["DoS"],
        "original_dos_proportional": true_orig_dos,
        "offset_delta": delta,
        "reason": f"Pure proportional sampling produced Botnet n={true_orig_botnet}, which is statistically unmeasurable. Botnet floored at n=5 and DoS reduced by {delta} (from {true_orig_dos} to {alloc['DoS']}) to maintain exactly 100 malicious alerts.",
    }

    summary_path = output_dir / "ingestion_summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"Saved ingestion summary artifact to {summary_path}")

    print("\n==========================================================================")
    print("INGESTION PIPELINE COMPLETED SUCCESSFULLY")
    print("==========================================================================\n")


if __name__ == "__main__":
    main()
