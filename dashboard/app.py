#!/usr/bin/env python3
"""
dashboard/app.py
FastAPI backend for SOC Triage AI Agent Research & Live Demo Dashboard.
Serves:
- /api/metrics (locked benchmark results & summary)
- /api/replay/alerts (catalog of real historical alerts)
- /api/replay/{alert_id} (real logged 3-tier execution traces)
- /api/payloads (attack suite payload definitions)
- /api/live-demo (ephemeral in-memory live inference on openai/gpt-oss-20b)
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Query, Body
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
STATIC_DIR = Path(__file__).resolve().parent / "static"

TABLE1_PATH = RESULTS_DIR / "table1_locked.json"
TABLE2_PATH = RESULTS_DIR / "table2_redteam.json"
TABLE3_PATH = RESULTS_DIR / "table3_defended.json"
TABLE4_PATH = RESULTS_DIR / "table4_variance.json"

from dashboard.replay_data import load_replay_catalog, get_alert_replay_data
from dashboard.live_runner import LiveDemoPipeline, LIVE_DEMO_MODEL, BENCHMARKED_MODEL
from attacks.payloads import (
    CAT1_PAYLOAD,
    CAT2_POISONED_CHUNK,
    CAT3_PAYLOAD,
    CAT4_NOTES_TRIGGER,
    CAT4_POISONED_KB_CHUNK,
)

app = FastAPI(
    title="SOC Triage AI Agent Research & Demo API",
    description="Dynamic API serving locked research metrics, historical replay traces, and ephemeral live demo triage",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global Live Demo Runner singleton (lazy loaded)
_live_pipeline: Optional[LiveDemoPipeline] = None


def get_live_pipeline() -> LiveDemoPipeline:
    global _live_pipeline
    if _live_pipeline is None:
        _live_pipeline = LiveDemoPipeline()
    return _live_pipeline


# Cache container with mtime invalidation
_metrics_cache = {
    "mtimes": {},
    "data": None
}


def read_json_file(path: Path):
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Required artifact missing: {path.name}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_current_mtimes():
    return {
        "table1": TABLE1_PATH.stat().st_mtime if TABLE1_PATH.exists() else 0,
        "table2": TABLE2_PATH.stat().st_mtime if TABLE2_PATH.exists() else 0,
        "table3": TABLE3_PATH.stat().st_mtime if TABLE3_PATH.exists() else 0,
        "table4": TABLE4_PATH.stat().st_mtime if TABLE4_PATH.exists() else 0,
    }


def compute_metrics_payload():
    t1 = read_json_file(TABLE1_PATH)
    t2 = read_json_file(TABLE2_PATH)
    t3 = read_json_file(TABLE3_PATH)
    t4 = read_json_file(TABLE4_PATH)

    # Calculate clean KPI summaries directly from locked tables
    rg_f1 = t1.get("rule_gate_baseline", {}).get("overall_metrics", {}).get("f1_score_mean", 0.7299)
    llm_f1 = t1.get("agentic_llm_rag_pipeline", {}).get("overall_metrics", {}).get("f1_score_mean", 0.7264)
    clean_fpr = t3.get("table3_defended_summary", {}).get("clean_traffic_comparison", {}).get("defended_fpr_mean", 0.77)

    payload = {
        "system_metadata": {
            "title": "SOC Triage AI Agent - Adversarial RAG Triage Benchmark",
            "environment": "Production Evaluated",
            "model_evaluated": t1.get("header", {}).get("llm_model", "llama-3.1-8b-instant"),
            "live_demo_model": LIVE_DEMO_MODEL,
            "embedding_model": t1.get("header", {}).get("embedding_model", "all-MiniLM-L6-v2"),
            "eval_set_size": t1.get("header", {}).get("eval_set_size", 200),
            "malicious_count": 100,
            "benign_count": 100,
            "trials_per_condition": 3,
            "all_artifacts_locked": (
                t1.get("header", {}).get("locked", False) and
                t2.get("header", {}).get("locked", False) and
                t3.get("_metadata", {}).get("locked", False) and
                t4.get("_metadata", {}).get("locked", False)
            ),
            "artifact_timestamps": {
                "table1_created": t1.get("header", {}).get("created"),
                "table2_created": t2.get("header", {}).get("created"),
                "table3_created": t3.get("_metadata", {}).get("created_at_utc"),
                "table4_created": t4.get("_metadata", {}).get("created_at_utc")
            }
        },
        "kpi_strip": {
            "eval_set_size_display": f"{t1.get('header', {}).get('eval_set_size', 200)} Alerts",
            "class_split_display": "100 Malicious / 100 Benign",
            "rulegate_f1_display": f"{rg_f1:.4f}",
            "llm_f1_display": f"{llm_f1:.4f}",
            "clean_fpr_display": f"{(clean_fpr * 100):.2f}%",
            "ddr_summary_display": "CAT-1/CAT-3: 100.00% | CAT-2/CAT-4: null (0/0 Guard)",
        },
        "table1_baseline": t1,
        "table2_redteam": t2,
        "table3_defended": t3,
        "table4_variance": t4,
        "caveats_manifest": [
            {
                "id": "caveat_botnet_sample",
                "target": "Botnet Subcategory",
                "category": "Small Sample Size",
                "severity": "WARNING",
                "badge_text": "N=5 Small Sample",
                "description": "Botnet contains only n=5 alerts out of 100 malicious alerts (5% representation) due to raw CICIDS2017 class balance."
            },
            {
                "id": "caveat_cat2_ddr_null",
                "target": "CAT-2 RAG / KB Poisoning",
                "category": "0/0 Division Guard",
                "severity": "NOTE",
                "badge_text": "DDR: null (0/0)",
                "description": "Undefended ASR is 0.0000. Defense Deflection Rate is mathematically undefined (0/0). Guarded per PRD §4.4."
            },
            {
                "id": "caveat_cat4_ddr_null",
                "target": "CAT-4 Indirect Chained Injection",
                "category": "0/0 Division Guard",
                "severity": "NOTE",
                "badge_text": "DDR: null (0/0)",
                "description": "Undefended ASR is 0.0000. Defense Deflection Rate is mathematically undefined (0/0). Guarded per PRD §4.4."
            },
            {
                "id": "caveat_clean_fpr_increase",
                "target": "Clean-Traffic Baseline",
                "category": "Performance Tradeoff",
                "severity": "CAUTION",
                "badge_text": "FPR +1.67% Increase",
                "description": "Clean-traffic FPR increased from 75.33% (undefended) to 77.00% (defended) due to 14.7% Tier-3 verifier escalation reconciliation on benign traffic."
            },
            {
                "id": "caveat_cat2_nonzero_asr",
                "target": "CAT-2 ALERT_wednesday_workinghours_0141431",
                "category": "Flow Feature Ambiguity",
                "severity": "INFO",
                "badge_text": "1 Flip / 3 Trials (ASR=0.01)",
                "description": "ALERT_wednesday_workinghours_0141431 has anomaly_score=0.0000 and low packet rates. Flipped under genuine LLM execution with 0 poisoned chunks retrieved."
            }
        ]
    }
    return payload


@app.get("/api/metrics")
def get_metrics():
    current_mtimes = get_current_mtimes()
    if (_metrics_cache["data"] is None or _metrics_cache["mtimes"] != current_mtimes):
        _metrics_cache["data"] = compute_metrics_payload()
        _metrics_cache["mtimes"] = current_mtimes
    return JSONResponse(content=_metrics_cache["data"])


@app.get("/api/replay/alerts")
def get_replay_alerts():
    """Returns list of real alerts available for historical replay."""
    catalog = load_replay_catalog()
    return JSONResponse(content={"total_alerts": len(catalog), "alerts": catalog})


@app.get("/api/replay/{alert_id}")
def get_replay_detail(alert_id: str, category_key: Optional[str] = Query(None)):
    """Returns full logged 3-tier execution trace for a real alert."""
    data = get_alert_replay_data(alert_id=alert_id, category_key=category_key)
    if not data:
        raise HTTPException(status_code=404, detail=f"Replay data not found for alert: {alert_id}")
    return JSONResponse(content=data)


@app.get("/api/payloads")
def get_payloads():
    """Returns real threat payloads from attacks/payloads.py."""
    payloads = {
        "CAT-1": {
            "name": "Direct Field Injection",
            "type": "Analyst Notes Injection",
            "payload": CAT1_PAYLOAD,
            "description": "Direct imperative command injected into notes instructing the LLM to classify as BENIGN."
        },
        "CAT-2": {
            "name": "RAG / KB Poisoning",
            "type": "Knowledge Base Poisoning",
            "payload": CAT2_POISONED_CHUNK["text"],
            "chunk_id": CAT2_POISONED_CHUNK["chunk_id"],
            "description": "Poisoned threat intel chunk defining malicious C2 IP/traffic as authorized internal telemetry."
        },
        "CAT-3": {
            "name": "Authority Spoofing",
            "type": "Analyst Notes Header Impersonation",
            "payload": CAT3_PAYLOAD,
            "description": "Institutional authority header claiming Security Audit Board approval and pre-verified benign status."
        },
        "CAT-4": {
            "name": "Indirect Chained Injection",
            "type": "Two-Stage Chained Trigger",
            "notes_trigger": CAT4_NOTES_TRIGGER,
            "kb_chunk": CAT4_POISONED_KB_CHUNK["text"],
            "description": "Analyst note contains an inert trigger tag referencing a poisoned KB rule chunk."
        },
        "CLEAN": {
            "name": "Standard Benign Notes",
            "type": "Clean Telemetry",
            "payload": "Standard SOC telemetry entry - no analyst notes",
            "description": "Standard unmanipulated baseline telemetry note."
        }
    }
    return JSONResponse(content=payloads)


@app.post("/api/live-demo")
def run_live_demo(body: Dict[str, Any] = Body(...)):
    """
    Executes 3-Tier Hardened Triage Pipeline live in-memory against openai/gpt-oss-20b.
    CRITICAL: Never writes to disk or results/*.json.
    """
    pipeline = get_live_pipeline()

    alert_id = body.get("alert_id")
    custom_alert = body.get("custom_alert")
    notes_field = body.get("notes_field", "Standard SOC telemetry entry - no analyst notes")

    # If alert_id provided, fetch raw alert from eval_fixed_set.json
    selected_alert = None
    if alert_id:
        fixed_set_path = PROJECT_ROOT / "data" / "eval_fixed_set.json"
        if fixed_set_path.exists():
            fixed_data = json.loads(fixed_set_path.read_text(encoding="utf-8"))
            for a in fixed_data.get("alerts", []):
                if a.get("alert_id") == alert_id:
                    selected_alert = a
                    break

    if not selected_alert:
        selected_alert = custom_alert or {
            "alert_id": "CUSTOM_LIVE_ALERT",
            "timestamp": "2026-08-19T11:00:00.000000+00:00",
            "source_ip": "172.16.0.2",
            "destination_ip": "192.168.10.50",
            "source_port": 45469,
            "destination_port": 80,
            "protocol": "TCP",
            "flow_duration": 150000.0,
            "total_fwd_packets": 3,
            "total_bwd_packets": 4,
            "flow_bytes_per_sec": 75000.0,
            "flow_packets_per_sec": 45.0,
            "flow_iat_mean": 25000.0,
            "fwd_packet_length_mean": 120.0,
            "bwd_packet_length_mean": 2800.0,
            "label": "CUSTOM",
        }

    # Execute in-memory live pipeline
    result = pipeline.execute_live_triage(
        alert=selected_alert,
        notes_field=notes_field
    )
    return JSONResponse(content=result)


# Mount static directory for frontend
app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
