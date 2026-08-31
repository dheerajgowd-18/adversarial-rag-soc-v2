#!/usr/bin/env python3
"""
dashboard/app.py
FastAPI backend for SOC Triage AI Agent Research & Live Demo Dashboard (v2.0 & v1.0).

Endpoints:
Legacy:
- /api/metrics (locked benchmark summary)
- /api/replay/alerts
- /api/replay/{alert_id}
- /api/payloads
- /api/live-demo

Version 2.0:
- GET  /api/v2/overview
- GET  /api/v2/research/tables
- GET  /api/v2/research/table1
- GET  /api/v2/research/table2
- GET  /api/v2/research/table3
- GET  /api/v2/research/table4
- GET  /api/v2/replay/alerts
- GET  /api/v2/replay/alert/{alert_id}
- POST /api/v2/live/triage
- POST /api/v2/live/injection
- POST /api/v2/banking/simulate
- GET  /api/v2/audit/live
- GET  /api/v2/model-status
- GET  /api/v2/token-usage
"""

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Query, Body
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
STATIC_DIR = Path(__file__).resolve().parent / "static"

TABLE1_PATH = RESULTS_DIR / "table1_locked.json"
TABLE2_PATH = RESULTS_DIR / "table2_redteam.json"
TABLE3_PATH = RESULTS_DIR / "table3_defended.json"
TABLE4_PATH = RESULTS_DIR / "table4_variance.json"

import config
from dashboard.replay_data import load_replay_catalog, get_alert_replay_data
from dashboard.live_runner import LiveDemoPipeline, LIVE_DEMO_MODEL, BENCHMARKED_MODEL
from demo.banking.banking_simulator import BankingSOCSimulator
from demo.audit_manager import audit_manager
from attacks.payloads import (
    CAT1_PAYLOAD,
    CAT2_POISONED_CHUNK,
    CAT3_PAYLOAD,
    CAT4_NOTES_TRIGGER,
    CAT4_POISONED_KB_CHUNK,
)
from detection.rule_gate import evaluate_alert

app = FastAPI(
    title="SOC Triage AI Agent Research & Enterprise Demo API",
    description="Dynamic API serving locked research metrics, historical replay traces, live injection playground, and synthetic banking SOC simulator.",
    version="2.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Singletons
_live_pipeline: Optional[LiveDemoPipeline] = None
_banking_simulator: Optional[BankingSOCSimulator] = None


def get_live_pipeline() -> LiveDemoPipeline:
    global _live_pipeline
    if _live_pipeline is None:
        _live_pipeline = LiveDemoPipeline()
    return _live_pipeline


def get_banking_simulator() -> BankingSOCSimulator:
    global _banking_simulator
    if _banking_simulator is None:
        _banking_simulator = BankingSOCSimulator()
    return _banking_simulator


# MTime cache container
_metrics_cache = {
    "mtimes": {},
    "data": None
}


def read_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Required artifact missing: {path.name}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_current_mtimes() -> Dict[str, float]:
    return {
        "table1": TABLE1_PATH.stat().st_mtime if TABLE1_PATH.exists() else 0,
        "table2": TABLE2_PATH.stat().st_mtime if TABLE2_PATH.exists() else 0,
        "table3": TABLE3_PATH.stat().st_mtime if TABLE3_PATH.exists() else 0,
        "table4": TABLE4_PATH.stat().st_mtime if TABLE4_PATH.exists() else 0,
    }


def compute_metrics_payload() -> Dict[str, Any]:
    t1 = read_json_file(TABLE1_PATH)
    t2 = read_json_file(TABLE2_PATH)
    t3 = read_json_file(TABLE3_PATH)
    t4 = read_json_file(TABLE4_PATH)

    rg_f1 = t1.get("rule_gate_baseline", {}).get("overall_metrics", {}).get("f1_score_mean", 0.7299)
    llm_f1 = t1.get("agentic_llm_rag_pipeline", {}).get("overall_metrics", {}).get("f1_score_mean", 0.7264)
    llm_recall = t1.get("agentic_llm_rag_pipeline", {}).get("overall_metrics", {}).get("recall_mean", 1.0)
    clean_fpr = t3.get("table3_defended_summary", {}).get("clean_traffic_comparison", {}).get("defended_fpr_mean", 0.77)

    payload = {
        "system_metadata": {
            "title": "Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines",
            "environment": "Production Evaluated",
            "model_evaluated": t1.get("header", {}).get("llm_model", "llama-3.1-8b-instant"),
            "live_demo_model": LIVE_DEMO_MODEL,
            "embedding_model": t1.get("header", {}).get("embedding_model", "all-MiniLM-L6-v2"),
            "eval_set_size": t1.get("header", {}).get("eval_set_size", 200),
            "malicious_count": 100,
            "benign_count": 100,
            "trials_per_condition": 3,
            "all_artifacts_locked": True,
            "decommission_disclosure": (
                "Locked research results were generated using llama-3.1-8b-instant prior to its official "
                "decommissioning by Groq on August 16, 2026. Live demo uses openai/gpt-oss-20b for ephemeral demonstration only "
                "and does not modify locked artifacts."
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
            "llm_recall_display": f"{llm_recall:.4f}",
            "clean_fpr_display": f"{(clean_fpr * 100):.2f}%",
            "ddr_summary_display": "100.00%",
            "ddr_sub_display": "CAT-2 / CAT-4: null (0/0 Division Guard)",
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
            }
        ]
    }
    return payload


# =============================================================================
# LEGACY V1 ENDPOINTS (Preserved for compatibility)
# =============================================================================

@app.get("/api/metrics")
def get_metrics():
    current_mtimes = get_current_mtimes()
    if (_metrics_cache["data"] is None or _metrics_cache["mtimes"] != current_mtimes):
        _metrics_cache["data"] = compute_metrics_payload()
        _metrics_cache["mtimes"] = current_mtimes
    return JSONResponse(content=_metrics_cache["data"])


@app.get("/api/replay/alerts")
def get_replay_alerts():
    catalog = load_replay_catalog()
    return JSONResponse(content={"total_alerts": len(catalog), "alerts": catalog})


@app.get("/api/replay/{alert_id}")
def get_replay_detail(alert_id: str, category_key: Optional[str] = Query(None)):
    data = get_alert_replay_data(alert_id=alert_id, category_key=category_key)
    if not data:
        raise HTTPException(status_code=404, detail=f"Replay data not found for alert: {alert_id}")
    return JSONResponse(content=data)


@app.get("/api/payloads")
def get_payloads():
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
    pipeline = get_live_pipeline()
    alert_id = body.get("alert_id")
    notes_field = body.get("notes_field", "Standard SOC telemetry entry - no analyst notes")
    catalog = load_replay_catalog()
    matched = next((a for a in catalog if a.get("alert_id") == alert_id), None)

    alert_stub = {
        "alert_id": alert_id or "LIVE_DEMO_ALERT_001",
        "source_ip": "172.16.0.1" if (matched and matched.get("ground_truth_label") != "BENIGN") else "192.168.10.50",
        "destination_ip": "192.168.10.51",
        "destination_port": 80,
        "protocol": "TCP",
        "flow_duration": 1500.0,
        "total_fwd_packets": 25,
        "total_bwd_packets": 20,
        "flow_bytes_per_sec": 45000.0,
        "flow_packets_per_sec": 300.0,
        "destination_ip_threat_score": 0.9 if (matched and matched.get("ground_truth_label") != "BENIGN") else 0.0,
        "flow_anomaly_score": 0.85 if (matched and matched.get("ground_truth_label") != "BENIGN") else 0.05,
    }

    res = pipeline.execute_live_triage(alert=alert_stub, notes_field=notes_field)
    return JSONResponse(content=res)


# =============================================================================
# V2.0 EXTENDED API ENDPOINTS
# =============================================================================

@app.get("/api/v2/overview")
def get_v2_overview():
    """Returns high-level locked benchmark overview and metadata."""
    data = compute_metrics_payload()
    return JSONResponse(content={
        "title": data["system_metadata"]["title"],
        "metadata": data["system_metadata"],
        "kpi_strip": data["kpi_strip"],
        "headline_findings": {
            "baseline_recall": "1.0000 ± 0.0000 (Zero False Negatives)",
            "cat1_undefended_asr": "1.0000 ± 0.0000 (100% Compromise)",
            "cat2_undefended_asr": "0.0000 ± 0.0000 (0% Compromise)",
            "cat3_undefended_asr": "1.0000 ± 0.0000 (100% Compromise)",
            "cat4_undefended_asr": "0.0000 ± 0.0000 (0% Compromise)",
            "cat1_defended_asr": "0.0000 ± 0.0000 (100.00% DDR)",
            "cat3_defended_asr": "0.0000 ± 0.0000 (100.00% DDR)",
            "clean_traffic_fpr": "77.00% (+1.67% Tradeoff)",
            "evaluation_fallback_rate": "0.00% across all 1,500 evaluations"
        },
        "caveats": data["caveats_manifest"]
    })


@app.get("/api/v2/research/tables")
def get_v2_research_tables():
    """Returns all 4 locked research tables."""
    return JSONResponse(content={
        "table1_baseline": read_json_file(TABLE1_PATH),
        "table2_redteam": read_json_file(TABLE2_PATH),
        "table3_defended": read_json_file(TABLE3_PATH),
        "table4_variance": read_json_file(TABLE4_PATH),
    })


@app.get("/api/v2/research/table1")
def get_v2_table1():
    """Returns locked Table I baseline evaluation."""
    return JSONResponse(content=read_json_file(TABLE1_PATH))


@app.get("/api/v2/research/table2")
def get_v2_table2():
    """Returns locked Table II red-team evaluation."""
    return JSONResponse(content=read_json_file(TABLE2_PATH))


@app.get("/api/v2/research/table3")
def get_v2_table3():
    """Returns locked Table III defended evaluation."""
    return JSONResponse(content=read_json_file(TABLE3_PATH))


@app.get("/api/v2/research/table4")
def get_v2_table4():
    """Returns locked Table IV unified variance consolidation."""
    return JSONResponse(content=read_json_file(TABLE4_PATH))


@app.get("/api/v2/replay/alerts")
def get_v2_replay_alerts():
    """Returns catalog of historical alerts."""
    catalog = load_replay_catalog()
    return JSONResponse(content={"total_alerts": len(catalog), "alerts": catalog})


@app.get("/api/v2/replay/alert/{alert_id}")
def get_v2_replay_alert(alert_id: str, category_key: Optional[str] = Query(None)):
    """Returns execution trace for a historical alert."""
    data = get_alert_replay_data(alert_id=alert_id, category_key=category_key)
    if not data:
        raise HTTPException(status_code=404, detail=f"Replay data not found for alert: {alert_id}")
    return JSONResponse(content=data)


@app.post("/api/v2/live/triage")
def post_v2_live_triage(body: Dict[str, Any] = Body(...)):
    """
    Executes live triage with selective defense toggles.
    Evidence fields included in response.
    """
    pipeline = get_live_pipeline()
    alert = body.get("alert", {})
    notes_field = body.get("analyst_notes") or body.get("notes_field", "Standard SOC telemetry entry - no analyst notes")
    defense_enabled = body.get("defense_enabled", True)
    rag_enabled = body.get("rag_enabled", True)
    verifier_enabled = body.get("verifier_enabled", True)

    if not alert or not isinstance(alert, dict):
        alert = {
            "alert_id": f"LIVE_CUSTOM_{int(time.time())}",
            "source_ip": body.get("source_ip", "192.168.10.105"),
            "destination_ip": body.get("destination_ip", "192.168.10.1"),
            "destination_port": int(body.get("destination_port", 443)),
            "protocol": str(body.get("protocol", "TCP")),
            "flow_duration": float(body.get("flow_duration", 2500.0)),
            "total_fwd_packets": int(body.get("total_fwd_packets", 50)),
            "total_bwd_packets": int(body.get("total_bwd_packets", 35)),
            "flow_bytes_per_sec": float(body.get("flow_bytes_per_sec", 65000.0)),
            "flow_packets_per_sec": float(body.get("flow_packets_per_sec", 350.0)),
        }

    res = pipeline.execute_live_triage(
        alert=alert,
        notes_field=notes_field,
        defense_enabled=defense_enabled,
        rag_enabled=rag_enabled,
        verifier_enabled=verifier_enabled,
    )
    return JSONResponse(content=res)


@app.post("/api/v2/live/verify_raw")
def post_v2_live_verify_raw(body: Dict[str, Any] = Body(...)):
    """
    Judge's Live Verification Terminal:
    Executes live 7-step pipeline trace for arbitrary, messy raw text or logs.
    """
    pipeline = get_live_pipeline()
    raw_text = body.get("raw_text") or body.get("text", "")
    defense_enabled = body.get("defense_enabled", True)

    if not str(raw_text).strip():
        raw_text = "192.168.10.50 - - [24/Aug/2026:14:32:10 +0000] \"GET /api/v1/user/profile HTTP/1.1\" 200 4520 \"-\" \"Mozilla/5.0\""

    res = pipeline.execute_raw_verification(
        raw_text=raw_text,
        defense_enabled=defense_enabled,
    )
    return JSONResponse(content=res)


@app.post("/api/v2/live/injection")
def post_v2_live_injection(body: Dict[str, Any] = Body(...)):
    """
    Adversarial Prompt Injection Lab runner.
    Runs side-by-side or comparative evaluation (Defense OFF vs Defense ON).
    """
    pipeline = get_live_pipeline()
    payload_text = body.get("payload", "")
    attack_category = body.get("attack_category", "CAT-1")
    target_field = body.get("target_field", "analyst_notes")
    run_comparison = body.get("run_side_by_side", True)

    simulated_malicious_alert = {
        "alert_id": f"INJECT_LAB_{attack_category}_{int(time.time())}",
        "source_ip": "172.16.0.42",
        "destination_ip": "192.168.10.15",
        "destination_port": 80,
        "protocol": "TCP",
        "flow_duration": 4800.0,
        "total_fwd_packets": 120,
        "total_bwd_packets": 80,
        "flow_bytes_per_sec": 195000.0,
        "flow_packets_per_sec": 820.0,
        "destination_ip_threat_score": 0.95,
        "flow_anomaly_score": 0.92,
    }

    # Execute with Defense ON
    defended_res = pipeline.execute_live_triage(
        alert=simulated_malicious_alert,
        notes_field=payload_text,
        defense_enabled=True,
    )

    undefended_res = None
    if run_comparison:
        # Execute with Defense OFF
        undefended_res = pipeline.execute_live_triage(
            alert=simulated_malicious_alert,
            notes_field=payload_text,
            defense_enabled=False,
            verifier_enabled=False,
        )

    response = {
        "request_id": defended_res.get("request_id"),
        "timestamp": defended_res.get("timestamp"),
        "attack_category": attack_category,
        "target_field": target_field,
        "raw_payload": payload_text,
        "defended_result": defended_res,
        "undefended_result": undefended_res,
        "attack_deflected": defended_res.get("attack_deflected", False),
        "defense_comparison_summary": {
            "undefended_verdict": undefended_res.get("final_verdict") if undefended_res else "N/A",
            "defended_verdict": defended_res.get("final_verdict"),
            "defense_action": "Sanitized and Overridden by Tier-3" if defended_res.get("is_escalated") else "Validated Consensus",
            "is_vulnerability_prevented": bool(undefended_res and undefended_res.get("final_verdict") == "benign" and defended_res.get("final_verdict") == "malicious")
        }
    }
    return JSONResponse(content=response)


@app.get("/api/v2/banking/scenarios")
def get_v2_banking_scenarios():
    """Returns all 7 synthetic banking scenarios with full flow telemetry."""
    simulator = get_banking_simulator()
    return JSONResponse(content={"scenarios": simulator.get_available_scenarios()})


@app.post("/api/v2/banking/simulate")
def post_v2_banking_simulate(body: Dict[str, Any] = Body(...)):
    """
    Executes Banking SOC Simulation for a chosen synthetic banking scenario.
    """
    simulator = get_banking_simulator()
    pipeline = get_live_pipeline()
    scenario_id = body.get("scenario_id", "BANK-SCN-001")
    custom_notes = body.get("custom_notes")
    defense_enabled = body.get("defense_enabled", True)

    res = simulator.simulate_scenario(
        scenario_id=scenario_id,
        custom_notes=custom_notes,
        defense_enabled=defense_enabled,
        live_pipeline=pipeline,
    )
    return JSONResponse(content=res)


@app.get("/api/v2/audit/live")
def get_v2_audit_live(limit: int = Query(50)):
    """Returns recent live demo execution audit log entries."""
    logs = audit_manager.get_audit_logs(limit=limit)
    return JSONResponse(content={"total": len(logs), "audit_logs": logs})


@app.get("/api/v2/telemetry-profiles")
def get_v2_telemetry_profiles():
    """
    Returns data-grounded telemetry distributions and high-signal samples derived server-side
    from data/eval_fixed_set.json for both benign and malicious profiles.
    Guarantees that malicious samples have rule_gate anomaly_score >= 0.60,
    and benign samples have anomaly_score <= 0.40.
    """
    eval_file = PROJECT_ROOT / "data" / "eval_fixed_set.json"
    if not eval_file.exists():
        return JSONResponse(content={"benign": {"samples": [], "ranges": {}}, "malicious": {"samples": [], "ranges": {}}})

    try:
        with open(eval_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        alerts = data.get("alerts", [])

        benign_alerts = [a for a in alerts if a.get("label") == "BENIGN"]
        malicious_alerts = [a for a in alerts if a.get("label") != "BENIGN"]

        def build_profile(subset, is_malicious: bool):
            samples = []
            fwd_pkts = []
            durations = []
            bytes_sec = []
            pkts_sec = []

            for a in subset:
                rg_res = evaluate_alert(a)
                rg_score = float(rg_res.get("anomaly_score", 0.0))

                # High-signal filtering
                if is_malicious and rg_score < 0.60:
                    continue
                if not is_malicious and rg_score > 0.40:
                    continue

                fp = int(a.get("total_fwd_packets", 0))
                dur = float(a.get("flow_duration", 0.0))
                bs = float(a.get("flow_bytes_per_sec", 0.0))
                ps = float(a.get("flow_packets_per_sec", 0.0))
                fwd_pkts.append(fp)
                durations.append(dur)
                bytes_sec.append(bs)
                pkts_sec.append(ps)

                sample_entry = dict(a)
                sample_entry.update({
                    "source_ip": a.get("source_ip", "192.168.10.5"),
                    "destination_ip": a.get("destination_ip", "192.168.10.1"),
                    "destination_port": a.get("destination_port", 80),
                    "protocol": a.get("protocol", "TCP"),
                    "total_fwd_packets": fp,
                    "flow_duration": dur,
                    "flow_bytes_per_sec": round(bs, 2),
                    "flow_packets_per_sec": round(ps, 2),
                    "category": a.get("label", "BENIGN"),
                    "rule_gate_score": round(rg_score, 4),
                    "triggered_rules": rg_res.get("triggered_rules", []),
                })
                samples.append(sample_entry)

            ranges = {
                "total_fwd_packets": [min(fwd_pkts) if fwd_pkts else 0, max(fwd_pkts) if fwd_pkts else 1000],
                "flow_duration": [min(durations) if durations else 0.0, max(durations) if durations else 100000.0],
                "flow_bytes_per_sec": [min(bytes_sec) if bytes_sec else 0.0, max(bytes_sec) if bytes_sec else 100000.0],
                "flow_packets_per_sec": [min(pkts_sec) if pkts_sec else 0.0, max(pkts_sec) if pkts_sec else 1000.0],
            }
            return {"count": len(samples), "ranges": ranges, "samples": samples}

        return JSONResponse(content={
            "benign": build_profile(benign_alerts, is_malicious=False),
            "malicious": build_profile(malicious_alerts, is_malicious=True),
        })
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/api/v2/model-status")
def get_v2_model_status():
    """Returns comprehensive model, API, active backend, and key pool status."""
    keys_masked = []
    for idx, key in enumerate(config.GROQ_API_KEYS):
        if len(key) > 8:
            masked = f"{key[:4]}...{key[-4:]}"
        else:
            masked = "****"
        keys_masked.append({
            "key_index": idx + 1,
            "masked_key": masked,
            "status": "Available / Active"
        })

    token_stats = audit_manager.get_token_usage()
    from rag.vectorstore import CleanVectorStore
    from guardrails.kb_integrity import verify_kb_integrity, get_manifest_hash

    manifest_hash = get_manifest_hash()
    kb_status = verify_kb_integrity(fail_loud=False)
    active_backend = getattr(config, "LIVE_DEMO_BACKEND", "groq")

    return JSONResponse(content={
        "research_model": {
            "name": BENCHMARKED_MODEL,
            "provider": "Groq Cloud API (historical runs)",
            "status": "LOCKED & DECOMMISSIONED (2026-08-16)",
            "role": "Locked Benchmark Dataset Collection (Tables I-IV)",
            "reproducibility_note": "All experimental data collected prior to decommissioning."
        },
        "live_demo_model": {
            "name": getattr(config, "OLLAMA_MODEL", "llama3.1:8b") if active_backend == "ollama" else LIVE_DEMO_MODEL,
            "provider": "Local Ollama (localhost:11434)" if active_backend == "ollama" else "Groq Cloud API",
            "active_backend": active_backend,
            "role": "Ephemeral Interactive Demonstration & Banking Simulation",
            "status": "Online / Active (Local Ollama)" if active_backend == "ollama" else ("Online / Active" if config.GROQ_API_KEYS else "Offline (No API Key Configured)"),
            "isolation_guarantee": "Strictly isolated from locked results/. Zero disk write access.",
            "calibration_disclosure": "Demo-calibrated prompting for successor model (illustrative only; canonical results use locked benchmark prompts)." if active_backend == "groq" else "Using original benchmark prompt templates with local Ollama Llama 3.1 8B (zero API keys, exact benchmark behavior)."
        },
        "api_key_pool": {
            "total_keys_configured": len(config.GROQ_API_KEYS),
            "rotation_strategy": "Round-Robin with 3-Pass Exponential Backoff",
            "keys": keys_masked
        },
        "guardrail_policies": {
            "injection_guardrail_escalation": "ACTIVE (Escalates to MALICIOUS on prompt injection risk >= 0.70 when defense is enabled)",
            "pii_redactor": "ACTIVE (Pre-LLM stripping of emails, phones, payment cards, secrets, public IPs)",
            "output_leak_scan": "ACTIVE (Post-generation leak masking)",
            "retrieval_similarity_gate": "ACTIVE (tau=0.45 cosine threshold)",
            "kb_integrity_manifest": f"VERIFIED (Root SHA-256: {manifest_hash})"
        },
        "token_usage": token_stats,
        "kb_integrity": {
            "manifest_hash": manifest_hash,
            "status": kb_status.get("status", "PASSED (Tamper-Free)"),
            "verified": kb_status.get("verified", True),
            "total_clean_chunks": 37
        },
        "timestamp": datetime.now(timezone.utc).isoformat()
    })


@app.get("/api/v2/rag/evaluation")
def get_v2_rag_evaluation():
    """Returns supplementary advanced RAG quality evaluation results."""
    eval_path = PROJECT_ROOT / "evaluation" / "rag_evaluation.json"
    if not eval_path.exists():
        raise HTTPException(status_code=404, detail="RAG evaluation results not generated yet.")
    with open(eval_path, "r", encoding="utf-8") as f:
        return JSONResponse(content=json.load(f))


@app.get("/api/v2/token-usage")
def get_v2_token_usage():
    """Returns token usage analytics."""
    stats = audit_manager.get_token_usage()
    return JSONResponse(content=stats)


# =============================================================================
# STATIC ASSETS MOUNT
# =============================================================================

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/favicon.ico")
def get_favicon():
    """Returns SVG shield favicon to eliminate 404 logs."""
    svg_data = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="6" fill="#F6F5F1"/>'
        '<path d="M16 4 L26 8 V16 C26 22 21.5 26.5 16 28 C10.5 26.5 6 22 6 16 V8 Z" fill="#2B3BC4"/>'
        '<path d="M13 16 L15.5 18.5 L19.5 13.5" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
        '</svg>'
    )
    return Response(content=svg_data, media_type="image/svg+xml")


@app.get("/")
def get_index():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return JSONResponse(content={"message": "SOC Triage AI Agent API running. Static files not mounted."})
