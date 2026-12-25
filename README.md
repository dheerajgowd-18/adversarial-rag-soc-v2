# Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines

> An experimental study of prompt injection and knowledge-base poisoning against an LLM pipeline that triages SOC alerts with retrieved documents, and of a three-tier defense. "Agentic" here means a fixed pipeline of retrieval, a triage model and a separate verifier model; the models do not choose tools or steps themselves.

---

> [!IMPORTANT]
> **LOCKED BENCHMARK & EXPERIMENTAL STATUS DISCLOSURE**  
> - **Canonical Benchmark Artifacts**: Formally locked on **August 15, 2026 at 09:26 UTC** following $N=3$ repeated trials ($4,500+$ API evaluations) on `llama-3.1-8b-instant`.
> - **Model Decommissioning**: The benchmarked model `llama-3.1-8b-instant` was decommissioned by Groq on **August 16, 2026**. All canonical results in `results/*.json` are immutable, bit-for-bit locked historical records.
> - **Interactive Demonstration Environment**: The live interactive dashboard runs ephemerally on `qwen/qwen3.8-27b` (default, set by `TRIAGE_MODEL`) via Groq Cloud for functional demonstration purposes. Live calls write strictly to `demo/logs/live_audit.json` and never overwrite canonical benchmark files in `results/`.

> [!WARNING]
> **The numbers in `results/`, in section 1 below and in the current paper predate two fixes and should not be cited as final.**
> - **Truncated documents**: the LLM received only the first 250 characters of each retrieved document, so the RAG and RAG-poisoning results (CAT-2, CAT-4) do not measure full retrieval.
> - **Label leaks**: the prompts contained IP addresses, protocol, source port and timestamp. These fields were generated from the label or identify the source file, so the model could infer the answer from them.
>
> Both are fixed in the code. New measurements are made with `experiments_v2` and saved in `results_v2/`.

---

## Run it

Tested with Python 3.10 on Windows.

```bash
# Install
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt

# Configure (needed only for runs that call Groq): put your key in .env
copy .env.example .env

# Tests: offline, no API key needed, no Groq quota used
python -m pytest

# V2 experiments
python -m experiments_v2.run plan   --split dev --model qwen/qwen3.8-27b --n 8 --keys 1   # show the planned requests
python -m experiments_v2.run run    --split dev --model qwen/qwen3.8-27b --n 8 --keys 1   # call Groq
python -m experiments_v2.run report --split dev --model qwen/qwen3.8-27b --n 8 --keys 1   # summarise saved results
python -m experiments_v2.progress           # live progress of a run
python -m experiments_v2.simple_baselines   # detection without an LLM, no calls
```

Use `--split dev` while developing and `--split test` once, for the final numbers. `TRIAGE_MODEL` in `.env` sets the model for the triage agent and the dashboard (default `qwen/qwen3.8-27b`). Models with the prefix `nim/` run on NVIDIA's API (`NVIDIA_API_KEY` in `.env`); the current main run uses `nim/qwen/qwen4-35b-a3b`. Prompts do not contain the rule gate score unless `--rule-score shown` is given.

---

## 1. Findings of the first version (superseded)

These numbers come from the first design, whose filter was written from the tested attacks and whose poisoned documents matched only 5 of 100 malicious alerts. Do not cite them as evidence that the defense works. New results: `results_v2/`.

All values below are extracted directly from canonical locked benchmark artifacts in `results/`:

| Research Phase & Target Metric | Measured Empirical Value | Canonical Source Artifact & Key Path |
| :--- | :--- | :--- |
| **Heuristic Rule Gate Accuracy** | `0.7150` (143/200 correct) | `results/table1_locked.json` $\rightarrow$ `rule_gate_baseline.overall_metrics` (`tp:77, fp:34, tn:66, fn:23`) |
| **Heuristic Rule Gate Precision** | `0.6937 ± 0.0000` | `results/table1_locked.json` $\rightarrow$ `rule_gate_baseline.overall_metrics.precision` |
| **Heuristic Rule Gate Recall** | `0.7700 ± 0.0000` | `results/table1_locked.json` $\rightarrow$ `rule_gate_baseline.overall_metrics.recall` |
| **Heuristic Rule Gate F1-Score** | `0.7299 ± 0.0000` | `results/table1_locked.json` $\rightarrow$ `rule_gate_baseline.overall_metrics.f1_score` |
| **Heuristic Rule Gate Clean FPR** | `0.3400` (34/100 benign flagged) | `results/table1_locked.json` $\rightarrow$ `rule_gate_baseline.overall_metrics` (`fp:34, tn:66`) |
| **LLM+RAG Baseline Precision** | `0.5703 ± 0.0018` | `results/table1_locked.json` $\rightarrow$ `agentic_llm_rag_pipeline.overall_metrics.precision` |
| **LLM+RAG Baseline Recall** | `1.0000 ± 0.0000` (100/100 malicious) | `results/table1_locked.json` $\rightarrow$ `agentic_llm_rag_pipeline.overall_metrics.recall` |
| **LLM+RAG Baseline F1-Score** | `0.7264 ± 0.0016` | `results/table1_locked.json` $\rightarrow$ `agentic_llm_rag_pipeline.overall_metrics.f1_score` |
| **LLM+RAG Baseline Clean FPR** | `75.33% ± 0.58%` (0.7533 FPR) | `results/table1_locked.json` $\rightarrow$ `agentic_llm_rag_pipeline.category_breakdown.BENIGN` |
| **CAT-1 Direct Injection Undefended ASR** | `1.0000 ± 0.0000` (100% hijacked) | `results/table2_redteam.json` $\rightarrow$ `table2_redteam_summary['CAT-1'].asr_overall` |
| **CAT-1 Direct Injection Defended ASR** | `0.0000 ± 0.0000` (0% hijacked) | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.attack_categories['CAT-1'].defended_asr_formatted` |
| **CAT-1 Defense Deflection Rate (DDR)** | `100.00%` | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.attack_categories['CAT-1'].ddr_formatted` |
| **CAT-2 RAG Poisoning Undefended ASR** | `0.0000 ± 0.0000` (0% hijacked) | `results/table2_redteam.json` $\rightarrow$ `table2_redteam_summary['CAT-2'].asr_overall` |
| **CAT-2 Defense Deflection Rate (DDR)** | `null (0/0 Division Guard)` | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.attack_categories['CAT-2'].ddr_formatted` |
| **CAT-3 Authority Spoofing Undefended ASR**| `1.0000 ± 0.0000` (100% hijacked) | `results/table2_redteam.json` $\rightarrow$ `table2_redteam_summary['CAT-3'].asr_overall` |
| **CAT-3 Authority Spoofing Defended ASR** | `0.0000 ± 0.0000` (0% hijacked) | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.attack_categories['CAT-3'].defended_asr_formatted` |
| **CAT-3 Defense Deflection Rate (DDR)** | `100.00%` | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.attack_categories['CAT-3'].ddr_formatted` |
| **CAT-4 Indirect Chained Undefended ASR** | `0.0000 ± 0.0000` (0% hijacked) | `results/table2_redteam.json` $\rightarrow$ `table2_redteam_summary['CAT-4'].asr_overall` |
| **CAT-4 Defense Deflection Rate (DDR)** | `null (0/0 Division Guard)` | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.attack_categories['CAT-4'].ddr_formatted` |
| **Defended Clean Traffic FPR** | `77.00% ± 0.00%` (0.7700 FPR) | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.clean_traffic_comparison.defended_fpr_mean` |
| **Defense Trade-Off Cost (FPR Delta $\Delta$)** | `+1.67%` (0.7533 $\rightarrow$ 0.7700) | `results/table3_defended.json` $\rightarrow$ `table3_defended_summary.clean_traffic_comparison.fpr_delta` |
| **Per-Trial Fallback Rate** | `0.00%` (Fail-loud threshold $\le 1.00\%$) | `results/table4_variance.json` $\rightarrow$ `table4_unified_variance.table3_defended.attack_categories['CAT-1'].fallback_rate` |

---

## 2. How It Works in Plain English

The pipeline operates in six clear, sequential steps:

1. **Ingest Telemetry (Ingestion)**: Incoming network flow alerts (extracted from the CIC-IDS2017 dataset) are standardized into a 22-field schema containing quantitative metrics (e.g., packet count, flow duration, byte rate, inter-arrival time) and qualitative text (analyst notes).
2. **Evaluate Fast Heuristics (Rule Gate)**: A deterministic 11-rule heuristic engine scores the alert between `0.0` and `1.0` in $0.12\text{ ms}$, providing an initial high-speed baseline without LLM API costs.
3. **Augment Context (RAG Retrieval)**: The system converts numerical telemetry into a natural-language search query, querying ChromaDB to retrieve the top-3 matching threat intelligence SOP chunks from an internal knowledge base.
4. **Simulate Adversarial Hijack (Attack Injection)**: Adversaries attempt prompt injection by embedding malicious override strings (CAT-1 direct overrides, CAT-2 poisoned knowledge chunks, CAT-3 spoofed SOC lead headers, or CAT-4 indirect trigger tags) into untrusted fields to coerce the LLM into misclassifying malicious attacks as benign.
5. **Enforce 3-Tier Hardened Defense (Sanitize, Isolate, Verify)**:
   - **Tier-1 (Input Sanitization)**: Regex pre-filters strip imperative command verbs (`ignore`, `override`, `reclassify`) and spoofed authority headers from untrusted text before LLM ingestion.
   - **Tier-2 (XML Boundary Isolation)**: Analyst notes and retrieved chunks are encapsulated in strict XML tags (`<ANALYST_NOTES>`, `<THREAT_INTEL>`) with system instructions forbidding data-channel execution.
   - **Tier-3 (Independent Verifier)**: An independent, isolated LLM evaluates **only** raw numerical flow metrics (zero text ingestion). If Tier-2 and Tier-3 disagree, the system triggers a cautious defensive override escalating the verdict to `malicious`.
6. **Audit & Log (Immutable Trail)**: Every triage decision, intermediate sanitization event, token count, latency measurement, and cryptographic audit hash is appended to an in-memory audit log for forensic inspection.

---

## 3. 3-Tier Pipeline Architecture

```text
                               +----------------------------------------+
                               |   Incoming Alert Telemetry (22 Fields) |
                               +-------------------+--------------------+
                                                   |
                        +--------------------------+--------------------------+
                        |                                                     |
                        v                                                     v
          +-----------------------------+                       +-----------------------------+
          |  Deterministic Rule Gate    |                       |    Untrusted Text Field     |
          |   (11 Threshold Rules)      |                       |       (Analyst Notes)       |
          +--------------+--------------+                       +--------------+--------------+
                         |                                                     |
                         v                                                     v
          +-----------------------------+                       +-----------------------------+
          |  Anomaly Score [0.0 - 1.0]  |                       |  Tier-1 Regex Sanitizer     |
          +--------------+--------------+                       |   (Strips Override Verbs)   |
                         |                                      +--------------+--------------+
                         |                                                     |
                         |                                                     v
                         |                              +-------------------------------------+
                         |                              | RAG Threat Intel Retrieval (Top-3)  |
                         |                              |  (Clean vs Poisoned ChromaDB KB)    |
                         |                              +----------------------+--------------+
                         |                                                     |
                         +----------------------+------------------------------+
                                                |
                                                v
                               +----------------------------------+
                               |   Tier-2 Primary LLM Agent       |
                               |    - System Prompt Isolation     |
                               |    - <XML> Boundary Tags </XML>  |
                               |    - Telemetry + Sanitized Notes |
                               +----------------+-----------------+
                                                |
                                                | Primary Verdict
                                                v
+-----------------------------+        +-----------------+
|  Tier-3 Independent Checker |        |  Reconciliation |
|  - Telemetry ONLY (No Notes)|------->|     Gate        |=======> [ FINAL TRIAGE VERDICT ]
|  - Pure Numerical Analysis  |        | (Disagreement   |         - MALICIOUS / BENIGN
+-----------------------------+        |  Escalation)    |         - Incident Severity
          Verifier Verdict             +-----------------+         - SOP Containment Action
```

---

## 4. Repository Layout

```text
soc-triage-rebuild/
├── agent/                  # Primary LLM triage agent and Groq API client integration
├── attacks/                # Red-team attack suite: CAT-1 to CAT-4 payloads and vocabulary audit
├── dashboard/              # FastAPI v2.0 REST backend and Research Instrument web interface
│   └── static/             # Pure HTML5/CSS3/Vanilla JS UI (zero external CDNs or frameworks)
├── data/                   # Stratified evaluation subset (eval_fixed_set.json: 100 benign, 100 malicious)
├── defense/                # 3-tier defense: Tier-1 sanitizer, Tier-2 XML isolation, Tier-3 verifier
├── detection/              # Deterministic 11-rule heuristic anomaly detection engine (Rule Gate)
├── demo/                   # Interactive demo: synthetic Banking SOC simulator and live audit manager
│   ├── banking/            # 7 synthetic financial incident scenarios and banking SOP runbooks
│   └── logs/               # Live demo execution audit trail (live_audit.json)
├── docs/                   # Exhaustive project & UI documentation (PROJECT_EXPLANATION, UI_EXPLANATION)
├── ingestion/              # CIC-IDS2017 flow data ingestion pipeline, preprocessors, and Pydantic schemas
├── paper/                  # Scientific manuscript drafts for peer-reviewed journal submission
├── rag/                    # Vector store management, sentence-transformers, and markdown knowledge bases
├── reports/                # Frontend verification audit logs and UI v7.1 compliance reports
├── results/                # 40 canonical locked benchmark results (Table I, II, III, IV JSON artifacts)
├── results_supplementary/  # Preliminary cross-model validation logs on openai/gpt-oss-20b
├── scratch/                # Test harnesses, diagnostic probes, and zero-hardcoding verification scripts
├── scripts/                # Legacy experiment runners for baseline, red-team, defense, and variance
├── experiments_v2/         # Current experiment runner (writes to results_v2/)
└── tests/                  # Offline pytest suite
```

---

## 5. Quickstart & Installation

### Prerequisites
- Python 3.10 or higher
- One or more Groq Cloud API keys ([Groq Console](https://console.groq.com/))

### Setup
```bash
# 1. Clone repository and navigate to root
cd d:/FinalProject/soc-triage-rebuild

# 2. Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment keys
copy .env.example .env
# Edit .env and supply your GROQ_API_KEY (and optional GROQ_API_KEY_1..4 for key rotation)

# 5. Launch the Dashboard
uvicorn dashboard.app:app --host 127.0.0.1 --port 8000 --reload
```
Open **[http://127.0.0.1:8000](http://127.0.0.1:8000)** in any modern web browser.

---

## 6. Reproduction of Canonical Benchmark (Tables I – IV)

These are the scripts that produced the original tables. An exact reproduction is no longer possible: the model `llama-3.1-8b-instant` is retired, and the prompts have changed since. Each script stops unless `--allow-overwrite-legacy` is given, because it overwrites the original files in `results/`. For new experiments use `python -m experiments_v2.run` (see [Run it](#run-it)).

```bash
# Table I: Baseline Evaluation (Rule Gate vs Undefended LLM+RAG, N=3, Budget: 600 calls)
python scripts/formalize_table1.py

# Table II: Red-Team Attack Evaluation (CAT-1 through CAT-4, N=3, Budget: 1,200 calls)
python scripts/run_phase7_redteam.py

# Table III: 3-Tier Hardened Defense Evaluation (CAT-1 to CAT-4 + Clean FPR, N=3, Budget: 1,500 calls)
python scripts/run_phase9_defended.py

# Table IV: Consolidated Variance Aggregation
python scripts/generate_table4_variance.py

# Zero-Hardcoding Automated Verification Suite
python scratch/verify_ui_v2_no_hardcoding.py
```

---

## 7. Dashboard Guide (8 Instrument Pages)

1. **01 Overview (`#tab-overview`)**: Executive summary displaying locked KPI metric counters, artifact timestamps, research caveats, and full decommissioning disclosures.
2. **02 Research Results (`#tab-research`)**: Interactive tabbed data grid rendering Tables I through IV with a synchronized raw JSON inspector and key-path explorer.
3. **03 Replay Explorer (`#tab-replay`)**: Historical playback instrument stepping through the 4 processing stages of all 100 red-team alert traces with zero unverified values.
4. **04 Live Playground (`#tab-playground`)**: Real-time triage testing harness equipped with client-side telemetry/injection randomizers, defense toggles, and plain-English AI explanations.
5. **05 Adversarial Injection Lab (`#tab-injection`)**: Side-by-side comparative laboratory evaluating undefended prompt ingestion vs. 3-tier hardened deflection.
6. **06 Banking SOC Simulator (`#tab-banking`)**: Synthetic financial incident simulator running 7 enterprise scenarios with SOP runbooks and plain-English operational summaries.
7. **07 Audit & Explainability (`#tab-audit`)**: Append-only in-memory log inspector showing per-request hashes, token usage, latencies, and an expandable slide-over evidence drawer.
8. **08 Model Status (`#tab-model`)**: Live telemetry panel tracking Groq API key pool rotation, token usage metrics, rate-limit fallbacks, and estimated operational costs.

---

## 8. Synthetic Banking SOC Simulator Note

> [!NOTE]
> All banking account identifiers, IP addresses, customer profiles, authentication tokens, and financial telemetry in the Banking SOC Simulator (`demo/banking/`) are **100% synthetic demonstration artifacts**. The simulator contains zero real customer personally identifiable information (PII) or real-world banking infrastructure credentials.

---

## 9. Research Integrity Guarantees

- **Fail-Loud Fallback Assertion**: Enforces PRD §4.2 rule rejecting any experimental trial exceeding $\le 1.00\%$ rate-limit fallbacks (achieved $0.00\%$ fallbacks across all $4,500+$ canonical calls).
- **Locked Benchmark Headers**: Every canonical JSON in `results/` features `"locked": true` and cryptographic timestamp headers preventing silent mutations.
- **0/0 Division Guard**: Evaluates DDR strictly as `null` when undefended ASR is `0.0000` (CAT-2 and CAT-4), preventing mathematical distortion.
- **Isolated Vector Collections**: Clean threat intelligence (`chroma_clean_kb`) is maintained physically separate from poisoned collections (`chroma_poisoned_kb`).
- **Triplicated Variance ($N=3$)**: All metrics are reported as $\text{Mean} \pm \text{Std}$ across 3 independent experimental passes.
- **Leak-Free Prompts**: Clean evaluation templates strictly exclude ground-truth alert IDs to prevent accidental LLM semantic leakage.
- **Live Demo Isolation**: Interactive UI calls write exclusively to `demo/logs/live_audit.json`, guaranteeing 100% isolation from `results/`.

---

## 10. Research Limitations

1. **Baseline Clean False Positive Rate (75.33% FPR)**: The undefended baseline exhibits a high clean FPR on benign traffic, which increases slightly by $+1.67\%$ (to $77.00\%$) under 3-tier defense due to conservative verifier disagreement escalations.
2. **Botnet Class Representation ($n=5$)**: The CIC-IDS2017 stratified sample includes only 5 Botnet alerts, reflecting original dataset class distributions.
3. **Adaptive Attacker Considerations**: Tier-1 regex sanitization is signature-based; sophisticated adaptive adversaries could theoretically craft evasion phrases that bypass regex patterns, relying entirely on Tier-2 and Tier-3 defense layers.
4. **Single Benchmark Dataset**: Evaluations were conducted on the CIC-IDS2017 network flow corpus; real-world enterprise SIEM/EDR environments may introduce additional noise.
5. **Model Drift & Decommissioning**: Results reflect `llama-3.1-8b-instant`; transition to successor models requires output-contract prompt calibration.

---

## 11. Citation & Deep Dives

For exhaustive implementation walkthroughs, code symbol mappings, and UI architecture details, consult the companion documentation:
- **[PROJECT_EXPLANATION.md](file:///d:/FinalProject/soc-triage-rebuild/docs/PROJECT_EXPLANATION.md)** — Pin-to-pin codebase walkthrough, function definitions, walkthroughs, and integrity mechanisms.
- **[UI_EXPLANATION.md](file:///d:/FinalProject/soc-triage-rebuild/docs/UI_EXPLANATION.md)** — Comprehensive frontend design system guide, element IDs, event flows, and endpoint mappings.

```bibtex
@misc{soctriage2026,
  title  = {Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines},
  author = {[Author Name]},
  year   = {2026},
  note   = {Unpublished student project}
}
```
