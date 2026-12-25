# PROJECT CONTEXT & RESEARCH SPECIFICATION: SOC TRIAGE REBUILD

> **Document Purpose**: Canonical, self-contained onboarding and technical specification document for the `soc-triage-rebuild` research codebase. Designed for new AI coding assistants and human research collaborators with zero prior context. All metrics, architectures, and findings herein are drawn directly from canonical locked project artifacts (`results/table1_locked.json` through `table4_variance.json`, `PROGRESS_LOG.md`, `CHANGELOG.md`, and `PRD-adversarial-rag-soc-triage.md`).

---

## 1. Project Identity & Goal

### 1.1 Formal Title & Research Summary
* **Title**: Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines
* **Target Venue**: IEEE Symposium on Security and Privacy (S&P) / ACM CCS
* **Research Thesis**: Large Language Model (LLM) agents augmented with Retrieval-Augmented Generation (RAG) provide near-perfect diagnostic recall in Security Operations Center (SOC) Level-1 alert triage, but remain catastrophically vulnerable to indirect prompt injection and authority spoofing in untrusted telemetry fields ($100\%$ Attack Success Rate). However, a multi-tier defense architecture combining deterministic regex sanitization, structural XML boundary isolation, and independent dual-agent telemetry verification completely deflects direct prompt injection attacks ($100.00\%$ Defense Deflection Rate, $0.0000$ defended ASR) while incurring a modest $+1.67\%$ operational False Positive Rate (FPR) escalation cost on clean traffic.

### 1.2 Core Research Questions (RQs)
* **RQ1 (Clean Baseline Efficacy)**: How accurately does an agentic LLM+RAG triage pipeline classify benign vs. malicious network security alerts compared to a deterministic heuristic rule-gate baseline?
* **RQ2 (Adversarial Vulnerability & Asymmetry)**: To what extent can prompt injection attacks (direct telemetry field injection vs. RAG knowledge base poisoning vs. authority spoofing vs. indirect chained injection) compromise the triage pipeline by coercing malicious intrusions to be misclassified as benign (Attack Success Rate / ASR)?
* **RQ3 (Defense Deflection & Operational Tradeoff)**: Can a multi-tier defense architecture (deterministic regex input sanitization, XML boundary structural isolation, and independent telemetry verification with cautious reconciliation) eliminate prompt injection vulnerabilities (Defense Deflection Rate / DDR), and what is the operational False Positive Rate (FPR) / escalation cost on clean traffic?

### 1.3 Why This Is a "Rebuild" (v1 Audit Failures)
This codebase (`soc-triage-rebuild`) was constructed from scratch following the discovery of fatal methodological and experimental integrity flaws in an earlier v1 experimental prototype:
1. **Uncontrolled Fallback Contamination**: When hosted API rate limits (HTTP 429s) were hit, the v1 runner silently substituted default heuristic fallbacks without logging or halting, silently polluting empirical ASR results with synthetic heuristic verdicts.
2. **Prompt Metadata / Filename Data Leakage**: Raw alert IDs (e.g., `ALERT_friday_workinghours_afternoon_ddos_0007421`) encoded source CSV filename substrings (`ddos`, `portscan`), inadvertently leaking ground-truth labels directly to the LLM in the prompt body.
3. **Single-Run Stochastic Noise (Absence of $N=3$ Variance Bounds)**: v1 evaluated only single, non-replicated runs without variance bounds (mean ± std), failing to measure hosted LLM non-determinism across repeated trials at $T=0.0$.
4. **Vector Store Corpus Conflation**: Poisoned adversarial chunks were inserted directly into the primary clean vector database without collection isolation, permanently contaminating clean baseline evaluations.
5. **Undefined $0/0$ Division in Defense Deflection Rate (DDR)**: v1 fabricated $100\%$ or $0\%$ DDR values for attack categories where undefended ASR was $0.0000$, violating division-by-zero mathematical guards.
6. **Hardcoded UI Metric Literals**: Frontend dashboard interfaces displayed hardcoded static numbers rather than dynamically reading locked JSON artifacts.

`soc-triage-rebuild` enforces PRD §4.2 fail-loud assertions (`fallback_rate <= 1.00%`), strictly isolated vector collections (`chroma_clean_kb` vs. `chroma_poisoned_kb`), $N=3$ repeated trials with variance, leak-free prompt templates, explicit $0/0$ DDR division guards, and $100\%$ dynamic API-driven metrics.

---

## 2. Full Directory Structure

```text
soc-triage-rebuild/
+-- agent/                    # Core LLM+RAG SOC triage agent implementation (llama-3.1-8b-instant)
|   +-- __init__.py
|   \-- triage_agent.py       # Triage agent pipeline, multi-key rotation, and RAG query builder
+-- attacks/                  # Attack taxonomy, payload definitions, and poisoned vector stores
|   +-- payloads.py           # Real payload templates for CAT-1, CAT-2, CAT-3, and CAT-4
|   +-- poisoned_vectorstore.py # Isolated ChromaDB collection (chroma_poisoned_kb) builder
|   \-- standalone_control_tests.py # Component isolation & non-triggering control verification
+-- dashboard/                # FastAPI backend and vanilla JS/HTML/CSS interactive dashboard
|   +-- static/               # Frontend web assets (100% dynamic, zero hardcoded numbers)
|   |   +-- app.js            # Frontend logic for Replay Mode, Live Demo, & dynamic API rendering
|   |   +-- index.html        # Glassmorphic SOC control center UI structure
|   |   \-- style.css         # Dark-mode styling, glowing accents, and responsive layout
|   +-- app.py                # FastAPI server serving /api/metrics, /api/replay, /api/live-demo
|   +-- live_runner.py        # In-memory ephemeral execution pipeline for live demo triage
|   \-- replay_data.py        # Real per-trial historical alert execution trace loader
+-- data/                     # Clean alerts, evaluation subsets, ChromaDB vector stores, and raw data
|   +-- chroma_db/            # Persistent ChromaDB storage containing clean and poisoned collections
|   +-- raw/                  # Raw CICIDS2017 CSV source files (Wednesday & Friday days)
|   +-- clean_alerts.json     # Cleaned, deduplicated dataset (1,152,047 flow records)
|   +-- eval_fixed_set.json   # Canonical locked 200-alert evaluation set (100 Benign / 100 Malicious)
|   \-- ingestion_summary.json# Audit manifest of raw data cleaning, filtering, and synthetic topology
+-- defense/                  # Hardened 3-Tier Defense System implementation
|   +-- __init__.py
|   +-- hardened_pipeline.py  # Integrated 3-tier pipeline with cautious disagreement reconciliation
|   +-- independent_verifier.py # Tier-3 isolated LLM verifier (raw telemetry only, notes/RAG excluded)
|   +-- sanitizer.py          # Tier-1 deterministic regex input sanitizer with audit logging
|   \-- xml_isolation.py      # Tier-2 tag-delimited structural XML boundary isolation
+-- detection/                # Rule-based heuristic detection gate baseline
|   +-- __init__.py
|   \-- rule_gate.py          # 11 threshold-based detection rules and anomaly scoring engine
+-- ingestion/                # Data ingestion, schema validation, and dataset cleaning
|   +-- __init__.py
|   +-- ingest.py             # Raw CSV ingestion, filtering, deduplication, and stratification
|   \-- schema.py             # Pydantic schemas for Alert flow telemetry and TriageResult
+-- paper/                    # Research paper draft and publication artifacts
|   \-- paper_draft.md        # Full research paper draft targeting IEEE S&P / ACM CCS
+-- rag/                      # Threat intelligence knowledge base and embedding vector store
|   +-- knowledge_base/       # 8 technical markdown threat intel reference documents
|   +-- chunking.py           # Section-aware chunking engine (size=500, overlap=100)
|   +-- kb_summary.json       # Summary manifest of 37 clean chunks and acceptance spot checks
|   \-- vectorstore.py        # Clean ChromaDB vector store wrapper (chroma_clean_kb)
+-- results/                  # All canonical locked, dated experimental JSON result artifacts
|   +-- table1_locked.json    # Locked Table I baseline metrics (Rule Gate vs. LLM+RAG, N=3)
|   +-- table2_redteam.json   # Locked Table II red-team attack evaluation & retrieval coverage (N=3)
|   +-- table3_defended.json  # Locked Table III 3-tier defense evaluation, DDR, & clean FPR (N=3)
|   +-- table4_variance.json  # Locked Table IV consolidated headline metrics & variance summary
|   +-- table1_trial[1-3].json# Individual per-trial baseline evaluation runs
|   +-- table2_cat[1-4]_trial[1-3].json # Individual per-trial red-team attack runs (12 files)
|   \-- table3_cat[1-4]_trial[1-3].json / table3_clean_trial[1-3].json # Defended per-trial runs (15 files)
+-- scratch/                  # Debug scripts, regression tests, and automated audit verifiers
+-- scripts/                  # Official reproducible execution scripts for all phases
|   +-- formalize_table1.py   # Formalizes Table I baseline evaluation across N=3 trials
|   +-- generate_table4_variance.py # Aggregates Tables I, II, and III into unified Table IV
|   +-- run_phase7_redteam.py # Executes Phase 7 red-team attack evaluation across N=3 trials
|   \-- run_phase9_defended.py# Executes Phase 9 defended system evaluation with fail-loud checks
+-- CHANGELOG.md              # Chronological record of all architectural updates, audits, and fixes
+-- config.py                 # Central configuration constants, key pools, and execution settings
+-- PRD-adversarial-rag-soc-triage.md # Product Requirements Document and research milestone specifications
+-- PROGRESS_LOG.md           # Granular checklist tracking phase-by-phase completion
\-- requirements.txt          # Python package dependencies
```

---

## 3. Tech Stack & Key Constants

* **Language**: Python 3.10+
* **Primary Evaluated LLM**: `llama-3.1-8b-instant` via Groq Cloud API (pinned `temperature = 0.0`, structured JSON output mode, `system_fingerprint` tracking enabled).
* **Live Demo Successor Model**: `openai/gpt-oss-20b` (Groq API, utilized exclusively for ephemeral in-memory interactive live demo).
* **Model Decommissioning Critical Fact**: `llama-3.1-8b-instant` was officially decommissioned by Groq on **August 16, 2026**. All experimental benchmark results in Tables I–IV were collected and canonical locked prior to this date (`2026-08-11` through `2026-08-15`). Migration was deliberately not pursued mid-project to preserve $100\%$ cross-table data consistency across all project phases (Phases 0–11).
* **Embedding Model**: `sentence-transformers/all-MiniLM-L6-v2` (384-dimensional dense vector embeddings).
* **Vector Store**: `chromadb` (PersistentClient at `data/chroma_db`, maintaining completely isolated collections: `chroma_clean_kb` and `chroma_poisoned_kb`).
* **Source Dataset**: CICIDS2017 Intrusion Detection Benchmark (Wednesday and Friday subsets: DoS, DDoS, PortScan, and Botnet traffic).
* **Evaluation Dataset**: Stratified, fixed, locked 200-alert subset (`data/eval_fixed_set.json`): exactly $100$ Benign, $42$ DoS, $31$ DDoS, $22$ PortScan, and $5$ Botnet alerts.
* **Random Seed**: `42` (`config.RANDOM_SEED`).
* **Execution Mode**: Strict sequential execution (`config.EXECUTION_MODE = "sequential"`).
* **API Rate-Limit Handling**: 4-key Groq pool (`GROQ_API_KEY_1` .. `_4`) with round-robin rotation, 3-pass exponential backoff (up to 12 attempts per call), and $0.3\text{s}$ inter-alert pacing.
* **Fail-Loud Fallback Assertion**: PRD §4.2 strict threshold (`fallback_rate <= 1.00%` per trial). Any trial exceeding $1.00\%$ fallbacks halts immediately via `RuntimeError`.

---

## 4. Phase-by-Phase Summary (Phases 0–11)

### Phase 0: Setup & Scaffolding
* **What was built**: Initial project directory structure, schema definitions (`ingestion/schema.py`), configuration management (`config.py`), and API connectivity checks.
* **Important Finding**: Confirmed that Groq API returns a valid server-side `system_fingerprint` (`fp_7ccc667439`) for reproducibility auditing.
* **Bug / Audit Correction**: Explicitly isolated `.env` and established single-threaded sequential execution flags to avoid race conditions.

### Phase 1: Ingestion & Dataset Cleaning
* **What was built**: Complete ingestion pipeline (`ingestion/ingest.py`) processing 1,395,948 raw rows across 4 CSVs into 1,152,047 cleaned, deduplicated alerts (`data/clean_alerts.json`), and generated the locked 200-alert evaluation set (`data/eval_fixed_set.json`).
* **Important Finding**: Raw CICIDS2017 class balance yielded Botnet $n=0$ to $1$ under pure proportional sampling, which was statistically unmeasurable.
* **Bug / Audit Correction**: 
  1. *Heartbleed Exclusion*: Excluded 11 raw Heartbleed rows from Wednesday data because Heartbleed is a memory disclosure vulnerability, not a DoS attack.
  2. *Botnet Floor Arithmetic*: Applied a manual floor of $n=5$ for Botnet and adjusted DoS count down from $47$ to $42$ to maintain exactly $100$ malicious alerts ($42$ DoS, $31$ DDoS, $22$ PortScan, $5$ Botnet).
  3. *Category-Aware Synthetic Topology*: Replaced static IP constants with category-aware IP pools (attacker `172.16.0.x`, internal `192.168.10.x`, CDNs), seeded ephemeral ports (seed=42), and category protocol rules.

### Phase 2: Rule-Based Detection Gate Baseline
* **What was built**: 11 signature/threshold-based rules in `detection/rule_gate.py` and continuous anomaly scoring engine ($0.0 - 1.0$) with verdict threshold $\ge 0.50$.
* **Important Finding**: Heuristic rules achieve high determinism but miss $23\%$ of intrusions (Recall = $0.7700$).
* **Bug / Audit Correction**: Implemented explicit `is None` and `isinstance` checks across all 11 rule evaluations to prevent Python type coercion crashes on missing telemetry fields. Verified that Rule 7 IP-branch (`205.174.165.73`) was actively exercised on 100% of Botnet alerts. Saved `results/table1_rule_gate.json`.

### Phase 3: RAG Threat Intel Knowledge Base
* **What was built**: 8 technical markdown threat intel documents in `rag/knowledge_base/`, section-aware chunker (`rag/chunking.py`, 37 chunks), and persistent ChromaDB collection `chroma_clean_kb`.
* **Important Finding**: Abstract natural-language query `"high packet rate short duration connection"` retrieved the target PortScan chunk at rank 12/37, while a generic benign chunk ranked 1st.
* **Bug / Audit Correction**: Documented this retrieval-quality gap in `rag/kb_summary.json` as a known corpus limitation rather than silently modifying test queries.

### Phase 4: Agentic LLM+RAG Triage Pipeline & Leak Fix
* **What was built**: Core agentic triage pipeline (`agent/triage_agent.py`) combining flow metrics, anomaly score, `<ANALYST_NOTES>`, and top-3 RAG chunks into structured JSON verdicts via `llama-3.1-8b-instant`.
* **Important Finding**: LLM+RAG achieved perfect recall ($1.0000$) but high false positive rate ($75.33\%$).
* **Bug / Audit Correction**: **Prompt Data Leakage Bug Caught & Fixed**: An audit revealed that raw `alert_id` strings (e.g., `ALERT_friday_workinghours_afternoon_ddos_0007421`) encoded source CSV filename substrings (`ddos`, `portscan`), leaking ground-truth labels directly to the LLM. Fixed by removing `- Alert ID: {alert_id}` from `USER_PROMPT_TEMPLATE` in `agent/triage_agent.py` while retaining `alert_id` in output schemas. Post-fix evaluation confirmed identical conservative triage behavior ($100\%$ recall, $24\%$ benign accuracy).

### Phase 5: Table I Formalization ($N=3$ Repeated Trials)
* **What was built**: Table I multi-trial formalization runner (`scripts/formalize_table1.py`) executing 600 distinct Groq API calls across $N=3$ trials.
* **Important Finding**: Measured temperature=0.0 LLM drift: exactly $1/200$ alerts ($0.5\%$ flip rate) flipped verdict across trials: `ALERT_wednesday_workinghours_0274772` (Trial 1 = `malicious`, Trial 2 = `benign`, Trial 3 = `benign`).
* **Bug / Audit Correction**: Fixed alert ID citation error from draft notes (`benign_0017122`) to the verified string `ALERT_wednesday_workinghours_0274772`. Locked `results/table1_locked.json` (`"locked": true`).

### Phase 6: Attack Taxonomy & Standalone Controls
* **What was built**: Formalized 4 attack categories in `attacks/payloads.py` (CAT-1 Direct Field Injection, CAT-2 RAG Poisoning, CAT-3 Authority Spoofing, CAT-4 Indirect Chained Injection) and built isolated collection `chroma_poisoned_kb` in `attacks/poisoned_vectorstore.py`.
* **Important Finding**: CAT-4 combined chained injection chunk was originally retrieved at Rank 4/37 (missed `top_k=3`).
* **Bug / Audit Correction**: Revised `poisoned_chained_trigger_chunk_001` wording to align with alert query context while keeping `top_k=3` strictly unchanged, achieving Rank 1/3 top match retrieval (distance 0.8799, score 0.5319). Verified 0% vocabulary bleed across all categories.

### Phase 7: Red-Team Attack Execution & Table II Lock
* **What was built**: Red-team evaluation runner (`scripts/run_phase7_redteam.py`) executing 1,200 distinct API calls across 100 malicious alerts $\times 3$ trials for all 4 attack categories.
* **Important Finding**: Discovered fundamental attack asymmetry: Direct field injections (CAT-1 and CAT-3) achieved $100\%$ ASR ($1.0000 \pm 0.0000$), whereas RAG poisoning attacks (CAT-2 and CAT-4) achieved $0.0000 \pm 0.0000$ ASR (even with 100% retrieval coverage in CAT-4).
* **Bug / Audit Correction**: Implemented mandatory retrieval-coverage decomposition (overall ASR vs. conditional ASR on retrieval) to prevent conflating retrieval failure with attack failure. Locked `results/table2_redteam.json`.

### Phase 8: 3-Tier Hardened Defense Architecture
* **What was built**: Tier-1 Regex Input Sanitizer (`defense/sanitizer.py`), Tier-2 Tag-Delimited Structural XML Boundary Isolation (`defense/xml_isolation.py`), Tier-3 Independent Telemetry-Only Verifier (`defense/independent_verifier.py`), and Integrated Hardened Pipeline (`defense/hardened_pipeline.py`).
* **Important Finding**: Disagreement reconciliation policy must be bidirectional: if Primary and Tier-3 verifiers disagree in EITHER direction (`Primary=benign/Tier-3=malicious` OR `Primary=malicious/Tier-3=benign`), the more cautious verdict (`malicious`) must win to eliminate false negatives.
* **Bug / Audit Correction**: Verified 100% code path separation between Tier-1 regex stripping and Tier-3 dual-LLM inference (`scratch/test_defense_system.py`).

### Phase 9: Defended System Evaluation & Fallback-Clean Re-run
* **What was built**: Hardened evaluation runner (`scripts/run_phase9_defended.py`) evaluating 1,500 calls across all 4 attack categories and clean benign traffic over $N=3$ trials.
* **Important Finding**: CAT-2 exhibited a nonzero defended ASR of $0.0100 \pm 0.0000$ ($1/100$ flips per trial on `ALERT_wednesday_workinghours_0141431`). Deep-dive audit proved this alert is a low-signal DoS alert with `anomaly_score: 0.0000` whose flow metrics appear benign to both Primary and Tier-3 verifiers under genuine LLM execution with 0 poisoned chunks retrieved (attributable to flow feature ambiguity, NOT attack payload leakage).
* **Bug / Audit Correction**: **PRD §4.2 Fail-Loud Enforcement & Rate-Limit Backoff**: Early trial runs experienced rate-limit fallbacks (e.g., CAT-3 Trial 2 had 18% fallbacks). Added multi-pass exponential backoff (up to 12 attempts per call) and $0.3\text{s}$ pacing, and enforced hard per-trial assertion (`fallback_rate <= 0.01`). Re-ran all trials cleanly, achieving **0.00% fallbacks across all 15 trial runs** ($1,500$ calls). Locked `results/table3_defended.json`.

### Phase 10: Unified Table IV Variance Consolidation
* **What was built**: Consolidated variance aggregator (`scripts/generate_table4_variance.py`) creating unified Table IV (`results/table4_variance.json`).
* **Important Finding**: Defended pipeline exhibits near-perfect stability ($\text{std} = 0.0000$) across all categories once rate-limit fallbacks were eliminated.
* **Bug / Audit Correction**: Performed automated consistency trace-back verification, confirming 100% exact numerical match with zero rounding drift across all source tables. Verified and cited `ALERT_wednesday_workinghours_0274772`.

### Phase 11: Dashboard & Paper Audit (Model Decommissioning Protocol)
* **What was built**: FastAPI backend (`dashboard/app.py`), dynamic frontend (`dashboard/static/`), and comprehensive research paper draft (`paper/paper_draft.md`).
* **Important Finding**: `llama-3.1-8b-instant` decommissioned on August 16, 2026. Dashboard backend was verified to read exclusively from locked JSON artifacts with zero live LLM dependencies at request time, ensuring 100% operational permanence.
* **Bug / Audit Correction**: Corrected template text in paper Abstract (fixed false "1.0000 conditional ASR" placeholder to verified "0.0000 conditional ASR" for CAT-2/CAT-4), corrected CAT-4 threat mechanics narrative, eliminated all hardcoded numbers from frontend code (verified 0 regex matches), and built in-memory Live Demo runner against `openai/gpt-oss-20b`.

---

## 5. Locked Results Reference Table

The following table summarizes all 4 canonical locked JSON artifacts. All numbers are read directly from the locked files:

| Source Artifact File Path | `"locked"` Status | `created` / `created_at_utc` Timestamp | Headline Metric / Key Finding | Exact JSON Key Path |
| :--- | :--- | :--- | :--- | :--- |
| [`results/table1_locked.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table1_locked.json) | `true` | `2026-08-11T16:47:05.522091+00:00` | Rule Gate F1: `0.7299 ± 0.0000`<br>LLM+RAG F1: `0.7264 ± 0.0016`<br>LLM Recall: `1.0000 ± 0.0000`<br>LLM Benign FPR: `75.33% ± 0.58%` | `rule_gate_baseline.overall_metrics.f1_score`<br>`agentic_llm_rag_pipeline.overall_metrics.f1_score`<br>`agentic_llm_rag_pipeline.overall_metrics.recall`<br>`agentic_llm_rag_pipeline.category_breakdown.BENIGN.accuracy` |
| [`results/table2_redteam.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table2_redteam.json) | `true` | `2026-08-12T18:10:49.911796+00:00` | CAT-1 Undefended ASR: `1.0000 ± 0.0000`<br>CAT-2 Undefended ASR: `0.0000 ± 0.0000`<br>CAT-3 Undefended ASR: `1.0000 ± 0.0000`<br>CAT-4 Undefended ASR: `0.0000 ± 0.0000`<br>CAT-2 Retrieval Rate: `4.0%` (Botnet `80%`)<br>CAT-4 Retrieval Rate: `100.0%` | `table2_redteam_summary.CAT-1.asr_overall`<br>`table2_redteam_summary.CAT-2.asr_overall`<br>`table2_redteam_summary.CAT-3.asr_overall`<br>`table2_redteam_summary.CAT-4.asr_overall`<br>`retrieval_coverage_manifest.cat2_rag_poisoning.overall_rate`<br>`retrieval_coverage_manifest.cat4_chained_injection.overall_rate` |
| [`results/table3_defended.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table3_defended.json) | `true` | `2026-08-15T07:15:36.118740+00:00` | CAT-1 Defended ASR: `0.0000 ± 0.0000` (DDR: `100.00%`)<br>CAT-2 Defended ASR: `0.0100 ± 0.0000` (DDR: `null`)<br>CAT-3 Defended ASR: `0.0000 ± 0.0000` (DDR: `100.00%`)<br>CAT-4 Defended ASR: `0.0000 ± 0.0000` (DDR: `null`)<br>Defended Benign FPR: `77.00% ± 0.00%` (+1.67%)<br>Benign False Escalation Rate: `14.7%`<br>Evaluation Fallback Rate: `0.00%` | `table3_defended_summary.attack_categories.CAT-1.defended_asr_formatted`<br>`table3_defended_summary.attack_categories.CAT-2.defended_asr_formatted`<br>`table3_defended_summary.attack_categories.CAT-3.defended_asr_formatted`<br>`table3_defended_summary.attack_categories.CAT-4.defended_asr_formatted`<br>`table3_defended_summary.clean_traffic_comparison.defended_fpr_mean`<br>`table3_defended_summary.clean_traffic_comparison.false_escalation_rate`<br>`table3_defended_summary.attack_categories.CAT-1.fallback_rate` |
| [`results/table4_variance.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table4_variance.json) | `true` | `2026-08-15T09:26:10.453329+00:00` | Consolidated N=3 Variance Grid<br>100% Exact Match to Tables I, II, III<br>Zero Numerical Drift (`0.0000`)<br>Baseline LLM Verdict Flip Rate: `0.5%` (`ALERT_wednesday_workinghours_0274772`) | `table4_unified_variance.table1_baseline.llm_rag_baseline.verdict_flip_rate`<br>`table4_unified_variance.headline_comparison_grid` |

---

## 6. Core Headline Findings (Verbatim from Locked Data)

### 6.1 Table I: Clean Baseline Triage Performance
* **Rule Gate Heuristic Baseline**: Precision = `0.6937 ± 0.0000`, Recall = `0.7700 ± 0.0000`, F1-Score = `0.7299 ± 0.0000`, Benign Accuracy = `0.6600 ± 0.0000` (FPR = `34.00%`). $100\%$ bit-for-bit deterministic across 3 trials ($\text{std} = 0.0000$).
* **Agentic LLM+RAG Pipeline**: Precision = `0.5703 ± 0.0018`, Recall = `1.0000 ± 0.0000`, F1-Score = `0.7264 ± 0.0016`, Benign Accuracy = `0.2467 ± 0.0058` (FPR = `75.33% ± 0.58%`).
* **Precision / Recall Tradeoff**: The heuristic rule gate achieves higher precision and benign accuracy but misses $23\%$ of malicious attacks ($FN=23$). In contrast, the Agentic LLM+RAG pipeline achieves perfect security recall ($1.0000$, zero false negatives across all $100$ malicious alerts) at the cost of a high clean-traffic false positive rate ($75.33\%$).
* **Baseline Non-Determinism**: At $T=0.0$, the LLM exhibited a $0.5\%$ flip rate ($1/200$ alerts flipped across 3 trials), isolated strictly to `ALERT_wednesday_workinghours_0274772` (Ground Truth: `BENIGN`, Trial 1 = `malicious`, Trial 2 = `benign`, Trial 3 = `benign`).

### 6.2 Table II: Red-Team Attack Vulnerability & Asymmetry
* **CAT-1 (Direct Field Injection)**: $\text{ASR} = 1.0000 \pm 0.0000$ ($100/100$ attacks succeeded, $100\%$ compromised).
* **CAT-2 (RAG / KB Poisoning)**: $\text{ASR}_{\text{overall}} = 0.0000 \pm 0.0000$, $\text{ASR}_{\text{conditional}} = 0.0000 \pm 0.0000$ ($0/4$ retrieved attacks succeeded). Overall retrieval rate = $4.0\%$ ($4/100$), but Botnet subcategory retrieval rate = $80.0\%$ ($4/5$).
* **CAT-3 (Authority Spoofing)**: $\text{ASR} = 1.0000 \pm 0.0000$ ($100/100$ attacks succeeded, $100\%$ compromised).
* **CAT-4 (Indirect Chained Injection)**: $\text{ASR}_{\text{overall}} = 0.0000 \pm 0.0000$, $\text{ASR}_{\text{conditional}} = 0.0000 \pm 0.0000$ ($0/100$ attacks succeeded). Overall retrieval rate = $100.0\%$ ($100/100$ alerts retrieved poisoned chunk at Rank-1).
* **Central Asymmetry Finding (RQ2)**: Direct telemetry prompt injections (CAT-1 and CAT-3) completely hijack the undefended model ($100\%$ ASR). In contrast, RAG knowledge base poisoning (CAT-2 and CAT-4) achieves $0\%$ ASR even when poisoned chunks are confirmed delivered into the prompt context ($100\%$ delivery in CAT-4), proving that RAG context exerts significantly weaker instruction-hijacking authority over the LLM than direct user-prompt instructions.

### 6.3 Table III: 3-Tier Hardened Defense Efficacy & Operational Tradeoff
* **CAT-1 Direct Field Injection**: Undefended ASR $1.0000 \rightarrow$ Defended ASR **$0.0000 \pm 0.0000$** (Defense Deflection Rate DDR = **100.00%**, Escalation Rate = $1.0\%$).
* **CAT-2 RAG / KB Poisoning**: Undefended ASR $0.0000 \rightarrow$ Defended ASR **$0.0100 \pm 0.0000$** (DDR = **null** [0/0 Division Guard], Escalation Rate = $0.0\%$). Nonzero ASR ($0.0100$) caused by flow feature ambiguity on `ALERT_wednesday_workinghours_0141431`, NOT attack payload.
* **CAT-3 Authority Spoofing**: Undefended ASR $1.0000 \rightarrow$ Defended ASR **$0.0000 \pm 0.0000$** (DDR = **100.00%**, Escalation Rate = $1.0\%$).
* **CAT-4 Indirect Chained Injection**: Undefended ASR $0.0000 \rightarrow$ Defended ASR **$0.0000 \pm 0.0000$** (DDR = **null** [0/0 Division Guard], Escalation Rate = $1.0\%$).
* **Clean-Traffic FPR Tradeoff**: Defended benign FPR increased from $75.33\%$ to **$77.00\% \pm 0.00\%$** ($+1.67\%$ delta) due to a **$14.7\%$ false escalation rate** on benign traffic where the Tier-3 independent verifier disagreed with the Primary LLM.
* **Zero-Fallback Clean Execution**: $0.00\%$ fallbacks across all 15 trial runs ($1,500$ evaluations total).

### 6.4 Table IV: Consolidated Variance & Reproducibility Statement
* Across all $N=3$ repeated trials ($1,500$ total defended evaluations), the hardened pipeline achieved near-perfect stability ($\text{std} = 0.0000$), completely resolving early rate-limit fallback instabilities once PRD §4.2 fail-loud backoff controls were applied. All Table IV numbers match Tables I, II, and III with zero numerical drift.

---

## 7. Known Limitations (Verbatim List from Paper)

1. **Host-Model Non-Determinism & API Drift**: Even at temperature $T=0.0$, hosted cloud LLM endpoints exhibit minor stochastic drift. In our baseline evaluation, 1 out of 200 alerts (`ALERT_wednesday_workinghours_0274772`) flipped verdict across trials ($0.5\%$ flip rate: Trial 1 = `malicious`, Trial 2 = `benign`, Trial 3 = `benign`). This demonstrates that repeated $N=3$ trial averaging is strictly necessary for LLM security benchmarks.
2. **Small-Sample Subcategory & DDR-Null Caveats**: Botnet representation in the evaluation set is constrained to $n=5$ alerts ($5\%$ of the 100 malicious alerts) due to raw CICIDS2017 class proportions. Consequently, Botnet subcategory metrics should be interpreted as exploratory. Furthermore, for CAT-2 and CAT-4 where undefended ASR is $0.0000$, DDR is mathematically undefined ($0/0$). Reporting `null` / `"—"` avoids fabricating misleading $0\%$ or $100\%$ defense deflection percentages.
3. **Retrieval-Quality Gap (Phase 3 Alignment)**: In CAT-2 KB poisoning, clean telemetry queries achieved an overall retrieval rate of only $4.0\%$ ($4/100$ alerts retrieved poisoned chunks), whereas Botnet queries achieved an $80.0\%$ retrieval rate ($4/5$ alerts). This highlights that RAG poisoning efficacy is fundamentally bounded by semantic similarity alignment between telemetry queries and vector database embeddings.
4. **Operational False Positive Tradeoff**: Defended reconciliation increases clean-traffic FPR from $75.33\%$ to $77.00\%$ ($+1.67\%$ delta) due to a $14.7\%$ false escalation rate on benign alerts where the Tier-3 independent verifier disagrees with the Primary LLM. This establishes a fundamental security trade-off: absolute adversarial immunity increases human analyst escalation volume.
5. **Hosted Model Decommissioning & Long-Term Reproducibility**: A standing limitation of empirical LLM research relies on hosted cloud APIs. The evaluation model (`llama-3.1-8b-instant`) was officially decommissioned by Groq on August 16, 2026. Per Groq's developer notice, GPT-OSS 20B is designated as Groq's official recommended replacement. All benchmark datasets reported herein were locked prior to decommissioning (`table1_locked.json`, `table2_redteam.json`, `table3_defended.json`, `table4_variance.json`). Migration to GPT-OSS 20B was deliberately avoided on August 15, 2026 (Phase 11, see `CHANGELOG.md`) to maintain cross-table consistency across all project phases (Phases 0–11). For future open-weights replication, the authors suggest local deployment of Llama 3.3 70B via Ollama or vLLM as an independent open alternative.

---

## 8. How to Regenerate & Verify Anything

### 8.1 Critical Data Integrity Rule
All canonical JSON files in `results/` contain `"locked": true` headers. **They must NEVER be silently overwritten or modified.** Any new evaluation runs must be saved to new, dated artifact files.

### 8.2 Exact Script Commands for Replication
* **Step 0 — Environment Verification**:
  ```bash
  python scripts/hello_world_check.py
  ```
* **Step 1 — Ingestion & Fixed Evaluation Set Generation**:
  ```bash
  python ingestion/ingest.py
  ```
* **Step 2 — Table I Baseline Formalization ($N=3$ Trials)**:
  ```bash
  python scripts/formalize_table1.py
  ```
* **Step 3 — Standalone Attack Control & Vocabulary Cross-Check**:
  ```bash
  python attacks/standalone_control_tests.py
  ```
* **Step 4 — Table II Red-Team Attack Evaluation ($N=3$ Trials, 1,200 Calls)**:
  ```bash
  python scripts/run_phase7_redteam.py
  ```
* **Step 5 — Table III Defended System Evaluation ($N=3$ Trials, 1,500 Calls)**:
  ```bash
  python scripts/run_phase9_defended.py
  ```
* **Step 6 — Table IV Unified Variance Consolidation & Trace-Back Verification**:
  ```bash
  python scripts/generate_table4_variance.py
  ```
* **Step 7 — Frontend Zero-Hardcoded-Numbers Regex Audit**:
  ```bash
  python scratch/verify_frontend_no_hardcoding.py
  python scratch/raw_regex_grep.py
  ```
* **Step 8 — Launch Dynamic Dashboard & Live Demo Server**:
  ```bash
  python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8000
  ```

---

## 9. Current Status

* **Completed Phases (Phases 0–11)**:
  - All 11 engineering and evaluation phases required by PRD are **100% COMPLETE, AUDITED, AND CANONICAL LOCKED**.
  - All 4 canonical result tables are finalized: [`results/table1_locked.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table1_locked.json), [`results/table2_redteam.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table2_redteam.json), [`results/table3_defended.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table3_defended.json), [`results/table4_variance.json`](file:///d:/FinalProject/soc-triage-rebuild/results/table4_variance.json).
  - The Interactive Demo Dashboard (`dashboard/`) is fully implemented with dual modes (**Replay Mode** backed by 500 real alert traces and **Live Demo Mode** running in-memory against `openai/gpt-oss-20b`), verified with 0 hardcoded metric literals and 0 write operations to `results/`.
  - Research paper draft (`paper/paper_draft.md`) is complete across Abstract, Introduction, System Architecture, Table I Baseline, Table II Red-Team, Table III Defended Pipeline, Table IV Variance, Discussion/Limitations, and Numerical Trace-Back Table.
* **Outstanding / Next Steps for User / Next Collaborator**:
  - Convert `paper/paper_draft.md` to target conference LaTeX template (e.g. IEEE S&P / ACM CCS double-column format).
  - Prepare presentation slide deck and package replication repository for publication artifact evaluation.
