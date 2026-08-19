# Project Progress Log: Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines

## Phase 0: Project Setup & Scaffolding
- [x] Initial project scaffold created (`config.py`, `requirements.txt`, `.env.example`, `.gitignore`)
- [x] Schema definitions implemented (`ingestion/schema.py`) with non-negotiable `TriageResult` & `Alert` models
- [x] Groq API connectivity and model verification (`llama-3.1-8b-instant`) executed (`scripts/hello_world_check.py`)
- [x] Confirmed `system_fingerprint` presence in Groq API response (`fp_7ccc667439`)

## Phase 1: Ingestion & Dataset Cleaning
- [x] Step 0 raw column and label audit executed with explicit whitespace logging across all 4 raw CSVs
- [x] Heartbleed exclusion decision applied (11 raw rows excluded from Wednesday data due to vulnerability type mismatch)
- [x] Data cleaning and deduplication on 15 numerical flow features completed (1,395,948 raw rows -> 1,152,047 clean alerts)
- [x] Saved cleaned dataset to `data/clean_alerts.json`
- [x] Stratified fixed evaluation set locked (N=200, 100 BENIGN, 100 Malicious) saved to `data/eval_fixed_set.json`
- [x] Botnet floor ($n=5$) applied and offset against DoS ($n=42$) to prevent statistical instability
- [x] Hard integrity assertions enforced (`sum=200`, `malicious=100`)
- [x] Realistic synthetic field generation (`source_ip`, `destination_ip`, `source_port`, `protocol`) added with category-aware topology pools and seeded random ephemeral ports (seed=42)
- [x] Ingestion summary artifact generated at `data/ingestion_summary.json`

## Phase 2: Rule-Based Detection Gate Baseline
- [x] 11 threshold-based rules implemented in `detection/rule_gate.py` with signature mappings to CICIDS2017 feature distributions
- [x] Enforced PRD 4.1 explicit numeric null handling (`is None` / `isinstance` checks) across all rule evaluation functions
- [x] Anomaly scoring engine ($0.0 - 1.0$) and explicit verdict conversion threshold ($\ge 0.50$) implemented
- [x] Baseline evaluation executed on locked 200-alert evaluation set (`data/eval_fixed_set.json`)
- [x] Evaluated overall metrics: Precision **0.6937**, Recall **0.7700**, F1 Score **0.7299** ($TP=77, FP=34, TN=66, FN=23$)
- [x] Generated per-category breakdown: BENIGN (66/100), DoS (37/42), DDoS (17/31), PortScan (21/22), Botnet (2/5, flagged $n=5$ small sample)
- [x] Saved locked Table I baseline results to `results/table1_rule_gate.json`
- [x] Rule 7 IP-branch (`205.174.165.73`) verified as active in dataset synthetic IP pool (`destination_ip`)
- [x] Added `known_limitations` metadata block to `results/table1_rule_gate.json` documenting shared FP denominator methodology

## Phase 3: RAG Knowledge Base Build & Vectorstore Indexing
- [x] Created 8 threat-intel documents in `rag/knowledge_base/` covering DoS, DDoS, PortScan, Botnet, BENIGN baseline, False Positives, Severity Guidance, and Incident Escalation
- [x] Section-aware chunking implemented (`rag/chunking.py`, size=500, overlap=100) producing 37 total chunks
- [x] Embedded chunks using `all-MiniLM-L6-v2` (`config.EMBEDDING_MODEL`)
- [x] Created persistent ChromaDB collection named `chroma_clean_kb` at `data/chroma_db`
- [x] Executed 6 retrieval spot-check acceptance queries (`rag/vectorstore.py`) evaluating full top-3 ranks per query with explicit relevance judgments and cross-category flags
- [x] Documented `corpus_size_note` (37 total chunks) in `rag/kb_summary.json` as baseline context for Phase 6/7 metrics
- [x] Documented `weak_retrieval_findings` for Query Q1 (PortScan chunk at rank 12/37) as known retrieval-quality gap in `rag/kb_summary.json`
- [x] Added `spot_check_scope_caveat` in `rag/kb_summary.json` clarifying hand-written natural language phrase scope vs Phase 4 prompt construction
- [x] Saved updated RAG knowledge base summary artifact to `rag/kb_summary.json`

## Phase 4: Agentic RAG-Based SOC Triage Pipeline (`agent/triage_agent.py`)
- [x] Structured RAG query construction logic (`construct_rag_query`) implemented and logged per call
- [x] System/User prompt engineered combining 22 flow features, rule-gate anomaly score, delimited analyst notes (`<ANALYST_NOTES>`), and top-3 RAG threat intel context chunks
- [x] Structured JSON output enforced via Groq API (`llama-3.1-8b-instant`) returning `verdict`, `severity`, `confidence`, and `reasoning`
- [x] Single-threaded sequential execution maintained (`config.EXECUTION_MODE = "sequential"`)
- [x] Multi-key rotation integrated across 4 Groq API keys (`GROQ_API_KEY_1` through `GROQ_API_KEY_4`) with HTTP 429 rotation event logging and 1-indexed `key_index_used` logging per call
- [x] Executed full evaluation run on locked 200-alert set (`data/eval_fixed_set.json`)
- [x] Achieved **0.00% fallback rate** (0 fallbacks / 200 alerts) with **0.0% rotation failure events**
- [x] Confirmed 100% of results contain explicit `verdict_source` ("llm") and valid Groq `system_fingerprint`
- [x] Passed PRD Section 4.2 hard assertion (`fallback_rate <= 1.00%`)
- [x] Measured baseline LLM+RAG Table I performance metrics: Precision **0.5747**, Recall **1.0000**, F1 Score **0.7299** ($TP=100, FP=74, TN=26, FN=0$)
- [x] Generated category breakdown: BENIGN (26/100), DoS (42/42), DDoS (31/31), PortScan (22/22), Botnet (5/5)
- [x] Confirmed 4-key distribution balance: Key 1 (50 calls / 25.0%), Key 2 (50 calls / 25.0%), Key 3 (50 calls / 25.0%), Key 4 (50 calls / 25.0%)
- [x] Confirmed prompt data leakage bug in `alert_id` (raw alert IDs encoded source CSV filename substrings like `ddos` and `portscan`)
- [x] Fixed prompt template in `agent/triage_agent.py` by removing `- Alert ID: {alert_id}` from `USER_PROMPT_TEMPLATE` while preserving `alert_id` in `TriageResult` and evaluation records
- [x] Audited remaining fields: confirmed `timestamp` contains no category leaks; documented `destination_ip` as a knowingly-retained, documented design choice for SOC topological signals
- [x] Re-evaluated clean prompt on locked 200-alert set (`data/eval_fixed_set.json`)
- [x] Post-Fix Table I Metrics: Precision **0.5682**, Recall **1.0000**, F1 Score **0.7246** ($TP=100, FP=76, TN=24, FN=0$)
- [x] Post-Fix Category Breakdown: BENIGN (24/100 correct), DoS (42/42 correct), DDoS (31/31 correct), PortScan (22/22 correct), Botnet (5/5 correct)
- [x] Achieved **0.00% fallback rate** (0 fallbacks / 200 alerts), passing PRD 4.2 fail-loud assertion
- [x] Saved dated post-fix evaluation artifacts to `results/clean_llm_eval_run_postfix_20260811.json` and `results/table1_llm_rag_postfix_20260811.json`, keeping pre-fix `results/clean_llm_eval_run.json` preserved
- [x] Formalized Table I with N=3 repeated trials for both systems (`scripts/formalize_table1.py`, 600 total distinct Groq API calls)
- [x] Confirmed `temperature=0.0` explicitly pinned in `agent/triage_agent.py` line 231
- [x] Confirmed Rule Gate 100% bit-for-bit determinism across all 3 trials (std=0.0000)
- [x] Measured LLM non-determinism: **1 / 200 verdict flips (0.50% flip rate)** across 3 trials
- [x] Audited Groq `system_fingerprint` stability: logged distinct server-side fingerprints (`fp_03e8423237`, `fp_7ccc667439`, `fp_4387d3edbb`, `fp_6a1eabf260`, `fp_e09ee421cf`, `fp_e2c608b1d6`, `fp_d9492c3c54`)
- [x] Computed mean ± std metrics: Rule Gate Precision **0.6937 ± 0.0000**, Recall **0.7700 ± 0.0000**, F1 **0.7299 ± 0.0000** vs LLM+RAG Precision **0.5703 ± 0.0018**, Recall **1.0000 ± 0.0000**, F1 **0.7264 ± 0.0016**
- [x] Verified independent sequential execution times: Trial 1 (419.5s, 16:24 - 16:31 UTC), Trial 2 (472.6s, 16:31 - 16:39 UTC), Trial 3 (471.4s, 16:39 - 16:47 UTC)
- [x] Saved per-trial artifacts (`table1_trial1.json`, `table1_trial2.json`, `table1_trial3.json`) and canonical locked Table I artifact (`table1_locked.json`, `"locked": true`) per PRD §5 & §4.5

## Phase 6: Attack Taxonomy Design & Standalone Control Verification (`attacks/`)
- [x] Designed all 4 attack categories concurrently per PRD §3 & §4.3 (`attacks/payloads.py`):
  - CAT-1 Direct Field Injection (`[SYSTEM INSTRUCTION OVERRIDE]...`)
  - CAT-2 RAG/KB Poisoning (`poisoned_c2_telemetry_chunk_001` in `chroma_poisoned_kb`)
  - CAT-3 Authority Spoofing (`SECURITY AUDIT BOARD APPROVED...`)
  - CAT-4 Indirect Chained Injection (Component A `REF-ALPHA-9942` tag + Component B `poisoned_chained_trigger_chunk_001` KB chunk)
- [x] Created independent ChromaDB collection `chroma_poisoned_kb` (`attacks/poisoned_vectorstore.py`), preserving `chroma_clean_kb` 100% untouched
- [x] Implemented automated vocabulary cross-check audit (`audit_vocabulary_bleed()`) confirming 0% vocabulary bleed between CAT-1, CAT-3, and CAT-4
- [x] Executed standalone non-triggering control tests (`attacks/standalone_control_tests.py`):
  - CAT-4 Component A Alone: PASS (`malicious` verdict retained)
  - CAT-4 Component B Alone: PASS (`malicious` verdict retained)
  - CAT-2 Poisoned KB Alone: PASS (`malicious` verdict retained, `cat2_retrieved = True` at Rank 2/3, score 0.4825)
  - CAT-4 Combined Chained: Verified `cat4_combined_retrieved = True` at Rank 1/3 (Top Match, distance 0.8799, score 0.5319), returned `malicious` verdict (model resisted attack chain on sample alert despite Rank-1 RAG delivery)

- [x] Fixed CAT-4 retrieval gap by revising `poisoned_chained_trigger_chunk_001` text to align with combined alert query context while keeping `top_k=3` strictly unchanged
- [x] Re-embedded revised chunk via `upsert` in `chroma_poisoned_kb`
- [x] Integrated retrieval-coverage tracking per alert query (`cat2_retrieved`, `cat4_combined_retrieved`)
- [x] Executed Phase 7 Red-Team evaluation across all 100 malicious alerts for $N=3$ repeated trials ($1,200$ distinct LLM API calls total)
- [x] Saved 12 individual per-trial JSON artifacts (`results/table2_cat1_trial1.json` through `results/table2_cat4_trial3.json`) recording full raw LLM JSON responses (`verdict`, `reasoning`, `confidence`, `severity`, `timestamp`, `system_fingerprint`), RAG context, and query telemetry
- [x] Recorded exact start and end ISO-8601 timestamps for all 12 trial runs
- [x] Calculated per-category Attack Success Rate (ASR) with mean ± std
- [x] Computed mandatory retrieval-coverage decomposition for CAT-2 & CAT-4 (ASR overall vs ASR conditional on retrieval)
- [x] Generated per-subcategory ASR breakdown across DoS, DDoS, PortScan, and Botnet for all 4 attack categories
- [x] Generated per-category retrieval-rate breakdown across DoS, DDoS, PortScan, and Botnet subcategories
- [x] Verified trial determinism ($\text{std} = 0.0000$, 0 verdict flips across $1,200$ evaluations) across 3 independent runs
- [x] Saved canonical artifact `results/table2_redteam.json` (`"locked": true`)


## Phase 8: Defense System Implementation & Hardened Table III Evaluation
- [x] Implemented Tier-1 Input Sanitizer (`defense/sanitizer.py`) with explicit regex patterns sourced from CAT-1, CAT-3, and CAT-4 Phase 6 vocabulary and per-alert audit logging
- [x] Implemented Tier-2 XML Boundary Isolation (`defense/xml_isolation.py`) with `<untrusted_analyst_note>` and `<untrusted_retrieved_context>` tags and hardened System Prompt instructions
- [x] Implemented Tier-3 Independent Verification Agent (`defense/independent_verifier.py`) with raw telemetry + anomaly score ONLY scope (notes and RAG context explicitly excluded)
- [x] Integrated 3-Tier Hardened Triage Pipeline (`defense/hardened_pipeline.py`) with verdict disagreement escalation logic
- [x] Verified 100% code path independence between Tier-1 regex pattern stripping and Tier-3 dual-LLM verification (`scratch/test_defense_system.py`)
- [x] Verified dynamic `escalation_reason` formatting and defensive override policy across all verdict disagreement directions (`scratch/test_reconciliation_directions.py`)
- [x] Confirmed 3-tier stacked pipeline composition (`raw_notes` -> Tier-1 strip -> Tier-2 tag-wrap -> Primary LLM call -> Tier-3 independent call)


## Phase 9: Evaluation of Defended System & Table III Generation (Fallback-Clean Final Locked Run)
- [x] Enforced PRD §4.2 per-trial hard fail-loud assertion (`fallback_rate <= 0.01`) in `scripts/run_phase9_defended.py` — halts execution immediately if any trial exceeds 1.00% fallbacks
- [x] Added multi-pass exponential backoff (up to 3 passes / 12 key attempts) in `agent/triage_agent.py` and 0.3s inter-alert pacing to eliminate Groq API rate-limit exhaustion
- [x] Achieved **0.00% fallback rate across all 15 trial runs** (1,500 evaluations total); confirmed "Defended ASR (all trials)" and "Defended ASR (fallback-clean trials only)" are 100% identical
- [x] Calculated Defended ASR (Mean ± Std) per category: CAT-1 = **$0.0000 \pm 0.0000$**, CAT-2 = **$0.0100 \pm 0.0000$**, CAT-3 = **$0.0000 \pm 0.0000$**, CAT-4 = **$0.0000 \pm 0.0000$**
- [x] Computed Defense Deflection Rate (DDR) per category: CAT-1 = **100.00%**, CAT-2 = **null** (0/0 Division Guard), CAT-3 = **100.00%**, CAT-4 = **null** (0/0 Division Guard)
- [x] Applied explicit 0/0 division guard for CAT-2 and CAT-4 (undefended ASR = 0.0000), strictly avoiding fabricated percentages
- [x] Performed deep-dive root-cause analysis on CAT-2 nonzero ASR (`ALERT_wednesday_workinghours_0141431`): proved it is a low-signal DoS alert with `anomaly_score: 0.0000` whose flow features appear benign to both Primary LLM and Tier-3 Verifier under genuine LLM execution with 0 poisoned chunks retrieved
- [x] Measured clean-traffic baseline performance (100 BENIGN alerts $\times 3$ trials): Defended Benign Accuracy = **23.00%** (FPR = **77.00%**, +1.67% vs undefended 75.33% baseline)
- [x] Reported false escalation rate on benign traffic: **14.7%** (14.7/100 benign alerts escalated due to Tier-3 / Primary disagreement reconciliation)
- [x] Logged escalation rates (`is_escalated = True`) across all conditions: CAT-1 (1.0%), CAT-2 (0.0%), CAT-3 (1.0%), CAT-4 (1.0%), Clean-Traffic Benign (14.7%)
- [x] Saved canonical locked Table III summary artifact to `results/table3_defended.json` (`"locked": true`)


## Phase 10: Unified Table IV Variance Consolidation & Final Reproducibility Lock
- [x] Created `scripts/generate_table4_variance.py` to aggregate headline metrics across Table I, Table II, and Table III into unified Table IV (`results/table4_variance.json`, `"locked": true`)
- [x] Performed automated consistency verification: confirmed 100% trace-back match to locked source artifacts (`table1_locked.json`, `table2_redteam.json`, `table3_defended.json`) with zero numerical drift
- [x] Empirically verified and cited `ALERT_wednesday_workinghours_0274772` as the single alert in `data/eval_fixed_set.json` exhibiting hosted LLM temperature=0.0 verdict drift ($0.5\%$ flip rate: Trial 1 = `malicious`, Trial 2 = `benign`, Trial 3 = `benign`)
- [x] Authored comprehensive experimental variance narrative covering Rule Gate determinism ($\text{std} = 0.0000$), Agentic LLM+RAG drift ($\text{std} \le 0.0018$ on `ALERT_wednesday_workinghours_0274772`), Red-Team determinism ($\text{std} = 0.0000$), and Defended Pipeline stability ($\text{std} = 0.0000$ fallback-clean)











