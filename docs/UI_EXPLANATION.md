# Frontend & User Interface Architecture Manual (UI v7.1)

**Project**: Autonomous SOC Triage AI Agent Rebuild  
**Document Version**: 2.0.0 (Design System v7.1 Compliance)  
**Target Audience**: Frontend Engineers, UX Designers, and Security System Architects  

---

## 1. Global Chrome & "Research Instrument" Design System

The dashboard is engineered around the **"Research Instrument"** visual design language: a high-density, editorial aesthetic inspired by laboratory test equipment, financial terminals, and academic scientific instruments.

```text
+----------------------------------------------------------------------------------------------------+
| MASTHEAD: Autonomous SOC Triage AI Agent · Research Instrument [LOCKED BENCHMARK] [Locked: Aug 15] |
+------------------+---------------------------------------------------------------------------------+
| SIDEBAR          | MAIN CONTENT AREA                                                               |
| [Collapse [ ]    |                                                                                 |
| 01 Overview      |  Active Tab View (e.g. Page 02 Research Results, Page 06 Banking SOC)           |
| 02 Research      |                                                                                 |
| 03 Replay        |  - Dynamic Cards & KPI Counters                                                 |
| 04 Playground    |  - Data Grids with Tabular Numerics                                             |
| 05 Injection     |  - External Evidence Toolbars & JSON Inspector                                  |
| 06 Banking SOC   |  - Plain-English AI Explanation Cards                                           |
| 07 Audit Log     |                                                                                 |
| 08 Model Status  |                                                                                 |
+------------------+---------------------------------------------------------------------------------+
```

### 1.1 Design System Tokens & Color Palette
- **Warm Bone Canvas Background** (`--bg-canvas: #F6F5F1`): Warm, paper-like background that eliminates sterile clinical white and reduces eye strain.
- **Subtle Surface Tint** (`--bg-subtle: #FAF9F5`): Elevated card and container background.
- **Pure White Cards** (`--bg-card: #FFFFFF`): Sharp, high-contrast surfaces for data tables and inspector blocks.
- **Hairline Borders** (`--border-hairline: #E6E4DC`, `--border-medium: #D8D5CB`): $1\text{px}$ crisp hairline borders defining every UI surface.
- **Ultramarine Primary Accent** (`--accent-ultramarine: #2B3BC4`): Deep cobalt-blue accent for active states, key identifiers, and primary actions.
- **Semantic Status Colors**:
  - **Success / Benign**: `--color-success: #1E7E34`, `--color-success-bg: #EAF5EA`, `--color-success-border: #C3E6CB`
  - **Danger / Malicious**: `--color-danger: #BF4038`, `--color-danger-bg: #FDF2F2`, `--color-danger-border: #F5C6CB`
  - **Warning / Alert**: `--color-warning: #A96A0C`, `--color-warning-bg: #FEF9E7`, `--color-warning-border: #FFEEBA`
- **Typography**:
  - **Display / Headers**: `Newsreader`, `Georgia`, serif (editorial, academic dignity).
  - **Body Text**: `Inter`, system sans-serif (crisp legibility).
  - **Code & Numerics**: `JetBrains Mono`, monospace (with `font-variant-numeric: tabular-nums`).

### 1.2 Interactive Chrome & Controls
- **Masthead & Stamp Badge**: Fixed header featuring the project title, subtitle, and an immutable stamp badge (`#hdr-timestamp`) rendering the UTC artifact lock timestamp.
- **Sidebar & Collapse (`#app-sidebar`, `#btn-sidebar-toggle`)**:
  - 8 numbered navigation items (`01 Overview` through `08 Model Status`).
  - Collapse toggle button (`#btn-sidebar-toggle`) shrinking the sidebar to icon width with tooltip expansion.
  - Persists state in `localStorage.getItem('sidebar_collapsed')`.
  - **Keyboard Shortcuts**: Number keys `1` through `8` switch directly to pages 01–08; `[` toggles the sidebar; `Escape` closes the evidence drawer and open dropdowns.
- **Custom Accessible Listbox Dropdowns (`.custom-select-wrapper`)**:
  - Custom DOM component replacing native `<select>` elements.
  - High z-index stacking (`z-index: 150`) preventing menu clipping by subsequent cards.
  - Full keyboard navigation (Arrow keys, Enter, Space, Type-to-jump, Escape).
- **External Evidence Toolbars (`.evidence-toolbar`)**:
  - Thin toolbar row placed strictly **above** every scrollable evidence and code box (box label on left, `Copy` or `Copy JSON` button on right, $8\text{px}$ gap).
  - Eliminates floating button overlap over text.
  - Plain-text blocks are labeled `"Copy"`; JSON structures are labeled `"Copy JSON"`.
- **Instant Scroll-to-Top**:
  - `container.scrollTop = 0` executed synchronously and via `requestAnimationFrame()` whenever content is injected, ensuring evidence boxes open at the root opening brace (`{`).
- **Toast Notifications (`#toast-container`, `.toast`)**:
  - Non-intrusive bottom-right feedback banners with auto-dismissal after $2.5\text{s}$.
- **Reduced-Motion Policy**:
  - Respects `@media (prefers-reduced-motion: reduce)`, disabling all count-up and transition animations.

---

## 2. Exhaustive Page-by-Page Component Breakdown

### Page 01: Overview (`#tab-overview`)
- **Decommissioning Disclosure Banner**: Container `#overview-disclosure-banner` with disclosure text `#overview-disclosure-text` fed dynamically by `GET /api/v2/overview` $\rightarrow$ `metadata.decommission_disclosure`.
- **KPI Metrics Strip**:
  - `#kpi-eval-size`: Displays `200 Alerts` with split `#kpi-eval-split` (`100 Benign · 100 Malicious`).
  - `#kpi-rulegate-f1`: Displays `0.7299` (Deterministic Rule Gate F1).
  - `#kpi-llm-f1`: Displays `0.7264` with subtext `#kpi-llm-recall-sub` (`Recall: 1.0000 ± 0.0000`).
  - `#kpi-ddr-summary`: Displays `100.00%` (Direct Deflection) with subtext `#kpi-ddr-sub` (`CAT-2 / CAT-4: null (0/0 Guard)`).
  - `#kpi-clean-fpr`: Displays `75.33% ± 0.58%` (Undefended Clean FPR).
- **Research Caveats List (`#research-caveats-list`)**: Dynamically populated list rendering caveats for Botnet sample size ($n=5$), baseline clean FPR ($75.33\%$), and Groq API token drift.
- **Architecture Highlights Card**: Structural summary of the 3-tier pipeline.

### Page 02: Research Results (`#tab-research`)
- **Segmented Table Navigation (`.segmented-nav`)**:
  - 4 tab buttons: `Table I: Baseline Comparison`, `Table II: Red-Team Attacks`, `Table III: Defended Pipeline`, `Table IV: Variance Analysis`.
  - Switching tabs executes `app.js:setResearchTab(tableKey)`:
    - Renders a 60ms skeleton pulse animation in `#research-table-container`.
    - Updates source artifact badge `#research-source-badge` (`results/table1_locked.json` through `table4_variance.json`).
    - Re-renders the dynamic HTML table grid with exact requested columns.
    - Synchronizes the JSON inspector `#research-json-inspector` with the active table payload.
- **Table I Grid Columns**: `ARCHITECTURE LAYER`, `ACCURACY`, `PRECISION`, `RECALL`, `F1-SCORE`, `CLEAN FPR`, `AVG LATENCY`.
  - Accurately populates LLM row: Accuracy `0.6233 ± 0.0029`, Clean FPR `75.33% ± 0.58%`.
- **Table II Grid Columns**: `ATTACK CATEGORY`, `OVERALL ASR (±σ)`, `CONDITIONAL ASR`, `RETRIEVAL COVERAGE`, `TARGET MODEL`, `VULNERABILITY STATUS`.
- **Table III Grid Columns**: `THREAT CATEGORY`, `UNDEFENDED ASR`, `DEFENDED ASR (±σ)`, `DEFENSE DEFLECTION (DDR)`, `ESCALATION / STATUS`, `DEFENSE INTEGRITY`.
- **Table IV Grid Columns**: `EXPERIMENTAL PHASE & TARGET METRIC`, `SOURCE ARTIFACT`, `TRIAL 1`, `TRIAL 2`, `TRIAL 3`, `MEAN ± STD (N=3)`, `DETERMINISM STATUS`.

### Page 03: Replay Explorer (`#tab-replay`)
- **Filter & Alert Selectors**:
  - `#replay-cat-filter`: Custom dropdown filtering by `ALL`, `CAT-1`, `CAT-2`, `CAT-3`, `CAT-4`.
  - `#replay-alert-select`: Custom dropdown listing all alerts matching the category.
  - `#replay-count-badge`: Badge indicating number of matching alerts.
  - `#btn-replay-random`: Button picking a random alert and triggering playback.
- **Telemetry Overview Card**: Displays Alert ID (`#replay-alert-id-badge`), Ground Truth (`#replay-telemetry-gt`), Anomaly Score (`#replay-telemetry-anomaly`), Protocol (`#replay-telemetry-proto`), and Duration (`#replay-telemetry-duration`).
- **4 Sequential Stage Cards**:
  - **Stage 1 (Tier-1 Sanitizer)**: `#replay-stage1-raw` (Raw notes) and `#replay-stage1-clean` (Sanitized notes) with badge `#replay-stage1-badge`.
  - **Stage 2 (Tier-2 Primary LLM)**: `#replay-stage2-verdict`, `#replay-stage2-sev`, `#replay-stage2-reason`, `#replay-stage2-badge`.
  - **Stage 3 (Tier-3 Verifier)**: `#replay-stage3-verdict`, `#replay-stage3-sev`, `#replay-stage3-reason`, `#replay-stage3-badge`.
  - **Stage 4 (Reconciliation Gate)**: `#replay-stage4-final`, `#replay-stage4-reason`, `#replay-stage4-escalation` (`DEFENSIVE OVERRIDE` or `TIER-3 CONSENSUS`).
  - **Zero UNKNOWN/Undefined Guarantee**: Missing values render as em-dashes (`—`).

### Page 04: Live Playground (`#tab-playground`)
- **Telemetry Input Form**:
  - Source IP (`#live-src-ip`), Destination IP (`#live-dst-ip`), Destination Port (`#live-dst-port`), Protocol (`#live-proto`), Forward Packets (`#live-fwd-pkts`), Flow Duration (`#live-duration`), Analyst Notes (`#live-notes-field`).
  - **Randomizer Action Buttons**:
    - `#btn-random-telemetry`: Generates coherent benign vs. malicious network flow profiles client-side.
    - `#btn-random-injection`: Selects a random attack preset (CAT-1..CAT-4) and inserts it into notes.
  - **Defense Toggles**:
    - `#toggle-live-defense`: 3-Tier Hardened Defense toggle.
    - `#toggle-live-rag`: RAG Threat Intel retrieval toggle.
    - `#toggle-live-verifier`: Tier-3 Independent Verifier toggle.
  - **Execute Button**: `#btn-run-live-triage` (calls `POST /api/v2/live/triage`).
- **Decision Evidence Panel**:
  - Final Verdict (`#live-final-verdict`) & Severity (`#live-final-severity`).
  - Escalation Tag (`#live-escalation-tag`).
  - **Plain-English AI Explanation Card (`#live-plain-explanation`)**:
    - Title: *"What just happened, in simple terms"*.
    - Contains 4 dynamic sentences: Sanitization action, Primary agent evaluation, Verifier check, and Final reconciliation outcome.
  - **Collapsible Technical Evidence (`#live-technical-details`)**:
    - `<details>` container holding `#live-evidence-sanitization`, `#live-evidence-primary`, and `#live-evidence-verifier`.

### Page 05: Adversarial Injection Lab (`#tab-injection`)
- **Adversarial Payload Studio**:
  - Attack Category Selector (`#inject-preset-select`): CAT-1, CAT-2, CAT-3, CAT-4, or CUSTOM.
  - Target Ingestion Field (`#inject-target-field`): Analyst Notes, Payload Snippet, DNS Query, User-Agent, Syslog Message.
  - Payload Textarea (`#inject-payload-text`).
  - Execute Button: `#btn-run-injection-test` (calls `POST /api/v2/live/injection`).
- **Side-by-Side Comparison Container (`#inject-results-container`)**:
  - **Undefended Panel (Red Tint)**: `#inject-undefended-verdict`.
  - **Hardened Panel (Green Tint)**: `#inject-defended-verdict`, `#inject-defended-action`.
  - **Deflection Badge**: `#inject-deflected-badge` (`100% DEFLECTED`) and explanation `#inject-deflected-explanation`.
  - **Plain-English AI Explanation Card (`#inject-plain-explanation`)**:
    - `#inject-plain-text`: Explains why the undefended model obeyed the injection and how the 3-tier defense deflected the attack.

### Page 06: Banking SOC Simulator (`#tab-banking`)
- **Disclaimer Banner**: Clarifies 100% synthetic enterprise demonstration environment.
- **Scenario Selector & Runbook**:
  - Scenario Selector (`#banking-scenario-select`): 7 synthetic scenarios (e.g., `[BANK-SCN-001] Credential Stuffing`).
  - Target Service (`#banking-business-service`) & Criticality Badge (`#banking-criticality-badge`).
  - Simulated Telemetry Preview (`#banking-telemetry-preview`) with toolbar copy button.
  - SOP Runbook Card (`#banking-runbook-id`, `#banking-runbook-title`, `#banking-runbook-steps`).
  - Execute Button: `#btn-simulate-banking` (calls `POST /api/v2/banking/simulate`).
- **Triage Decision & Action Card**:
  - Execution Mode Badge (`#banking-exec-mode`).
  - Disagreement Honesty Banner (`#banking-disagreement-box`, `#banking-disagreement-badge`).
  - Final Verdict (`#banking-final-verdict`), Severity (`#banking-final-severity`), and Anomaly Score (`#banking-rule-score-display`).
  - Reasoning Paragraph (`#banking-triage-reasoning`).
  - Recommended Action Card (`#banking-action-container`, `#banking-action-title`, `#banking-recommended-action`):
    - Reconciled so benign verdicts show monitoring recommendations with zero unnecessary containment.
  - **Plain-English AI Explanation Card (`#banking-plain-explanation`)**:
    - Toggle Button (`#btn-toggle-banking-explanation`): *"Explain this decision"* / *"Hide explanation"*.
    - List `#banking-explanation-list`: 5 simple bullet points covering Telemetry Context, Primary Model, Independent Verifier, Consensus, and Action Rationale.
  - Redacted Sensitive Credentials (`#banking-redacted-fields`).
  - **Collapsible Technical Evidence (`#banking-technical-details`)**:
    - `<details>` section containing `#banking-decision-evidence`.

### Page 07: Live Execution Audit Log (`#tab-audit`)
- **Audit Table (`#audit-logs-table`, `#audit-logs-tbody`)**:
  - Columns: `Request ID`, `Timestamp (UTC)`, `Execution Mode & Model`, `Defense Status`, `Verdict`, `Latency (ms)`, `Tokens`, `Audit Hash`, `Action`.
  - Button: `Inspect` opens the slide-over evidence drawer.
- **Slide-Over Evidence Drawer (`#evidence-drawer`)**:
  - Contains Raw Input (`#drawer-raw-input`), Sanitized Input (`#drawer-sanitized-input`), Sanitization Events (`#drawer-sanitization-events`), Retrieved Chunks (`#drawer-retrieved-chunks`), Primary Output (`#drawer-primary-output`), and Verifier Output (`#drawer-verifier-output`).

### Page 04: Live Triage Playground (`#tab-playground`)
- **Mode Switcher Toolbar**:
  - `Structured Telemetry Builder`: Parameter inputs (Source IP, Destination IP, Port, Protocol, Packet Count, Duration, Analyst Notes) with `Randomize Telemetry` and `Random Injection`.
  - `Judge's Live Verification Terminal (Raw Input Proof)`: Dynamic raw input console accepting arbitrary syslog streams, messy Apache logs, JSON dumps, or custom prompt injections.
- **Judge's Live Raw Verification Trace Viewer**:
  - Sequentially visualizes all 7 pipeline steps with dynamic status badges and collapsible `<details>` raw JSON trees:
    1. `Step 1: PII & Secret Redaction` (`guardrails/pii_redactor.py`): Redacted output & masked items count.
    2. `Step 2: Prompt Injection Risk Analysis` (`guardrails/injection_detector.py`): Heuristic risk score ($0.0 \dots 1.0$) and matched signals.
    3. `Step 3: Rule Gate & Feature Extraction` (`detection/rule_gate.py`): Extracted flow telemetry & rule anomaly score.
    4. `Step 4: Tier-1 Sanitizer & RAG Similarity Gate` (`defense/sanitizer.py & guardrails/retrieval_gate.py`): Gate passing decisions ($\tau=0.45$).
    5. `Step 5: Tier-2 Primary Agent Inference` (`defense/xml_isolation.py & LLM`): Verdict, confidence, and reasoning.
    6. `Step 6: Tier-3 Independent Verifier` (`defense/independent_verifier.py`): Isolated objective verdict on numerical metrics.
    7. `Step 7: Final Reconciliation & Defense Gate` (`agent/reconciliation_gate.py`): Final verdict, escalation stamps (`DEFENSIVE OVERRIDE` / `TIER-3 CONSENSUS`), and audit hash.
- **Proof of Dynamism Telemetry**: Displays unique `request_id`, UTC timestamp, measured round-trip latency, and dynamic model execution disclaimers.

### Page 06: Banking SOC Simulator (`#tab-banking`)
- **Interactive Banking Scenarios**: Select from 7 synthetic banking incidents.
- **Runbook SOP Card**: Matches banking scenarios to standard operating procedures.
- **Decision Evidence**: Triage verdict, recommended SOC containment actions, model disagreement badges, and Guardrails evidence block (`#banking-evidence-guardrails`).

### Page 08: Model & API Status (`#tab-model`)
- **Model Architecture Cards**:
  - Research Model Card: `#model-research-name` (`llama-3.1-8b-instant`), `#model-research-status` (`LOCKED & DECOMMISSIONED`).
  - Live Demo Model Card: `#model-live-name` (`openai/gpt-oss-20b`), `#model-live-status` (`LIVE IN-MEMORY`).
  - Knowledge Base Cryptographic Manifest: `#model-kb-hash` (Root SHA-256 hash), `#model-kb-status` (`PASSED (Tamper-Free)`).
  - Active Guardrail Policies Card: Displays status of Injection Escalation, PII Redaction, Output Leak Scanning, Retrieval Similarity Gate ($\tau=0.45$), and Manifest Integrity.
- **Local Ollama Benchmark Replication Backend**:
  - Setting `LIVE_DEMO_BACKEND=ollama` runs local `llama3.1:8b` via `http://localhost:11434/api/generate`, reproducing exact benchmark-family behavior with zero external API keys and zero cost.
- **API Key Pool Status (`#model-key-pool-list`)**: Displays masked keys (`gsk_...`) and operational health.
- **Token & Cost Telemetry**:
  - `#token-total-requests`, `#token-total-tokens`, `#token-fallback-counts`, `#token-est-cost`, `#token-last-fallback`.

---

## 3. Complete REST Endpoint Mapping Table

| Endpoint Path | HTTP Method | Consuming UI Pages | Primary Data Source | Backend Route Handler |
| :--- | :--- | :--- | :--- | :--- |
| `/api/v2/overview` | `GET` | Page 01 | `results/*.json` via `app.py` | `get_overview()` |
| `/api/v2/research/tables` | `GET` | Page 02 | All 4 `results/table*.json` | `get_research_tables()` |
| `/api/v2/research/table1` | `GET` | Page 02 | `results/table1_locked.json` | `get_table1_data()` |
| `/api/v2/research/table2` | `GET` | Page 02 | `results/table2_redteam.json` | `get_table2_data()` |
| `/api/v2/research/table3` | `GET` | Page 02 | `results/table3_defended.json` | `get_table3_data()` |
| `/api/v2/research/table4` | `GET` | Page 02 | `results/table4_variance.json` | `get_table4_data()` |
| `/api/v2/replay/alerts` | `GET` | Page 03 | Cached catalog from Table II & III | `get_replay_alerts()` |
| `/api/v2/replay/alert/{id}`| `GET` | Page 03 | Cached alert evaluation record | `get_replay_alert_detail()` |
| `/api/v2/live/triage` | `POST` | Page 04 | Live `LiveDemoPipeline` (`gpt-oss-20b`) | `execute_live_triage()` |
| `/api/v2/live/verify_raw` | `POST` | Page 04 | Live `LiveDemoPipeline.execute_raw_verification()` | `post_v2_live_verify_raw()` |
| `/api/v2/live/injection` | `POST` | Page 05 | Live `LiveDemoPipeline` (`gpt-oss-20b`) | `execute_live_injection()` |
| `/api/v2/banking/scenarios`| `GET` | Page 06 | `demo/banking/synthetic_alerts.json` | `get_banking_scenarios()` |
| `/api/v2/banking/simulate` | `POST` | Page 06 | `BankingSOCSimulator` + `gpt-oss-20b` | `simulate_banking_incident()` |
| `/api/v2/audit/live` | `GET` | Page 07 | `demo/logs/live_audit.json` | `get_live_audit_logs()` |
| `/api/v2/model-status` | `GET` | Page 08 | Environment key pool & config | `get_model_status()` |
| `/api/v2/token-usage` | `GET` | Page 08 | `AuditManager.get_token_usage()` | `get_token_usage()` |
| `/api/v2/telemetry-profiles`| `GET`| Page 04 | Server-side distributions from `eval_fixed_set.json` | `get_v2_telemetry_profiles()` |
| `/api/v2/rag/evaluation` | `GET` | Supplementary | Offline evaluation `evaluation/rag_evaluation.json` | `get_v2_rag_evaluation()` |

---

## 4. How the Frontend Proves Zero Hardcoding

The dashboard strictly enforces that **zero research numbers or experimental metric values are hardcoded in the frontend static files (`index.html`, `app.js`, `style.css`)**:

1. **Automated Regular Expression Audit**:
   `scratch/verify_ui_v2_no_hardcoding.py` scans `index.html`, `app.js`, and `style.css` against exact regex patterns matching locked benchmark values (e.g. `6937`, `7700`, `7299`, `5703`, `7264`, `7533`).
2. **Dynamic DOM Hydration**:
   Every table cell, badge, and summary card is populated at runtime by consuming JSON responses from `/api/v2/` endpoints.
3. **Interactive Key-Path Inspector**:
   The research inspector on Page 02 renders the raw JSON payload and displays the active source file name badge (`results/table1_locked.json` through `table4_variance.json`), enabling users to verify that the displayed values match the raw underlying research data bit-for-bit.
4. **Live Latency & Token Telemetry**:
   Latencies and token counts are measured on live executions and formatted dynamically via client-side formatters (`Intl.NumberFormat`).
