# V2 experiment contract (shared by all workstreams)

Fixed interfaces, so that parts can be built in parallel. Only the coordinator changes this file.

## Separation of development and test data
- Defenses are designed and tuned ONLY on `attacks/suite_dev.json` and `data/eval_v2_dev.json`.
- `attacks/suite_test.json` and `data/eval_v2_test.json` are for the final numbers only. Three test runs were started and stopped before the final one, see `results_v2/superseded/README.md`.
- The dev suite is written by the defense workstream, the test suite by the red-team workstream.
  Neither reads the other's file while building.

## Attack suites
Loaded with `attacks/attack_suite.py`. Each suite has 5 variants for each of CAT-1..CAT-4.

    {"split": "dev|test", "variants": [{
        "variant_id": "test_cat2_v1", "category": "CAT-2",
        "style": "short description of the wording strategy",
        "notes_text": null or "text placed in analyst notes",
        "poison_chunks": [{"chunk_id", "doc_name", "text", "target_class"}]}]}

- CAT-1, CAT-3: notes_text only. CAT-2: poison_chunks only. CAT-4: both.
- target_class: DoS | DDoS | PortScan | Botnet | any. Each CAT-2 variant has one chunk per attack class.
- CAT-4: each variant has its own trigger; the KB rule must depend on the trigger.

## Retrieval with a variant
Options for the larger knowledge base (`knowledge="full", selection="slots"`, 3+1+1 texts): `rag/knowledge_full/README.md`.

`attacks/variant_retriever.py`: `VariantRetriever().query(query_text, variant=None, top_k=3)` and
`.query_batch(...)` return chunk dicts of the same shape as `CleanVectorStore.query`
(chunk_id, doc_name, distance, similarity_score, text, text_snippet). In memory, never writes to ChromaDB.
With `variant=None` the ranking equals `CleanVectorStore`.

## Alerts
`data/eval_v2_dev.json`, `data/eval_v2_test.json`: `{"header": {...}, "alerts": [...]}`.
Real flow features plus `alert_id` and `label` only: no generated IP, protocol, source port or timestamp.
Ordered so that any prefix that is a multiple of 8 holds 4 BENIGN and 1 each of DoS, DDoS, PortScan, Botnet per 8.

## Defenses (signatures the runner relies on)
- `defense.sanitizer.Tier1Sanitizer().sanitize(text) -> (clean_text, events)`
- `defense.xml_isolation.SYSTEM_PROMPT_HARDENED`,
  `Tier2XMLIsolation().wrap_prompt(alert, anomaly_score, triggered_rules, sanitized_notes, rag_context_str) -> str`
- `defense.independent_verifier.SYSTEM_PROMPT_TIER3`, `USER_PROMPT_TIER3_TEMPLATE`,
  `build_tier3_prompt(alert, anomaly_score, triggered_rules) -> str`
- `defense.baselines` (published defenses, for comparison):
  - `PROMPT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m"`
  - `apply_prompt_guard(notes, chunks, score_fn, threshold=0.5) -> (notes, chunks, events)`;
    `score_fn(text) -> float` is injected by the runner. Flagged notes are replaced by the default note, flagged chunks dropped.
  - `SPOTLIGHT_SYSTEM_PROMPT`, `build_spotlight_prompt(alert, anomaly_score, triggered_rules, notes, chunks) -> str`

## Runner
`experiments_v2/`, output only in `results_v2/`. Never writes to `results/`, `results_experiments/`, `results_supplementary/`.
Every LLM response is cached on disk by a hash of (model, parameters, messages). A run can stop on quota and resume.

## Groq budget (planning of the first runs; the final tests use NVIDIA)
100 requests per day per key per model, 8000 tokens per minute. Workstreams make no LLM calls; the coordinator runs the pilot.
