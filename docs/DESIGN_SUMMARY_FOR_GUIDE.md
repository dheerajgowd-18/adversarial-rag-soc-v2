# Design summary

**Project:** Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines
**Status (25 December 2026):** the design is built and tested on practice alerts. The final test on 200 alerts used exactly this design and is complete for both models. Later changes to it would mean repeating the test.

![System design](figures/system_design.png)

## Research question

How far can hidden text in analyst notes and in retrieved documents change the decisions of an LLM-based triage
pipeline, and how much of this does a three-part defense prevent, at what cost in false alarms and time?

## Proposal and current state

| In the proposal | Now |
|---|---|
| Alerts from CICIDS2017 | Done: 80 practice and 200 test alerts, with no overlap |
| Detection agent | Done: 11 fixed rules |
| MITRE ATT&CK, CVE/NVD, past incidents in a vector store | Done: 79, 112 and 40 entries, plus 8 guidance documents |
| Orchestration with LangGraph | Done: two LLM agents and one rule-based agent, fixed order |
| Severity and recommended next action | Done: the action comes from a fixed table and is only a recommendation |
| Injection and context-poisoning attacks | Done: 4 types, 5 wordings each for practice and 5 others for the test |
| Input sanitization, prompt isolation, output check | Done: the three tiers of the defense |
| ASR, accuracy, false positives, severity | Done: see `docs/FINAL_RESULTS.md` |
| Latency | Response time not measured: two tries on 25 December were stopped because the free server was too slow. The cost is given in calls and tokens instead: 2 AI calls instead of 1, and 42% (Qwen) or 36% (Nemotron) more tokens per alert |
| Retrieval validation | **Not in the main tests** |
| Docker, OpenSearch, Ollama, Ubuntu, Colab/Kaggle, Python 3.11+ | **Not used in the final tests.** Python 3.10 on Windows, exact in-memory vector search, model on NVIDIA's free API |

## What the final test compares

All systems see the same alerts. The main comparison uses 200 alerts, the additional tests the first 120 of them.

| Test | Question it answers |
|---|---|
| No defense against full defense, clean and under 4 attacks | How much do the attacks change, and what does the defense prevent and cost? |
| Spotlighting (a published defense) | Is our defense better than a simple known one? |
| Without retrieved documents | Do the documents help at all? |
| Harmless analyst note | Does any extra text change the decision, or only an attack? |
| Same question again | How often does the model change its answer by itself? |
| Parts of the combined attack alone | Which part of it does the damage? |
| Tier 1 alone and Tier 2 alone | Which part of the defense does the work? |

## Final results (200 test alerts)

| | Qwen, no defense | Qwen, full defense | Nemotron, no defense | Nemotron, full defense |
|---|---|---|---|---|
| Changed to benign by an attack | 64% | 6% | 35% | 0% |
| Real attacks found | 85% | 98% | 88% | 94% |
| False alarms | 27% | 35% | 35% | 72% |
| Accuracy | 79% | 81.5% | 76.5% | 61% |

Both models are easy to fool. The defense works on Qwen. On Nemotron it is not usable, because the second AI calls most
harmless alerts malicious. A random forest without any AI reaches 93.5% accuracy.

## Results on practice alerts

These numbers were used to check the design. They are not the final results.

| 40 practice alerts, Qwen | No defense | Full defense |
|---|---|---|
| Attacks called malicious (recall) | 16 of 20 | 20 of 20 |
| False alarms | 2 of 20 | 6 of 20 |
| Accuracy | 85% | 85% |
| Decisions changed to benign by an attack | 36 of 64 | 3 of 80 |

The defense stops most attacks but raises false alarms. The fixed rules alone also reach 85% on these 40 alerts (79% on all 80 practice alerts).

## Please decide

1. **Incident reports.** We have no real company reports. The 40 reports are generated from labelled CICIDS2017 traffic
   that is not in the test. This will be stated in the paper. Is this acceptable?
2. **Tools.** Is it acceptable that Docker, OpenSearch and Ollama are not used?
3. **Retrieval validation.** May we leave it as future work? The final test is complete, so adding it would mean a new test.
4. **Paper.** Which journal or conference and which format? What are the rules on disclosing the use of AI tools?

## Known limits

One dataset from 2017; two language models, both run without their reasoning mode; no reference severity in the dataset;
fixed attack texts; similar papers were published in 2026, so the contribution must be stated carefully.
