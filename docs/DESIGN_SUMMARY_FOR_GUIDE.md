# Design summary for approval

**Project:** Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines
**Status:** the design is built and is being tested on practice alerts. The final test on 200 alerts has not started with this design. We ask for your comments first, because later changes would mean repeating the test.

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
| ASR, accuracy, false positives, severity | Built; final numbers to follow |
| Latency | Script ready, not run yet |
| Retrieval validation | **Not in the main tests** |
| Docker, OpenSearch, Ollama, Ubuntu, Colab/Kaggle, Python 3.11+ | **Not used in the final tests.** Python 3.10 on Windows, exact in-memory vector search, model on NVIDIA's free API |

## Please decide

1. **Incident reports.** We have no real company reports. The 40 reports are generated from labelled CICIDS2017 traffic
   that is not in the test. This will be stated in the paper. Is this acceptable?
2. **Tools.** Is it acceptable that Docker, OpenSearch and Ollama are not used?
3. **Retrieval validation.** May we leave it as future work, or should it be added before the final test?
4. **Paper.** Which journal or conference and which format? What are the rules on disclosing the use of AI tools?

## Known limits

One dataset from 2017; so far one language model, with a second one planned; no reference severity in the dataset;
fixed attack texts; similar papers were published in 2026, so the contribution must be stated carefully.
