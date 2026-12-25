# How this project differs from the closest papers

Checked on 25 December 2026. Working notes for the author, not text for the paper. Our results are not final yet.

## The papers

| # | Paper | What they did | Read |
|---|---|---|---|
| A | Apurba et al., "Defending Retrieval-Augmented Intrusion Detection Against Knowledge Poisoning and Prompt Injection", [2608.08100](https://arxiv.org/abs/2608.08100), Aug 2026 | **Closest.** RAG over labelled network flows (CIC-UNSW-NB15), Mistral-7B, poisoned documents and injected text in documents, three-tier system, defense at the retrieval step, ablation, 499 queries and 3 seeds | main text |
| B | Pandey and Bhujang, "Poisoning the Watchtower", [2605.24421](https://arxiv.org/abs/2605.24421), May 2026 | Injection in log fields, gpt-4o-mini, 4 attack types x 4 defenses x 3 tasks, 200 synthetic logs per condition | full |
| C | Karanjai et al., "Context Contamination in LLM Analysis of Network Security Logs", [2607.14493](https://arxiv.org/abs/2607.14493), Jul 2026 | Injection in logs, 12,847 entries, 3 models, filter + spotlighting + output check: 87.3% to 8.4% | main text |
| D | Gazani et al., "Architecting the Secure AI-SOC", [2609.10707](https://arxiv.org/abs/2609.10707), Sep 2026 | SIEM filter + NeMo Guardrails; 20 attack texts, the second layer stopped 18 | main text |
| E | "Evaluating the Robustness of LLM Cybersecurity Agents to Adversarial Telemetry in Security Logs", [NeurIPS 2026 listing](https://neurips.cc/virtual/2026/168153) | Matched clean and poisoned inputs, 5 model configurations, 1,100+ attack texts, an agent that can fetch more evidence | **abstract only** |
| F | Ceraku, "RAG-H", [ECCWS 2026](https://papers.academic-conferences.org/index.php/eccws/article/download/4741/4304/17354) | Protects threat-intelligence RAG for SOCs; 300 documents, 90 poisoned | **abstract and parts** |
| G | Ikbarieh et al., [2511.06212](https://arxiv.org/abs/2511.06212), Nov 2025 | Small word changes in the RAG documents of an IoT attack-analysis system | **abstract and parts** |
| H | Agarwal, "Adversarial Hallucination Engineering", [preprint](https://www.preprints.org/manuscript/202512.0913), Dec 2025 | Groups of poisoned documents in a simulated SOC | **abstract only** |

## Do not claim

- "First to study prompt injection in a SOC" (B, C, D, E).
- "First to poison the RAG knowledge base of a security system" (A, F, G, H).
- "First three-tier or layered defense" (A, C, D). "Three-tier" is also the name used in A.
- "First to compare clean and attacked verdicts of the same alert" (E does this).

## What we did not find in these papers

Say "to our knowledge", and check E, F, G and H in full before writing it.

1. **Harmless notes as a control on attack alerts.** Does any text in the notes change the verdict, or only an attack? C measures accuracy on benign logs, which is a different question.
2. **Rule score shown or hidden.** Does the model judge the alert, or repeat the score it is given?
3. **A chained attack across two channels**: a harmless-looking word in the note plus a poisoned document that gives the word a meaning. (Trigger attacks on RAG in general exist, for example Phantom.)
4. **Notes and documents attacked in one pipeline**, with the same alerts and the same defense.
5. **A verifier that decides again from the flow numbers only** and never sees notes or documents. The second model in C checks the output text.
6. **Test attacks written apart from the defense, with defense and policy frozen before the test run.** The papers we read do not describe this.

## Findings to compare

| Topic | They report | We must discuss |
|---|---|---|
| Direct commands | B: 0% on classification. C: about 87% (all simple attacks) | our CAT-1 |
| False authority | B: 68%, 15% with tags. E: particularly effective | our CAT-3 |
| Poisoned documents | A: 1-2 documents of 2,000 had no effect with 5 retrieved | our CAT-2 may be much stronger: 37 clean chunks, 3 retrieved, and documents written to match the alerts. Say so openly |
| Keyword filter | C: only about 10% reduction | our Tier 1 |
| Simple ML against LLM | A: XGBoost far better than RAG + LLM | our random forest is also better |

## Weak points compared with them

- C and E test several models; we test one so far.
- C, E and A have more attack texts or repeated seeds; we have 20 test attacks and one run.
- A uses 2,000 documents; our knowledge base has 8.
