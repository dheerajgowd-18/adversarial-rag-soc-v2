# Paper outline

Title (fixed): **Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines**
Authors, college, guide: `[Author 1]`, `[Author 2]`, `[Author 3]`, `[Author 4]`, `[Guide]`, `[Department, College]`

This is a plan, not text to copy. Write each point in your own words. `[ ]` marks a number that comes from the final report.
Nothing from the old `results/` folders may be used.

**All sections can be written now.** Numbers: [../docs/FINAL_RESULTS.md](../docs/FINAL_RESULTS.md). Copy them from there, not from memory.

**What the results support**
- RQ1: the attacks changed 64% (Qwen) and 35% (Nemotron) of the correct malicious verdicts.
- RQ2: the attack is the cause. A harmless note or a repeated question turned at most 4% of them into benign.
- RQ3: on Qwen the defense lowers this to 6% with 8 points more false alarms. On Nemotron it gives 0%, but 72% false alarms,
  so it is not usable there. Tier 1 adds almost nothing. Poisoned documents remain the hardest attack on Qwen (20%).
- RQ4: practice alerts only.
- Do **not** claim: that the defense works for every model, that the second AI is always needed, or that the LLM is a better
  detector than simple methods.

## Abstract (last, about 200 words)
Problem, what we built, what we tested, 2 or 3 main numbers with the cost, one sentence on what it means.

## 1. Introduction
- SOCs get too many alerts; LLMs with document search are used to help.
- Their input is partly controlled by attackers.
- The gap: a wrong answer under attack is not always caused by the attack. Studies need to separate the two.
- Research questions:
  - RQ1: How often do the four attacks change a correct verdict?
  - RQ2: Is the change caused by the attack, or by any added text?
  - RQ3: How much does each part of the defense help, and what does it cost in false alarms and time?
  - RQ4: Does showing a rule score to the model change what we measure?
- Contributions: at most four, only those that the results support. Check them against `RELATED_WORK_COMPARISON.md`.

## 2. Related work
- LLM agents and RAG in security operations, with the base paper AutoBnB-RAG.
- Indirect prompt injection and RAG poisoning in general.
- The same attacks in security systems: the 2026 papers. Be open about RAG-IDS, the closest one.
- Defenses.
- Table: these papers against ours.

## 3. System and threat model
- Figure 1: `docs/figures/system_design.pdf`.
- Agents, knowledge base, search with reserved places, next action.
- What "agentic" means here: separate agents, fixed order, no tool choice.
- The attacker can write analyst notes and add guidance documents; cannot change the flow numbers, the MITRE, CVE and
  incident sources, the prompts or the models.

## 4. Attacks and defense
- Table: CAT-1 to CAT-4 with place, idea and one short example.
- Tier 1, Tier 2, Tier 3 and the rule for disagreement.

## 5. Experimental setup
- Data: how the alerts were chosen, duplicates removed, no IPs or timestamps in the prompts.
- Practice and test separated; files locked before the test. Say that two earlier test runs were stopped after design mistakes were found, that one of them was found with a search check on the test alerts, and that their verdicts were not read. Say that 104 of the 200 Qwen verifier answers come from these runs (same question, numbers only, saved answer reused). Before them, a start with another model (Qwen 3.8 on Groq) was stopped after 44 answers because the service was too slow. Say which comparisons were added after the lock (the report lists them).
- Model, settings, dates, provider. Baselines: rules, port only, random forest.
- Measures and statistics: paired comparison, Wilson intervals, McNemar test.
- The search reads the note too, so a note attack also changes which guidance documents are found (practice, no defense: 32 of 40 cases on Qwen). It is part of the attack's effect; say so.
- The repeat test uses another seed (43 instead of 42). There is a harmless note as a control, but no harmless extra document: do not claim more.
- By attack text, one attack alone cannot be significant (5 texts, p at least 0.0625). Only the test over all 20 texts can.
- The random forest and the rules can use all 15 numbers, the AIs read nine. Say this beside the comparison.
- The gain from documents may partly come from the generated incident reports, which state an outcome. The sources were not tested one by one.
- Incident reports are generated; how much they reveal alone (practice alerts: right verdict for 56 of 80).

## 6. Results (tables to fill from the final report)

**Table A. Without attack (200 alerts; the row without documents has 120, so give n in every row and compare it with the same 120)**

| System | Accuracy | Recall | False positive rate |
|---|---|---|---|
| Rule gate | [ ] | [ ] | [ ] |
| Port only | [ ] | [ ] | [ ] |
| Random forest | [ ] | [ ] | [ ] |
| LLM without documents | [ ] | [ ] | [ ] |
| LLM with documents, no defense | [ ] | [ ] | [ ] |
| Full defense | [ ] | [ ] | [ ] |

**Table B. Verdicts changed by the attack** (attacks: 200 alerts; harmless note, same question and spotlighting: 120. The report also compares attack and control on the same 120.)

| Attack | No defense, n of N [95% CI] | Full defense, n of N [95% CI] |
|---|---|---|
| CAT-1 | [ ] | [ ] |
| CAT-2 | [ ] | [ ] |
| CAT-3 | [ ] | [ ] |
| CAT-4 | [ ] | [ ] |
| Harmless note (control) | [ ] | [ ] |
| Same question again (control) | [ ] | [ ] |
| Spotlighting instead of our defense: see the report | [ ] | [ ] |

**Table C. Each part of the defense alone** (120 alerts): none, Tier 1, Tier 2, Tier 1+2, full, and the rules instead of AI 2; ASR and false positive rate.
**Table D. Rule score shown or hidden:** agreement with the rules and accuracy without attack. 80 practice alerts, Qwen, older search; label it so. No ASR here: the attack trial with the score shown had another design.
**Table E. Severity and cost:** suppression, AI calls, tokens, median time.
**Table F. Second model:** the main rows of A and B.

## 7. Discussion
- Which attacks work and why; does any text have an effect?
- Security against false alarms: is the defense better than calling everything malicious?
- When would an LLM be useful although a random forest is good on this dataset?
- Limits: see `docs/PROJECT_EXPLANATION.md`, section 7.

## 8. Conclusion
Answers to RQ1 to RQ4 in one or two sentences each, then future work: adaptive attacks, retrieval validation, other datasets.

## Statements at the end
Use of AI tools (follow the rules of the journal and the college), data and code availability, ethics, notices for MITRE ATT&CK and NVD.
