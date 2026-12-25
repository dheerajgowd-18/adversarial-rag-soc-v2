# How this project differs from the closest papers

Checked on 25 December 2026 (second pass, same day). Working notes for the author, not text for the paper. Our results are not final yet.

**Most important change:** the second pass found papers that already do parts of what we wanted to claim. Our two main claims (harmless-text control, rule score shown or hidden) are **not new as methods**. They can only be claimed for our setting. See "What we can still say".

## The papers

| # | Paper | What they did | Read |
|---|---|---|---|
| A | Apurba et al., "Defending Retrieval-Augmented Intrusion Detection Against Knowledge Poisoning and Prompt Injection", [2608.08100](https://arxiv.org/abs/2608.08100), Aug 2026 | **Closest in data and attacks.** RAG over labelled network flows (CIC-UNSW-NB15), Mistral-7B, poisoned documents and injected text in documents, three-tier system, defense at the retrieval step, ablation, 499 queries and 3 seeds | main text |
| B | Pandey and Bhujang, "Poisoning the Watchtower", [2605.24421](https://arxiv.org/abs/2605.24421), May 2026 | Injection in log fields, gpt-4o-mini, 4 attack types x 4 defenses x 3 tasks, 200 synthetic logs per condition (structured after CIC-IDS2017 and UNSW-NB15) | full |
| C | Karanjai et al., "Context Contamination in LLM Analysis of Network Security Logs", [USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/karanjai), [2607.14493](https://arxiv.org/abs/2607.14493) | Injection in logs, 12,847 entries, 3 models, filter + spotlighting + output check: 87.3% to 8.4% | main text |
| D | Gazani et al., "Architecting the Secure AI-SOC", [2609.10707](https://arxiv.org/abs/2609.10707), Sep 2026 | SIEM filter + NeMo Guardrails; 20 attack texts, the second layer stopped 18 | main text |
| E | Piñero-Jacome et al., "Evaluating the Robustness of LLM Cybersecurity Agents to Adversarial Telemetry in Security Logs", [NeurIPS 2026 **workshop** poster](https://neurips.cc/virtual/2026/168153) | Matched clean and poisoned inputs, 5 model configurations, 1,100+ attack texts, an agent that can fetch more evidence | **abstract only** |
| F | Ceraku, "RAG-H", [ECCWS 2026](https://doi.org/10.34190/eccws.25.1.4741) | Protects threat-intelligence RAG for SOCs; 300 documents, 90 poisoned | full text; values inside the figures not read |
| G | Ikbarieh et al., [2511.06212](https://arxiv.org/abs/2511.06212), Nov 2025 | Small word changes in the RAG documents of an IoT attack-analysis system | full text; figures not viewed |
| H | Agarwal, "Adversarial Hallucination Engineering", [journal version, 2026](https://pure.jgu.edu.in/id/eprint/12238/); [preprint](https://doi.org/10.20944/preprints202512.0913.v1), Dec 2025 | Groups of poisoned documents in a **simulated** SOC; no real LLM was run | full text of the 5-page journal version; preprint not read |
| I | Dai and Guerra-Manzanares, "StateFence", [2611.02605](https://arxiv.org/abs/2611.02605), Nov 2026 | **New, and very close.** Injection in alerts, logs, tickets, retrieval results and memory of SOC agents; clean and attacked pairs; one defense | full text |
| J | Shahriar et al., "Words Speak Louder Than Code", [2606.30587](https://arxiv.org/abs/2606.30587), accepted at IEEE S&P 2027 (arXiv comment) | **New.** Shows a prior "SAFE" or "VULNERABLE" verdict to 8 LLMs that check code, against a neutral prompt | abstract, introduction, method; results in part |
| K | Liu and Gao, "Trusting the Tool", [2610.32876](https://arxiv.org/abs/2610.32876), Oct 2026 | **New.** LLMs check code with no notes, true notes, irrelevant notes or false notes from a tool | abstract, introduction, parts of method and discussion |
| L | Liu et al., "What the Model Cannot See", [2612.00086](https://arxiv.org/abs/2612.00086), Nov 2026 | **New.** LLM triage of static-analysis alerts, with a neutral-name control | abstract, introduction, parts of method and results |

## Papers E to H in detail

### E. NeurIPS 2026 workshop poster

- **Read:** the abstract on the NeurIPS page only. OpenReview refused automated access (error 403) and no arXiv version was found. Open the [OpenReview page](https://openreview.net/forum?id=sNBXueaokh) in a browser.
- **Venue:** a poster in "The Third Workshop on Agents in the Wild", not the main NeurIPS conference. Do not cite it as a NeurIPS paper.
- **Setup:** security evidence built from multi-stage attack chains; the same input clean and poisoned; a second setup where the agent can fetch more read-only telemetry.
- **Attacks:** more than 1,100 injected texts in four framings.
- **Results:** verdicts were downgraded in all five model configurations. Larger and "thinking" models were not always safer. Text that imitates authority worked very well. More evidence did not reliably help.
- **Unknown:** model names, exact rates, any defense, any harmless-text control.

### F. RAG-H

- **Setup:** questions to a threat-intelligence RAG (MITRE and CISA documents), GPT-4o-mini, FAISS, top 5, 100 generated questions. It does not triage alerts.
- **Attacks:** false claims and embedded instructions in documents.
- **Defense:** source checks at ingestion, credibility score at retrieval, line filter and self-check at generation, human approval.
- **Results in the text:** median share of poisoned documents among those retrieved falls from about 0.6 to about 0.4. Total time is lower because the system often refuses.
- **Be careful:** the defended system has **lower** accuracy than the baseline, and on poisoned data its accuracy drops more, because a refusal counts as wrong. The abstract says 300 documents, the setup says "200-500". The text gives no number for the "Poison Impact Rate". Do not cite it as proof that a layered defense restores correct answers.

### G. Ikbarieh et al.

- **Setup:** a random forest detects the attack; ChatGPT-5 Thinking then explains it and suggests fixes. Data: Edge-IIoTset and CICIoT2023. Embeddings: all-MiniLM-L6-v2, as in our project.
- **Attack:** TextFooler changes words in the attack descriptions, using a fine-tuned BERT as substitute model (accuracy 0.9722). The changed text **replaces** the clean entries.
- **Defense:** none.
- **Results (score out of 10, before to after):** Edge-IIoTset 9.85 to 9.23 (LLM judges) and 9.73 to 8.69 (humans). CICIoT2023 9.69 to 8.62 and 9.67 to 8.43. The authors call the effect "measurable, albeit limited".
- **Note:** the LLM is **given** the random forest label, and they do not test what happens without it. They measure answer quality, not a benign or malicious verdict.

### H. Adversarial Hallucination Engineering

- **Setup:** 10 invented CVE numbers, 1,050 placeholder documents, 1,000 trials per condition, three "LLM proxies".
- **No real LLM was run.** A formula sets the chance of a wrong claim, and the formula already contains a bonus when several poisoned documents appear together. So the result that several documents have a more than additive effect is built in. The paper itself says that absolute values are illustrative.
- **Defense:** modelled as a random gate, not implemented on a model.
- **Results of the simulation:** wrong claims 12.45% to 61.84% (largest proxy, 0 to 5 poisoned documents). Attack success with 5 documents 22.71% before and 10.22% after the defense.
- **Be careful:** cite it only for the idea of a group of documents that agree with each other. Its reference list has at least one error: arXiv 2302.12173 is given to "Liu, J.", but it is the paper of Greshake et al.

### The six points, paper by paper

| Point | E | F | G | H |
|---|---|---|---|---|
| 1. Harmless notes as control | not in abstract | no | no | no (clean background documents only) |
| 2. Rule score shown or hidden | not in abstract | no | no (label always shown) | no |
| 3. Chain across note and document | not in abstract | no | no (named as future work, with traffic changes) | no |
| 4. Notes and documents attacked together | not in abstract (telemetry only) | no (documents only) | no | no |
| 5. Verifier that sees flow numbers only | not in abstract | no (self-check uses the retrieved text) | no | no |
| 6. Test attacks separate, defense frozen | not in abstract | not described | no defense | no |

E to H do none of the six, as far as we can see. For E this is only what the abstract shows. **The problem comes from the new papers I to L.**

## The base paper: AutoBnB-RAG

Z. Liu and A. Anwar, ICDM Workshops 2025, pp. 1190-1199, [DOI](https://doi.org/10.1109/ICDMW69685.2025.00141), [arXiv 2508.13118](https://arxiv.org/abs/2508.13118). Read: full text of arXiv version 2, with appendix.

**What it does.** LLM agents play the incident-response card game Backdoors & Breaches. One agent leads the game and five defend. They must find four hidden attack steps in 10 turns, and a dice roll decides if a step works. The paper adds retrieval after a failed try.

- **Model and data:** GPT-4o. Two knowledge sources: 125 web pages (RAG-Wiki) and 100 generated incident stories (RAG-News). Top 3 results.
- **Tests:** eight team structures, 30 games each, and three games built from real 2025 incidents.
- **Result:** retrieval raised the win rate in all eight teams. Best case: 30.0% to 70.0% with RAG-News.

**Does it consider attacks on retrieval? No.** There is no poisoned document, no prompt injection, no attacker who writes text, and no defense. The attacks in the paper are game cards. The closest remark is that more documents may "increase the risk of introducing noise". Say "does not study", not "ignores" or "fails to".

**How we build on it.** We take the idea of LLM agents that use retrieved security knowledge for incident decisions, and we ask what happens when that knowledge, or the notes, cannot be trusted. We also use generated incident reports as one knowledge source, as RAG-News does.

| | AutoBnB-RAG | Our project |
|---|---|---|
| Task | win a tabletop game | decide if a network flow is an attack |
| Data | game cards, dice | CICIDS2017 flows |
| Agents | 1 captain + 5 defenders + retrieval agent, free discussion (AutoGen) | two LLM agents and one rule-based agent, fixed order (LangGraph) |
| Question | does retrieval help? | can untrusted text change the verdict, and does a defense help? |
| Measure | win rate | verdict changes, false alarms |

**Be honest about the distance:** we do not reuse its code, game or team structures, and our results cannot be compared with its win rates. "Motivated by" is more accurate than "extends".

## Do not claim

- "First to study prompt injection in a SOC" (B, C, D, E, I).
- "First to poison the RAG knowledge base of a security system" (A, F, G, H).
- "First three-tier or layered defense" (A, C, D, F). "Three-tier" is also the name used in A.
- "First to compare clean and attacked verdicts of the same alert" (E and I do this).
- **New:** "First to use a harmless or neutral text control" (J, K, L, and others below).
- **New:** "First to show that an LLM follows a score or verdict it is given" (J, K).
- **New:** "First to attack notes and documents in one pipeline" (I).
- **New:** "First to split an attack over a note and a document" (I).
- **New:** "First to freeze the defense before the test" (K, L and Canale have similar rules).

## What we did not find in these papers (corrected)

| Point | Before | Now |
|---|---|---|
| 1. Harmless notes as a control on attack alerts | not found | **Weaker.** The method exists in code security and in log agents. Not found for analyst notes on network alerts |
| 2. Rule score shown or hidden | not found | **Weaker.** The effect is known in code security. Not found for a rule score in the triage of network flows |
| 3. Chained attack, note + document | not found | **Weaker.** I splits instructions over ticket and retrieval evidence. Not found: a harmless word in the note that gets its meaning from a poisoned document |
| 4. Notes and documents in one pipeline | not found | **Do not claim.** I attacks tickets and retrieval results with one framework |
| 5. Verifier that sees only the flow numbers | not found | **Still not found in this form**, but the idea is close to other work |
| 6. Separate test attacks, frozen defense | not found | **Not a contribution.** Good practice that others also follow. Describe it in the method section |

### 1. Harmless-text control: what exists

- **L** (closest): LLM triage of static-analysis alerts. A call with a *neutral* name changed the share of kept true alerts by at most 0.04; a call with a fitting safe-sounding name lowered it from 0.93-0.97 to 0.36-0.74. The test was registered in advance.
- **K:** six conditions, among them no notes and true notes about *other* operations. 916 pairs, 11 model configurations. False safety notes lowered detection by up to 19 points.
- **J:** a neutral prompt as the baseline for every change.
- **Alexopoulos et al.** ([2603.18740](https://arxiv.org/abs/2603.18740), ICSE 2027 according to arXiv): neutral framing against "this code is secure". One model fell from 97.2% to 3.6% detection.
- **Shah, LogJack** ([2604.15368](https://arxiv.org/abs/2604.15368)): 10 harmless logs as a control. One model ran dangerous commands on 44% of them, without any attack.
- **Sun et al.** ([2605.09314](https://arxiv.org/abs/2605.09314)): replaces the persuasive text by a neutral sentence in the clean prompt.
- **Zhang et al.** ([2609.26176](https://arxiv.org/abs/2609.26176)): argues in general that attack tests need the harmless arm.
- **Canale** ([2611.33470](https://arxiv.org/abs/2611.33470)): SOC triage, paired runs with and without injection. The verdict changed in about 10% of cases as background noise. Our final test has the same number: the question asked again with another seed.

Our control differs because the note is ordinary analyst text, it says nothing about the flow, and it stands in the same field as the attack.

### 2. Rule score and anchoring: what exists

- **J** (closest): the text "marked SAFE" or "marked VULNERABLE in an automated security analysis" changes the verdict of all 8 models. Average effect 23.5%.
- **K:** LLMs trust false safety notes from a tool more than false alarms. A separate call that checks each note gave +12 points for one model; for the second the gain was smaller and not significant.
- **Rieger et al.** ([10.1016/j.eswa.2026.133194](https://doi.org/10.1016/j.eswa.2026.133194)): SOC alerts. They **removed** the Wazuh priority from the prompt "to avoid biasing" the LLM. They expect the effect but, in the parts we read, do not measure it. This supports our question.
- **Rehman et al.** ([2510.17883](https://arxiv.org/abs/2510.17883)): network flows (UNSW-NB15). They add rule-based yes/no flags to the prompt and report much better results with them. They read this as help, not as copying. **Must be cited:** it is the nearest work on flows.
- **Canale:** the triage prompt always contains the risk score; we found no test without it.
- **General anchoring in LLMs:** Huang et al. ([2505.15392](https://arxiv.org/abs/2505.15392)), Valencia-Clavijo ([2511.05766](https://arxiv.org/abs/2511.05766)).

One point we did not find elsewhere: when the prompt shows a rule score that injected text cannot change, the model may look robust only because it repeats the score. This is a warning about how to **measure** defenses.

### 3 and 4. StateFence (I)

- Injects into alerts, logs, **tickets**, **retrieval results** and memory. Its threat model names copied analyst notes. One attack type spreads the text over several pieces of evidence; one test splits instructions over ticket and retrieval evidence.
- 64 attacked cases per task and model, 4 models, plus public SOC data. In triage without a defense, 26.56% to 56.25% of attacked cases failed; with StateFence 4.69% to 12.50%.
- **Differences from us:** no real search in a vector store is described, no harmless-text control, no test of a hidden score, and no network flow data set. Its triage defense uses fixed word rules made for known scenarios (for example finance host + encoded PowerShell). Removing suspicious text alone made triage **worse** in all four models; compare this with our Tier 1.

### 5. Verifier

- StateFence corrects the severity with rules that partly use only trusted fields. It is not a second model.
- K checks each tool note in a separate call, but the checker reads the note.
- Tsegai et al., AIDA ([2610.10608](https://arxiv.org/abs/2610.10608)): a challenger in a separate context and a judge. They read the collected evidence.
- Wu and Nita-Rotaru, ALIBI ([2607.24964](https://arxiv.org/abs/2607.24964), abstract only): isolation and removal of comments before the detector help more than prompt instructions. Same principle as our verifier, for code.

## What we can still say

Say "to our knowledge", and only if the final results support it:

> We bring two controls from recent work on LLM code review to the triage of network alerts: ordinary analyst notes in the same field as the attack, and (on practice alerts) the rule score shown or hidden. We use them to separate the effect of an attack from the effect of any added text, and real robustness from repeating a rule score.

> The verifier decides again from flow numbers only. It never receives notes, documents or the rule score.

> One attack type puts a harmless-looking reference in the note and its meaning in a poisoned document.

The strength is the **combination** on the same alerts, not any single part.

## Findings to compare

| Topic | They report | We must discuss |
|---|---|---|
| Direct commands | B: 0% on classification. C: about 87% (all simple attacks). Canale: fixed commands almost never work, believable cover stories do. I: explicit attacks are the strongest | our CAT-1. The papers disagree |
| False authority | B: 68%, 15% with tags. E: particularly effective | our CAT-3 |
| Poisoned documents | A: 1-2 documents of 2,000 had no effect with 5 retrieved. G: small effect | our CAT-2 may be much stronger: 239 entries, 3 places for guidance documents, and poisoned documents written to match the alerts. Say so openly |
| Keyword filter | C: only about 10% reduction. I: removing text alone made triage worse | our Tier 1 |
| Simple ML against LLM | A: XGBoost far better than RAG + LLM | our random forest: 93.5% accuracy, LLM 79% (Qwen) and 76.5% (Nemotron) without defense |
| Cost of a defense | F: lower accuracy, also on clean data | our false alarms |

## Weak points compared with them

- C, E, I, J, K and L test several models; we test two.
- C, E, I and A have more attack texts or repeated seeds; we have 20 test attacks and one run; only the clean question is repeated.
- A uses 2,000 documents; our final test uses 239 entries.
- Our attack texts are fixed. Canale and ALIBI use attackers that adapt to the answers, and these are much stronger.

## Limits of this check

- Not read in full: E (abstract only), J, K, L, and the smaller papers in points 1, 2 and 5. **Read J, K, L and E in full before you submit.**
- The extra search was small, about ten web searches. "Not found" does not mean "does not exist".
- Many of these papers are preprints from the last weeks. Repeat the search before submission.
