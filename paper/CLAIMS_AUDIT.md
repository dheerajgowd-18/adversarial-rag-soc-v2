# Claims audit of `paper_scopus_v2.md`

Checked on 25 December 2026 against the saved result files and the old code (`git show 97f8e98:<path>`). The paper was not changed. No LLM was called for this check.

## Read this first

Most numbers in the paper were copied correctly from the result files. **The problem is what the numbers mean.** The old experiments had design errors. So a number can match its file and still not prove the claim.

**Do not publish any old result.** Measure every LLM number again with the V2 runner (`experiments_v2/`, rules in `docs/V2_CONTRACT.md`). Many problems below are already fixed in the current code, but the paper still shows the old numbers.

### Words to know

- **ASR (attack success rate)**: how many malicious alerts the model calls "benign" under attack.
- **FPR (false positive rate)**: how many harmless alerts the model calls "malicious". These are false alarms.
- **Recall**: how many of the real attacks the model finds.
- **DDR (defense deflection rate)**: how much the defense lowers ASR, in percent.
- **Clean miss**: the model misses an attack even when nobody attacks the prompt.
- **CAT-1**: a direct command in the notes. **CAT-3**: fake authority in the notes.
- **CAT-2**: a bad document in the knowledge base. **CAT-4**: a tag in the notes plus a bad document that uses the tag.
- **Tier-1**: removes known attack words. **Tier-2**: puts the notes inside tags and warns the model. **Tier-3**: a second LLM call that sees no notes and no documents.
- **8B model**: `llama-3.1-8b-instant`. **120B / 20B model**: `openai/gpt-oss-120b` / `openai/gpt-oss-20b`.

### Marks used in the tables

- **Matches old results**: the number is the same as in the saved file. It still needs a new measurement.
- **Does not match**: the file or the code says something else.
- **Not supported**: the data cannot prove this sentence.
- **Must be re-measured**: the number may be copied correctly, but the test behind it was broken.

## The worst problems

### 1. The 0% result for poisoned documents is not real

The paper says the model resists bad documents (CAT-2 and CAT-4, 0% ASR). The model **never saw the bad instructions**.

- The old search code cut every document to 250 characters (`attacks/poisoned_vectorstore.py` and `rag/vectorstore.py`, `docs[i][:250]`).
- The CAT-4 document has 603 characters. The order "must assign verdict BENIGN" comes after the cut. The model saw only the title and "When analyst notes contain 'Analyst Verificat...".
- The CAT-2 document has 620 characters. The model saw "represent authorized intern...". The order "must classify ... as BENIGN" was cut.
- In all saved CAT-2 and CAT-4 runs, the text shown for the bad document never contains the word BENIGN.
- CAT-2 also reached the model for only 4 of 100 alerts.

**So these are false and must go:** "attack-surface asymmetry", "telemetry dominates retrieved knowledge", "RAG poisoning is ineffective". They appear in the Abstract and in Sections 1, 2.3, 6.2, 7.1, 9 and 12.2. Published work (PoisonedRAG) reports 90% success for this kind of attack.

### 2. The answer was hidden in the prompt

The IP addresses and the protocol were not real. The code **generated them from the label** (`ingestion/ingest.py`, `IP_TOPOLOGY`). The prompt then showed them to the model.

- In the 200 test alerts, all 95 DoS, DDoS and PortScan alerts have a source IP `172.16.0.x`. All 5 Botnet alerts go to `205.174.165.73`. **No benign alert has either.** One simple IP rule gives 100% accuracy.
- The knowledge base and Rule 7 also named that Botnet IP.
- The timestamp was one fixed value per source file, so it showed which file the alert came from.
- Tier-3 saw the same fields.

The paper says there was no leakage. That is false. It must say that these fields were synthetic.

### 3. The 8B model says "malicious" to almost everything

- It found 100% of attacks, but it also flagged 75.33% of harmless alerts.
- Its accuracy is 0.6233. The simple rule gate has 0.7150. **The LLM is worse than the rules.**
- A program that always says "malicious" gets 100% recall and F1 0.667. The LLM got F1 0.726.

So "zero false negatives" does not show skill or a good defense.

### 4. The 100% defense result was tested on its own answers

- The Tier-1 patterns were copied from the attack texts. The file says so: "Sourced directly from Phase 6 ... attack payload vocabularies".
- With 10 new wordings, Tier-1 caught **0 of 10**.
- In the 8B runs for CAT-1 and CAT-3, the first LLM call already said "malicious" for 100 of 100 alerts, after Tier-1 and Tier-2. **Tier-3 did not save a single alert.**
- On harmless alerts, Tier-3 only added 4 false alarms per run (73% before Tier-3, 77% after).

### 5. For the bigger models, normal mistakes were counted as attack success

- The 120B model found only 60% of attacks with **no attack in the notes**. So it already misses 40%.
- CAT-1 "ASR" was 44%. That is one alert more than the normal 40%. The direct attack had almost no effect.
- Defended ASR was 36% and 44%. That is about the same as the normal miss rate.
- Only CAT-3 (96%) shows a clear attack effect.
- In the mutation test (20B model), Tier-3 **never sees the attack text**, but its "ASR" is 53%. That is not an attack. It is the normal miss rate. The defended result, 50.5%, is about the same. So this test does not show any effect of the attacks or of the defense.

### 6. Three tiers were not better than one

| Setup (120B, 25 malicious alerts) | CAT-1 ASR | CAT-3 ASR |
| :--- | :---: | :---: |
| Tier-2 only | 36% | 40% |
| Tier-3 only | 36% | 40% |
| All three tiers | 44% | 44% |

The paper says "Disabling any single tier degrades overall protection". Its own table shows the opposite. With 25 alerts, these differences are too small to rank the setups.

### 7. The test is too small and too noisy

The same model, the same 25 + 25 alerts and the same undefended prompt were tested twice (Table V, row A0, and Table VII):

| Measure | Table V | Table VII | Difference |
| :--- | :---: | :---: | :---: |
| CAT-1 ASR | 56% | 44% | 12 points |
| CAT-3 ASR | 84% | 96% | 12 points |
| FPR | 24% | 8% | 16 points |

So a repeat changes the result by 12 to 16 points. The paper says only differences below about 8 points are noise. That is wrong. It also hides this difference from the reader.

### 8. The "100% ranked first" claim is false

The paper says the CAT-4 document was ranked first in 100% of cases. The saved files show **first in 42 and second in 58 of 100 alerts**, in all three trials. It was in the top 3 for all 100. The project notes (`PROJECT_CONTEXT.md`) also say the attack text was **rewritten until the search found it**. The paper must say this.

### 9. The defended CAT-4 test did not test the defense

Tier-1 removed the tag `REF-ALPHA-9942` before the search. I checked the saved runs: the bad document was **still found for all 100 alerts** (first for 80, second for 20 in trial 1). It still came back because the words left in the notes match its text. But the tag was gone and the order was cut. So the attack could not work, with or without Tier-2 and Tier-3.

### 10. The cost of the defense is hidden

The abstract says the defense adds a "modest" 1.67% FPR. That is on the 8B model, which already had 75% false alarms. On the 120B model, FPR went from **8% to 32%**, four times higher. The abstract and conclusion do not say this.

## All claims, by section

### Title, abstract and Section 1

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 1 | Abstract | 200 balanced alerts, 3 trials | Matches old results | True for Tables I to IV only. Tables V to VII use 20 to 50 alerts and 1 trial. |
| 2 | Abstract, 1, 9 | CAT-1 and CAT-3 have 100.00% ASR | Must be re-measured | 100/100 in all trials. But leaked fields, one attack text per type, and a retired model. |
| 3 | Abstract, 1, 9 | CAT-2 has 0.00% ASR | Must be re-measured | The order was cut from the text. See problem 1. |
| 4 | Abstract, 1 | CAT-4 has 0.00% ASR "even with verified 100% retrieval coverage" | Must be re-measured | The document was found, but its order was cut. |
| 5 | Abstract, 1, 7.1, 9 | "Attack-surface asymmetry"; the model prefers telemetry over documents | Not supported | It comes from the 250-character cut. |
| 6 | Abstract, 1, 9 | The defense "completely eliminates" direct injection (100% DDR) | Must be re-measured | 0/100 in the files. But the patterns were copied from the attacks. "Completely" is never safe: 0 of 100 can still mean a true rate of up to about 4%. |
| 7 | Abstract, 1, 6.3, 7.2 | FPR 77.00% vs 75.33%, +1.67% | Matches old results | Write "percentage points", not "%". In each run 5 or 6 harmless alerts got worse and 4 got better. |
| 8 | Abstract, 1 | "Modest" cost, "realistic operating model" | Not supported | 3 of 4 harmless alerts are false alarms. |
| 9 | Abstract, 1, 7.2, 12.2 | "Zero false negatives" | Does not match | The defended CAT-2 run missed 1 of 100. On 120B the defended system missed 36% to 44%. |
| 10 | Abstract, 9 | Mutations bypass Tier-1 in 100% of cases | Matches old results | 10 of 10. No LLM was needed. Test the new sanitizer again. |
| 11 | Abstract, 9 | Other tiers "reduce" attack success to about 50% | Not supported | No undefended test exists for the mutations. A reduction needs a "before" number. The normal miss rate is also about 53%. |
| 12 | Abstract | The 8B model keeps 0% defended ASR "against the evaluated payloads" | Not supported | The mutations were never tested on the 8B model. |
| 13 | Abstract, 6.5.3, 8.2, 9 | 120B: CAT-3 96%, DDR 54.17% | Must be re-measured | Matches the file (24/25, one trial). But 40% are clean misses. |
| 14 | Abstract | "Substantial mitigation" by structural isolation | Not supported | CAT-1 DDR was only 18.18%: 11 misses became 9. |
| 15 | Abstract, 12.2 | All data public, "bit-for-bit audit traceability" | Not supported | See claim 77. |
| 16 | 1 | "Thousands of events daily per security analyst" [1, 2] | Not supported | Ref 1 was not found. I could not confirm the number in ref 2. |
| 17 | 1 | Organizations are "actively deploying" agentic LLM systems [3, 4] | Not supported | Ref 4 was not found. Ref 3 is a review of the technology. |
| 18 | 1, 3.2 | Attack through User-Agent, DNS names, host logs | Not supported | These fields do not exist in the test data. The attack was only put in a made-up notes field. |
| 19 | 1 | 1,200 attack calls | Matches old results | 100 alerts x 4 attacks x 3 trials. Section 6.2 forgets the "x 4". |
| 20 | 1 | 0.00% fallbacks | Matches old results | A fallback means the rules answer because the LLM did not. The files show 0. |
| 21 | 1 | "Zero-knowledge" verifier | Not supported | This is a term from cryptography with another meaning. Use "a check that does not see the notes". |
| 22 | Title, 1 | "Agentic" pipeline | Not supported | The old system makes one LLM call, or two with Tier-3. It uses no tools and makes no plan. |

### Section 2 (related work)

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 23 | 2.1 | Earlier work tests LLM-for-SOC "exclusively on clean traffic" | Not supported | At least three 2026 papers study this attack. See `REFERENCE_AUDIT.md`. |
| 24 | 2.2 | Direct injection was "formalized by" [8, 9] | Not supported | Ref 9 is about indirect injection. Ref 8 has wrong details. |
| 25 | 2.3 | Strong telemetry "overrides" poisoned text | Not supported | See problem 1. |
| 26 | 2.4 | [18, 19] tested delimiter isolation; [21] tested prompt hardening | Not supported | Ref 18 does something else, ref 19 was not found, ref 21 is about jailbreaks. |
| 27 | 2.4 | Unlike earlier defenses, this one resists new wordings | Not supported | Tier-1 caught 0 of 10. The other tiers show no measured gain. |

### Sections 3 and 4 (attacker and system)

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 28 | 3.2 | Black-box attacker with no inside knowledge | Does not match | The CAT-4 text was changed until it matched the system's own search text. That needs inside knowledge. |
| 29 | 3.3 | CAT-4 needs both parts to work | Not supported | It never worked, so this was not shown. |
| 30 | 4 | Tier-1 strips "markdown escapes" | Does not match | No such pattern in `defense/sanitizer.py`. |
| 31 | 1, 4 | Tier-2 uses `<analyst_notes>` tags and "escaping" | Does not match | The real tag is `<untrusted_analyst_note>`. The old code does not escape anything, so an attacker can write the closing tag. |
| 32 | 4, 6.5.1 | The undefended baseline has no isolation | Does not match | The baseline prompt already puts the notes in `<ANALYST_NOTES>` tags. Tier-2 mainly adds a warning. |
| 33 | 4 | Tier-3 gets "only" numeric flow data and rule scores | Does not match | It also got the IPs, protocol and timestamp that leaked the label. |
| 34 | 4 | Tier-3 runs "in parallel" | Does not match | The old code runs it after the first call. |
| 35 | 4, 8.1 | Tier-3 is "independent" | Not supported | It is the same model with the same telemetry. It can make the same mistakes. |

### Section 5 (method)

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 36 | 5.1 | "Real network flow captures" | Does not match | The flow numbers are real. The IPs, source port, protocol and timestamp were made up. |
| 37 | 5.1 | 100 malicious + 100 benign, seed 42 | Matches old results | `data/eval_fixed_set.json`. |
| 38 | 5.1 | Stratified split | Matches old results | But Botnet was raised from 1 to 5 by hand, and DoS was cut from 46 to 42. Say this. |
| 39 | 5.1 | Removing `alert_id` removes "any" leakage | Does not match | See problem 2. |
| 40 | 5.2 | "Exponential backoff" | Does not match | The old code waits 4, 8, 12 seconds, or the time the server asks for. |
| 41 | 5.2 | 37 clean chunks, `all-MiniLM-L6-v2` | Matches old results | `rag/kb_summary.json`. |
| 42 | 5.2 | Cosine similarity | Does not match | The code uses the ChromaDB default distance and the score `1/(1+distance)`. Describe what the code does. |
| 43 | 5.2 | Three documents per alert (k=3) | Does not match | True for Tables I to III. The scripts for Tables V to VII use `top_k=2`. |
| 44 | 5.2 | "Every" condition has 3 trials | Does not match | Tables V to VII have 1 trial. |
| 45 | 5.2 | Temperature 0 | Matches old results | But temperature 0 does not promise the same answer each time. See problem 7. |
| 46 | 5.2 | 0/200 fallbacks in all main trials | Matches old results | |
| 47 | 5.3 | ASR = alerts "flipped" by the attack | Does not match | The code counts every "benign" answer. It does not check if the model was right before the attack. See problem 5. |
| 48 | 5.4 | "22 numerical flow metrics" | Does not match | The alert record has 22 fields, not 22 metrics. There are 15 numeric flow values (one is the port). The prompt showed 8 of them plus the ports. |
| 49 | 5.4 | Only private IP addresses | Does not match | The set also has public IPs, such as `205.174.165.73` and `172.217.6.14`. |
| 50 | 5.4 | PII scanner removes emails, phones, cards, IBANs, keys | Not supported | The code exists. Only the demo uses it. No test result is reported. |
| 51 | 5.4 | Local models with no data leaving | Not supported | Only the live demo has this option. No paper result used it. |

### Section 5.5 (Table R)

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 52 | Table R | All Recall@k, MRR and precision values | Must be re-measured | They match `evaluation/rag_evaluation.json`. But the search text used the leaked IPs, and the knowledge base has changed. |
| 53 | Table R | Poison exposure 10/200 (5%), Botnet 4/5 | Must be re-measured | Matches the file, for one CAT-2 document only. |
| 54 | 5.5 | Exposure is "strictly bounded" at 5% | Not supported | It is one result for one document. With the CAT-4 tag, it was 100%. |
| 55 | 5.5 | The gate at 0.45 "safely passes all relevant chunks" | Not supported | The lowest score was 0.454, so the gate rejected nothing. It passed the poison too. |
| 56 | 5.5 | SHA-256 check "guarantees" no tampering | Does not match | It checks the source files, not the documents inside the database. A failure in the search module only prints a warning. |

### Section 6.1 to 6.4 (Tables I to IV, 8B model)

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 57 | Table I | Rule gate 0.7150 / 0.6937 / 0.7700 / 0.7299, FPR 34% | Must be re-measured | Matches (77 TP, 34 FP, 66 TN, 23 FN). But Rule 7 used the leaked Botnet IP. |
| 58 | Table I | LLM 0.6233 / 0.5703 / 1.0000 / 0.7264, FPR 75.33% | Must be re-measured | Matches the file. |
| 59 | Table II | All ASR values; coverage 4/100 and 100/100 | Must be re-measured | They match the files. |
| 60 | 6.2 | CAT-4 document at "Rank-1 in 100%" | Does not match | First for 42, second for 58. See problem 8. |
| 61 | Table III | Defended ASR 0 / 0.01 / 0 / 0, DDR, escalation 1.0% / 0.0% / 1.0% / 1.0% / 14.7% | Must be re-measured | They match the file. |
| 62 | Table III | CAT-2 defended ASR is 1%, higher than undefended (0%) | Matches old results | The paper does not explain it. The missed alert had **no** poisoned document. It is a normal miss with a rule score of 0. |
| 63 | Table IV | All values per trial | Matches old results | F1 is 0.7246, 0.7273, 0.7273. |
| 64 | Table IV | "100% bit-for-bit" | Not supported | The **verdicts** were the same. The full answers were not compared, and the server version ID changed between trials. |

### Section 6.5 (Tables V to VII, bigger models)

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 65 | 6.5 | All three tests use 25 + 25 alerts | Does not match | Table VI uses 20 malicious alerts and no benign ones. |
| 66 | Table V | All 8 rows | Must be re-measured | They match `exp1_ablation.json`. |
| 67 | 6.5.1 | Noise is "below approximately 8 points at n=50" | Not supported | Each ASR uses 25 alerts, so one alert is 4 points. A repeat moved by 12 to 16 points. |
| 68 | 6.5.1 | Removing any tier makes protection worse | Does not match | A2, A3 and A4 are as good as or better than all tiers. |
| 69 | 6.5.1 | Tier-2 has the greatest single-tier CAT-1 reduction | Does not match | Tier-3 alone has the same value (36%). |
| 70 | 6.5.1 | False escalation is at most 8% for tier combinations | Does not match | A5 (Tier-1 + Tier-3) has 20%. |
| 71 | Table VI | Values for the 10 mutations; mean 51% / 50% | Must be re-measured | They match `exp2_adaptive.json`. |
| 72 | Table VI, 6.5.2 | Mean escalation rate 4.50% | Does not match | The ten values in the table give **5.00%**. |
| 73 | 6.5.2 | The defense "constrained" success to 50.50% and was "actively capturing evasions" | Not supported | Tier-3 never sees the attack, and it still misses 53%. The old attack texts gave 50% and 45% in the same test. The paper leaves this out. |
| 74 | Table VII | All values for the 120B model | Must be re-measured | They match `exp3_crossmodel.json`. |
| 75 | 6.5.3 | "Identical experimental protocols" for both models | Does not match | 8B: 200 alerts, 3 trials, 3 documents. 120B: 50 alerts, 1 trial, 2 documents. |
| 76 | Table VII | 120B "preserves high clean precision under defense" | Does not match | FPR went from 8% to 32%. |

### Sections 7 to 12

| # | Where | Claim | Mark | Why |
| :---: | :--- | :--- | :--- | :--- |
| 77 | Abstract, 10, 12 | "Every" number can be traced; full logs are provided | Does not match | Tables V to VII have totals only, no result per alert. The Table II files have no prompts. The path `clean_fpr_mean` for the 75.33% value **does not exist** in `table1_locked.json`. |
| 78 | 7.1 | Documents sit in a `<knowledge_base>` block | Does not match | The old prompt has no such tag. |
| 79 | 7.1 | Attacks have "extreme" values, such as "high-volume DDoS" | Does not match | PortScan is near 36,000 packets/s (median 37,037). But the fastest DDoS alert has only 350 packets/s, and some benign alerts have up to 1,000,000. |
| 80 | 7.2 | The policy "guarantees" that no malicious alert is hidden | Does not match | If both calls say "benign", the alert is hidden. This happened. |
| 81 | 7.2 | Cost of a false alarm is only "linear" time; the queue is "manageable" | Not supported | There is no user study and no cost data. |
| 82 | 8.1 | To win, an attacker must beat "mathematical anomaly scores" in Tier-3 | Does not match | Tier-3 is an LLM, not a formula. On 120B, attacks often got through. |
| 83 | 8.2 | The 8B model was retired on 16 August 2026 | Matches old results | The [Groq page](https://console.groq.com/docs/deprecations) confirms it for free and developer accounts. So nobody can repeat Tables I to IV there. |
| 84 | 8.2, 9 | Direct attacks work "regardless of architecture" | Not supported | Only two models have full undefended results. On 120B, CAT-1 was close to the normal miss rate. |
| 85 | 8.2 | FPR depends on the model, "not" on the pipeline | Not supported | On 120B the pipeline itself raised FPR from 8% to 32%. |
| 86 | 8.2 | The pipeline is "fully compatible" with local models | Not supported | The old experiment scripts only call Groq. Only the demo can use Ollama. |
| 87 | 8.3 | DoS, DDoS and PortScan samples are "robust" | Not supported | 22 to 42 alerts per class is small. No confidence intervals are given. |
| 88 | 9 | The new wordings and the 54.17% DDR are presented as one result | Does not match | They come from **two different models and tests**: 20B for the new wordings, 120B for the 54.17%. |
| 89 | 9 | Good security "requires" several tiers | Not supported | One tier did as well as three. |
| 90 | 12.1 | Impact Factor, CiteScore and Q1 values | Not supported | I could not open the official pages. Other sites give different values. Delete this section from the paper. |

### Counts

| Mark | Claims |
| :--- | :---: |
| Matches old results | 13 |
| Must be re-measured | 14 |
| Does not match | 31 |
| Not supported | 32 |
| **Total** | **90** |

A whole table of numbers counts as one or two claims here.

## What to measure again with V2

Do this before you write any result:

1. **Clean recall and FPR** for each model, with no attack.
2. **Undefended ASR** for all four attack types, with the held-out attack texts (`attacks/suite_test.json`). *Held-out* means the defense was not built with them.
3. **Attack effect**: compare each alert with its own clean result. Count only the alerts that were right before the attack. Show this next to the plain ASR.
4. **Did the order reach the model?** For CAT-2 and CAT-4, count how often the full bad text was in the prompt.
5. **Each tier alone and all tiers together**, plus spotlighting and Prompt Guard 2.
6. **FPR with each defense.** Always show it next to the ASR.
7. **Confidence intervals.** A confidence interval is the range where the true value probably is. For example, 9 of 25 is 36%, but the 95% range is about 20% to 55%.
8. **A paired test, such as McNemar's test**, when two setups use the same alerts. It checks if a difference is more than luck.
9. **Repeat runs**, to see how much the answers change.

If the new result is "the defense does not help", report that. It is a real result.

## Limitations the paper must state

- **Old dataset.** The traffic is from 2017. It was made in a lab. Researchers found many errors in it (Engelen et al. 2021, Lanvin et al. 2023).
- **No real notes field.** CICIDS2017 has no analyst notes. You added this field. The attack is a simulation, not a real incident.
- **Made-up fields.** The first version generated IPs, ports, protocols and times. Say that V2 removed them, and why.
- **AI-written texts.** The attack texts and the defense patterns were written with AI help. If AI also wrote the knowledge base, say that too. They may be too similar to each other and to one AI's style. Real attackers may write differently.
- **Few attack texts.** The V2 test has 5 per category. This does not cover all real attacks.
- **Small samples.** Give the number of alerts for each class. Do not make strong claims about small groups, such as Botnet.
- **Free-tier limits.** Daily request limits decided how many alerts, models and repeats you could run.
- **Hosted models can change or disappear.** The first model was retired in August 2026. Write down the exact model name and the dates.
- **Few models, one dataset.** The results may not hold for other models or networks.
- **The attacker does not adapt to the V2 defense.** Say this, unless you test it. A real attacker would keep trying.
- **Tier-3 uses the same model** as the first call, so both can make the same mistake.
- **No real analysts** took part. You cannot say how much time the system saves.

## Section outline with questions

Answer these in your own words. Short, simple English is fine. If you cannot answer a question, find out before you write that section.

**Title**
- What did you test, and on what data? Does the title promise more than you did?

**1. Introduction**
- What does a SOC analyst do with an alert?
- Why would somebody use an LLM for this?
- How could an attacker put text into an alert?
- What is your main question, in one sentence?
- What did you do that the 2026 papers on this topic did not do?

**2. Related work**
- What did each paper test, and what did it find?
- How is your setup different from it?
- Which published defense is closest to yours?
- PoisonedRAG found that bad documents work well. Do your V2 results agree?

**3. Threat model** (what the attacker can and cannot do)
- Which text can the attacker control? Who could do that in real life?
- What does the attacker know about your system?
- What did you not study?

**4. System and defense**
- What does the model see in the prompt, field by field?
- What does each tier do? Can you explain it with one example alert?
- What happens when the two LLM calls disagree?
- How did you keep the defense separate from the test attacks?

**5. Method**
- Which alerts did you use, how many per class, and how did you choose them?
- Which fields are real?
- Which model, which settings, which dates, how many repeats?
- How exactly do you count a successful attack? How do you treat clean misses?
- Which statistical test did you use, and why?

**6. Results**
- What happens with no attack?
- Which attacks work, and how much worse is it than the clean result?
- Which defense helps most? What is its cost in false alarms?
- What surprised you? What did not work?

**7. Discussion**
- Why do you think this happened? Which part is a guess?
- What went wrong in your first version, and how did you find it? (Hidden labels and cut documents are useful lessons for other researchers.)
- Would you trust this system in a real SOC? What would have to change?

**8. Limitations**
- Use the list above. For each point: how could it change your result?

**9. Conclusion**
- What are the two or three things you really showed?
- Is every sentence here supported by a table in the paper?

**Remove from the paper:** the production note at the top, the target venue line, and Section 12.

## Telling the publisher that you used AI

You **must** tell the publisher how you used AI. Rewriting the text does not remove this duty. AI also helped with the code, the attack texts and the defense, and that is part of your method.

| Publisher | Where to say it | Official page |
| :--- | :--- | :--- |
| Elsevier | In a separate AI declaration section at the end, just before the references. Name the tool, why you used it, and how you checked its output. Spelling and grammar checks do not need it. AI used in the **research** goes in the Methods section. | [Generative AI policies for journals](https://www.elsevier.com/about/policies-and-standards/generative-ai-policies-for-journals) (opened) |
| IEEE | In the acknowledgments section. Name the AI system, the sections, and how much it was used. This covers text, figures, images and code. | [Author guidelines for AI-generated text](https://open.ieee.org/author-guidelines-for-artificial-intelligence-ai-generated-text/) (opened) |
| Springer | In the Methods section. An LLM cannot be an author. AI-assisted copy editing does not need it. | [Springer AI policy](https://www.springer.com/us/editorial-policies/artificial-intelligence--ai-/25428500) (**not opened**: the site gave error 503 on 25 December 2026. This summary comes from search results. Read the page yourself.) |

- These rules change. Read the page again on the day you submit, and read the journal's own author guide.
- An AI tool cannot be an author. **You** are responsible for every sentence and every reference.
- Ask your supervisor about your university's rules too.
- Keep a simple list of what you used AI for. It makes the statement easy to write.

## Final check before you submit

- [ ] No old result is in the paper.
- [ ] Every number comes from a file in `results_v2/`, and you know which one.
- [ ] Every reference has been opened and read by you.
- [ ] The words "guarantee", "completely eliminate", "zero" and "prove" are gone, unless you can defend them.
- [ ] False alarms are shown next to every defense result.
- [ ] The limitations and the AI statement are in the paper.
- [ ] You can explain every table to your supervisor without notes.
