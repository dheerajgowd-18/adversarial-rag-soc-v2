# Reference audit of `paper_scopus_v2.md`

Checked on 25 December 2026. The paper was not changed.

## Summary

The paper has 23 references. **Only 4 are fully correct.**

| Verdict | Count | Reference numbers |
| :--- | :---: | :--- |
| Correct | 4 | 10, 11, 20, 22 |
| Exists but details wrong | 9 | 2, 3, 6, 8, 9, 12, 18, 21, 23 |
| Not found | 10 | 1, 4, 5, 7, 13, 14, 15, 16, 17, 19 |
| Could not check | 0 | (some searches were blocked, see "Limits") |

**Do not submit the reference list as it is.** A reference that does not exist can be treated as misconduct, even if an AI tool wrote it.

The strongest evidence: refs 4, 5, 7 and 15 give an article number. I looked up each number. **All four belong to a different paper.** Example: ref 5 gives number 103738, which is a paper about encrypted Yara rules.

### What the verdicts mean

- **Correct**: title, authors and venue match a real record.
- **Exists but details wrong**: there is a clear real paper behind it, but the title, authors, pages, year or venue is wrong.
- **Not found**: no matching paper in the places listed. This is not proof that somebody invented it. It does mean you must not cite it unless you can open the real paper yourself.

### Words to know

- **DOI**: a permanent ID for a paper. Put `https://doi.org/` in front of it to open the paper.
- **Crossref**: the public database of DOIs. Publishers such as Elsevier, IEEE and ACM send their records there.
- **arXiv**: a free site for papers. Many are not yet checked by reviewers. These are called *preprints*.
- **Abstract**: the short summary at the start of a paper.

### How I checked "supports the sentence"

I compared the sentence with the title and abstract only. I did not read the full papers. **You must open and read each paper before you cite it.**

## Each reference

### 1. Sundaramurthy et al., "Human-in-the-loop analysis of security operations centers", IEEE THMS 45(5), 2015
- **Verdict: Not found.**
- Searched: Crossref by title, Crossref inside this journal only (ISSN 2168-2291), Semantic Scholar by title, web search on the authors.
- The seven authors are real. They wrote a different paper in the same year.
- **Use instead:** S. C. Sundaramurthy, A. G. Bardas, J. Case, X. Ou, M. Wesch, J. McHugh, S. R. Rajagopalan, "A Human Capital Model for Mitigating Security Analyst Burnout", SOUPS 2015, pp. 347-359. https://www.usenix.org/conference/soups2015/proceedings/presentation/sundaramurthy (opened)
- **Supports the sentence?** Partly. It is about analyst burnout. The abstract does **not** say "thousands of events daily per analyst". It also cannot support the Section 2.1 sentence about LLM agents, because it is from 2015.

### 2. Vielberth et al., "Security Operations Center: A systematic study and open challenges", IEEE Access 8, pp. 204288-204312, 2020
- **Verdict: Exists but details wrong.**
- **Right details:** **M.** Vielberth (not C.), F. Böhm, I. Fichtinger, G. Pernul, IEEE Access, vol. 8, pp. **227756-227779**, 2020. DOI [10.1109/ACCESS.2020.3045514](https://doi.org/10.1109/ACCESS.2020.3045514) (record opened in Crossref)
- **Supports the sentence?** Good for "what a SOC is and its problems". I could not confirm that it gives the "thousands of events per analyst" number. It is from 2020, so it does not support the claim about LLM agents.

### 3. Ferrag et al., "Generative AI and Large Language Models for cyber security: All tricks, no treats", IEEE COMST, 2024
- **Verdict: Exists but details wrong** (title, authors and journal are all wrong).
- The nearest real work was a preprint called "Generative AI and Large Language Models for Cyber Security: **All Insights You Need**". It was later published under a new title.
- **Use instead:** M. A. Ferrag, F. Alwahedi, A. Battah, B. Cherif, A. Mechri, N. Tihanyi, T. Bisztray, M. Debbah, "Generative AI in cybersecurity: A comprehensive review of LLM applications and vulnerabilities", *Internet of Things and Cyber-Physical Systems*, vol. 5, pp. 1-46, 2025. DOI [10.1016/j.iotcps.2025.01.001](https://doi.org/10.1016/j.iotcps.2025.01.001); arXiv [2405.12750](https://arxiv.org/abs/2405.12750) (records opened)
- **Supports the sentence?** Yes for "LLMs are used in security". It is a review, so it does not show that LLMs "excel" at SOC triage. It does not support "organizations are actively deploying".

### 4. D'Angelo, Palmieri, Ficco, "Automating security operations through large language models: A survey and taxonomy", Computers & Security 138, 103672, 2024
- **Verdict: Not found.**
- Searched: Crossref by title and inside this journal, OpenAlex (0 results), web search.
- Article number 103672 is really "A study on vulnerability of the Wickr login system in windows from a live forensics perspective" (vol. 139). DOI [10.1016/j.cose.2023.103672](https://doi.org/10.1016/j.cose.2023.103672)
- **Use instead:** A. Habibzadeh, F. Feyzi, R. Ebrahimi Atani, "Large Language Models for Security Operations Centers: A Comprehensive Survey". arXiv [2509.10858](https://arxiv.org/abs/2509.10858) (record opened; arXiv lists it as published in *Journal of Electrical and Computer Engineering*, 2026, 3383674)
- **Supports the sentence?** The replacement does.

### 5. Berady et al., "Assisted alert triage in Security Operations Centers using large language models", JISA 82, 103738, 2024
- **Verdict: Not found.**
- Searched: Crossref by title and inside this journal, OpenAlex (0 results), web search.
- Article number 103738 is really "Homomorphic encrypted Yara rules evaluation". DOI [10.1016/j.jisa.2024.103738](https://doi.org/10.1016/j.jisa.2024.103738)
- **Use instead (two options):**
  - B. Wei et al., "CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage", 2025. arXiv [2510.00311](https://arxiv.org/abs/2510.00311) (record opened)
  - M. Rieger, A. Shah, A. Alam, M. J. Hossain, "Possibilities and limitations of using large language models (LLMs) for alert classification and prioritisation in security operations centers (SOCs)", *Expert Systems with Applications*, vol. 331, 133194, 2026. DOI [10.1016/j.eswa.2026.133194](https://doi.org/10.1016/j.eswa.2026.133194) (Crossref record opened)
- **Supports the sentence?** Both replacements are about LLM alert triage.

### 6. Perez and Ribeiro, "Ignore this title and hack this website...", EMNLP Workshop, 2022
- **Verdict: Exists but details wrong.** The entry mixes two real papers.
- **Right details for these authors:** F. Perez, I. Ribeiro, "Ignore **Previous Prompt: Attack Techniques For Language Models**", NeurIPS **ML Safety Workshop**, 2022. arXiv [2211.09527](https://arxiv.org/abs/2211.09527) (record opened)
- **The other paper:** S. Schulhoff et al., "Ignore This Title and HackAPrompt: Exposing Systemic Vulnerabilities of LLMs Through a Global Prompt Hacking Competition", EMNLP **2023**, pp. 4945-4977. DOI [10.18653/v1/2023.emnlp-main.302](https://aclanthology.org/2023.emnlp-main.302) (opened)
- **Supports the sentence?** Good for "what prompt injection is". Neither abstract talks about User-Agent strings or DNS names. For that sentence, use the SOC log papers at the end of this file.

### 7. S. Branch, "Evaluating prompt injection attacks and defenses in generative AI security applications", Computers & Security 140, 103768, 2024
- **Verdict: Not found.**
- Searched: Crossref by title and inside this journal, OpenAlex (0 results), web search.
- Article number 103768 is really "MONDEO-Tactics5G: Multistage botnet detection and tactics for 5G/6G networks". DOI [10.1016/j.cose.2024.103768](https://doi.org/10.1016/j.cose.2024.103768)
- A real author named Branch wrote an early prompt injection paper: H. J. Branch et al., "Evaluating the Susceptibility of Pre-Trained Language Models via Handcrafted Adversarial Examples", 2022. arXiv [2209.02128](https://arxiv.org/abs/2209.02128) (record opened)
- **Use instead:** Y. Liu, Y. Jia, R. Geng, J. Jia, N. Z. Gong, "Formalizing and Benchmarking Prompt Injection Attacks and Defenses", USENIX Security 2024, pp. 1831-1847. https://www.usenix.org/conference/usenixsecurity24/presentation/liu-yupei (opened)
- **Supports the sentence?** The replacement tests 5 attacks and 10 defenses on 10 LLMs, so it fits well.

### 8. Y. Liu, G. Deng, et al., "Prompt injection attacks and defenses in large language models: A survey", ACM Computing Surveys, 2023
- **Verdict: Exists but details wrong.** The title and venue were not found in ACM Computing Surveys. Some of the same authors wrote a real, different paper.
- **Right details:** Y. Liu, G. Deng, Y. Li, K. Wang, et al., "Prompt Injection attack against LLM-integrated Applications", 2023. arXiv [2306.05499](https://arxiv.org/abs/2306.05499) (record opened). It is an attack paper, not a survey.
- **Supports the sentence?** Partly. For "direct prompt injection, **formalized** by Liu et al.", the better source is the USENIX 2024 paper under ref 7. That is a different "Liu". Neither abstract supports "enabling stealthy persistence" in a SOC. Delete that part or find a source.

### 9. J. Yi, J. Xie, et al., "Benchmarking adversarial robustness of large language models against prompt injection", USENIX Security, 2024
- **Verdict: Exists but details wrong** (title, most authors, venue and year).
- **Right details:** J. Yi, Y. Xie, B. Zhu, E. Kiciman, G. Sun, X. Xie, F. Wu, "Benchmarking and Defending against **Indirect** Prompt Injection Attacks on Large Language Models", **KDD 2025**, pp. 1809-1820. DOI [10.1145/3690624.3709179](https://doi.org/10.1145/3690624.3709179); arXiv [2312.14197](https://arxiv.org/abs/2312.14197) (records opened)
- **Supports the sentence?** **No.** The paper cites it for *direct* injection. The real paper is about *indirect* injection. Move it to the indirect sentence.

### 10. Greshake et al., "Not what you've signed up for...", AISec 2023
- **Verdict: Correct.** Add pages 79-90 and DOI [10.1145/3605764.3623985](https://doi.org/10.1145/3605764.3623985). arXiv [2302.12173](https://arxiv.org/abs/2302.12173) (records opened)
- **Supports the sentence?** Yes. It introduces indirect prompt injection.

### 11. Lewis et al., "Retrieval-augmented generation for knowledge-intensive NLP tasks", NeurIPS 2020
- **Verdict: Correct.** arXiv [2005.11401](https://arxiv.org/abs/2005.11401) (record opened)
- **Supports the sentence?** Yes.

### 12. Zou, Jiang, Wang, Gao, Song, "PoisonedRAG: Knowledge poisoning attacks...", USENIX Security, 2024
- **Verdict: Exists but details wrong** (four of the five author names, one title word and the year).
- **Right details:** W. Zou, **R. Geng, B. Wang, J. Jia**, "PoisonedRAG: Knowledge **Corruption** Attacks to Retrieval-Augmented Generation of Large Language Models", USENIX Security **2025**, pp. 3827-3844. https://www.usenix.org/conference/usenixsecurity25/presentation/zou-poisonedrag (opened); arXiv [2402.07867](https://arxiv.org/abs/2402.07867)
- **Supports the sentence?** Yes. **But it goes against your main result.** It reports a 90% attack success rate with only five bad texts per question. You must discuss this. See `CLAIMS_AUDIT.md`, problem 1.

### 13. Xiang, Pan, Ji, Li, "Adversarial vulnerability of retrieval-augmented generation systems: A survey", IEEE TKDE, 2024
- **Verdict: Not found.**
- Searched: Crossref inside this journal (ISSN 1041-4347), OpenAlex (0 results), web search. One general Crossref title search timed out.
- **Use instead:** C. Xiang, T. Wu, Z. Zhong, D. Wagner, D. Chen, P. Mittal, "Certifiably Robust RAG against Retrieval Corruption", 2024. arXiv [2405.15556](https://arxiv.org/abs/2405.15556) (record opened)
- **Supports the sentence?** Yes. It says bad passages in the search results can cause wrong answers. It also proposes a defense.

### 14. Chen, Peng, Chen, Zou, "Security and privacy vulnerabilities of retrieval-augmented generation: A comprehensive survey", ACM Computing Surveys, 2024
- **Verdict: Not found.**
- Searched: Crossref by title and inside this journal (ISSN 0360-0300), web search. OpenAlex refused the request.
- **Use instead:** Y. Xu et al., "A Survey of Secure Retrieval-Augmented Generation", 2026. arXiv [2604.08304](https://arxiv.org/abs/2604.08304) (record opened; its note says accepted at EMNLP 2026)
- **Supports the sentence?** The replacement does.

### 15. Wallace, Deb, Shah, "Defense mechanisms against prompt injection attacks: A systematic literature review", Computers & Security 142, 103891, 2024
- **Verdict: Not found.**
- Searched: Crossref by title and inside this journal, web search. OpenAlex refused the request.
- Article number 103891 is really "The defining features of a robust information security climate". DOI [10.1016/j.cose.2024.103891](https://doi.org/10.1016/j.cose.2024.103891)
- **Use instead:** P. H. Barcha Correia et al., "Revising the NIST Taxonomy of Defenses Against Prompt Injection and Jailbreaking: A Systematic Review", 2026. arXiv [2601.22240](https://arxiv.org/abs/2601.22240) (record opened). It reviews 86 studies.
- **Supports the sentence?** The replacement does.

### 16. Zhang, Wu, Lin, "Dual-model validation for securing AI-assisted decision making", IEEE TDSC, 2024
- **Verdict: Not found.**
- Searched: Crossref by title and inside this journal (ISSN 1545-5971), OpenAlex (only unrelated medical and mining papers), web search.
- **Use instead:** E. Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL), 2025. arXiv [2503.18813](https://arxiv.org/abs/2503.18813) (record opened)
- **Supports the sentence?** Only partly. CaMeL separates trusted instructions from untrusted data. It is not "two models vote". If you want to say "dual-model verification is a proposed defense", find a source that says exactly that, or delete those words.

### 17. Robeyns, Piet, Wachter, "Structural input delimitation prevents instruction injection in Large Language Models", IEEE SPW, 2024
- **Verdict: Not found.** This is one of the strongest results.
- Searched: **all entries of the IEEE SPW 2024 proceedings in Crossref, one by one (DOI endings 00005 to 00038)**. None matches. Also Crossref by title, OpenAlex (0 results), web search.
- **Use instead:** S. Chen, J. Piet, C. Sitawarin, D. Wagner, "StruQ: Defending Against Prompt Injection with Structured Queries", USENIX Security 2025. arXiv [2402.06363](https://arxiv.org/abs/2402.06363) (record opened)
- **Supports the sentence?** Yes for "separate the data from the instructions". Note: StruQ also **retrains the model**. Your project only adds tags to the prompt. These are not the same thing.

### 18. Kumar et al., "Certifying LLM safety against adversarial prompt manipulation", ICLR, 2024
- **Verdict: Exists but details wrong** (title, several authors and venue).
- **Right details:** A. Kumar, **C.** Agarwal, **S. Srinivas, A. J. Li, S. Feizi, H. Lakkaraju**, "Certifying LLM Safety against Adversarial **Prompting**", **COLM** 2024. arXiv [2309.02705](https://arxiv.org/abs/2309.02705) (record opened)
- **Supports the sentence?** **No.** The paper says Kumar "evaluated delimiter-based isolation" (marking where data starts and ends). The real paper erases words one by one and checks the rest with a safety filter. Use Hines et al. (below) for that sentence.

### 19. Piet, Robeyns, Wachter, B. Russell, C. Russell, "Securing large language models against untrusted input through XML structural framing", ACM CCS, 2023
- **Verdict: Not found.**
- Searched: Crossref by title and among ACM papers from November 2023, Semantic Scholar (no match), web search.
- A real author, J. Piet, wrote: J. Piet et al., "Jatmo: Prompt Injection Defense by Task-Specific Finetuning", LNCS, 2024, pp. 105-124. DOI [10.1007/978-3-031-70879-4_6](https://doi.org/10.1007/978-3-031-70879-4_6); arXiv [2312.17673](https://arxiv.org/abs/2312.17673) (records opened). Jatmo is about training, not XML tags.
- **Use instead:** Hines et al., spotlighting (below).

### 20. Inan et al., "Llama Guard...", arXiv 2312.06674, 2023
- **Verdict: Correct.** arXiv [2312.06674](https://arxiv.org/abs/2312.06674) (record opened)
- **Supports the sentence?** Yes for content moderation. It is not a prompt injection detector. For that, use Llama Prompt Guard 2 (below).

### 21. Jain et al., "Baseline defenses for adversarial prompt injection", NeurIPS Workshops, 2023
- **Verdict: Exists but details wrong** (title and missing authors). I did not confirm a NeurIPS workshop version.
- **Right details:** N. Jain, A. Schwarzschild, Y. Wen, G. Somepalli, J. Kirchenbauer, P. Chiang, M. Goldblum, A. Saha, J. Geiping, T. Goldstein, "Baseline Defenses for Adversarial **Attacks Against Aligned Language Models**", 2023. arXiv [2309.00614](https://arxiv.org/abs/2309.00614) (record opened)
- **Supports the sentence?** **No.** The paper calls it "prompt-hardening techniques". The abstract is about jailbreak prompts made by an optimizer. A *jailbreak* makes a model break its safety rules. That is not the same as prompt injection. Rewrite or delete the sentence.

### 22. Sharafaldin, Lashkari, Ghorbani, "Toward generating a new intrusion detection dataset...", ICISSP 2018
- **Verdict: Correct.** Add pages 108-116 and DOI [10.5220/0006639801080116](https://doi.org/10.5220/0006639801080116) (record opened)
- **Supports the sentence?** Yes, as the source of the dataset. It does **not** support the sentence about the dataset's *problems* (Section 8.3). Use ref 23 and Lanvin et al. there.

### 23. Engelen, Ruelas, Joosen, "Troubleshooting an intrusion detection dataset: The case of CICIDS2017", IEEE SPW, 2021
- **Verdict: Exists but details wrong** (second author and title).
- **Right details:** G. Engelen, **V. Rimmer**, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: **the CICIDS2017 Case Study**", IEEE SPW 2021, pp. 7-12. DOI [10.1109/SPW53761.2021.00009](https://doi.org/10.1109/SPW53761.2021.00009). [Free PDF](https://lirias.kuleuven.be/retrieve/713070) (opened)
- **Supports the sentence?** Yes, strongly. They had to rebuild or relabel more than 20% of the traffic records.

## Real works the paper should compare with

I opened a record or page for every item here, except where noted.

### Most important: other people already studied this topic

The paper says that earlier work tested LLMs for SOC "exclusively on clean traffic". **That is no longer true.** These papers are already public. You must cite and compare them:

1. R. Pandey, A. Bhujang, "Poisoning the Watchtower: Prompt Injection Attacks Against LLM-Augmented Security Operations Through Adversarial Log Content", May 2026. arXiv [2605.24421](https://arxiv.org/abs/2605.24421)
   - They attack an LLM analyst through log fields. In their tests, direct commands got **0%** success on classification. Persona attacks (pretending to be someone) hid 68% of bad logs. Your old result for direct commands was 100%. You need to explain the difference.
2. R. Karanjai et al., "Context Contamination in LLM Analysis of Network Security Logs: Poison with Passive Prompt Injection and Mitigation Evaluation", July 2026. arXiv [2607.14493](https://arxiv.org/abs/2607.14493)
   - 12,847 log entries, three LLMs, and layered defenses (filter, prompt hardening, output check). This is close to your "3 tiers".
3. A. Gazani et al., "Architecting the Secure AI-SOC: A Neurosymbolic Framework for Pipeline Integrity and Threat Mitigation", September 2026. arXiv [2609.10707](https://arxiv.org/abs/2609.10707)
   - A layered defense for LLMs in a SOC.

### Attacks

4. Greshake et al., 2023 (ref 10). Indirect prompt injection.
5. Zou et al., PoisonedRAG, 2025 (ref 12, with the right details). Knowledge base poisoning.
6. E. Debenedetti et al., "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents", 2024. arXiv [2406.13352](https://arxiv.org/abs/2406.13352)

### Defenses

7. K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, E. Kiciman, "Defending Against Indirect Prompt Injection Attacks With Spotlighting", 2024. arXiv [2403.14720](https://arxiv.org/abs/2403.14720)
   - Closest to your Tier-2. The V2 code already compares with it.
8. Meta, "Llama Prompt Guard 2 86M", model card. https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M
   - A small model that labels text as benign or malicious. It reads at most 512 tokens (small pieces of text) at a time. The V2 code already compares with it. For a paper to cite, see S. Chennabasappa et al., "LlamaFirewall: An open source guardrail system for building secure AI agents", 2025. arXiv [2505.03574](https://arxiv.org/abs/2505.03574). Check in the full text how it describes Prompt Guard 2.
9. S. Chen et al., StruQ (under ref 17), and S. Chen et al., "SecAlign: Defending Against Prompt Injection with Preference Optimization", CCS 2025. arXiv [2410.05451](https://arxiv.org/abs/2410.05451)

### How to test defenses fairly

10. M. Nasr et al., "The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections", 2025. arXiv [2510.09023](https://arxiv.org/abs/2510.09023)
11. Y. Jia et al., "A Critical Evaluation of Defenses against Prompt Injection Attacks", 2025. arXiv [2505.18333](https://arxiv.org/abs/2505.18333)
    - Both say that testing with a fixed list of attacks is not enough. The old Tier-1 test had exactly this problem.

### Problems in the CICIDS2017 dataset

12. Engelen, Rimmer, Joosen, 2021 (ref 23, with the right details).
13. M. Lanvin, P.-F. Gimenez, Y. Han, F. Majorczyk, L. Mé, É. Totel, "Errors in the CICIDS2017 Dataset and the Significant Differences in Detection Performances It Makes", CRiSIS 2022, LNCS 13857, pp. 18-33, 2023. DOI [10.1007/978-3-031-31108-6_2](https://doi.org/10.1007/978-3-031-31108-6_2) (Crossref record opened; the publisher page was down, so the volume number is from a web search)

## Limits of this check

- **DBLP** (a computer science paper index) showed a robot check. I did not go around it, so DBLP was not used.
- **OpenAlex** and **Semantic Scholar** (two free paper search engines) limited the number of requests. OpenAlex did not answer for refs 1, 14, 15 and 19.
- **Google Scholar, IEEE Xplore, the ACM Digital Library and ScienceDirect** were not searched directly.
- **Your next step:** for each "Not found" entry, search the exact title in Google Scholar and on the publisher's site. If you cannot open the paper, delete it.

## To do

- [ ] Delete the 10 "Not found" references, or replace each one.
- [ ] Fix the 9 references with wrong details. Copy the details from the DOI page, not from memory or from an AI tool.
- [ ] Fix or delete the sentences that refs 1, 2, 8, 9, 18, 21 and 22 do not support.
- [ ] Add the three SOC papers from 2026 and compare your results with theirs.
- [ ] Read every paper that you keep.
