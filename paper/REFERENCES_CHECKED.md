# Checked references

Checked on 25 December 2026. IEEE style. Names, titles, pages and DOIs come from the sources in the "Status" lines, not from memory.

## Summary

- **The 12 references in the Word document all exist, and no detail in them is wrong.** Several miss pages or a DOI. Use the versions below.
- **Reference 2 (the base paper) is now published** in the ICDM 2025 workshops. Cite that version, not only arXiv.
- **Fields not verified:** see the table at the end.

**VERIFIED** means the record was opened and all fields shown agree. It does not mean the paper was read. For what was read, see `RELATED_WORK_COMPARISON.md`.

## References of the Word document (1 to 12)

[1] M. Vielberth, F. Böhm, I. Fichtinger, and G. Pernul, "Security operations center: A systematic study and open challenges," *IEEE Access*, vol. 8, pp. 227756-227779, 2020, doi: 10.1109/ACCESS.2020.3045514.
- Status: VERIFIED, [Crossref](https://api.crossref.org/works/10.1109/ACCESS.2020.3045514). Pages and DOI added.
- Use for: what a SOC is and its known problems.

[2] Z. Liu and A. Anwar, "AutoBnB-RAG: Enhancing multi-agent incident response with retrieval-augmented generation," in *Proc. IEEE Int. Conf. Data Mining Workshops (ICDMW)*, 2025, pp. 1190-1199, doi: 10.1109/ICDMW69685.2025.00141.
- Status: VERIFIED, [Crossref](https://api.crossref.org/works/10.1109/ICDMW69685.2025.00141); preprint [arXiv 2508.13118](https://arxiv.org/abs/2508.13118). The Word document cites only the preprint. We read arXiv version 2, not the IEEE version.
- Use for: base paper; retrieval improves simulated incident response. Not for attacks on retrieval.

[3] P. Lewis *et al.*, "Retrieval-augmented generation for knowledge-intensive NLP tasks," in *Advances in Neural Information Processing Systems*, vol. 33, 2020, pp. 9459-9474.
- Status: VERIFIED, [NeurIPS](https://proceedings.neurips.cc/paper/2020/hash/6b493230205f780e1bc26945df7481e5-Abstract.html). Volume and pages added.
- Use for: definition of RAG.

[4] F. Perez and I. Ribeiro, "Ignore previous prompt: Attack techniques for language models," in *NeurIPS ML Safety Workshop*, 2022, arXiv:2211.09527.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2211.09527). The workshop comes from the authors' arXiv comment.
- Use for: direct prompt injection.

[5] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. 16th ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023, pp. 79-90, doi: 10.1145/3605764.3623985.
- Status: VERIFIED, [Crossref](https://api.crossref.org/works/10.1145/3605764.3623985). Pages and DOI added.
- Use for: indirect prompt injection, the basis of our threat model.

[6] W. Zou, R. Geng, B. Wang, and J. Jia, "PoisonedRAG: Knowledge corruption attacks to retrieval-augmented generation of large language models," in *Proc. 34th USENIX Security Symp.*, Seattle, WA, 2025, pp. 3827-3844.
- Status: VERIFIED, [USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/zou-poisonedrag). Pages added.
- Use for: poisoning a RAG knowledge base with a few documents.

[7] S. Chen, J. Piet, C. Sitawarin, and D. Wagner, "StruQ: Defending against prompt injection with structured queries," in *Proc. 34th USENIX Security Symp.*, Seattle, WA, 2025, pp. 2383-2400.
- Status: VERIFIED, [USENIX](https://www.usenix.org/conference/usenixsecurity25/presentation/chen-sizhe). Pages added.
- Use for: separating instructions from data (our Tier 2 idea).

[8] N. Jain *et al.*, "Baseline defenses for adversarial attacks against aligned language models," arXiv:2309.00614, 2023.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2309.00614).
- Use for: simple defenses as baselines.

[9] H. Inan *et al.*, "Llama Guard: LLM-based input-output safeguard for human-AI conversations," arXiv:2312.06674, 2023.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2312.06674).
- Use for: a second model that checks input or output.

[10] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in *Proc. 4th Int. Conf. Information Systems Security and Privacy (ICISSP)*, 2018, pp. 108-116, doi: 10.5220/0006639801080116.
- Status: VERIFIED, [SciTePress](https://www.scitepress.org/Link.aspx?doi=10.5220/0006639801080116). Pages and DOI added.
- Use for: the CICIDS2017 data set. The data page of the University of New Brunswick did not answer, so the terms of use were not checked.

[11] G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an intrusion detection dataset: The CICIDS2017 case study," in *Proc. IEEE Security and Privacy Workshops (SPW)*, 2021, pp. 7-12, doi: 10.1109/SPW53761.2021.00009.
- Status: VERIFIED, [Crossref](https://api.crossref.org/works/10.1109/SPW53761.2021.00009) and the [authors' page](https://intrusion-detection.distrinet-research.be/WTMC2021/). DOI added.
- Use for: errors in CICIDS2017.

[12] adversarial-rag-soc-v2, source code and result files. [Online]. Available: https://github.com/dheerajgowd-18/adversarial-rag-soc-v2
- Status: the page opens. **Missing: author, year, version.** The public copy has only 5 commits; check that it holds the final code before you cite it.
- Use for: code and data availability.

## Closest papers (A to H)

[13] (A) K. A. Apurba, M. H. Hasan, M. Z. Moon, S. M. M. Rahman, and A. Inomata, "Defending retrieval-augmented intrusion detection against knowledge poisoning and prompt injection," arXiv:2608.08100, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2608.08100). Submitted to IEEE CIC 2026; acceptance not verified. The initials follow our reading of the full names (Kaysarul Anas Apurba; Md. Hasibul Hasan; Mahedee Zaman Moon; Sk. Md. Mizanur Rahman; Atsuo Inomata).
- Use for: closest work on poisoned RAG over network flows.

[14] (B) R. Pandey and A. Bhujang, "Poisoning the watchtower: Prompt injection attacks against LLM-augmented security operations through adversarial log content," arXiv:2605.24421, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2605.24421).
- Use for: injection through log fields; false authority works better than direct commands.

[15] (C) R. Karanjai, Y. Lu, H. H. Madhavarao, L. Xu, and W. Shi, "Context contamination in LLM analysis of network security logs: Poison with passive prompt injection and mitigation evaluation," in *Proc. 35th USENIX Security Symp.*, Baltimore, MD, 2026, pp. 1507-1526.
- Status: VERIFIED, [USENIX](https://www.usenix.org/node/320610); preprint [arXiv 2607.14493](https://arxiv.org/abs/2607.14493). We read the preprint.
- Use for: injection stored in logs; layered defense with some remaining risk.

[16] (D) A. Gazani, S. Kounoupidis, P. Katsaros, N. Kekatos, G. Tsoumakas, and G. Koutidis, "Architecting the secure AI-SOC: A neurosymbolic framework for pipeline integrity and threat mitigation," arXiv:2609.10707, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2609.10707).
- Use for: another layered SOC defense.

[17] (E) M. Piñero-Jacome, W. Coffey, L. Nguyen, and N. Rastogi, "Evaluating the robustness of LLM cybersecurity agents to adversarial telemetry in security logs," poster, *3rd Workshop on Agents in the Wild: Safety, Security, and Beyond*, at NeurIPS, 2026.
- Status: title, authors and workshop VERIFIED, [NeurIPS page](https://neurips.cc/virtual/2026/168153). **Not verified: full text, pages, DOI.** It is a workshop poster, not a main conference paper.
- Use for: clean and poisoned pairs; authority text is effective. Read the full paper first.

[18] (F) D. Ceraku, "RAG-H: A RAG-hardened SOC framework for trustworthy threat intelligence and AI defence," in *Proc. 25th European Conf. Cyber Warfare and Security (ECCWS)*, vol. 25, no. 1, 2026, pp. 155-165, doi: 10.34190/eccws.25.1.4741.
- Status: VERIFIED, [publisher](https://papers.academic-conferences.org/index.php/eccws/article/view/4741) and Crossref.
- Use for: poisoned threat intelligence; a defense can lower accuracy.

[19] (G) S. Ikbarieh, K. Aryal, and M. Gupta, "RAG-targeted adversarial attack on LLM-based threat detection and mitigation framework," arXiv:2511.06212, 2025.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2511.06212).
- Use for: word-level poisoning of security documents; small measured effect.

[20] (H) A. Agarwal, "Adversarial hallucination engineering: Targeted misdirection attacks against LLM powered security operations centers," *Research and Reviews in Economics and Management*, vol. 2, no. 2, pp. 1-5, 2026.
- Status: VERIFIED, [university repository](https://pure.jgu.edu.in/id/eprint/12238/); preprint doi: [10.20944/preprints202512.0913.v1](https://doi.org/10.20944/preprints202512.0913.v1) (Crossref). **Missing: DOI of the journal version.**
- Use for: the idea of poisoned documents that agree. **Weak source:** simulation without a real LLM, in an economics journal. You can leave it out.

## Methods, tools and knowledge sources

[21] N. Reimers and I. Gurevych, "Sentence-BERT: Sentence embeddings using Siamese BERT-networks," in *Proc. EMNLP-IJCNLP*, Hong Kong, China, 2019, pp. 3982-3992, doi: 10.18653/v1/D19-1410.
- Status: VERIFIED, [ACL Anthology](https://aclanthology.org/D19-1410/). Crossref gives pages 3980-3990; we use the pages of the publisher (ACL).
- Use for: sentence embeddings.

[22] W. Wang, F. Wei, L. Dong, H. Bao, N. Yang, and M. Zhou, "MiniLM: Deep self-attention distillation for task-agnostic compression of pre-trained transformers," in *Advances in Neural Information Processing Systems*, vol. 33, 2020, pp. 5776-5788.
- Status: VERIFIED, [NeurIPS](https://proceedings.neurips.cc/paper/2020/hash/3f5ee243547dee91fbd053c1c4a845aa-Abstract.html). The model we use is `all-MiniLM-L6-v2` ([model page](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2)); name it in the text.
- Use for: the small model family behind our embeddings.

[23] K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, and E. Kıcıman, "Defending against indirect prompt injection attacks with spotlighting," in *Proc. Conf. Applied Machine Learning in Information Security (CAMLIS)*, Arlington, VA, 2024, CEUR Workshop Proc., vol. 3920, pp. 48-62.
- Status: VERIFIED, [CEUR](https://ceur-ws.org/Vol-3920/); preprint [arXiv 2403.14720](https://arxiv.org/abs/2403.14720).
- Use for: marking untrusted text; our spotlighting baseline.

[24] H. Chaudhari *et al.*, "Phantom: General backdoor attacks on retrieval augmented language generation," arXiv:2405.20485, 2024.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2405.20485). Older versions say "Trigger Attacks" in the title. **Not verified: any conference or journal version** (none found; DBLP blocked us).
- Use for: poisoned documents that act only when a trigger word appears (close to our chained attack).

[25] MITRE, "MITRE ATT&CK," version 20.2, Oct. 2026. [Online]. Available: https://attack.mitre.org/
- Status: page and current version VERIFIED, [version list](https://attack.mitre.org/resources/versions/). Our copy: version 20.2, downloaded 25 Dec. 2026; its data header gives 2026-12-23 as date of the last change. **Check** the release month on the version list.
- Use for: source of technique descriptions in the knowledge base.

[26] National Institute of Standards and Technology, "National Vulnerability Database." [Online]. Available: https://nvd.nist.gov/
- Status: page opens. Our download: 25 Dec. 2026. A preferred citation form was not found.
- Use for: source of the CVE entries.

[27] LangChain, "LangGraph," software. [Online]. Available: https://github.com/langchain-ai/langgraph
- Status: page opens. We use version 1.2.12 (2026). We know of no official paper.
- Use for: the tool that runs the agents.

## Data set quality

For Engelen et al. (2021), see [11].

[28] L. Liu, G. Engelen, T. Lynar, D. Essam, and W. Joosen, "Error prevalence in NIDS datasets: A case study on CIC-IDS-2017 and CSE-CIC-IDS-2018," in *Proc. IEEE Conf. Communications and Network Security (CNS)*, 2022, pp. 254-262, doi: 10.1109/CNS56114.2022.9947235.
- Status: VERIFIED, [Crossref](https://api.crossref.org/works/10.1109/CNS56114.2022.9947235).
- Use for: label errors in CICIDS2017.

[29] M. Lanvin, P.-F. Gimenez, Y. Han, F. Majorczyk, L. Mé, and É. Totel, "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes," in *Risks and Security of Internet and Systems*, LNCS, 2023, pp. 18-33, doi: 10.1007/978-3-031-31108-6_2.
- Status: VERIFIED, [Crossref](https://doi.org/10.1007/978-3-031-31108-6_2). **Missing: LNCS volume number.**
- Use for: data errors change detection results.

## Still missing in this list

- The model pages of Qwen4-35B-A3B and Nemotron-3.5-Lightning-30B-A3B, with provider (NVIDIA API) and dates of use.
- Six papers named in `RELATED_WORK_COMPARISON.md`, if the paper cites them: arXiv 2505.15392, 2511.05766, 2605.09314,
  2609.26176, 2610.10608, 2607.24964. Check authors and titles first.

## New papers that limit our claims (must be cited)

[30] H. Dai and A. Guerra-Manzanares, "StateFence: Task-state protection against evidence-chain contamination in blue-team LLM agents," arXiv:2611.02605, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2611.02605).
- Use for: attacks through tickets and retrieval in SOC agents.

[31] A. Shahriar, H. Cai, H. Benkraouda, G. Wang, and Z. B. Celik, "Words speak louder than code: Investigating cognitive heuristics in LLM-based code vulnerability detection," arXiv:2606.30587, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2606.30587). The arXiv comment says accepted at IEEE S&P 2027; no publisher record yet.
- Use for: a shown prior verdict changes the LLM verdict.

[32] Z. Liu and S. Gao, "Trusting the tool: Asymmetric deference of LLM vulnerability auditors to static-analysis evidence," arXiv:2610.32876, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2610.32876).
- Use for: LLMs trust false safety notes from a tool.

[33] Z. Liu, S. Cao, X. Ma, M. Huang, and S. Gao, "What the model cannot see: Name-based trust lets unverifiable sanitizers silence true alerts in LLM-based static-analysis triage," arXiv:2612.00086, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2612.00086).
- Use for: a neutral-text control in alert triage.

[34] G. Alexopoulos, N. Alexopoulos, D. Spinellis, and D. Mitropoulos, "When AI agrees too much: Manipulating automated code review via bias injection," arXiv:2603.18740, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2603.18740). The arXiv comment says it will appear at ICSE 2027. Version 1 had another title.
- Use for: neutral against misleading framing.

[35] H. Shah, "LogJack: Indirect prompt injection through cloud logs against LLM debugging agents," arXiv:2604.15368, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2604.15368).
- Use for: harmless control logs in an injection test.

[36] J. Canale, "Dynamic reasoning in next-gen detection and response: An empirical study of LLM triage, reinforcement tuning, and adversarial evasion," arXiv:2611.33470, 2026.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2611.33470).
- Use for: adaptive attackers; verdicts that change without an attack.

[37] M. A. Rehman, S. I. A. Shah, A. Anwar, and N. Islam, "From flows to words: Can zero-/few-shot LLMs detect network intrusions? A grammar-constrained, calibrated evaluation on UNSW-NB15," arXiv:2510.17883, 2025.
- Status: VERIFIED, [arXiv](https://arxiv.org/abs/2510.17883).
- Use for: rule-based flags in the prompt improve LLM results on flows.

[38] M. Rieger, A. Shah, A. Alam, and M. J. Hossain, "Possibilities and limitations of using large language models (LLMs) for alert classification and prioritisation in security operations centers (SOCs)," *Expert Systems with Applications*, vol. 331, art. no. 133194, 2026, doi: 10.1016/j.eswa.2026.133194.
- Status: VERIFIED, [University of Gloucestershire repository](https://eprints.glos.ac.uk/16399/).
- Use for: LLM alert triage; the tool priority was removed to avoid bias.

## What you must still complete

| Ref. | Open field |
|---|---|
| 12 | author, year, version |
| 17 | full text not read; pages and DOI |
| 20 | DOI of the journal version |
| 24 | possible published version |
| 25, 26 | version and date of your download |
| 27 | version and year |
| 29 | LNCS volume number |

Preprints can change or be published later. Check [8], [9], [13], [14], [16], [19], [24] and [30] to [37] again just before submission.

## Added while writing v5 (25 December 2026)

Numbers are those of `Adversarial_Robustness_SOC_Triage_v5.docx`.

- [27] Liu et al., USENIX Security 2024, pp. 1831–1847: checked online.
- [29] ATT&CK version 20.2, [37] Qwen and [38] Nemotron model pages: checked online.
- [36] LNCS volume 13857: taken from a web search that shows a library record. The pages themselves did not open, so look at the publisher's page once before submission.
- [21] five authors: checked on the first page of the PDF. It uses unseen calls with neutral names as a control.
- [17] authors, workshop and content: checked on the NeurIPS page (abstract). Full text not read: https://openreview.net/forum?id=sNBXueaokh
- Before submission: look again whether the arXiv papers have been published at a conference or in a journal.
