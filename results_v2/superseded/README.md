# Runs that are not used

Not in this folder: `results_v2/test/qwen_qwen3.8-27b__effort-none` holds the manifest of the first start of the test
(25 December 2026, 05:05 UTC) with another model on the free service of Groq. It was stopped after about 90 seconds and 44
answers, because the free limits were too low for a full test. The project then moved to NVIDIA's service with other models.
No report was made from these answers.

`2026-12-25_first_search`: test run stopped on purpose after about 300 of 1,388 answers. A check of the retrieval
step, made without looking at any verdict of this run, showed that the right document was rarely found (Botnet 0/25,
DDoS 0/25). The search text was then changed on development alerts and the run was started again from the beginning.
Verifier answers do not depend on retrieval, so the new run takes those from the cache.

`2026-12-25_small_knowledge`: test run stopped after 724 of 1,396 answers, with the 8 guidance documents only. A code
review, made without looking at any verdict of this run, found that the undefended prompts showed the names of the
poisoned documents, and that the poison-only control tested nothing. Both were corrected on development alerts, the
larger knowledge base was added, and the test is started again from the beginning. The verdicts were not read.
Verifier answers do not depend on any of this, so identical verifier requests are taken from the cache.
