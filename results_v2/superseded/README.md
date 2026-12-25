# Runs that are not used

`2026-12-25_first_search`: test run stopped on purpose after about 300 of 1,388 answers. A check of the retrieval
step, made without looking at any verdict of this run, showed that the right document was rarely found (Botnet 0/25,
DDoS 0/25). The search text was then changed on development alerts and the run was started again from the beginning.
Verifier answers do not depend on retrieval, so the new run takes those from the cache.
