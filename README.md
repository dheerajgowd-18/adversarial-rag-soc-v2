# Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines

A student research project. An AI reads network alerts in a Security Operations Center (SOC) and decides: malicious or
benign. It also reads analyst notes and retrieved documents (RAG). We measure how easily an attacker can fool it with
text hidden in the notes or documents, and how much a three-tier defense helps.

**Status, 25 December 2026:** the final test is complete for two models. Results: [docs/FINAL_RESULTS.md](docs/FINAL_RESULTS.md).

![System design](docs/figures/system_design.png)

1. A **detection agent** scores the alert with 11 fixed rules. The score is not shown to the AI models.
2. **Tier 1** removes sentences from the notes that look like attack text.
3. The **search** finds 3 guidance documents, 1 MITRE ATT&CK or CVE entry and 1 past incident.
4. The **triage agent** (AI 1) gives a verdict. **Tier 2** marks notes and documents as untrusted text.
5. The **verifier agent** (AI 2, **Tier 3**) decides again from the flow numbers only.
6. If the two disagree, the result is "malicious". A fixed table then suggests the next action.

In the dashboard the steps are a LangGraph graph with a fixed order. The experiment runner sends the same prompts without
the graph; a test checks that they are equal. "Agentic" means several agents with separate jobs; they do not choose
tools or make plans. More: [docs/PROJECT_EXPLANATION.md](docs/PROJECT_EXPLANATION.md).

## Install and test

Python 3.10 on Windows, in the Command Prompt, in the project folder:

```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python -m pytest
```

The tests make no AI calls and need no key. They need the embedding model `all-MiniLM-L6-v2` on the computer. Download it
once (needs internet):

```bat
python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"
```

## Run it

For runs with a real model, copy `.env.example` to `.env` and fill in your own key. Never share or commit `.env`.
Models whose name starts with `nim/` use NVIDIA (`NVIDIA_API_KEY`), `ollama/` a local Ollama server, others Groq
(`GROQ_API_KEY`).

```bat
rem 1. Show how many calls are needed. Makes no calls.
python -m experiments_v2.run plan --split dev --model nim/qwen/qwen4-35b-a3b --knowledge full --n 16 --groups core

rem 2. Run. Makes calls. Stop with Ctrl+C; the same command continues, because answers are saved.
python -m experiments_v2.run run --split dev --model nim/qwen/qwen4-35b-a3b --knowledge full --n 16 --groups core

rem 3. Watch the run in a second window. Only reads files.
python -m experiments_v2.progress

rem 4. Write the report again from saved answers. Makes no calls.
python -m experiments_v2.run report --split dev --model nim/qwen/qwen4-35b-a3b --knowledge full --n 16 --groups core
```

- Reports are saved in `results_v2/<split>/<model>/report.md`.
- The full AI answers (`results_v2/cache/`, `results_v2/demo_recordings/`) are not in the public copy on GitHub. Without them,
  the reports can be read but not counted again, the dashboard has no recorded runs, and four tests are skipped.
- `--split dev` is for practice. `--split test` is for the final run only, after the design is locked. It needs `--final`
  and `--policy`, and it refuses to continue if the locked files change.
- All options: `python -m experiments_v2.run --help`.
- Final test and second model: [docs/RUN_SECOND_MODEL.md](docs/RUN_SECOND_MODEL.md).

**Dashboard:** `python -m dashboard.app`, then open http://127.0.0.1:8000. The demo shows recorded
AI answers, so it needs no key and no internet. "Ask the AI live" uses the model in `TRIAGE_MODEL`. Guide: [docs/UI_EXPLANATION.md](docs/UI_EXPLANATION.md).

## Folders

| Folder | Content |
|---|---|
| `agent/`, `detection/`, `defense/` | LangGraph pipeline and prompts, the 11 rules, Tiers 1 to 3 |
| `rag/` | knowledge base and search ([sources and selection rules](rag/knowledge_full/README.md)) |
| `attacks/`, `data/`, `ingestion/` | attack texts, alerts, and how the alerts were prepared |
| `experiments_v2/`, `results_v2/` | experiment runner, and its saved answers and reports |
| `dashboard/`, `docs/`, `paper/`, `tests/` | demo, explanations, paper drafts, tests |
| `learn/` | website that explains the whole project to newcomers: open `learn/index.html` |

## Do not cite the first version

`results/`, `results_experiments/`, `results_supplementary/` and `paper/paper_scopus_v2.md` come from the first version.
They are kept as a record only. Do not cite them, because:

- **Truncated documents:** the AI saw only the first 250 characters of each document, so document attacks were not tested properly.
- **Label leaks:** the prompts had fields, such as IP addresses and time, that could give away the right answer.
- **Visible rule score:** the prompts showed the rule score. The AI mostly repeats it, so a defense can look good without doing anything.

Also old, used only by old scripts and their tests: `defense/hardened_pipeline.py`, `rag/vectorstore.py`, `guardrails/`,
`dashboard/live_runner.py` and `demo/`. Old plans and logs are in `docs/history/`.

## What is sent to the AI service

Nine flow numbers with the port, the analyst note (written for this project) and the five retrieved texts. No IP addresses, times, labels,
rule scores or personal data. The final tests use NVIDIA's API, so do not put real company data into this system.

## Limits

- CICIDS2017 is from 2017, was made in a laboratory, and has known label errors. It has no correct severity.
- The past incidents are generated from labelled CICIDS2017 flows, not real reports. They come from the same attack
  campaigns as the test alerts, so they can help the AI more than real reports would.
- The attacks are fixed texts. An attacker who studies the defense could write better ones.
- "If they disagree, malicious" can raise false alarms. Always report attack success and false alarms together.
- We assume that attackers can add guidance documents, but cannot change the MITRE, CVE or incident sources.

## Notices

- MITRE ATT&CK: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE
  Corporation. The full licence text is in the header of `rag/knowledge_full/mitre_attack.json`. Terms:
  https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ . The descriptions are shortened.
- NVD: This product uses the NVD API but is not endorsed or certified by the NVD. The descriptions are shortened.
- CICIDS2017: Canadian Institute for Cybersecurity, University of New Brunswick.

## Citation

```bibtex
@misc{soctriage2026,
  title  = {Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines},
  author = {[Author Name] and [Author Name]},
  year   = {2026},
  note   = {Unpublished student project}
}
```
