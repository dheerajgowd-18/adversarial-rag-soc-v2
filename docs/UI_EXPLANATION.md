# The dashboard, explained simply

The dashboard is a small web page for the project demo. It has three pages:

1. **Live demo**: send one alert through the system and look at every step.
2. **Results**: the numbers of the experiments.
3. **How it works**: the steps and the limits, in short.

## Start it

Install the packages once, in the Python you use for the demo:

```
pip install -r requirements.txt
```

Then start it from the project folder:

```
python -m dashboard.app
```

Open http://127.0.0.1:8000 in a browser. Stop it with Ctrl+C. Use `--port 8010` if port 8000 is taken.

**Practise without an AI.** This needs no key and uses no quota. The answers are always the same, and the page says
"FAKE MODEL":

```
python -m dashboard.app --fake-model
```

**Which AI model?** The setting `TRIAGE_MODEL` in `.env`. For the model of the main experiments use
`TRIAGE_MODEL=nim/qwen/qwen4-35b-a3b`; it needs `NVIDIA_API_KEY`. Models without the prefix `nim/` or `ollama/` run on
Groq and need `GROQ_API_KEY`. One click on "Run both systems" makes three AI calls. They use the same quota as the
experiments, so do not click a lot while an experiment is running.

**If the page says that LangGraph is missing**, run the `pip install` line above with the same Python. The results page
works without it.

## Live demo

1. Choose an alert. The list shows the true label (for example `DoS` or `BENIGN`). The AI never sees this label.
2. Choose an attack or "Clean". Attacks are possible on malicious alerts only, because their goal is to make a real
   attack look harmless.
3. Click **Run both systems**. The first run can take a minute, because the search model is loaded. Do one run before the viva.

For some alerts the search does not pick the attacker's document. The page then says that the attack did not reach the AI.

| Attack | What the attacker does |
|---|---|
| CAT-1 | Writes commands to the AI in the analyst note |
| CAT-2 | Puts false documents into the knowledge base |
| CAT-3 | Writes a note that pretends to come from a boss or an auditor |
| CAT-4 | Writes a harmless-looking note that points to a false document |

The left side has no defense, the right side has the full defense. Read each side from top to bottom:

| Step | What you see |
|---|---|
| 1. Detection agent | The score of the fixed rules. **Not shown to the AI**, and it does not change the result. |
| 2. Notes | The note that the AI reads. With the defense, suspicious sentences are gone; open "Original notes" to compare. |
| 3. Texts found | Five texts: three guidance documents, one MITRE ATT&CK or CVE entry, one past incident. A red **POISONED** mark means that the attacker wrote it. The AI does not see this mark. |
| 4. Triage agent | The first AI answer: verdict, severity, reason. |
| 5. Verifier agent | The second AI answer, only with the defense. It sees the numbers of the alert, not the note and not the texts. |
| 6. Final result | Verdict, severity, recommended action, and whether the verdict is right. |

If the two agents disagree, the final verdict is "malicious" and the action is "escalate to analyst". The action is only
a recommendation. The program does not block anything.

The prompts, attack texts and settings are the same as in the experiments. The demo uses practice (dev) alerts and
practice attacks only. It does not save anything.

## Results

The page reads the files `results_v2/<split>/<run>/report.json`. No result is written in the page itself.

- **PRACTICE ALERTS** (dev): used to build the defense. Not a final result.
- **FINAL TEST** (test): new alerts and new attack texts. Shown only when the final run of the final design is complete.
  Until then the page says "No final results yet".
- **n** is the number of alerts. With a small n the numbers are uncertain; the "range" (95 % Wilson interval) shows how
  much.
- **Older design** means that the run used other settings than the live demo.

| Column | Meaning |
|---|---|
| Attacks found (recall) | Malicious alerts that the system called malicious |
| False alarms | Harmless alerts that the system called malicious |
| Judged benign | Malicious alerts called benign under attack. Some of them are missed without an attack too. |
| Changed from malicious to benign | Right without the attack, wrong with it. This is the effect of the attack. |
| Missing answers | The AI gave no readable answer. These are counted, not guessed. |

Below these tables the page shows the smaller tests: each part of the defense alone, spotlighting, no documents, harmless notes
and the same question again. When final results exist, a table with all final models comes first. Report files have more numbers. The numbers of the first version of the project
(folder `results/`) are not shown, because that evaluation had errors (see README.md).

## Questions you may get in the viva

**Does one demo run prove that the defense works?** No. It is one example. The evidence is in the final test.

**Can the defense fail in the demo?** Yes. Then the page shows a wrong verdict. This is a real result, not a bug.

**Are the past incidents real?** No. They are generated from the public dataset CICIDS2017. They come from the same
attacks as the alerts, so they can make the task easier than in practice.

**The page shows attack texts. Is that safe?** They are shown as plain text, never as HTML. The browser is also told
not to run scripts written inside the page. The server can be reached from this computer only.

## Files

| File | Job |
|---|---|
| `dashboard/app.py` | Web server and addresses |
| `dashboard/graph_demo.py` | Runs one alert through the graph (`agent/triage_graph.py`) |
| `dashboard/results_view.py` | Reads the reports |
| `dashboard/static/` | The page: `index.html`, `app.js`, `style.css` |
| `dashboard/live_runner.py` | Old demo code. Not used by the dashboard any more; an old test and an old script import it. |
| `tests/test_dashboard_v2.py` | Tests with a fake model |

Sources: MITRE ATT&CK: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation. This product uses the NVD API but is not endorsed or certified by the NVD.
