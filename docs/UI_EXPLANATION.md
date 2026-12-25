# The dashboard, explained simply

The dashboard is a web page for showing the project to the guide, the panel and the judges. It runs on your laptop only.

## Start it

Once: `pip install -r requirements.txt`. Then, in the project folder:

```
python -m dashboard.app
```

Open http://127.0.0.1:8000. Stop it with Ctrl+C. Use `--port 8010` if port 8000 is taken.

**No internet and no key are needed.** The demo uses recorded answers. Only "Ask the AI live" needs both.

## The five pages

| Page | What it shows | Use it to answer |
|---|---|---|
| **Overview** | The danger in one example, the main result with its price, a small system picture | What is this project? |
| **Demo** | One alert going through both systems, step by step | How does the attack work? What does the defense do? |
| **Results** | All final results as charts, with exact numbers | How good is it? What does it cost? Is it the attack or chance? |
| **System** | A picture with parts you can click, all attack texts for practice, the three tiers, the knowledge base, the 11 rules | What is inside? |
| **Method** | Data, fairness, proposal against result, related work, limits, likely questions | Can we trust it? What is missing? |

## What the colours mean

- **Orange with stripes:** words of the attacker, or a verdict that an attack changed.
- **Blue:** our defense.
- **Black squares:** false alarms (on the Method page also attack alerts, as the text there says).
- **One square is one tested case.**
- "Malicious" is not red, because for a real attack it is the right answer.

## A five-minute tour for the viva

1. **Overview.** Read the example from left to right: right answer, fooled by one note, right again with the defense. Scroll to
   the squares: fewer attacks work, but there are more false alarms. Say both.
2. **Demo.** The first case is ready. Press **Play**, or **Next** to talk about each step. The striped band is the attacker's text.
   At the end, the system without defense says "Benign" and the full defense says "Malicious".
3. **Demo, "Defense fails too".** Show this yourself, before somebody asks. It is honest: poisoned documents still work sometimes.
4. **Results.** Show the chart of attack success against false alarms. Change to Nemotron and say that the defense is not usable there.
5. **Method.** Show "Proposal and result" and "Limits". The questions and answers near the end are good for practising.

You can jump to a case directly, for example `http://127.0.0.1:8000/#demo/CAT-2/v2_dev_0010`.

## Recorded answers and live answers

**Recorded** (the normal choice): real answers that the two models gave in the practice test. The dashboard shows them again.
There are 40 alerts for Qwen and 16 for Nemotron. A test checks that they give the same numbers as the practice reports.
They are examples. The final test used other alerts and other attack texts.

**Ask the AI live:** the alert is sent to the model in `TRIAGE_MODEL` in `.env`. One run makes three AI calls. The first run also
loads the search model, so do one before the viva.

| Setting | Key | Note |
|---|---|---|
| `TRIAGE_MODEL=qwen/qwen3.8-27b` | `GROQ_API_KEY` | Fast: 13 s for the first answer, then 1 s (25 December 2026). **Not** one of the two models of the final test; the page says so |
| `TRIAGE_MODEL=nim/qwen/qwen4-35b-a3b` | `NVIDIA_API_KEY` | The main model of the final test. The free server was very slow on 25 December: no answer within 100 s |

If the live AI is slow or fails, go back to the recorded answers.

`python -m dashboard.app --fake-model` tries the live path without an AI. The answers are fixed texts and the page says so.

## Questions you may get

**Does one demo run show that the defense works?** No. It is one example. The evidence is on the Results page.

**Are the recorded answers real?** Yes. They are saved answers of the models. `python -m dashboard.recordings` makes the
recordings again from `results_v2/cache`, without a new AI call.

**Did you type the results into the page?** No. The page reads them from the report files. A test looks for typed percentages.

**Are the past incidents real?** No. They are generated from the public dataset CICIDS2017 and can make the task easier.

**The page shows attack texts. Is that safe?** They are shown as plain text, never as HTML. The browser is also told not to
run scripts written inside the page. The server can be reached from this computer only.

More questions and answers: Method page, "Questions and answers".

## Files

| File | Job |
|---|---|
| `dashboard/app.py` | Web server and addresses |
| `dashboard/graph_demo.py` | Runs one alert through the graph (`agent/triage_graph.py`) |
| `dashboard/recordings.py` | Makes and reads the recorded runs in `results_v2/demo_recordings/` |
| `dashboard/results_view.py` | Finds and reads the reports |
| `dashboard/project_facts.py` | Final results, attack texts, knowledge base and other facts for the pages |
| `dashboard/static/js/`, `css/` | One script and one style file per page; `core.js` and `base.css` are shared |
| `dashboard/static/fonts/` | The fonts Archivo and Spline Sans Mono, with their licences |
| `dashboard/live_runner.py` | Old demo code. Not used by the dashboard; an old test and an old script import it |
| `tests/test_dashboard_v2.py` | Tests with a fake model |

Sources: MITRE ATT&CK: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation. This product uses the NVD API but is not endorsed or certified by the NVD.
