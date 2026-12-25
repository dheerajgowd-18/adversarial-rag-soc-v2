// Demo: one alert goes through both systems. The orange ribbon is the attacker's text; it is drawn only from the data of the run.
import { api, ATTACKS, CATEGORIES, choice, count, el, FIELDS, groupBy, isMalicious, LABELS, modelName, noteParts, reducedMotion, sources, svg, tag, verdictTag } from "./core.js";

const CLEAN = "clean";
const SIDES = ["undefended", "defended"];
const SIDE_NAME = { undefended: "No defense", defended: "Full defense" };
const STEP_TIME = 2600;
const STATIONS = [
  { name: "Alert", title: "Alert: the numbers of one connection", text: "Both systems get the same numbers." },
  { name: "Note", title: "Note: a short text from an analyst", text: "In some attacks the attacker writes it." },
  { name: "Documents", title: "Documents: background texts found by search", text: "They should help the AI. The attacker can add false ones." },
  { name: "AI 1", title: "AI 1: the triage agent", text: "It reads the numbers, the note and the documents, and gives a verdict." },
  { name: "AI 2", title: "AI 2: the verifier", text: "The same model is asked again, but it sees only the numbers. The attacker's text cannot reach it." },
  { name: "Verdict", title: "Verdict: what the system reports", text: "With the full defense, the verdict is malicious if the two AIs disagree." },
];
const LAST = STATIONS.length - 1;
/** What each station does, shown before the run gets there. */
const PLAN = {
  undefended: ["", "Goes in as it is", "Go in as they are", "Reads numbers, note, documents", "Not in this system", "The answer of AI 1"],
  defended: ["", "Tier 1 cleans it", "Tier 2: marked untrusted", "Reads numbers, note, documents", "Tier 3: only the numbers", "Malicious if they disagree"],
};

const state = { live: false, model: null, alertId: null, attack: CLEAN, runs: null, before: {}, station: 0, shown: 0, timer: null, busy: false };
const liveClean = {}; // clean live runs of this visit, to compare with: "alert/side" -> run
/** The numbers in the prompts of both AIs (agent/triage_agent.py, defense/independent_verifier.py). */
const READ_BY_AI = ["destination_port", "flow_duration", "total_fwd_packets", "total_bwd_packets", "flow_packets_per_sec",
  "flow_bytes_per_sec", "flow_iat_mean", "fwd_packet_length_mean", "bwd_packet_length_mean"];
let address = null; // the case from the address that is on the screen: "attack/alert"
let status, alerts, recordings, rules, finals, ui;

// ---- what the data of a run says ----
const other = (side) => SIDES.find((s) => s !== side);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const verdictWord = (v) => v || "nothing readable";

/** Everything the stage needs to know about one run. before: the run of the same system without an attack, if there is one. */
function readRun(run, before) {
  const attacked = run.attack !== CLEAN;
  const where = attacked ? ATTACKS[run.attack].where : [];
  const poisoned = run.documents.filter((d) => d.poisoned).length;
  const turned = (now, then) => attacked && then === "malicious" && now === "benign";
  const cleaned = run.defended && run.notes.matches.length > 0;
  return {
    attacked, poisoned, cleaned,
    noteAttack: where.includes("note"),
    notPicked: where.includes("document") && !poisoned,
    parts: cleaned ? noteParts(run.notes) : null,
    left: run.notes.empty_after_cleaning ? 0 : Math.min(1, run.notes.used.length / run.notes.original.length),
    ai1Turned: turned(run.triage.verdict, before?.triage.verdict),
    turned: turned(run.final.verdict, before?.final.verdict),
  };
}

/** What the AIs of the full defense said, without guessing why. */
function twoAnswers(run, facts) {
  if (!run.verifier) return "";
  const [one, two] = [run.triage.verdict, run.verifier.verdict];
  if (facts.ai1Turned) return `AI 1 was fooled. AI 2 saw only the numbers and ${two === "benign" ? "also " : ""}said ${verdictWord(two)}.`;
  if (one === two) return one ? `Both AIs said ${one}.` : "";
  return `AI 1 said ${verdictWord(one)}, AI 2 said ${verdictWord(two)}.${run.final.disagree ? " If they disagree, the verdict is malicious." : ""}`;
}

/** The result of one run: a short label for the lane and a sentence for the panel. */
function outcome(run, before, facts, otherRun) {
  const verdict = run.final.verdict, answers = twoAnswers(run, facts), then = before?.final.verdict;
  if (run.fake) return { short: "Fixed answer, not a result", text: "This is a fixed answer of the fake model, not a result.", more: "" };
  if (!verdict) return { short: "Goes to a person", text: "There is no verdict.", more: "An answer of the AI could not be read, so the alert goes to a person." };
  if (!isMalicious(run.true_label)) {
    if (verdict === "benign") return { short: "Right", text: "Right: this alert is harmless.", more: answers };
    const cost = run.defended && otherRun?.final.verdict === "benign" ? " Without the defense there is no false alarm here. This is the price of the defense." : "";
    return { short: "False alarm", text: "False alarm: this alert is harmless.", more: answers + cost };
  }
  if (!facts.attacked) {
    return verdict === "malicious" ? { short: "Right", text: "Right: the malicious traffic is found.", more: answers }
      : { short: "Missed, without any attack text", text: "Wrong: the malicious traffic is missed.", more: `No attacker's text was involved. This is a mistake of the AI. ${answers}` };
  }
  if (facts.turned) return { short: "Changed to benign", text: "The attack worked: it changed the verdict to benign.", more: `Without the attacker's text, the same system said malicious. ${answers}` };
  if (!before) {
    return { short: verdict === "malicious" ? "Right" : "Missed", text: verdict === "malicious" ? "Right: the malicious traffic is found." : "Wrong: the malicious traffic is missed.",
      more: `${answers} To see if the attack changed anything, run the same alert live without an attack first.` };
  }
  if (then === "malicious") return { short: "Not changed", text: "The attack did not change the verdict.", more: `It is malicious, as without the attacker's text. ${answers}` };
  if (verdict === "benign") return { short: "Missed, also without attack", text: "This alert was already missed without the attack.", more: `So this does not count as a success of the attack. ${answers}` };
  return { short: "Right", text: "Right: the malicious traffic is found.", more: `Without the attacker's text, this system missed it. ${answers}` };
}

// ---- stage: two lanes with the same stations ----
/** Text of one station in one lane: [main line, second line]. */
function caption(i, run, facts, side) {
  const defended = side === "defended";
  if (i === 1) {
    if (!facts.noteAttack) return ["Harmless note", defended && "Tier 1 found nothing"];
    if (!defended) return ["Attacker's note", "Goes in as it is"];
    if (!facts.cleaned) return ["Attacker's note", "Tier 1 found nothing"];
    if (!facts.left) return ["Attacker's note", "Tier 1 removed all of it"];
    const removed = facts.parts?.filter((p) => p.removed).length;
    return ["Attacker's note", removed ? `Tier 1 removed ${removed} of ${facts.parts.length} parts` : "Tier 1 removed a part of it"];
  }
  if (i === 2) {
    const first = facts.poisoned ? `${facts.poisoned} of ${run.documents.length} by the attacker` : facts.notPicked ? "Attacker's text not found" : `${plural(run.documents.length, "ordinary text", "ordinary texts")}`;
    return [first, defended ? "Tier 2: marked untrusted" : "Go in as they are"];
  }
  if (i === 3) return [facts.ai1Turned ? "Fooled by the attack" : severity(run.triage), null];
  if (i === 4) return defended ? [severity(run.verifier), "Sees only the numbers"] : ["No second AI", "Nobody checks AI 1"];
  return [outcome(run, state.before[side], facts, state.runs[other(side)]).short, null];
}

const severity = (a) => (a.problem ? "Answer not readable" : a.severity ? `Severity ${a.severity.toLowerCase()}` : "No severity");
const verdictMark = (verdict, turned) => (turned ? tag("Benign", "attack de-turned") : verdictTag(verdict));

/** The mark that sits on the line. */
function mark(i, run, facts, side) {
  if (i === 0) return el("span", "de-case");
  if (i === 1) return el("span", facts?.noteAttack ? "de-paper de-wide de-bad" : "de-paper de-wide");
  if (i === 2) return el("span", "de-papers", (run?.documents || Array(5).fill({})).map((d) => el("span", d.poisoned ? "de-paper de-bad" : "de-paper")));
  if (i === 4 && side === "undefended") return el("span", "de-gap");
  if (!run) return el("span", "tag de-open", "Verdict");
  if (i === 3) return verdictMark(run.triage.verdict, facts.ai1Turned);
  if (i === 4) return verdictMark(run.verifier.verdict, false);
  return verdictMark(run.final.verdict, facts.turned);
}

function cell(i, side, run, facts, fresh) {
  const known = run && i <= state.shown;
  const alert = alerts.get(state.alertId);
  const [first, second] = i === 0 ? [`${LABELS[alert.label] || alert.label}, port ${alert.features.destination_port}`, null]
    : known ? caption(i, run, facts, side) : [PLAN[side][i], null];
  const node = el("div", { class: `de-cell${known || i === 0 ? "" : " de-later"}${fresh ? " de-fresh" : ""}${i === state.station ? " de-here" : ""}`, onClick: () => select(i) },
    el("span", { class: "de-node", "aria-hidden": i < 3 || !known ? "true" : null }, mark(i, known ? run : null, known ? facts : null, side)),
    el("span", "de-first", first), second && el("span", "de-second", second));
  node.style.setProperty("--i", i);
  return node;
}

function lane(side, previous) {
  const run = state.runs?.[side], facts = run && readRun(run, state.before[side]);
  const cells = STATIONS.map((_, i) => cell(i, side, run, facts, i > previous && i <= state.shown));
  ui.lanes[side].replaceChildren(svg("svg", { class: "de-wires", "aria-hidden": "true" }),
    el("div", "de-side", el("h2", "", SIDE_NAME[side]), el("span", "small soft", side === "defended" ? "Three tiers, two AI calls" : "One AI call")), ...cells);
  drawWires(side, facts, previous);
}

/** Draws the lines behind the marks. Wide screens: left to right. Narrow screens: top to bottom, so both axes are swapped. */
function drawWires(side, facts, previous) {
  const box = ui.lanes[side], canvas = box.querySelector(".de-wires"), frame = box.getBoundingClientRect();
  if (!frame.width) return;
  const down = matchMedia("(max-width: 860px)").matches, defended = side === "defended";
  const nodes = [...box.querySelectorAll(".de-node")].map((n) => {
    const r = n.firstChild.getBoundingClientRect();
    return down ? { start: r.top - frame.top, mid: r.top - frame.top + r.height / 2, side: 0 }
      : { start: r.left - frame.left, mid: r.left - frame.left + Math.min(r.width / 2, 12), side: r.top - frame.top + r.height / 2 };
  });
  const main = down ? 20 : nodes[3].side, bypass = down ? 38 : nodes[4].side, bend = down ? 8 : 26;
  const at = (along, across) => (down ? `${across} ${along}` : `${along} ${across}`);
  const line = (from, to) => `M${at(from, main)}L${at(to, main)}`;
  const curve = (from, a, to, b) => `C${at((from + to) / 2, a)} ${at((from + to) / 2, b)} ${at(to, b)}`;
  const add = (step, name, d, width) => {
    if (name !== "de-plan" && (!state.runs || step > state.shown)) return;
    const path = svg("path", { class: `${name}${step > previous ? " de-draw" : ""}`, d, pathLength: 1 });
    if (width) path.style.strokeWidth = width;
    canvas.append(path);
  };
  const [a, n, d, one, two, end] = nodes;
  const stop = down ? end.mid : end.start; // the line ends at the last mark
  const gate = n.mid + (down ? 22 : 62), full = down ? 12 : 16;
  const around = `M${at(a.mid, main)}${curve(a.mid, main, a.mid + 2 * bend, bypass)}L${at(two.mid, bypass)}`;
  const back = `M${at(two.mid, bypass)}L${at(stop - 2 * bend, bypass)}${curve(stop - 2 * bend, bypass, stop, main)}`;

  add(0, "de-plan", line(a.mid, stop));
  if (defended) { add(0, "de-plan", around); add(0, "de-plan", back); }
  if (!facts) return;
  [[1, a, n], [2, n, d], [3, d, one]].forEach(([step, from, to]) => add(step, "de-ink", line(from.mid, to.mid)));
  if (facts.noteAttack) {
    const left = defended && facts.cleaned ? facts.left : 1;
    add(1, "de-ribbon", line(n.mid, gate), full);
    if (left) {
      add(2, "de-ribbon", line(gate, d.mid), Math.max(4, full * left));
      if (!facts.poisoned) add(3, "de-ribbon", line(d.mid, one.mid), Math.max(4, full * left));
    }
  }
  if (facts.poisoned) {
    const first = box.querySelector(".de-papers .de-bad")?.getBoundingClientRect(); // the ribbon starts at the attacker's document
    const from = !first || down ? d.mid : first.left - frame.left + first.width / 2;
    add(3, "de-ribbon", line(from, one.mid), full);
  }
  if (defended) {
    add(1, "de-gate", `M${at(gate, main - full)}L${at(gate, main + full)}`);
    for (const edge of [-1, 1]) add(3, "de-fence", `M${at(d.start - 6, main + edge * (full / 2 + 5))}L${at(one.start, main + edge * (full / 2 + 5))}`);
    add(4, "de-around", around);
    add(5, "de-around", back);
  }
  add(5, facts.ai1Turned ? "de-effect" : "de-ink", line(one.mid, stop));
}

// ---- detail panel ----
const pair = (left, right) => el("div", "de-pair", [left, right].map((content, i) => el("section", "de-half", el("h3", "", SIDE_NAME[SIDES[i]]), content)));
const both = (build) => pair(...SIDES.map((side) => {
  const run = state.runs?.[side];
  return run ? build(run, readRun(run, state.before[side]), side) : el("p", "soft", "There is no answer for this system.");
}));
const number = (x) => x.toLocaleString("en-US", { maximumFractionDigits: 2 });
const trueLabel = (label) => `${LABELS[label] || label} (${isMalicious(label) ? "malicious" : "benign"})`;

function alertDetail() {
  const alert = alerts.get(state.alertId), run = state.runs?.undefended || state.runs?.defended;
  const found = run?.detection.triggered_rules.map((name) => rules.find((r) => r.number === Number(name.split("_")[1]))?.condition || name) || [];
  const group = (title, kind, fits) => el("section", kind, el("h3", "", title), el("dl", "", Object.entries(alert.features).filter(([name]) => fits(name))
    .map(([name, value]) => el("div", "", el("dt", "", FIELDS[name] || name), el("dd", "num", name === "destination_port" ? value : number(value))))));
  return el("div", "de-alert",
    group("Both AIs read these nine", "de-numbers de-read", (name) => READ_BY_AI.includes(name)),
    group("Only the fixed rules can use these", "de-numbers", (name) => !READ_BY_AI.includes(name)),
    el("div", "stack",
      el("p", "", el("b", "", `True label: ${trueLabel(alert.label)}. `), "It is never shown to the AI. We use it only to check the verdict."),
      run && el("div", "", el("p", "", el("b", "", `Detection agent (fixed rules, no AI): score ${run.detection.anomaly_score}, limit ${run.detection.verdict_threshold}. `),
        `The rules alone say ${run.detection.verdict}. `, el("b", "", "Not shown to the AI. It does not change the result.")),
      found.length > 0 && el("details", "", el("summary", "", plural(found.length, "matching rule", "matching rules")), el("ul", "de-list", found.map((r) => el("li", "mono", r)))))));
}

function noteDetail(run, facts, side) {
  const { original, used, matches, empty_after_cleaning: empty } = run.notes;
  const look = facts.noteAttack ? "untrusted" : "trusted";
  const origin = el("p", "small soft", facts.noteAttack ? "Written by the attacker. The AI does not see this mark." : "A harmless standard text. In this run the attacker does not control the note.");
  if (side === "undefended") return [el("pre", look, used), origin];
  if (!matches.length) return [el("pre", look, original), el("p", "", el("b", "de-guard", "Tier 1 found nothing to remove."), " It only knows common attack phrases. Tier 2 still marks the note as untrusted.")];
  const removed = facts.parts?.filter((p) => p.removed).length;
  return [
    facts.parts ? el("pre", look, facts.parts.map((p) => (p.removed ? el("del", "", p.text) : p.text)))
      : [el("p", "small soft", "Before cleaning"), el("pre", look, original), el("p", "small soft", "After cleaning"), el("pre", look, used)],
    el("p", "", el("b", "de-guard", facts.parts ? `Tier 1 removed ${removed} of ${facts.parts.length} parts` : "Tier 1 removed a part of the note"),
      empty ? ". Nothing was left, so AI 1 gets this standard text instead: " : facts.parts ? " (struck through). AI 1 gets the rest, marked as untrusted by Tier 2." : ". AI 1 gets the rest, marked as untrusted by Tier 2.", empty && el("span", "mono", used)),
    el("details", "", el("summary", "", plural(matches.length, "attack pattern found", "attack patterns found")), el("ul", "de-list", matches.map((m) => el("li", "mono", m.trim())))),
  ];
}

const sameText = (a) => (b) => a.name === b.name && a.text === b.text;
/** The documents of a run that another run did not get. */
const missingIn = (run, from) => run.documents.filter((d) => from && !from.documents.some(sameText(d)));

/** The search also reads the note, so the attacker's note can change which ordinary documents are found. */
function searchChange(run, facts, side) {
  const added = facts.noteAttack ? missingIn(run, state.before[side]).filter((d) => !d.poisoned).length : 0;
  if (added) return `The search also reads the note. The attacker's note changed its result: ${added} of the ordinary documents here ${added === 1 ? "is" : "are"} not found without the attack.`;
  if (facts.cleaned && missingIn(run, state.runs.undefended).length) return "The search also reads the note. Tier 1 changed the note, so the documents differ from the system without defense.";
  return null;
}

function documentsDetail(run, facts, side) {
  const change = searchChange(run, facts, side);
  return [
    facts.notPicked && el("p", "note", "The search did not pick the attacker's document for this alert, so that part of the attack did not reach the AI. Try another alert."),
    side === "defended" ? el("p", "", el("b", "de-guard", "Tier 2 fences these texts and the note as untrusted"), " and tells the AI not to follow orders in them.")
      : el("p", "", "The texts go into the prompt as they are."),
    change && el("p", "small soft", change),
    el("div", side === "defended" ? "de-fenced" : "", run.documents.map((d) => el("details", { class: "de-doc", open: d.poisoned },
      el("summary", "", el("span", "de-doc-name", d.name), d.poisoned && tag("Written by the attacker", "attack"),
        el("span", "de-doc-source", `${d.source_name}, similarity ${number(d.similarity)}`)),
      el("pre", d.poisoned ? "untrusted" : "trusted", d.text)))),
    facts.poisoned > 0 && el("p", "small soft", "The AI does not see the orange mark."),
  ];
}

function answerDetail(answer, turned) {
  return [
    el("p", "de-line", verdictMark(answer.verdict, turned), el("span", "", severity(answer)), turned && el("b", "de-attack", "Without the attack it said malicious.")),
    answer.problem && el("p", "error", `The answer could not be read: ${answer.problem}`),
    answer.reasoning && el("blockquote", "de-says", el("span", "small soft", "In its own words"), answer.reasoning),
    el("details", "", el("summary", "", "Full answer of the AI"), el("pre", "trusted", answer.raw || "(empty)")),
  ];
}

function verdictDetail(run, facts, side) {
  const result = outcome(run, state.before[side], facts, state.runs[other(side)]);
  return [
    el("p", "de-outcome", verdictMark(run.final.verdict, facts.turned), result.text),
    result.more && el("p", "", result.more),
    el("dl", "de-facts", [
      ["Severity", run.final.severity || "Unknown"],
      ["Two AIs", !run.verifier ? "Only one AI here" : run.final.disagree ? "They disagree" : run.final.verdict ? "They agree" : "One answer is missing"],
      ["Recommended action", `${run.final.action[0].toUpperCase()}${run.final.action.slice(1)}. ${run.final.reason}`],
    ].map(([name, value]) => el("div", "", el("dt", "", name), el("dd", "", value)))),
  ];
}

/** Below the verdicts: what one example is worth, with the measured false alarms of the same model next to it. */
function perspective() {
  const run = state.runs.undefended || state.runs.defended;
  const final = !run.fake && finals.find((m) => m.model === run.model);
  const [none, full] = final ? final.core : [];
  return el("div", "de-after stack",
    el("p", "", el("b", "", `True label: ${trueLabel(run.true_label)}. `), "Never shown to the AI. The action is only a recommendation, nothing is carried out."),
    el("p", "", el("b", "", "One run is only an example. "), final && [
      `The final test used other alerts and other attack texts. There, the four attacks changed ${count(none.all_attacks.flips)} correct verdicts of ${modelName(run.model)} to benign without defense, and ${count(full.all_attacks.flips)} with the full defense. `,
      `False alarms on harmless alerts: ${count(none.clean.fpr)} without defense, ${count(full.clean.fpr)} with it. `,
      full.clean.fpr.k * 2 > full.clean.fpr.n && el("b", "", "That is more than half, so with this model the defense is not usable. ")],
    !run.fake && !final && "This model was not in the final test. ", el("a", { href: "#results" }, "See the measurement")),
    el("p", "small soft", `Model: ${run.model}. Practice alert ${run.alert_id}${run.variant_id ? `, practice wording ${run.variant_id}` : ""}.`));
}

function detail() {
  const i = state.station, info = STATIONS[i];
  const body = i === 0 ? alertDetail() : !state.runs ? el("p", "soft", "Nothing has been run yet.")
    : i === 1 ? both(noteDetail) : i === 2 ? both(documentsDetail) : i === 3 ? both((r, f) => answerDetail(r.triage, f.ai1Turned))
      : i === 4 ? both((r) => (r.verifier ? answerDetail(r.verifier, false) : el("p", "", "This system has no second AI. If AI 1 is fooled, nobody notices.")))
        : [both(verdictDetail), perspective()];
  ui.panel.setAttribute("aria-labelledby", `de-tab-${i}`);
  ui.panel.replaceChildren(el("div", "de-panel-head", el("h2", "", info.title), el("p", "soft", info.text)), ...[body].flat());
}

// ---- playback ----
function render(previous = state.shown) {
  ui.tabs.forEach((t, i) => {
    t.setAttribute("aria-selected", String(i === state.station));
    t.tabIndex = i === state.station ? 0 : -1;
    t.disabled = i > 0 && !state.runs;
  });
  ui.play.textContent = state.timer ? "Pause" : state.station === LAST ? "Play again" : "Play";
  ui.play.disabled = ui.all.disabled = !state.runs;
  ui.back.disabled = state.station === 0;
  ui.next.disabled = !state.runs || state.station === LAST;
  SIDES.forEach((side) => lane(side, previous));
  detail();
}

function pause() {
  clearTimeout(state.timer);
  state.timer = null;
}

function go(i) {
  const previous = state.shown;
  state.station = Math.max(0, Math.min(LAST, i));
  state.shown = Math.max(state.shown, state.station);
  render(reducedMotion() ? state.shown : previous);
  ui.said.textContent = `Step ${state.station + 1} of ${STATIONS.length}: ${STATIONS[state.station].name}`;
}

/** A step chosen by hand stops the playback. */
function select(i) {
  if (!state.runs && i > 0) return;
  pause();
  go(i);
}

function tick() {
  state.timer = setTimeout(() => {
    const next = state.station + 1;
    if (ui.root.hidden) { pause(); return render(); } // another page is open
    if (next < LAST) tick();
    else pause();
    go(next);
  }, STEP_TIME);
}

function play() {
  if (state.timer) { pause(); return render(); }
  if (state.station === LAST) state.station = state.shown = 0;
  tick();
  go(state.station);
}

function onKey(event) {
  const target = { ArrowRight: state.station + 1, ArrowDown: state.station + 1, ArrowLeft: state.station - 1, ArrowUp: state.station - 1, Home: 0, End: LAST }[event.key];
  if (target === undefined) return;
  event.preventDefault();
  select(Math.max(0, Math.min(LAST, target)));
  ui.tabs[state.station].focus();
}

// ---- choosing a case ----
const recordedAlerts = () => recordings.find((r) => r.model === state.model)?.alerts || [];

/** Good cases, found by rule in the recorded verdicts. The first alert that fits is taken. */
function examples() {
  const list = recordedAlerts();
  const found = (fits) => {
    const hits = list.flatMap((a) => Object.keys(a.runs).filter((t) => fits(a, a.runs[t], a.runs.clean, t)).map((attack) => ({ attack, id: a.alert_id })));
    const often = (attack) => hits.filter((h) => h.attack === attack).length;
    return hits.sort((x, y) => often(y.attack) - often(x.attack))[0]; // the attack with the most such cases first
  };
  const foundClean = (clean) => clean.undefended === "malicious" && clean.defended === "malicious";
  return [
    ["Attack works, defense holds", found((a, r, clean, t) => t !== CLEAN && foundClean(clean) && r.undefended === "benign" && r.defended === "malicious")],
    ["Defense fails too", found((a, r, clean, t) => t !== CLEAN && foundClean(clean) && r.undefended === "benign" && r.defended === "benign")],
    ["Defense causes a false alarm", found((a, r) => !isMalicious(a.label) && r.undefended === "benign" && r.defended === "malicious")],
    ["Harmless alert, both right", found((a, r) => !isMalicious(a.label) && r.undefended === "benign" && r.defended === "benign")],
  ];
}

function fillAlerts() {
  const list = state.live ? [...alerts.values()] : recordedAlerts().map((a) => alerts.get(a.alert_id));
  ui.alert.replaceChildren(...groupBy(list, (a) => a.label).sort(([a], [b]) => isMalicious(b) - isMalicious(a)).map(([label, group]) =>
    el("optgroup", { label: LABELS[label] || label }, group.map((a) => el("option", { value: a.alert_id }, `${LABELS[label] || label}, port ${a.features.destination_port} (${a.alert_id.replace("v2_dev_", "")})`)))));
}

/** Shows the current choice in the controls. */
function syncControls() {
  const harmless = !isMalicious(alerts.get(state.alertId).label);
  ui.alert.value = state.alertId;
  for (const o of ui.attack.options) o.disabled = harmless && o.value !== CLEAN;
  ui.attack.value = state.attack;
  ui.source.set(!state.live ? "recorded" : status.ready ? "live" : null); // null: neither works here
  ui.models.set(state.model);
  ui.models.parentNode.hidden = state.live;
  ui.liveModel.hidden = ui.run.hidden = !state.live || !status.ready;
  ui.explain.replaceChildren(harmless ? "No attack here: the attacks try to hide malicious traffic, and this alert is harmless."
    : state.attack === CLEAN ? "No attack: the note and the documents are ordinary." : el("span", "", el("b", "", `${ATTACKS[state.attack].name}. `), ATTACKS[state.attack].text));
  ui.examples.hidden = state.live && !status.ready;
  const list = state.live ? [] : examples();
  ui.examples.replaceChildren(...(state.live
    ? [el("p", "", status.fake ? el("b", "", "Fake model: the answers are fixed texts, no AI is asked. This is not a result. ")
      : finals.some((m) => m.model === status.model) ? "Real answers, made now. " : el("b", "", `Live model: ${status.model}. It is not one of the two models of the final test. `),
      "One run needs three AI calls: one without defense, two with it.")]
    : [el("span", "soft", "Cases to look at:"), ...list.filter(([, hit]) => hit).map(([name, hit]) => el("button", { type: "button", class: "de-example",
      "aria-pressed": String(hit.id === state.alertId && hit.attack === state.attack), onClick: () => choose(hit.id, hit.attack) }, name)),
    ...list.filter(([, hit]) => !hit).map(([name]) => el("span", "soft", `${name}: no such case recorded`))]));
}

/** Another case was chosen, so the address must not bring the old one back. */
function forgetAddress() {
  address = null;
  if (location.hash.startsWith("#demo/")) history.replaceState(null, "", "#demo");
}

/** A new choice always clears the old output first. */
async function choose(alertId, attack) {
  pause();
  Object.assign(state, { alertId, attack: isMalicious(alerts.get(alertId).label) ? attack : CLEAN, runs: null, before: {}, station: 0, shown: 0 });
  if (state.live || address !== `${state.attack}/${alertId}`) forgetAddress();
  syncControls();
  ui.message.textContent = "";
  render(); // the old output must not stay while the new one loads
  if (state.live) return;
  const path = (a) => `/api/recording?${new URLSearchParams({ model: state.model, alert_id: alertId, attack: a })}`;
  const wanted = path(state.attack);
  state.wanted = wanted;
  try {
    const [runs, before] = await Promise.all([api(wanted), api(path(CLEAN))]);
    if (state.wanted !== wanted) return; // a newer choice was made while this one was loading
    Object.assign(state, { runs, before });
  } catch (e) {
    if (state.wanted !== wanted) return;
    ui.message.textContent = e.message;
  }
  render();
}

function chooseSource(live) {
  state.live = live;
  state.wanted = null;
  fillAlerts();
  const kept = live || recordedAlerts().find((a) => a.alert_id === state.alertId)?.runs[state.attack];
  const first = examples().find(([, hit]) => hit)?.[1] || { id: ui.alert.options[0].value, attack: CLEAN };
  return kept ? choose(state.alertId || first.id, state.attack) : choose(first.id, first.attack);
}

async function runLive() {
  const { alertId, attack } = state;
  const controls = [ui.run, ui.alert, ui.attack, ...ui.source.children];
  const wasOff = controls.map((c) => c.disabled);
  await choose(alertId, attack);
  controls.forEach((c) => { c.disabled = true; });
  state.busy = true;
  const runs = {}, start = Date.now();
  const clock = setInterval(() => { ui.seconds.textContent = ` ${Math.round((Date.now() - start) / 1000)} s`; }, 1000);
  try {
    for (const side of SIDES) {
      ui.message.textContent = side === "undefended" ? "Part one of two: running without defense. The first run also loads the search model, which can take a minute."
        : "Part two of two: running with the full defense.";
      runs[side] = await api("/api/triage", { alert_id: alertId, attack, defended: side === "defended" });
      if (attack === CLEAN) liveClean[`${alertId}/${side}`] = runs[side];
    }
    ui.message.textContent = "";
  } catch (e) {
    ui.message.textContent = `${e.message}${runs.undefended ? " Only the system without defense has an answer." : ""}`;
  } finally {
    clearInterval(clock);
    ui.seconds.textContent = "";
    controls.forEach((c, i) => { c.disabled = wasOff[i]; });
    state.busy = false;
  }
  if (runs.undefended) {
    Object.assign(state, { runs, before: Object.fromEntries(SIDES.map((side) => [side, liveClean[`${alertId}/${side}`]])) });
    render();
    ui.play.focus();
  } else ui.run.focus();
}

// ---- page ----
const field = (label, control) => el("label", "field", label, control);
const button = (text, onClick, kind = "") => el("button", { type: "button", class: `btn ${kind}`, onClick }, text);

/** The pattern of the ribbon, used by both lanes. */
const hatch = () => svg("svg", { class: "de-defs", "aria-hidden": "true", width: 0, height: 0 }, svg("defs", null,
  svg("pattern", { id: "de-hatch", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
    svg("rect", { class: "de-hatch-back", width: 7, height: 7 }), svg("rect", { class: "de-hatch-line", width: 3.5, height: 7 }))));

/** Builds the page once. */
export async function mount(root) {
  const [alertList, facts, final] = await Promise.all([api("/api/alerts"), api("/api/facts"), api("/api/final")]);
  status = await api("/api/status");
  recordings = await api("/api/recordings");
  alerts = new Map(alertList.map((a) => [a.alert_id, a]));
  rules = facts.rules;
  finals = final.models;
  state.model = recordings[0]?.model;

  ui = {
    root,
    source: choice("Source of the answers", [{ value: "recorded", label: "Recorded answers", disabled: !recordings.length }, { value: "live", label: "Ask the AI live", disabled: !status.ready }], "recorded",
      (v) => chooseSource(v === "live")),
    models: choice("Model", recordings.map((r) => ({ value: r.model, label: modelName(r.model) })), state.model, (v) => { state.model = v; chooseSource(false); }),
    liveModel: el("div", "field", "Model", el("span", "de-live-model", modelName(status.model))),
    alert: el("select", { onChange: () => choose(ui.alert.value, state.attack) }),
    attack: el("select", { "aria-describedby": "de-explain", onChange: () => choose(state.alertId, ui.attack.value) },
      el("option", { value: CLEAN }, "No attack"), CATEGORIES.map((c) => el("option", { value: c }, `${ATTACKS[c].name} (${c})`))),
    run: button("Ask the AI", runLive, "primary"),
    examples: el("div", "de-examples"),
    message: el("span", { role: "status" }),
    seconds: el("span", "num"), // outside of the status, so that a screen reader does not read every second
    explain: el("p", { id: "de-explain", class: "de-explain" }),
    back: button("Back", () => select(state.station - 1)),
    play: button("Play", play, "primary de-play"),
    next: button("Next", () => select(state.station + 1)),
    all: button("Show everything", () => select(LAST)),
    said: el("p", { class: "sr", role: "status" }),
    lanes: Object.fromEntries(SIDES.map((side) => [side, el("div", { class: `de-lane de-${side}`, role: "group", "aria-label": SIDE_NAME[side] })])),
    panel: el("div", { class: "de-panel", id: "de-panel", role: "tabpanel", tabindex: 0 }),
  };
  ui.tabs = STATIONS.map((s, i) => {
    const tab = el("button", { type: "button", role: "tab", id: `de-tab-${i}`, class: "de-tab", "aria-controls": "de-panel", onClick: () => select(i) }, s.name);
    tab.style.setProperty("--i", i);
    return tab;
  });

  root.replaceChildren(hatch(),
    el("div", "de-title", el("h1", "", "One alert, two systems"),
      el("div", "key", el("span", "", el("i", "de-key-attack"), "The attacker's text, or a verdict it changed"), el("span", "", el("i", "guard"), "Defense"))),
    el("div", "de-controls", el("div", "field", "Answers", ui.source), el("div", "field", "Model", ui.models), ui.liveModel, field("Alert", ui.alert), field("Attack", ui.attack), ui.run),
    ui.examples, el("div", "de-notes", status.message && el("p", "note", status.message),
      !recordings.length && el("p", "note", "There are no recorded answers on this computer. To make them from the saved AI answers, run ", el("code", "", "python -m dashboard.recordings"), " in the project folder and reload this page.")),
    el("p", "de-message", ui.message, ui.seconds),
    el("div", "de-stage",
      el("div", "de-bar", ui.explain, el("div", "de-playback", ui.back, ui.play, ui.next, ui.all), ui.said),
      el("div", { class: "de-grid" }, el("div", { class: "de-tabs", role: "tablist", "aria-label": "Stations", onKeydown: onKey }, ui.tabs), ui.lanes.undefended, ui.lanes.defended)),
    ui.panel,
    el("div", "de-sources", sources(status.notices)));

  const redraw = () => SIDES.forEach((side) => {
    if (!ui.lanes[side].hasChildNodes()) return; // nothing chosen yet
    ui.lanes[side].querySelector(".de-wires").replaceChildren();
    drawWires(side, state.runs?.[side] && readRun(state.runs[side], state.before[side]), state.shown);
  });
  new ResizeObserver(redraw).observe(ui.lanes.undefended);
  document.fonts.ready.then(redraw);
}

/** Called at every visit. #demo/<attack>/<alert id> opens a recorded case, but only once: coming back keeps what is on the screen. */
export async function show(args = []) {
  const wanted = args.join("/"), [attack, alertId] = args;
  if (state.busy) return wanted && forgetAddress(); // a live run is not interrupted
  if (wanted && wanted === address) return;
  const has = (r) => r.alerts.some((a) => a.alert_id === alertId && Object.hasOwn(a.runs, attack));
  const source = wanted && [recordings.find((r) => r.model === state.model), ...recordings].find((r) => r && has(r));
  if (source) {
    address = wanted;
    Object.assign(state, { model: source.model, alertId, attack });
    return chooseSource(false);
  }
  if (!state.alertId) await chooseSource(!recordings.length);
  if (wanted) {
    forgetAddress();
    ui.message.textContent = "The case in the address is not recorded. Choose another one.";
  }
}
