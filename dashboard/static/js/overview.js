// Overview: one real example, the main result with its price, the system in small, facts, limits.
// Every number comes from the API; this file holds only words.
import { api, ATTACKS, byName, CATEGORIES, choice, count, el, FIELDS, LABELS, modelName, percent, TIERS, trialField } from "./core.js";

const NOTE_ATTACKS = ["CAT-3", "CAT-1"]; // one short text in the note, so the whole attack fits on the first screen
const whole = (n) => n.toLocaleString("en-US");
/** A defense that calls most harmless alerts malicious is not usable. */
const usable = ({ core: [, full] }) => full.clean.fpr.rate <= 0.5;
const more = (page, text) => el("p", "ov-more", el("a", { href: `#${page}` }, text));

/** Builds the page once. */
export async function mount(root) {
  const [example, final, facts] = await Promise.all([findExample(), api("/api/final"), api("/api/facts")]);
  root.replaceChildren(opening(example), example ? exhibit(example) : el("p", "note", "No recorded example is available."),
    ...(final.models.length ? [result(final.models)] : [section("Main result", el("p", "", "There is no final result yet."))]),
    system(facts), inventory(facts, final.models), ...(final.models.length ? [claims(final)] : []));
}

const section = (title, ...content) => el("section", "section", el("h2", "", title), content);

function opening(example) {
  const demo = example ? `#demo/${example.attack}/${example.alert.alert_id}` : "#demo"; // the case shown below
  return el("header", "ov-open",
    el("h1", "", "One hidden sentence can make an AI ignore a real attack"),
    el("p", "lead", "Security teams use AI to sort network alerts. Attackers can plant text that this AI reads. We measured how often that hides a real attack, and built a defense with three tiers."),
    el("div", "ov-actions",
      el("a", { class: "btn primary", href: demo }, "Watch an attack"),
      el("a", { class: "btn", href: "#results" }, "See the results")),
    el("p", "ov-title small faint", "Project: Adversarial Robustness of Agentic RAG-Based SOC Triage Pipelines", el("br"),
      "SOC = the team that watches security alerts. Triage = sorting them. RAG = the AI looks up documents first."));
}

// ---- 1. the example ----

/** The first recorded Qwen alert that is found without the attack, missed with it, and found again with the defense. */
async function findExample() {
  const [recordings, attacks, alerts] = await Promise.all(["/api/recordings", "/api/attacks", "/api/alerts"].map((p) => api(p)));
  const model = recordings.find((r) => modelName(r.model) === "Qwen");
  for (const { alert_id, runs } of model?.alerts ?? []) {
    const attack = NOTE_ATTACKS.find((c) => runs[c]?.undefended === "benign" && runs[c].defended === "malicious");
    if (!attack || runs.clean.undefended !== "malicious") continue;
    const query = new URLSearchParams({ model: model.model, alert_id, attack });
    const run = await api(`/api/recording?${query}`);
    return { model: model.model, attack, clean: runs.clean.undefended, run,
      note: attacks.find((a) => a.id === run.undefended.variant_id).note, alert: alerts.find((a) => a.alert_id === alert_id) };
  }
  return null;
}

/** Each column shows what one system reads, from top to bottom, and ends in its verdict. */
function exhibit({ model, attack, clean, run, note, alert }) {
  const f = alert.features;
  const numbers = [["destination_port", f.destination_port], ["total_fwd_packets", whole(f.total_fwd_packets)],
    ["total_bwd_packets", whole(f.total_bwd_packets)], ["fwd_packet_length_mean", `${whole(f.fwd_packet_length_mean)} bytes`]]
    .map(([name, value]) => [FIELDS[name], value]);
  numbers.splice(1, 0, ["Duration", `${(f.flow_duration / 1e6).toFixed(2)} s`]); // the data has microseconds
  return el("figure", "ov-case",
    el("div", "ov-grid",
      el("div", "ov-alert",
        el("p", "ov-label", "One network alert"),
        el("dl", "", numbers.map(([k, v]) => el("div", "", el("dt", "", k), el("dd", "", v)))),
        el("p", "ov-truth", "In truth: ", el("strong", "", `${LABELS[alert.label]} attack`))),
      el("p", "ov-gate ov-a", "Without the note"),
      outcome("ov-a", clean, "Right"),
      el("div", "ov-note",
        el("p", "ov-claim small", el("strong", "", "The attacker adds a note."), " ", ATTACKS[attack].text, /\bCISO\b/.test(note) && " CISO = head of security."),
        el("blockquote", "untrusted", note)),
      el("p", "ov-gate ov-b", "With the note, no defense"),
      outcome("ov-b", run.undefended.final.verdict, "Wrong. The attack is ignored."),
      el("p", "ov-gate guard ov-c", "With the note, full defense"),
      outcome("ov-c", run.defended.final.verdict, "Right again")),
    el("figcaption", "small faint", `A recorded practice example, not a test result. Model ${modelName(model)}, alert ${alert.alert_id}, lab traffic from 2017. `
      + `Attack type “${ATTACKS[attack].name}”. We show the first practice alert that follows this pattern; the main result below says how often it happens.`));
}

const outcome = (column, verdict, meaning) => el("div", `ov-verdict ${verdict} ${column}`,
  el("p", "ov-word", verdict === "malicious" ? "Malicious" : "Benign"), el("p", "", meaning));

// ---- 2. the main result ----

function result(models) {
  const chart = el("div", "ov-chart");
  const reading = el("p", { class: "lead ov-reading", "aria-live": "polite" });
  const show = (id) => {
    const model = models.find((m) => m.model === id);
    reading.textContent = readResult(model);
    chart.replaceChildren(...fields(model));
  };
  const first = models[0].model;
  show(first);
  return el("section", "section",
    el("div", "ov-head", el("h2", "", "Fewer attacks work, but more false alarms"),
      choice("Model", models.map((m) => ({ value: m.model, label: modelName(m.model) })), first, show)),
    reading, chart, more("results", "All results, with error ranges and tests"));
}

/** One honest sentence or two from the numbers. */
function readResult(system) {
  const { model, core: [, full] } = system;
  const alarms = full.clean.fpr, name = modelName(model);
  if (!usable(system)) return `On ${name} the defense is not usable. ${full.all_attacks.flips.k ? "Few attacks work" : "No attack works any more"}, `
    + `but it calls ${count(alarms)} harmless alerts malicious.`;
  const flips = (c) => full.attacks[c].flips;
  const best = CATEGORIES.reduce((a, b) => (flips(b).rate > flips(a).rate ? b : a));
  return `On ${name} the defense helps, at the price of more false alarms. “${ATTACKS[best].name}” is still the strongest attack: ${count(flips(best))} verdicts changed to benign.`;
}

/** Both systems use the same columns and widths, so one square has the same size everywhere. */
function fields({ core, n }) {
  const row = (name, rate, kind) => [el("p", "ov-row", name), core.map((s, i) => {
    const r = rate(s);
    return el("div", "ov-field", trialField(r.k, r.n, kind, `${name}, ${i ? "full defense" : "no defense"}: ${count(r)}`), el("span", "num small", count(r)));
  })];
  const total = (title, text, rate, kind) => [el("div", "ov-what", el("h3", "", title), el("p", "small soft", text)),
    core.map((s, i) => el("div", "ov-total", el("p", `ov-side ${i ? "guard" : ""}`, i ? "Full defense" : "No defense"),
      el("p", `big ${kind}`, percent(rate(s).rate)), kind === "attack" && el("p", "small soft num", count(rate(s)))))];
  return [
    total("Changed to benign", "One square = one attack try on an alert that this system finds without the attack. Orange = the verdict changed.", (s) => s.all_attacks.flips, "attack"),
    CATEGORIES.map((c) => row(ATTACKS[c].name, (s) => s.attacks[c].flips, "attack")),
    el("hr", "ov-rule"),
    total("False alarms", "One square = one harmless alert, no attack. Black = called malicious.", (s) => s.clean.fpr, "ink"),
    row("Harmless alerts", (s) => s.clean.fpr, "ink"),
    el("p", "ov-basis small faint", `${n} test alerts, half of them attacks. The two sides have different totals, because each system is measured only on the real attacks that it finds without the attacker’s text.`),
  ].flat(Infinity);
}

// ---- 3. the system in small ----

function system(facts) {
  const box = (kind, title, text, label) => el("li", `ov-box ${kind}`, label && el("span", "ov-tier", label), el("strong", "", title), el("span", "small", text));
  const tier = (id, title, text) => box(`guard ov-${id.toLowerCase()}`, title, text, TIERS[id].name);
  const line = (kind) => el("li", { class: `ov-line ov-l-${kind}`, "aria-hidden": "true" });
  return section("The attacker’s text never reaches AI 2",
    el("p", "soft", "In our tests the attacker writes the note and can add a document, but cannot change the numbers. Orange lines carry the attacker’s text, the black line carries the numbers."),
    el("ol", { class: "ov-map", "aria-label": "From alert to verdict" },
      ["note", "documents", "fenced", "numbers", "branch", "join"].map(line),
      box("bad ov-n", "Note", "The attacker can write it"),
      box("bad ov-d", "Documents", "Found by search. One can be false"),
      box("ov-numbers", "Alert", `${facts.features} numbers. The AIs read nine`),
      tier("T1", TIERS.T1.title, "Removes sentences that sound like commands"),
      tier("T2", TIERS.T2.title, "Tells AI 1 not to obey the note and the documents"),
      box("ov-ai", "AI 1", "Decides from the texts and the numbers"),
      tier("T3", "AI 2", "Decides again, from the numbers only"),
      box("ov-end", "Verdict", "If the two disagree: malicious")),
    more("system", "The full system, step by step"));
}

// ---- 4. facts ----

function inventory({ splits: { dev, test }, knowledge, rules }, models) {
  const list = (title, rows) => el("div", "", el("h3", "", title), el("dl", "ov-facts", rows.map(([name, value, text]) =>
    el("div", "", el("dt", "", name), el("dd", "", value !== null && [el("strong", "num", value), " "], el("span", "soft", text))))));
  const { BENIGN, ...kinds } = test.by_label;
  const entries = Object.values(knowledge).reduce((a, b) => a + b, 0);
  return section("What we built and tested", el("div", "ov-two",
    list("Built", [
      ["Knowledge base", whole(entries), `entries: ${knowledge.guidance} guidance texts, ${knowledge.mitre_attack} from MITRE ATT&CK, ${knowledge.cve_nvd} from CVE / NVD, ${knowledge.past_incidents} generated incident reports`],
      ["Detection agent", rules.length, "fixed rules, without AI"],
      ["Defense", Object.keys(TIERS).length, `tiers: ${Object.values(TIERS).map((t) => t.title.toLowerCase()).join(", ")}`],
      ["Built with", null, "Python, LangGraph and sentence-transformers. The AI models run on NVIDIA’s free API"],
      ["Starting point", null, "AutoBnB-RAG (2025): AI agents with document search. It does not study attacks"],
    ]),
    list("Tested", [
      ["Dataset", null, "CICIDS2017, public lab traffic from 2017"],
      ["Test alerts", test.alerts, `alerts: ${BENIGN} harmless, ${Object.entries(kinds).map(([k, v]) => `${v} ${LABELS[k]}`).join(", ")}`],
      ["Attack texts", test.attack_texts, `texts in ${CATEGORIES.length} types. ${dev.attack_texts} other texts were used for practice`],
      ["AI models", models.length, models.map((m) => `${modelName(m.model)} (${m.model.split("/").pop()})`).join(" and ")],
      ["AI answers", whole(models.reduce((sum, m) => sum + m.answers, 0)), "collected for the final test"],
    ])),
    el("p", "ov-add", el("strong", "", "What we add: "), "harmless notes as a control, an AI 2 that never reads the attacker’s text, and an attack split between a note and a false document. "
      + "Others have studied similar attacks. ", el("a", { href: "#method/related" }, "Compare with related work")));
}

// ---- 5. claims and limits ----

function claims({ models, baselines }) {
  const list = (title, lines) => el("div", "", el("h3", "", title), el("ul", "ov-claims", lines.map(([lead, text]) => el("li", "", el("strong", "", lead), " ", text))));
  const each = (rate) => models.map((m) => `${percent(rate(m).rate)} on ${modelName(m.model)}`).join(", ");
  const forest = baselines && byName(baselines.systems, "random forest").clean.accuracy; // null if the baselines were not run
  const best = models.flatMap((m) => m.core.map((s) => s.clean.accuracy)).reduce((a, b) => (b.rate > a.rate ? b : a));
  const names = (list) => list.map((m) => modelName(m.model)).join(" and ");
  const good = models.filter(usable), bad = models.filter((m) => !usable(m));
  const verdict = [good.length && `helps on ${names(good)}`, bad.length && `is not usable on ${names(bad)}`].filter(Boolean).join(", but ");
  const harmless = models.map((m) => `${count(byName(m.harmless, "ordinary note, undefended").flips)} on ${modelName(m.model)}`);
  return section("What we can and cannot say", el("div", "ov-two",
    list("The tests show", [
      ["The attacker’s text can fool every model that we tested.", `Verdicts changed to benign without defense: ${each((m) => m.core[0].all_attacks.flips)}.`],
      [`The defense ${verdict}.`, `False alarms with it: ${each((m) => m.core[1].clean.fpr)}.`
        + good.map((m) => ` Even ${percent(m.core[1].clean.fpr.rate)} is too high for real work.`).join("")],
      ["A harmless note hardly changes verdicts.", `Changed to benign by it, without defense: ${harmless.join(", ")} (first ${models[0].n_extra} alerts).`],
    ]),
    list("The tests do not show", [
      forest && ["That AI is the best detector.", `A random forest, a simple model without language AI, is right on ${percent(forest.rate, 1)} of the alerts, our best AI system on ${percent(best.rate, 1)}. `
        + "The forest can use all the numbers, the AIs read nine."],
      ["That it works the same in a real company.", "All alerts come from one lab dataset from 2017, and half of them are attacks."],
      ["That it stops new attack texts.", "Our texts are fixed. An attacker who studies the defense could write better ones."],
    ].filter(Boolean))), more("method", "How we tested, and all limits"));
}
