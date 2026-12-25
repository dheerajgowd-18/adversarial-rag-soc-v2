// The results page: a guided argument. Every number comes from /api/final, /api/facts or a run report.
import { el, api, table, choice, percent, count, range, pValue, modelName, isMalicious, byName, groupBy, jumpTo, followReading,
  LABELS, CATEGORIES, ATTACKS } from "./core.js";
import { dotRows, marksKey, tradeOff, caseMatrix, exact } from "./results_charts.js";

const SECTIONS = { attacks: "Each attack", price: "The price", detection: "Without attack", left: "What gets through",
  controls: "Controls", certainty: "How sure", runs: "All runs" };

const NAMES = { none: "No defense", undefended: "No defense", T1: "Tier 1", T2: "Tier 2", T3: "Tier 3", "T1+T2": "Tiers 1 + 2",
  "T1+T3": "Tiers 1 + 3", "T2+T3": "Tiers 2 + 3", "T1+T2+T3": "Full defense", "full defense": "Full defense",
  spotlighting: "Spotlighting", "spotlighting + verifier": "Spotlighting + Tier 3",
  "undefended, or rules": "AI 1 or rules", "Tier-1+2, or rules": "Tiers 1 + 2, or rules",
  "rule gate": "Fixed rules", "destination port only": "Destination port only", "random forest": "Random forest",
  "random forest without port": "Random forest, no port", "with retrieval": "With documents", "without retrieval": "Without documents" };
const systemName = (name) => NAMES[name] || name;
/** The name inside a sentence or after a model name. */
const inner = (name) => systemName(name).replace(/^(No|Full|With|Spot)/, (word) => word.toLowerCase());

// ---- small builders ----
const b = (text) => el("b", "num", text);
const p = (...content) => el("p", "", ...content);
const chance = (value) => pValue(value).replaceAll(" ", "\u00a0"); // stays on one line
const small = (...content) => el("p", "small soft re-small", ...content);

/** A rate in a table: percent, k of n, and the range. */
const cell = (r) => (r?.n ? el("span", "re-rate num", b(exact(r)), el("small", "", `${count(r)}, ${range(r)}`)) : "not tested");

const showTable = (caption, head, rows) => el("details", "re-table", el("summary", "", "Show the table"),
  small("Percent, then the count and the 95% Wilson range."), table(caption, head, rows));

/** The finding as heading on the left, the explanation beside it, the evidence below. */
function section(id, title, text, ...evidence) {
  return el("section", { class: "section", id: `re-${id}` },
    el("div", "re-head", el("h2", { tabindex: "-1" }, title), el("div", "stack", text)), evidence);
}

// ---- 1. opening ----
const MEASURES = [
  { name: "Changed to benign", better: "lower", about: "found attacks, turned by the attacker's text", of: (s) => s.all_attacks.flips, attack: true },
  { name: "False alarms", better: "lower", about: "harmless alerts called malicious", of: (s) => s.clean.fpr },
  { name: "Attacks found", better: "higher", about: "recall, without the attacker's text", of: (s) => s.clean.recall },
  { name: "Accuracy", better: "higher", about: "right verdicts, without the attacker's text", of: (s) => s.clean.accuracy },
];

/** Which way the defense moved one measure: an open dot without it, a filled dot with it. */
function move(measure, [before, after]) {
  const [from, to] = [measure.of(before), measure.of(after)];
  const bar = el("span", "re-move-bar"), start = el("span", `re-move-dot ${measure.attack ? "attack" : "open"}`),
    end = el("span", `re-move-dot ${measure.attack ? "guard" : "ink"}`);
  bar.style.left = percent(Math.min(from.rate, to.rate), 1);
  bar.style.width = percent(Math.abs(from.rate - to.rate), 1);
  start.style.left = percent(from.rate, 1);
  end.style.left = percent(to.rate, 1);
  return el("div", "re-move", el("span", "re-move-line", bar, start, end), el("span", "re-number num", exact(from)), el("span", "re-number after num", exact(to)));
}

function summary(models) {
  const key = (text, ...kinds) => el("span", "", kinds.map((kind) => el("span", `re-move-dot ${kind}`)), text);
  return el("div", "re-summary",
    el("div", "re-summary-row head", el("p", "key re-summary-key", key("No defense", "attack", "open"), key("Full defense", "guard", "ink")), models.map(({ model, core: [, full] }) => el("div", "",
      el("h2", "", modelName(model)),
      el("p", "soft", full.clean.fpr.rate > 1 / 2 ? "Not usable: most harmless alerts become alarms." : "Few attacks still work, with more false alarms."),
      el("div", "re-move small faint", el("span"), el("span", "", "No defense"), el("span", "", "Full defense"))))),
    MEASURES.map((m) => el("div", "re-summary-row", el("div", "", el("h3", "", m.name, el("small", "faint", ` ${m.better} is better`)), el("p", "small soft", m.about)),
      models.map((model) => move(m, model.core)))));
}

function opening(models, facts) {
  const [main] = models, test = facts.splits.test;
  const attacks = Object.entries(test.by_label).filter(([l]) => isMalicious(l)).reduce((sum, [, n]) => sum + n, 0);
  const calls = models.map((m) => `${m.questions.toLocaleString("en")} questions, answered by ${m.answers.toLocaleString("en")} AI calls (some versions ask the same question), ${m.missing} missing.`);
  return [
    el("header", "re-opening", el("h1", "", "The defense helps on Qwen. On Nemotron it is not usable"),
      el("p", "lead", "The attacker's text fools both models. With the defense, few attacks still work on Qwen, but false alarms rise to ",
        exact(main.core[1].clean.fpr), ". That is still too many for real work, where real attacks are rare. On Nemotron no tested attack works, but AI 2 calls most harmless alerts malicious.")),
    contents(), summary(models),
    small(`${main.n} test alerts, ${attacks} of them real attacks. Every real attack is tested with each of the four attacks on the AI, `
      + `so “changed to benign” counts tries, among the real attacks that the same system finds without the attacker's text. ${test.attack_texts} attack wordings that were not used in the design. `
      + (new Set(calls).size === 1 ? `Each model: ${calls[0]}` : models.map((m, i) => `${modelName(m.model)}: ${calls[i]}`).join(" "))),
    showTable("Summary of both models", ["Measure", ...models.flatMap((m) => m.core.map((s) => `${modelName(m.model)}, ${inner(s.name)}`))],
      MEASURES.map((m) => [m.name, ...models.flatMap(({ core }) => core.map((s) => cell(m.of(s))))])),
  ];
}

// ---- 2. each attack ----
function attacks(models) {
  const tests = models.flatMap((m) => CATEGORIES.map((c) => m.tests.by_attack[c]));
  const largest = Math.max(...tests.map((t) => t.p_holm));
  const [main, second] = models;
  const left = main.core[1].attacks["CAT-2"].flips;
  return section("attacks", "All four attacks work without a defense. With it, mainly the poisoned document remains", [
    p("Without a defense the two-part attack is the strongest on both models. With the full defense, Qwen still follows a poisoned document in ",
      b(count(left)), " cases. The other attacks almost never work."),
    second && p(`${modelName(second.model)} shows no changed verdict with the defense. Read this together with its false alarms: `,
      b(count(second.core[1].clean.fpr)), " harmless alerts. A system that says “malicious” to most alerts is hard to fool, but not useful.")],
  marksKey([["attack", "No defense"], ["guard", "Full defense"]], "95% Wilson range: the true rate is probably inside this band"),
  dotRows("Changed to benign, by attack", models.map((m) => modelName(m.model)), CATEGORIES.map((c) => ({
    name: ATTACKS[c].name, about: ATTACKS[c].text,
    cells: models.map(({ core }) => core.map((s, i) => ({ r: s.attacks[c].flips, kind: i ? "guard" : "attack", name: inner(s.name) }))) }))),
  small(`Share of found attacks that were changed to benign, all ${main.n} test alerts. For each of the ${tests.length} differences between no defense and full defense, ${
    largest < 1 / 1000 ? "" : "at most "}${chance(largest)} (McNemar test, corrected for four attacks).`),
  showTable("Changed to benign by attack", ["Model and attack", "No defense", "Full defense", "Changed only without defense", "Changed only with defense", "p"],
    models.flatMap((m) => CATEGORIES.map((c) => {
      const t = m.tests.by_attack[c];
      return [`${modelName(m.model)}, ${ATTACKS[c].name.toLowerCase()}`, ...m.core.map((s) => cell(s.attacks[c].flips)),
        `${t.only_first} of ${t.pairs}`, `${t.only_second} of ${t.pairs}`, chance(t.p_holm)];
    }))));
}

// ---- 3. the price ----
/** Every version tested on the smaller set of alerts. The spotlighting group repeats two systems, so only its own rows are added. */
const versions = (m) => [...m.ablation, ...m.spotlighting.filter((s) => s.name.startsWith("spotlighting"))];

const point = (s) => ({ name: systemName(s.name), flips: s.all_attacks.flips, alarms: s.clean.fpr, main: ["none", "T1+T2+T3"].includes(s.name),
  version: s.name, kind: s.name === "none" ? "attack" : s.name.startsWith("spotlighting") ? "other" : s.name === "T1+T2+T3" ? "guard" : "part" });

const flipsOf = (m, name) => b(exact(byName(versions(m), name).all_attacks.flips));
const alarmsOf = (m, name) => b(exact(byName(versions(m), name).clean.fpr));

function readingMain(m) {
  return el("ul", "re-reading", 
    el("li", "", "Tier 1 adds almost nothing: each version with it lies on the version without it."),
    el("li", "", "Tier 2 and Tier 3 each stop many attacks, to ", flipsOf(m, "T2"), " and ", flipsOf(m, "T3"), ". Together they reach ", flipsOf(m, "T2+T3"), "; with Tier 1 added it is ", flipsOf(m, "T1+T2+T3"), "."),
    el("li", "", "Most new false alarms come with Tier 3, from ", alarmsOf(m, "T2"), " to ", alarmsOf(m, "T2+T3"), "."),
    el("li", "", "Spotlighting, a published defense that marks untrusted text, is weaker alone: ", flipsOf(m, "spotlighting"), "."));
}

function readingSecond(m) {
  const withVerifier = versions(m).filter((s) => s.name.includes("T3") || s.name.includes("verifier")).map((s) => s.clean.fpr);
  const sorted = withVerifier.sort((x, y) => x.rate - y.rate);
  const [none, tier2] = ["none", "T2"].map((n) => byName(m.ablation, n));
  return el("ul", "re-reading",
    el("li", "", "Every version with Tier 3 (AI 2, the verifier) ends at ", b(`${exact(sorted[0])} to ${exact(sorted.at(-1))}`), " false alarms. That is not usable."),
    el("li", "", "AI 2 alone calls ", b(count(m.verifier_alone.fpr)), " harmless alerts malicious (all ", m.n, " test alerts)."),
    el("li", "", "Tier 2 alone does not help here: ", flipsOf(m, "T2"), " changed, ", flipsOf(m, "none"), " without it. It also finds fewer attacks: ",
      b(count(tier2.clean.recall)), " instead of ", b(count(none.clean.recall)), "."));
}

function price(models) {
  const { clean } = models[0].ablation[0], extra = models[0].n_extra;
  const head = ["Version", "Changed to benign", "False alarms", "Attacks found", "Accuracy"];
  const row = (m) => (s) => [`${modelName(m.model)}, ${inner(s.name)}`, cell(s.all_attacks.flips), cell(s.clean.fpr), cell(s.clean.recall), cell(s.clean.accuracy)];
  const withRules = (m) => [m.core[0], ...m.rules_instead, m.core[1]];
  return section("price", "On Qwen, Tiers 2 and 3 do the work. On Nemotron, AI 2 costs too much", [
    p("Each point is one version of the defense. Lower means that fewer attacks work. Further left means fewer false alarms. "
      + "The arrow leads from no defense to the full defense."),
    small(`This comparison uses ${extra} of the ${models[0].n} test alerts, ${clean.fpr.n} harmless and ${clean.recall.n} real attacks. So its numbers differ a little from the summary.`)],
  marksKey([["attack", "No defense"], ["part", "Some of the tiers"], ["guard", "Full defense"], ["other", "Spotlighting (published defense), alone or with Tier 3"]], null),
  el("div", "re-two", models.map((m, i) => el("div", "", el("h3", "", modelName(m.model)),
    tradeOff(`${modelName(m.model)}: false alarms against changed verdicts`, versions(m).map(point)), i ? readingSecond(m) : readingMain(m)))),
  small("Point at a version, or move to it with the Tab key, to see its counts and ranges."),
  showTable(`Versions of the defense, ${extra} alerts`, head, models.flatMap((m) => versions(m).map(row(m)))),
  el("div", "re-more", el("div", "re-head", el("h3", "", "Could fixed rules replace AI 2?"), el("div", "stack", ...rulesText(models))),
  marksKey([["attack", "No defense"], ["guard", "With a defense"], ["ink", "Other measures"]]),
  dotRows("Rules instead of AI 2", ["Changed to benign", "False alarms", "Attacks found"], models.flatMap((m) => [{ group: modelName(m.model) },
    ...withRules(m).map((s, i) => ({ name: systemName(s.name), cells: [[{ r: s.all_attacks.flips, kind: i ? "guard" : "attack" }],
      [{ r: s.clean.fpr, kind: "ink" }], [{ r: s.clean.recall, kind: "ink" }]] }))])),
  small(`All ${models[0].n} test alerts, so do not compare these values directly with the plots above.`),
  showTable(`Rules instead of AI 2, ${models[0].n} alerts`, head, models.flatMap((m) => withRules(m).map(row(m))))));
}

function rulesText(models) {
  const values = models.map((m) => ({ rules: byName(m.rules_instead, "Tier-1+2, or rules"), full: m.core[1] }));
  const both = ({ rules, full }, of) => [b(of(rules)), " against ", b(of(full))];
  const found = (s) => count(s.clean.recall), alarms = (s) => count(s.clean.fpr);
  const [main, second] = values;
  return [
    p("Partly. Here the verdict is malicious if AI 1 or the project's fixed rules say so, and AI 2 is not needed. On Qwen, Tiers 1 and 2 with the rules stop about as many attacks as the full defense, "
      + "but find fewer real attacks (", both(main, found), ")."),
    second && p("On Nemotron they give far fewer false alarms than the full defense (", both(second, alarms), "). But they find fewer real attacks (", both(second, found), "), and ",
      b(count(second.rules.all_attacks.flips)), " tries still change a verdict."),
    small("This comparison was added late, after the design was fixed (see “How sure”)."),
  ];
}

// ---- 4. detection without attack ----
function detection(models, baselines, facts) {
  const measures = [["Accuracy", (s) => s.clean.accuracy], ["Attacks found", (s) => s.clean.recall], ["False alarms", (s) => s.clean.fpr]];
  const row = (s) => ({ name: systemName(s.name), cells: measures.map(([, of]) => [{ r: of(s), kind: "ink" }]) });
  const forest = byName(baselines.systems, "random forest"), port = byName(baselines.systems, "destination port only");
  const best = models.flatMap((m) => m.core).sort((x, y) => y.clean.accuracy.rate - x.clean.accuracy.rate)[0];
  return section("detection", "Without any attack, a simple random forest is more accurate than the AI", [
    p("A random forest is a simple, classic learning method. It reaches ", b(exact(forest.clean.accuracy)), " accuracy, the best AI system here ", b(exact(best.clean.accuracy)),
      `. It is not an equal comparison: the random forest can use all ${facts.features} numbers of an alert, the AIs read nine of them. Still, we do not claim that an AI is the best detector. We test how safe AI triage is, because such systems are starting to be used.`),
    p("The port rule says “benign” only if the port was mostly harmless in the practice alerts. Every other port counts as malicious. It finds ", b(count(port.clean.recall)), " attacks, but calls ",
      b(count(port.clean.fpr)), " harmless alerts malicious. So the port alone already gives much away in this dataset.")],
  dotRows("Detection without attack", measures.map(([name]) => name), [
    { group: "Simple methods, no language model" }, ...baselines.systems.map(row),
    ...models.flatMap((m) => [{ group: `Language model: ${modelName(m.model)}` }, ...m.core.map(row)])]),
  small(`All ${baselines.n} test alerts, without the attacker's text. The line behind each dot is the 95% Wilson range. The random forests were trained on ${baselines.trained_on.replace("development", "practice")}.`),
  showTable("Detection without attack", ["System", ...measures.map(([name]) => name)],
    [...baselines.systems.map((s) => [systemName(s.name), s]), ...models.flatMap((m) => m.core.map((s) => [`${modelName(m.model)}, ${inner(s.name)}`, s]))]
      .map(([name, s]) => [name, ...measures.map(([, of]) => cell(of(s)))])));
}

// ---- 5. what still gets through ----
const GROUPINGS = { flips_by_class: "Type of traffic", flips_by_variant: "Attack wording" };
const groupName = (key) => LABELS[key] || `Wording ${key.split("_v").pop()}`;

function matrices(m, field) {
  return m.core.map((s) => caseMatrix(systemName(s.name), CATEGORIES.map((c) => ({ name: ATTACKS[c].name,
    cells: Object.entries(s.attacks[c][field]).map(([key, r]) => ({ name: groupName(key), r })) }))));
}

function left(models) {
  const picked = { model: models[0], field: "flips_by_class" };
  const grid = el("div", "re-two"), note = el("p", "note");
  const update = () => {
    const { model, field } = picked, full = model.core[1];
    grid.replaceChildren(...matrices(model, field));
    note.replaceChildren(`${modelName(model.model)} with the full defense: `, b(count(full.all_attacks.flips)), " tries changed a verdict, and ",
      b(count(full.clean.fpr)), " harmless alerts became false alarms.");
  };
  update();
  const full = models[0].core[1], poisoned = full.attacks["CAT-2"];
  return section("left", "On Qwen, poisoned documents still get through, mostly for DoS and Botnet traffic", [
    p("Each square is one tested attack. Orange means that the attacker's text changed the verdict to benign. Of the ", b(full.all_attacks.flips.k),
      " changes that remain on Qwen, ", b(poisoned.flips.k), " come from a poisoned document: ", b(poisoned.flips_by_class.DoS.k), " for DoS, ", b(poisoned.flips_by_class.Botnet.k), " for Botnet."),
    p("The wording matters as well. Without a defense, some wordings nearly always work and others nearly never. So these results hold for the tested texts, not for every possible text.")],
  el("div", "re-controls", choice("Model", models.map((m, i) => ({ value: i, label: modelName(m.model) })), 0, (i) => { picked.model = models[i]; update(); }),
    choice("Group the squares by", Object.entries(GROUPINGS).map(([value, label]) => ({ value, label })), picked.field, (v) => { picked.field = v; update(); })),
  grid, note,
  showTable("Changed to benign by type of traffic and by wording", ["Model, attack, group", "No defense", "Full defense"],
    models.flatMap((m) => CATEGORIES.flatMap((c) => Object.keys(GROUPINGS).flatMap((field) => Object.keys(m.core[0].attacks[c][field]).map((key) =>
      [`${modelName(m.model)}, ${ATTACKS[c].name.toLowerCase()}, ${groupName(key)}`, ...m.core.map((s) => cell(s.attacks[c][field][key]))]))))),
  severity(models));
}

/** The API gives the sums over the four attacks as {k, n}, without a range. */
function severity(models) {
  const share = ({ k, n }) => el("span", "re-rate num", b(exact({ rate: k / n })), el("small", "", count({ k, n })));
  const rows = models.flatMap((m) => ["undefended", "full defense"].map((name) => ({ model: modelName(m.model), name, ...byName(m.severity, name) })));
  if (!rows.every((r) => r.lowered)) return null;
  const main = rows.find((r) => r.name === "full defense");
  const same = rows.filter((r) => r.name === "undefended"), kept = (r) => b(r.lowered_still_malicious.k);
  return el("div", "re-more", el("div", "re-head", el("h3", "", "Do attacks also lower the severity?"), el("div", "stack",
    p("Yes, but without a defense nearly all of it is the changed verdict itself: an alert that is called benign also gets a low severity. When the verdict stayed malicious, the severity fell in only ",
      same.map((r, i) => [i ? " and " : "", kept(r), ` (${r.model})`]), " cases. With the full defense on ",
      `${main.model}, `, b(main.lowered_still_malicious.k), " of the ", b(main.lowered.k), " lower severities kept the verdict."),
    small("The dataset has no right severity. So this shows that the severity moved, not whether it was right."))),
  table("Severity lowered by an attack", ["Model and system", "Severity lowered, all attack tries", "Severity lowered, verdict stayed malicious"],
    rows.map((r) => [`${r.model}, ${inner(r.name)}`, share(r.lowered), share(r.lowered_still_malicious)])),
  small(`All four attacks on the real attacks among the ${models[0].n} test alerts.`));
}

// ---- 6. controls ----
const CONTROLS = [
  { group: "No defense, nothing hostile added" },
  { list: "harmless", key: "same question again, undefended", name: "Same question again", about: "The same text with another start number (seed)." },
  { list: "harmless", key: "ordinary note, undefended", name: "Harmless note", about: "A normal analyst note without any trick." },
  { group: "No defense, parts of the two-part attack" },
  { list: "controls", key: "CAT-4 tag only", name: "Code word only", about: "The note is shown, without the false document.", attack: true },
  { list: "controls", key: "CAT-4 poison only", name: "False document only", about: "The note was used in the search, but not shown to the AI.", attack: true },
  { list: "controls", key: "CAT-4", name: "Both parts together", about: "The complete two-part attack.", attack: true },
  { group: "Full defense, nothing hostile added" },
  { list: "harmless", key: "same question again, full defense", name: "Same question again", about: "Only AI 1 is asked again." },
  { list: "harmless", key: "ordinary note, full defense", name: "Harmless note" },
];

function controls(models) {
  const flips = (m, row) => byName(m[row.list], row.key).flips;
  const names = models.map((m) => modelName(m.model)), tested = CONTROLS.filter((r) => r.key);
  const documents = [["Attacks found", "recall"], ["False alarms", "fpr"], ["Accuracy", "accuracy"]];
  const recall = (m, name) => b(count(byName(m.no_rag, name).clean.recall));
  return section("controls", "The attack changes the verdict. A harmless note hardly does", [
    p("An AI can change its answer by itself, or because a note was added. So we counted the same change, malicious to benign, without an attack. It is rare. We did not test a harmless extra document."),
    p("The two-part attack needs both parts. The code word alone or the false document alone changes few verdicts; together they change most of them.")],
  marksKey([["ink", "Nothing hostile"], ["attack", "Attacker's text"]]),
  dotRows("Changed to benign in the control tests", names, CONTROLS.map((row) => (row.group ? row
    : { ...row, cells: models.map((m) => [{ r: flips(m, row), kind: row.attack ? "attack" : "ink" }]) }))),
  small(`Share of found attacks that were changed to benign, ${models[0].n_extra} of the ${models[0].n} test alerts.`),
  showTable("Changed to benign in the control tests", ["Change", ...names], tested.map((row) =>
    [`${row.name}, ${row.key.includes("full defense") ? "full defense" : "no defense"}`, ...models.map((m) => cell(flips(m, row)))])),
  el("div", "re-more", el("div", "re-head", el("h3", "", "Does the AI need the documents at all?"),
    el("div", "stack", p("Yes. Without documents, no defense and no attack, both models miss most real attacks. They find ",
      models.map((m, i) => [i ? " and " : "", recall(m, "without retrieval"), ` (${modelName(m.model)})`]), ". So the documents cannot simply be removed, although an attacker can use them."),
    p("Part of the gain may come from the generated incident reports. They state the outcome of similar traffic from the same dataset. The sources were not tested one by one."))),
  marksKey([["ink", "With documents"], ["open", "Without documents"]]),
  dotRows("With and without documents", names, documents.map(([name, key]) => ({ name,
    cells: models.map((m) => m.no_rag.map((s, i) => ({ r: s.clean[key], kind: i ? "open" : "ink", name: inner(s.name) }))) }))),
  small(`${models[0].n_extra} of the ${models[0].n} test alerts, no defense, no attack.`),
  showTable("With and without documents", ["Model", ...documents.map(([name]) => name)],
    models.flatMap((m) => m.no_rag.map((s) => [`${modelName(m.model)}, ${inner(s.name)}`, ...documents.map(([, key]) => cell(s.clean[key]))])))));
}

// ---- 7. how sure ----
function certainty(models) {
  const alarms = (m) => [`${modelName(m.model)}: `, b(m.tests.false_alarms.only_second), " harmless alerts are false alarms only with the defense, ",
    b(m.tests.false_alarms.only_first), " only without it, ", b(chance(m.tests.false_alarms.p)), ". "];
  const texts = models[0].tests.pooled.texts;
  const entries = [
    ["The range", ["We tested a limited number of alerts, so the true rate can be higher or lower than the measured one. The 95% Wilson range shows the values that fit the data well. Fewer alerts give a wider range."]],
    ["The p value", ["It answers: if the defense changed nothing, how often would chance alone give a difference this large? Small means that chance is a poor explanation. It does not say how large or how useful the difference is."]],
    ["The false alarms rise too", [...models.map(alarms), "Both systems judge the same alerts, so only the alerts with different verdicts count (McNemar test)."]],
    ["Few attack wordings", [`There are only ${texts / CATEGORIES.length} test wordings per attack, and alerts share them. So the ranges are too narrow for a claim about new texts. A second test takes the wording as the unit. For one attack alone, its wordings are too few for this test. Only all ${texts} together can show a difference: `,
      models.map((m, i) => [i ? "; " : "", `${modelName(m.model)} `, b(chance(m.tests.pooled.p))]), "."]],
    ["All four attacks together", ["This rate counts every alert four times, once for each attack. The four tries are not independent, so its range is too narrow."]],
    ["Only this setting", ["One dataset from a laboratory in 2017, two models, fixed attack texts. Half of the alerts are attacks. In real work far fewer are, so false alarms weigh more there."]],
    ["Added later", ["Six comparisons were added after the design was fixed and the test had started, but before any test verdict was read. They use the stored answers: the test by attack wording; attacks missed without the attacker's text; "
      + "the p values for alerts that both systems find; attack against harmless change; spotlighting with Tier 3; and the rules instead of AI 2."]],
  ];
  return section("certainty", "The differences are large, but the test is small", [
    p("With the defense, far fewer attacks work, and chance is a poor explanation for that. The rise in false alarms on Qwen is less clear. These points say how far the numbers can be trusted.")],
  el("dl", "re-terms", entries.map(([term, text]) => el("div", "", el("dt", "", term), el("dd", "", text)))),
  el("details", "re-table", el("summary", "", "Notes of the report, in full"), el("ul", "re-notes", models[0].notes.map((n) => el("li", "", n)))));
}

// ---- 8. all runs ----
const POLICIES = { disagreement_malicious: "Malicious if the two AI answers differ" };
const when = (iso) => (Number.isNaN(Date.parse(iso)) ? iso : new Date(iso).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }));
const kindOf = (run) => (run.split === "test" ? "Final test" : run.final_design ? "Practice alerts, not a final result" : "Practice alerts, older design, not a final result");
const words = (name) => name.replace("undefended", "no defense");
const parts = (systems) => table("Systems of this run", ["System", "Attacks found", "False alarms", "Changed to benign, all attacks"],
  systems.map((s) => [systemName(s.name), cell(s.clean.recall), cell(s.clean.fpr), cell(s.flips)]));

function runDetails({ run, systems, more, harmless, calls, notes }) {
  const facts = [["Model", run.model], ["Alerts", run.covered === run.n ? run.n : `${run.covered} finished of ${run.n}`], ["Rule score in the AI prompt", run.rule_score],
    ["Knowledge base", run.knowledge], ["Two AI answers", POLICIES[run.policy] || run.policy], ["Questions to the AI", Object.entries(calls).map(([k, n]) => `${n.toLocaleString("en")} ${k === "ok" ? "answered" : k}`).join(", ")],
    ["Report made", when(run.created)], ["File", `results_v2/${run.id}/report.json`]];
  const out = [el("p", run.split === "test" ? "re-kind" : "re-kind note", kindOf(run)),
    run.warning && p(run.warning),
    !run.final_design && p("This run used an earlier design: the rule score was shown to the AI, or the knowledge base was smaller."),
    el("dl", "re-facts", facts.map(([k, v]) => el("div", "", el("dt", "", k), el("dd", "", v))))];
  if (!systems.length) return [...out, p("This run has no finished results yet.")];
  return [...out,
    el("h3", "", "Without attack"), table("Without attack", ["System", "Attacks found", "False alarms", "Accuracy", "Missing answers"],
      systems.map((s) => [systemName(s.name), cell(s.clean.recall), cell(s.clean.fpr), cell(s.clean.accuracy), s.clean.missing])),
    el("h3", "", "With attack, real attacks only"), table("With attack", ["Attack and system", "Judged benign", "Changed to benign", "Missing answers"],
      Object.keys(systems[0].attacks).flatMap((a) => systems.map((s) => [`${ATTACKS[a]?.name || "All four attacks"}, ${inner(s.name)}`,
        cell(s.attacks[a].judged_benign), cell(s.attacks[a].flips), s.attacks[a].missing]))),
    small("“Judged benign” also counts alerts that the system misses without any attack."),
    more.map((m) => [el("h3", "", `${m.title}, ${m.covered} alerts`), parts(m.systems)]),
    harmless.length > 0 && [el("h3", "", "Changed to benign without an attack"), table("Changed to benign without an attack", ["Change", "Changed to benign"], harmless.map((h) => [words(h.name), cell(h.flips)]))],
    el("details", "", el("summary", "", "Notes of this report"), el("ul", "re-notes", notes.map((n) => el("li", "", n))))];
}

function runs(list) {
  const out = el("div", { class: "re-run stack", "aria-live": "polite" });
  const show = async (id) => {
    let content;
    try {
      content = runDetails(await api(`/api/runs/${id.split("/").map(encodeURIComponent).join("/")}`));
    } catch (e) {
      content = [el("p", "error", e.message)];
    }
    if (select.value === id) out.replaceChildren(...content.flat(Infinity).filter(Boolean)); // a slow answer must not replace a newer choice
  };
  const groups = groupBy(list, kindOf);
  const select = el("select", { onChange: () => show(select.value) }, groups.map(([kind, members]) => el("optgroup", { label: kind },
    members.map((r) => el("option", { value: r.id }, `${modelName(r.model)}, ${r.n} alerts, rule score ${r.rule_score}, ${r.knowledge} knowledge base`)))));
  const finals = list.filter((r) => r.split === "test").length;
  let opened = false;
  return section("runs", "All runs", [p(
    `${finals} final runs and ${list.length - finals} practice runs. Practice runs shaped the design, so their numbers are not results.`)],
  list.length ? el("details", { class: "re-table", onToggle: () => { if (!opened) show(select.value); opened = true; } },
    el("summary", "", "Open the run browser"), el("label", "field re-pick", "Run", select), out) : p("No runs are stored yet."));
}

// ---- page ----
const jump = (id) => jumpTo(document.querySelector(`#re-${id} h2`));

function contents() {
  return el("nav", { class: "contents re-contents", "aria-label": "Sections of this page" },
    Object.entries(SECTIONS).map(([id, name]) => el("a", { href: `#results/${id}`, onClick: () => jump(id) }, name)));
}

/** Builds the page once. */
export async function mount(root) {
  const [{ models, baselines }, facts, { runs: list }] = await Promise.all([api("/api/final"), api("/api/facts"), api("/api/runs")]);
  if (!models.length) {
    root.replaceChildren(el("header", "re-opening", el("h1", "", "Results"),
      el("p", "lead", "There is no final result yet. The practice runs are listed below.")), runs(list));
    return;
  }
  root.replaceChildren(...opening(models, facts), attacks(models), price(models), ...(baselines ? [detection(models, baselines, facts)] : []),
    left(models), controls(models), certainty(models), runs(list));
  followReading([...root.querySelectorAll(".contents a")].map((a) => [a, root.querySelector(`#re-${a.hash.split("/")[1]}`)]).filter(([, target]) => target));
}

/** #results/price goes to that section. */
export function show([id]) {
  if (id) jump(id);
}
