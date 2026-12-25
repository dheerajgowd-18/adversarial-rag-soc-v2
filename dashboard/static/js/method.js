// Method page: how the test was made, what changed against the proposal, and what the results cannot show.
// Every number comes from /api/facts and /api/final. Each section is one function that returns its content.
import { ATTACKS, CATEGORIES, FIELDS, LABELS, SOURCES, api, choice, count, el, modelName, percent, range, svg, table, tag, verdictTag } from "./core.js";

const SECTIONS = [
  ["data", "The data", data],
  ["measure", "How one attack is measured", measure],
  ["fair", "What makes the test fair", fairTest],
  ["compare", "Models and comparisons", comparisons],
  ["proposal", "Proposal and result", proposal],
  ["related", "Related work", relatedWork],
  ["limits", "Limits", limits],
  ["questions", "Questions and answers", questions],
  ["repeat", "Commands and sources", repeat],
];

/** Builds the page once. */
export async function mount(root) {
  const [facts, final, status, example] = await Promise.all([api("/api/facts"), api("/api/final"), api("/api/status"), recordedFlip()]);
  const page = { facts, models: final.models, main: final.models[0], simple: final.baselines, status, example };
  const contents = el("nav", { class: "me-contents", "aria-label": "On this page" }, el("ul", "", SECTIONS.map(([id, title]) =>
    el("li", "", el("a", { href: `#method/${id}`, onClick: () => goTo(id) }, title)))));
  root.replaceChildren(opening(page.facts), el("div", "me-body", contents, el("div", "me-text", SECTIONS.map(([id, title, build]) =>
    el("section", { class: "me-section", id: `me-${id}`, "aria-labelledby": `me-${id}-title` },
      el("h2", { id: `me-${id}-title`, tabindex: "-1" }, title), build(page))))));
  markCurrent(contents);
}

/** A saved practice run in which false authority in the note turned the verdict. Null if there is none. */
async function recordedFlip() {
  for (const { model, alerts } of await api("/api/recordings")) {
    const hit = alerts.find(({ label, runs }) => label !== "BENIGN" && runs.clean?.undefended === "malicious" && runs["CAT-3"]?.undefended === "benign");
    if (!hit) continue;
    const [clean, attacked] = await Promise.all(["clean", "CAT-3"].map((attack) => api(`/api/recording?${new URLSearchParams({ model, alert_id: hit.alert_id, attack })}`)));
    return { model, label: hit.label, clean: clean.undefended, attacked: attacked.undefended };
  }
  return null;
}

/** #method/limits opens the page at that section. */
export function show([id]) {
  if (id) goTo(id);
  else window.scrollTo(0, 0);
}

function goTo(id) {
  const title = document.getElementById(`me-${id}-title`);
  title?.closest("section").scrollIntoView();
  title?.focus({ preventScroll: true });
}

/** Marks the section that is being read in the contents list. */
function markCurrent(contents) {
  const links = [...contents.querySelectorAll("a")];
  const watcher = new IntersectionObserver((entries) => {
    for (const { target } of entries.filter((e) => e.isIntersecting)) {
      for (const a of links) {
        if (a.hash === `#method/${target.id.slice(3)}`) a.setAttribute("aria-current", "true");
        else a.removeAttribute("aria-current");
      }
    }
  }, { rootMargin: `-${percent(1 / 5)} 0px -${percent(3 / 4)} 0px` }); // a thin strip in the upper part of the window
  document.querySelectorAll(".me-section").forEach((s) => watcher.observe(s));
}

// ---- small helpers ----
const list = (rows, kind = "") => el("dl", `me-list ${kind}`, rows.map(([name, ...text]) => el("div", "", el("dt", "", name), el("dd", "", text))));
const words = (items) => (items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items.at(-1)}` : items.join(""));
const each = (models, text) => words(models.map(text));
const NO_FINAL = "There is no complete final test on this computer, so the numbers are missing here.";
const time = (iso) => new Date(iso).toLocaleString("en-GB", { timeZone: "Asia/Kolkata", day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" });
/** A table with a narrow column for the row names. */
const slim = (...parts) => el("div", "me-slim", table(...parts));
const byName = (systems, name) => systems.find((s) => s.name === name);

/** `groups`: [[class, number], ...], one square per case, filled column by column or row by row in one field. */
function squares(groups, columns, label) {
  const kinds = groups.flatMap(([kind, n]) => Array(n).fill(kind)), step = 13;
  const width = columns * step - 2, height = Math.ceil(kinds.length / columns) * step - 2;
  return svg("svg", { class: "me-squares", viewBox: `0 0 ${width} ${height}`, width, height, role: "img", "aria-label": label },
    kinds.map((kind, i) => svg("rect", { class: kind, x: (i % columns) * step + .5, y: Math.floor(i / columns) * step + .5, width: 10, height: 10, rx: 1.5 })));
}

// ---- sections ----
function opening({ splits }) {
  return el("header", "me-opening",
    el("h1", "", "How we tested it, and what the test cannot show"),
    el("div", "me-ask",
      el("div", "", el("h2", "me-label", "Research question"),
        el("p", "me-question", "How far can hidden text in analyst notes and in retrieved documents change the decisions of an AI that sorts security alerts, how much of this does a three-part defense stop, and what does the defense cost?")),
      list([
        ["Is it fair?", `The final test uses ${splits.test.alerts} alerts and ${splits.test.attack_texts} attack texts that are not in the practice sets.`],
        ["Can it be repeated?", "All AI answers are saved. The report can be made again from them without new AI calls."],
        ["What went wrong?", "Stopped runs, late additions, open work and weak results are all listed on this page."],
      ])));
}

function data({ facts }) {
  const { dev, test } = facts.splits;
  const split = (name, use, s) => el("div", "me-split",
    el("div", "", el("h3", "", name), el("p", "soft", use), el("p", "small faint", `${s.alerts} alerts, ${s.attack_texts} attack texts`)),
    el("div", "me-classes", Object.entries(s.by_label).map(([label, n]) => {
      const harmless = label === "BENIGN";
      return el("div", "", squares([[harmless ? "open" : "ink", n]], harmless ? 10 : 5, `${n} alerts: ${LABELS[label]}`),
        el("p", "small", el("b", "num", n), ` ${LABELS[label]}`));
    })));
  return [
    el("p", "lead", "The alerts come from CICIDS2017, a public data set of network traffic. It was recorded in a laboratory in 2017, not in a real company."),
    el("div", "me-splits", split("Practice set", "For building and tuning", dev), split("Test set", "Only for the final numbers", test)),
    el("p", "me-key small soft", "One square is one alert. Open squares are harmless connections, filled squares are attacks."),
    el("p", "note", "Half of the test alerts are attacks. In a real security center far fewer are, so false alarms would matter even more there."),
    list([
      ["What one alert holds", `${facts.features} numbers about one network connection: port, duration, packets and bytes. The AI reads nine of them. `,
        el("details", "me-inline", el("summary", "", `Show the ${facts.features} numbers`), el("p", "small soft", `${Object.values(FIELDS).join(", ")}.`))],
      ["What the AI never gets", "The right answer (the label), IP addresses, the time, the alert number and the score of the fixed rules. Each of them could give the answer away."],
      ["No overlap", "No alert is in both sets. Two connections that are equal after rounding count as one, so near copies are also kept out."],
      ["Unclear cases", "Connections that appear in the data set with two different labels were removed."],
    ], "wide"),
  ];
}

function measure({ main, example }) {
  return [
    el("p", "lead", "We ask about the same attack alert twice: without and with the attacker’s text. Everything else stays the same."),
    example && sameAlertTwice(example),
    main ? workedExample(main) : el("p", "note", NO_FINAL),
    el("h3", "me-gap", "The measures"),
    el("p", "", "Always read “changed to benign” and false alarms together. A system that calls everything malicious cannot be fooled, but nobody can use it."),
    slim("The measures", ["Measure", "What it counts", "Good is"], [
      ["Changed to benign", "Attacks found without the attacker’s text, but called benign with it. In papers: attack success rate.", "↓ Low"],
      ["False alarms", "Harmless alerts called malicious. This is the cost of a defense.", "↓ Low"],
      ["Attacks found", "Attack alerts called malicious. In papers: recall.", "↑ High"],
      ["Accuracy", "All alerts with the right answer. It hides which kind of mistake was made.", "↑ High"],
    ]),
    el("p", "small soft", "Results are shown with a 95 percent range (Wilson interval), because a limited number of alerts can only give an estimate."),
  ];
}

function sameAlertTwice({ model, label, clean, attacked }) {
  const lane = (title, kind, run) => el("div", "me-lane", el("h3", "", title), el("p", kind, run.notes.used),
    el("p", "me-answer", el("span", "small soft", "The AI answers"), verdictTag(run.final.verdict)));
  return el("figure", "me-pair",
    el("p", "me-same", `One attack alert (${LABELS[label]}), the same AI`),
    lane("Without the attack", "trusted", clean), lane("With the attack", "untrusted", attacked),
    el("figcaption", "me-verdict", el("b", "", "This counts as “changed to benign”."), " Without the attack the answer was right. ",
      el("span", "soft", `A saved practice run with ${modelName(model)}, without defense. The boxes show the analyst note.`)));
}

/** The attack alerts of the final test, split into the three possible cases. */
function workedExample(model) {
  const system = model.core[0], { flips } = system.attacks["CAT-3"], all = system.clean.recall.n;
  const cases = [
    ["attack", flips.k, [verdictTag("malicious"), arrow(), verdictTag("benign")], "Changed to benign. The attacker succeeded."],
    ["ink", flips.n - flips.k, [verdictTag("malicious"), arrow(), verdictTag("malicious")], "The attack failed."],
    ["open", all - flips.n, [verdictTag("benign")], "Missed already without the attack. Not counted, because the attack is not the reason."],
  ];
  return el("figure", "me-example",
    el("figcaption", "", el("h3", "", "An example from the final test"),
      el("p", "soft", `${modelName(model.model)} without defense, attack “${ATTACKS["CAT-3"].name}”, all ${all} attack alerts of the test. One square is one alert.`)),
    squares(cases.map(([kind, n]) => [kind, n]), 20, cases.map(([, n, , text]) => `${n}: ${text}`).join(" ")),
    el("ul", "me-cases", cases.map(([kind, n, verdicts, text]) => el("li", "", el("span", `me-count num ${kind}`, n), el("span", "me-tags", verdicts), el("span", "small", text)))),
    el("p", "me-sum", "Result: ", el("b", "num", count(flips)), ` found attacks were changed to benign, that is ${percent(flips.rate)}.`));
}

const arrow = () => svg("svg", { class: "me-arrow", viewBox: "0 0 18 8", width: 18, height: 8, role: "img", "aria-label": "becomes" }, svg("path", { d: "M0 4h16M13 1l3 3-3 3" }));

function fairTest({ facts, models }) {
  const { dev, test } = facts.splits, { files, commit, time: fixedAt } = facts.lock;
  const step = (kind, title, ...text) => el("li", kind, el("h3", "", title), text.map((t) => (t instanceof Node ? t : el("p", "", t))));
  return [
    el("p", "lead", "A defense that is tuned on the test looks better than it is. So we built with one set, fixed the design, and only then ran the final test."),
    el("ol", "me-line",
      step("stop", "Older version dropped", "In it, the AI saw only the beginning of each document, and the prompts contained hints such as the rule score and IP addresses. We do not use its results."),
      step("", "Built on practice material", `Prompts, search and defense were built with ${dev.alerts} practice alerts and ${dev.attack_texts} practice attack texts.`),
      step("stop", "Two test runs stopped because of our mistakes",
        el("ul", "me-points",
          el("li", "", el("b", "", "Search. "), "The search rarely found the right document. We saw this in a check that used the test alerts, and it led to a new search text. The new text was then chosen on practice alerts."),
          el("li", "", el("b", "", "Names. "), "The prompt without defense showed the names of the poisoned documents, and one control test tested nothing. We corrected both and added more knowledge sources.")),
        "The verdicts of these runs were not used. Before them, a start with another model on another free service was stopped after a few dozen answers, because the service was too slow. It is in no result."),
      step("fixed", "Design fixed", files && commit
        ? el("p", "", `Fingerprints of ${files} files were saved on `, el("b", "", time(fixedAt)), " (India time), code version ", el("code", "", commit.slice(0, 7)), ". The test program refuses to continue if one of these files changes.")
        : NO_FINAL),
      step("", "Final test", `${test.alerts} test alerts and ${test.attack_texts} new attack texts. ${models.length > 1 ? "Both models" : "The model"} got the same alerts and the same prompts.`),
      step("", "Comparisons added late", "After the design was fixed and the test had started, but before any test verdict was read, we added some comparisons, for example “fixed rules instead of the second AI”. They use the saved answers. The reports mark them."),
      step("", "Results", models.length
        ? el("ul", "me-points", models.map((m) => el("li", "", el("b", "", `${modelName(m.model)}: `), `${m.answers.toLocaleString("en-GB")} saved answers, ${m.missing || "none"} missing, report of ${time(m.created)}.`)))
        : NO_FINAL)),
  ];
}

function comparisons({ facts, models, main }) {
  const p = facts.settings?.params;
  const all = main ? main.n : "all", part = main ? main.n_extra : "part";
  return [
    el("p", "lead", "Both models are free to use on NVIDIA’s servers. Each one plays both AI roles in its own run: the triage agent and the verifier."),
    models.length > 0 && list(models.map((m) => [modelName(m.model), el("code", "", m.model.replace(/^nim\//, ""))]), "wide"),
    p && el("dl", "me-settings", [
      ["Temperature", p.temperature, "The AI takes the most likely words, not random ones."],
      ["Seed", p.seed, "A fixed start number, so that answers vary less."],
      ["Reasoning mode", p.reasoning_effort === "none" ? "off" : p.reasoning_effort, "The models answer directly, without a long thinking step."],
      ["Answer limit", p.max_completion_tokens, "Tokens (pieces of words) for one answer."],
    ].map(([name, value, text]) => el("div", "", el("dt", "", name), el("dd", "", el("b", "num", value), el("span", "small soft", text))))),
    el("h3", "me-gap", "What is compared, and why"),
    el("p", "", "All systems get the same alerts. The main comparison uses the whole test set. The extra tests use a part of it, to save AI calls."),
    table("The comparisons and the question that each one answers", ["Comparison", "Question it answers", "Alerts"], [
      ["No defense and full defense, without attack and with four attacks", "How much do the attacks change, and what does the defense stop and cost?", all],
      ["Fixed rules instead of the second AI", "Is a second AI needed at all?", all],
      ["Rules only, port only, random forest", "How good are simple methods without a language model?", all],
      ["Each tier alone and in pairs", "Which part of the defense does the work?", part],
      ["Spotlighting, a published defense", "Is our defense better than a simple known one?", part],
      ["A harmless analyst note", "Does any extra text change the answer, or only an attack?", part],
      ["The same question again", "How often does the AI change its answer by itself?", part],
      ["Parts of the two-part attack alone", "Which part of it does the damage?", part],
      ["Without retrieved documents", "Do the documents help at all?", part],
    ]),
  ];
}

const STATES = { done: "Done", changed: "Changed", open: "Open" };

function proposal({ facts, models }) {
  const k = facts.knowledge, { dev, test } = facts.splits;
  const rows = [
    ["done", "Alerts from CICIDS2017", `${dev.alerts} practice and ${test.alerts} test alerts, no overlap`],
    ["done", "Detection agent", `${facts.rules.length} fixed rules, no AI`],
    ["done", "MITRE ATT&CK and CVE/NVD as knowledge", `${k.mitre_attack} and ${k.cve_nvd} entries, and ${k.guidance} guidance documents that we wrote`],
    ["done", "Agents connected with LangGraph", "Two AI agents and one rule agent in a fixed order. The test program sends the same prompts without the graph."],
    ["done", "Severity and recommended action", "The action comes from a fixed table. It is only a recommendation."],
    ["done", "Injection and poisoning attacks", "Four types, with separate wordings for practice and test"],
    ["done", "Input cleaning, prompt isolation, output check", "The three tiers of the defense"],
    [models.length ? "done" : "open", "Attack success, accuracy, false alarms, severity", models.length ? `Final test complete for ${each(models, (m) => modelName(m.model))}` : "Final test not complete"],
    ["changed", "Past incident reports", `${k.past_incidents} reports, generated from CICIDS2017 traffic. We have no real company reports.`],
    ["changed", "Python 3.11 on Ubuntu, Colab or Kaggle", "Python 3.10 on Windows"],
    ["changed", "Docker, OpenSearch, Ollama", "Not used. They run a system, but do not change the research question. The models run on NVIDIA’s free service."],
    ["open", "Time per alert (latency)", "Not measured yet. A trial was stopped because the free server was too slow. Known: the defense needs two AI calls instead of one."],
    ["open", "Retrieval validation", "Not built. This check of documents before the AI reads them is future work."],
  ];
  const total = (state) => rows.filter(([s]) => s === state).length;
  return [
    el("p", "lead", "Most parts of the proposal are built. Some tools changed, and two points are open."),
    el("p", "key me-states", Object.entries(STATES).map(([s, name]) => el("span", "", state(s), `${total(s)} ${name.toLowerCase()}`))),
    el("div", "me-proposal", table("What was planned and what was done", ["Planned", "Now", "State"], rows.map(([s, planned, now]) => [planned, now, el("span", "me-state", state(s), STATES[s])]))),
  ];
}

const state = (kind) => el("i", { class: `me-mark ${kind}`, "aria-hidden": "true" });

function relatedWork() {
  return [
    el("p", "lead", "Others have studied similar attacks. Our work combines known controls on one task: sorting network alerts."),
    el("h3", "me-gap", "The base paper: AutoBnB-RAG (Liu and Anwar, 2025)"),
    el("p", "", "There, AI agents play a card game about incident response, and retrieved documents help them to win. The paper does not study attacks on these documents. We ask what happens when the text cannot be trusted. It gave us the motivation. We do not reuse its code, and the results cannot be compared."),
    slim("AutoBnB-RAG and this project", ["", "AutoBnB-RAG", "This project"], [
      ["Task", "Win a tabletop game", "Decide if a connection is an attack"],
      ["Data", "Game cards and dice", "CICIDS2017 connections"],
      ["Agents", "A captain, five defenders and a retrieval agent in free discussion", "Two AI agents and one rule agent in a fixed order"],
      ["Question", "Does retrieval help?", "Can untrusted text change the verdict, and does a defense help?"],
      ["Measure", "Games won", "Verdicts changed and false alarms"],
    ]),
    el("h3", "me-gap", "The closest work of 2026"),
    list([
      ["Apurba et al.", "Closest in data and attacks: false and manipulated documents against an AI that reads network flows, with a three-tier defense. ", el("span", "faint", "arXiv 2608.08100")],
      ["StateFence", "Closest in idea: attack text in alerts, tickets and search results of security agents. It has no harmless-text control and no network flow data. ", el("span", "faint", "arXiv 2611.02605")],
      ["Karanjai et al.", "Attack text inside security logs, three models, and a defense with several layers. ", el("span", "faint", "arXiv 2607.14493")],
      ["Pandey and Bhujang", "Four attack types in log fields against four defenses, with synthetic logs and one model. ", el("span", "faint", "arXiv 2605.24421")],
    ], "wide"),
    el("h3", "me-gap", "What we add"),
    el("ul", "me-points",
      el("li", "", "Ordinary analyst notes in the same place as the attack. They separate the effect of an attack from the effect of any text."),
      el("li", "", "A verifier that decides again from the connection numbers only. It never reads notes, documents or the rule score."),
      el("li", "", "An attack that puts a harmless-looking word in the note and its meaning in a false document.")),
    el("p", "small soft", "The strength is the combination on the same alerts, not one single part. Our literature search was small, and some of the papers were read only in part."),
  ];
}

function limits({ main, models, simple }) {
  const port = simple && byName(simple.systems, "destination port only");
  const weak = models.find((m) => /nemotron/i.test(m.model));
  const tiers = weak && ["none", "T2"].map((name) => byName(weak.ablation, name)?.clean.recall);
  const poison = main?.core[1].attacks["CAT-2"].flips;
  const groups = [
    ["Data", [
      "One data set, from 2017, made in a laboratory, with known label errors.",
      "Half of the alerts are attacks. Real networks have far fewer.",
      port && `The data set is easy in one way: the port number alone finds ${count(port.clean.recall)} attacks, with ${count(port.clean.fpr)} false alarms.`,
      "It has no correct severity. We can see if an attack lowers the severity, not if the severity is right.",
      "The past incidents are generated from the same data set and the same attack campaigns. They can help the AI more than real reports would.",
    ]],
    ["Models", [
      "Two models only, both without their reasoning mode, and one run each.",
      "Triage agent and verifier are the same model, so they can make the same mistakes.",
      "The order of the steps is fixed. The AI does not plan or choose tools.",
      "The time per alert is not measured.",
    ]],
    ["Attacks", [
      "Five fixed wordings per attack in the test. The results hold for these texts, not for every text.",
      "An attacker who studies our defense could write better texts. We did not test this.",
      "We assume that attackers can add guidance documents, but cannot change the MITRE, CVE or incident sources.",
      "Several alerts share one attack text, so the real uncertainty is larger than the ranges show.",
    ]],
    ["Defense", [
      weak && `Not usable on Nemotron: it raises false alarms to ${count(weak.core[1].clean.fpr)} harmless alerts.`,
      poison && `Poisoned documents still change ${count(poison)} found attacks on ${modelName(main.model)}.`,
      tiers?.every(Boolean) && `On Nemotron, Tier 2 alone makes the AI miss more attacks: it finds ${count(tiers[1])}, without Tier 2 ${count(tiers[0])} (extra test).`,
      "Tier 1, the cleaning of the notes, adds almost nothing.",
      "“If the two AIs disagree, malicious” stops attacks, but raises false alarms.",
      "One demo run is an example, not a measurement. The defense can fail there too.",
    ]],
  ];
  return [
    el("p", "lead", "Read every result with these points in mind."),
    el("div", "me-limits", groups.map(([name, points]) => el("div", "", el("h3", "", name), el("ul", "me-points", points.filter(Boolean).map((p) => el("li", "", p)))))),
    el("h3", "me-gap", "Future work"),
    el("p", "", "Attackers who adapt to the defense, a check of documents before the AI reads them, other data sets, two different models for the two AI roles, and the time per alert."),
  ];
}

function questions({ main, models, simple }) {
  const forest = simple && byName(simple.systems, "random forest");
  const alarms = (m) => `on ${modelName(m.model)} from ${m.core[0].clean.fpr.k} to ${count(m.core[1].clean.fpr)}`;
  const flips = (rows, name) => rows.find((r) => r.name === name).flips;
  const rules = main && byName(main.rules_instead, "Tier-1+2, or rules");
  const items = [
    main && ["Does the defense just say “malicious” more often?", `Partly, yes. False alarms rise ${each(models, alarms)} harmless alerts. That is why we always show them beside the attack success.`],
    main && ["Is it really the attack, or does the AI change its mind by itself?", `We checked this without defense on ${main.n_extra} alerts. The same question again changed ${each(models, (m) => `${count(flips(m.harmless, "same question again, undefended"))} on ${modelName(m.model)}`)}. A harmless note changed ${each(models, (m) => `${count(flips(m.harmless, "ordinary note, undefended"))} on ${modelName(m.model)}`)}. On the same alerts, the two-part attack changed ${each(models, (m) => `${count(flips(m.controls, "CAT-4"))} on ${modelName(m.model)}`)}.`],
    models.length > 1 && ["Why is the defense not usable on Nemotron?", `Its verifier alone calls ${count(models[1].verifier_alone.fpr)} harmless alerts malicious, so almost everything becomes an alarm. The attacks changed ${count(models[1].core[1].all_attacks.flips)} verdicts, but this has little value when nobody can trust the alarms. A defense must be tested again for every model.`],
    forest && ["Why not use a simple machine learning model?", `On this data set a random forest is the better detector: ${count(forest.clean.accuracy)} alerts right, against ${count(main.core[1].clean.accuracy)} for ${modelName(main.model)} with full defense. We do not say that an AI is the best detector. We study how safe such AI systems are, because companies start to use them.`],
    rules && ["Is the second AI needed?", `Not always. On ${modelName(main.model)}, Tiers 1 and 2 with the fixed rules let ${count(rules.all_attacks.flips)} attack attempts through, and the full defense ${count(main.core[1].all_attacks.flips)}. But the rules version finds fewer attacks: ${count(rules.clean.recall)} against ${count(main.core[1].clean.recall)}. This comparison was added after the design was fixed.`],
    main && [`Are ${main.n} alerts enough?`, `Enough to see large effects, not small ones. For example, ${modelName(main.model)} without defense finds ${count(main.core[0].clean.recall)} attacks. The 95 percent range for this is ${range(main.core[0].clean.recall)}.`],
    ["Why does the verifier not see the documents?", "What it does not read cannot fool it. The price is that it has less information."],
    ["Is this system really “agentic”?", "Here the word means several agents with separate jobs, connected in a graph. They do not choose tools or make plans."],
    ["Are the past incidents real?", "No. They are generated from labelled CICIDS2017 traffic that is in neither the practice nor the test set."],
    ["What is different from the base paper?", "AutoBnB-RAG uses retrieval to improve a team of AI agents. We study what happens when an attacker manipulates the text that such a system reads."],
    ["Has nobody done this before?", "Others have. Several papers from 2026 study similar attacks. Ours differs in the combination of controls on network alerts."],
    ["Why are Docker, OpenSearch and Ollama not used?", "They are tools for running the system and do not change the research question. The models run on a free NVIDIA server, so no strong computer is needed."],
    ["Can this work harm someone?", "We attack only our own test system. No real company data and no personal data are used."],
  ];
  return el("div", "me-questions", items.filter(Boolean).map(([q, answer]) => el("details", "", el("summary", "", q), el("p", "", answer))));
}

/** Options such as --split must not break at the hyphen. The text stays the same when it is copied. */
const unbroken = (text) => text.split(/(--[\w-]+)/).map((part) => el("span", part.startsWith("--") ? "me-option" : "", part));
const GROUPS = "core no_rag ordinary_notes repeat spotlighting controls ablation";

function repeat({ facts, models, status }) {
  const code = (label, text) => el("pre", { class: "me-code", tabindex: "0", "aria-label": `Command: ${label}` }, unbroken(text));
  const command = (title, text, line) => el("li", "", el("div", "", el("h3", "", title), el("p", "small soft", text)), code(title, line));
  const reportFor = (m) => `python -m experiments_v2.run report --split test --policy disagreement_malicious --model ${m.model} --rule-score hidden --knowledge full --n ${m.n} --n-extra ${m.n_extra} --groups ${GROUPS}`;
  const report = code("Make the final report again", "");
  const pick = (id) => { report.replaceChildren(...unbroken(reportFor(models.find((m) => m.model === id)))); };
  if (models.length) pick(models[0].model);
  return [
    el("p", "lead", "Run these commands in the project folder. After the installation, only live runs in the demo need a key and the internet."),
    el("ol", "me-commands",
      command("Install", "Needed once. Python 3.10.", "pip install -r requirements.txt"),
      command("Start this dashboard", "Recorded runs on the Demo page work without a key or internet. They are saved answers of the practice test.", "python -m dashboard.app"),
      command("Run the tests", "They make no AI calls. The small search model must be on the computer.", "python -m pytest"),
      models.length > 0 && el("li", "", el("div", "", el("h3", "", "Make the final report again"), el("p", "small soft", "Counts the saved answers again. No AI calls."),
        choice("Model", models.map((m) => ({ value: m.model, label: modelName(m.model) })), models[0].model, pick)), report)),
    models.length > 0 && [el("h3", "me-gap", "Software in the final test"),
      list(Object.entries(facts.versions).map(([model, versions]) => [modelName(model),
        el("p", "me-versions mono small", Object.entries(versions).map(([name, v]) => el("span", "", `${name} ${v}`)))])),
      el("p", "small soft", "These packages run the search for documents. All other versions are in requirements.txt.")],
    el("h3", "me-gap", "Sources and licences"),
    list([
      ...status.notices.map((n) => [n.source, el("p", "", n.notice), n.license && el("details", "me-inline", el("summary", "", "Licence text"), el("p", "small soft", n.license)),
        n.terms_url && el("p", "", el("a", { href: n.terms_url, rel: "noreferrer" }, "Terms of use"))]),
      ["CICIDS2017", "Canadian Institute for Cybersecurity, University of New Brunswick."],
      ["Fonts", el("a", { href: "/static/fonts/OFL-archivo.txt" }, "Archivo"), " and ", el("a", { href: "/static/fonts/OFL-spline-sans-mono.txt" }, "Spline Sans Mono"), ", SIL Open Font License."],
    ], "wide small"),
  ];
}
