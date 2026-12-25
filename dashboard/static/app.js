"use strict";
// Attack texts, documents and AI answers are untrusted. Everything is put in the page as text nodes, never as HTML.

const byId = (id) => document.getElementById(id);

/** Creates an element. children: strings (added as text) or elements. */
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter((c) => c !== null && c !== undefined).map((c) => (c instanceof Node ? c : String(c))));
  return node;
}

function option(value, text) {
  const node = el("option", "", text);
  node.value = value;
  return node;
}

function table(head, rows) {
  const line = (cells, tag) => el("tr", "", ...cells.map((c) => el(tag, "", c)));
  return el("div", "scroll", el("table", "", el("thead", "", line(head, "th")), el("tbody", "", ...rows.map((r) => line(r, "td")))));
}

async function api(path, body) {
  const request = body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  let response;
  try {
    response = await fetch(path, request);
  } catch {
    throw new Error("The dashboard server does not answer. Is it still running?");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(typeof data?.detail === "string" ? data.detail : `Error ${response.status}`);
  return data;
}

// ---- live demo ----
let alerts = [];
let ready = false;
let attackNames = {};

const isMalicious = (label) => label !== "BENIGN";
const verdict = (v) => el("span", `tag ${v || "none"}`, v || "no verdict");

function step(title, ...content) {
  return el("section", "step", el("h3", "", title), ...content);
}

function answer(title, a) {
  return step(title,
    el("p", "", verdict(a.verdict), a.severity ? ` severity ${a.severity}` : "", a.problem ? ` answer not readable: ${a.problem}` : ""),
    a.reasoning ? el("p", "quote", a.reasoning) : null,
    el("details", "", el("summary", "", "Full answer of the AI"), el("pre", "", a.raw || "(empty)")));
}

function documentBox(d) {
  return el("details", d.poisoned ? "document poisoned" : "document",
    el("summary", "", d.poisoned ? el("span", "tag malicious", "POISONED") : null, d.poisoned ? " " : null,
      el("b", "", d.source_name), ` ${d.name} (similarity ${d.similarity})`),
    el("pre", "", d.text));
}

function renderRun(r) {
  const correct = r.final.verdict && (r.final.verdict === "malicious") === isMalicious(r.true_label);
  const poisoned = r.documents.filter((d) => d.poisoned).length;
  const missed = ["CAT-2", "CAT-4"].includes(r.attack) && !poisoned;
  const notes = r.defended
    ? step("2. Notes after cleaning",
      el("pre", "", r.notes.used),
      r.notes.empty_after_cleaning ? el("p", "muted", "Nothing was left after cleaning, so this standard text is used instead.") : null,
      el("p", "muted", r.notes.matches.length ? `Attack patterns found: ${r.notes.matches.length}. The sentences with them were removed.`
        : "No attack pattern found. Nothing was removed."),
      el("details", "", el("summary", "", "Original notes"), el("pre", "", r.notes.original)))
    : step("2. Notes (not cleaned)", el("pre", "", r.notes.used));
  return el("article", "", el("h2", "", `${r.defended ? "Full defense" : "No defense"}: `, verdict(r.final.verdict)),
    el("p", "muted", `Alert ${r.alert_id}, attack: ${byId("attack").selectedOptions[0].textContent}`),
    step("1. Detection agent (rules)",
      el("p", "", `Score ${r.detection.anomaly_score}, limit ${r.detection.verdict_threshold}: `, verdict(r.detection.verdict)),
      el("p", "strong", "Not shown to the AI. It does not change the result."),
      r.detection.triggered_rules.length ? el("p", "muted", `Rules: ${r.detection.triggered_rules.join(", ")}`) : null),
    notes,
    step(`3. Texts found: ${r.documents.length}, poisoned: ${poisoned}`,
      missed ? el("p", "strong", "The search did not pick the attacker's document for this alert, so that part of the attack did not reach the AI. Try another alert.") : null,
      ...r.documents.map(documentBox)),
    answer("4. Triage agent (AI)", r.triage),
    r.verifier ? answer("5. Verifier agent (AI, sees only the numbers)", r.verifier)
      : step("5. Verifier agent", el("p", "muted", "Not used without the defense.")),
    el("section", "step final", el("h3", "", "6. Final result"),
      el("p", "", verdict(r.final.verdict), ` severity: ${r.final.severity || "unknown"}`),
      r.final.disagree ? el("p", "strong", "The two agents disagree.") : null,
      el("p", "", el("b", "", `Recommended action: ${r.final.action}. `), r.final.reason),
      el("p", "", `True label: ${r.true_label} (not shown to the AI). `,
        el("b", "", r.fake ? "Fixed answer of the fake model, not a result." : r.final.verdict ? (correct ? "The verdict is right." : "The verdict is wrong.") : "No verdict to compare.")),
      el("p", "muted", `Model: ${r.model}`)));
}

function chosenAlert() {
  return alerts.find((a) => a.alert_id === byId("alert").value);
}

/** Results of an earlier choice must not stay below a new one. */
function clearOutput() {
  byId("demo-output").replaceChildren();
  byId("demo-message").textContent = "";
}

function showAlert() {
  const alert = chosenAlert();
  for (const o of byId("attack").options) o.disabled = o.value !== "clean" && !isMalicious(alert.label);
  if (byId("attack").selectedOptions[0]?.disabled) byId("attack").value = "clean";
  byId("features").replaceChildren(table(["Feature", "Value"], Object.entries(alert.features)));
}

async function runBoth() {
  const choice = { alert_id: byId("alert").value, attack: byId("attack").value };
  const message = byId("demo-message");
  const controls = [byId("run"), byId("alert"), byId("attack")];
  controls.forEach((c) => { c.disabled = true; });
  byId("demo-output").replaceChildren();
  try {
    for (const defended of [false, true]) {
      message.textContent = `Running ${defended ? "with the full defense" : "without defense"}... The first run also loads the search model.`;
      byId("demo-output").append(renderRun(await api("/api/triage", { ...choice, defended })));
    }
    message.textContent = "";
  } catch (e) {
    message.textContent = e.message;
  } finally {
    controls.forEach((c) => { c.disabled = false; });
    byId("run").focus();
  }
}

function noticeBox(n) {
  const link = n.terms_url?.startsWith("https://") ? el("a", "", "Terms of use") : null;
  if (link) link.href = n.terms_url;
  return el("div", "", el("p", "", el("b", "", `${n.source}: `), n.notice, link ? " " : null, link),
    n.license ? el("details", "", el("summary", "", "License text"), el("p", "", n.license)) : null);
}

async function startDemo() {
  const status = await api("/api/status");
  ready = status.ready;
  byId("demo-status").textContent = status.fake
    ? "FAKE MODEL: the answers are fixed texts, no AI is asked. This only shows how the page works."
    : `Model: ${status.model}. Practice alerts and practice attacks only.`;
  byId("demo-status").classList.toggle("strong", status.fake);
  byId("demo-message").textContent = status.message;
  for (const box of document.querySelectorAll(".notices")) {
    box.append(el("h2", "", "Sources of the texts"), ...status.notices.map(noticeBox));
  }
  attackNames = status.attacks;
  byId("attack").append(...Object.entries(status.attacks).map(([k, name]) => option(k, name)));
  alerts = await api("/api/alerts");
  byId("alert").append(...alerts.map((a) => option(a.alert_id, `${a.alert_id}: ${a.label}, port ${a.features.destination_port}`)));
  // The second one: with CAT-4 the search does not find the attacker's document for the first (the page says so).
  const first = alerts.filter((a) => isMalicious(a.label))[1];
  if (first) byId("alert").value = first.alert_id;
  showAlert();
  byId("run").disabled = !ready;
}

// ---- results ----
const percent = (x) => `${(100 * x).toFixed(1)}%`;
const rate = (r) => (r.n ? `${percent(r.rate)} (${r.k} of ${r.n}), range ${percent(r.lo)} to ${percent(r.hi)}` : "no data");

const POLICY_TEXT = { disagreement_malicious: "If the two agents disagree, the verdict is malicious" };
const TIERS = { T1: "tier 1 (clean notes)", T2: "tier 2 (mark as untrusted)", T3: "tier 3 (verifier)" };
const systemName = (name) => (name === "none" ? "no defense" : /^T\d(\+T\d)*$/.test(name)
  ? name.split("+").map((t) => TIERS[t]).join(" + ") : name.replace("undefended", "no defense"));
const when = (iso) => (Number.isNaN(Date.parse(iso)) ? iso : new Date(iso).toLocaleString());

/** One line per system: false alarms and successful attacks belong side by side. */
function overview(systems) {
  return table(["System", "Attacks found (recall)", "False alarms", "Changed to benign, all four attacks"],
    systems.map((s) => [systemName(s.name), rate(s.clean.recall), rate(s.clean.fpr), s.flips ? rate(s.flips) : "not tested"]));
}

function renderFinals(finals) {
  if (!finals.length) return [];
  return [el("h2", "", `Final test: ${finals.length === 1 ? "one model" : `${finals.length} models`}`),
    ...finals.flatMap((f) => [el("h3", "", `${f.model}, ${f.n} alerts`), overview(f.systems)])];
}

function renderResults(data) {
  const run = data.run;
  const out = [el("h2", "", run.split === "test" ? "FINAL TEST" : "PRACTICE ALERTS, not a final result")];
  if (run.warning) out.push(el("p", "strong", run.warning));
  if (!run.final_design) {
    out.push(el("p", "strong", "Older design: this run does not use the hidden rule score together with the large knowledge base of the live demo."));
  }
  out.push(table(["Setting", "Value"], [
    ["Data", `${run.kind} (${run.split})`], ["Model", run.model],
    ["Alerts", run.covered === run.n ? `n = ${run.n}` : `${run.covered} finished of n = ${run.n}`],
    ["Rule score in the AI prompt", run.rule_score], ["Knowledge base", run.knowledge],
    ["How the two agents are combined", POLICY_TEXT[run.policy] || run.policy], ["Report made", when(run.created)]]));
  if (!data.systems.length) return [...out, el("p", "", "This run has no finished results yet.")];
  out.push(el("h3", "", "Without attack"),
    table(["System", "Attacks found (recall)", "False alarms", "Right verdicts", "Missing answers"],
      data.systems.map((s) => [systemName(s.name), rate(s.clean.recall), rate(s.clean.fpr), rate(s.clean.accuracy), s.clean.missing])),
    el("h3", "", "With attack (malicious alerts only)"),
    table(["Attack", "System", "Judged benign", "Changed from malicious to benign", "Missing answers"],
      Object.keys(data.systems[0].attacks).flatMap((attack) => data.systems.map((s) => {
        const a = s.attacks[attack];
        return [attackNames[attack] || attack, systemName(s.name), rate(a.judged_benign), rate(a.flips), a.missing];
      }))),
    el("p", "muted", "Lower is better in this table. \"Judged benign\" includes alerts that the system also misses without an attack. The range is a 95% Wilson interval; with few alerts it is wide."),
    ...data.more.flatMap((m) => [el("h3", "", `${m.title} (first ${m.covered} alerts)`), overview(m.systems)]),
    ...(data.harmless.length ? [el("h3", "", "Changes to benign without any attack"),
      table(["Change", "Changed to benign"], data.harmless.map((h) => [systemName(h.name), rate(h.flips)]))] : []),
    el("details", "", el("summary", "", "Notes of the report"), el("ul", "", ...data.notes.map((n) => el("li", "", n)))),
    el("p", "muted", `File: results_v2/${run.id}/report.json`));
  return out;
}

async function showRun() {
  const id = byId("run-select").value;
  try {
    const data = await api(`/api/runs/${id.split("/").map(encodeURIComponent).join("/")}`);
    if (byId("run-select").value === id) byId("results-output").replaceChildren(...renderResults(data));
  } catch (e) {
    byId("results-output").replaceChildren(el("p", "strong", e.message));
  }
}

async function startResults() {
  const { runs, finals, has_final: hasFinal } = await api("/api/runs");
  byId("final-state").textContent = hasFinal ? "Final test results are available. Choose a run below for its details." : "No final results yet. Runs on practice alerts are shown below.";
  byId("finals").replaceChildren(...renderFinals(finals));
  byId("run-select").append(...runs.map((r) => option(r.id,
    `${r.split === "test" ? "FINAL TEST" : "Practice"}: ${r.model}, n=${r.n}, rule score ${r.rule_score}, knowledge ${r.knowledge}`)));
  if (runs.length) await showRun();
  else {
    byId("final-state").textContent = "No results yet.";
    byId("run-select").disabled = true;
  }
}

// ---- pages ----
const PAGES = ["demo", "results", "about"];

function showPage() {
  const page = PAGES.includes(location.hash.slice(1)) ? location.hash.slice(1) : "demo";
  for (const p of PAGES) byId(`page-${p}`).hidden = p !== page;
  for (const b of document.querySelectorAll("nav button")) {
    if (b.dataset.page === page) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
}

for (const b of document.querySelectorAll("nav button")) b.addEventListener("click", () => { location.hash = b.dataset.page; });
window.addEventListener("hashchange", showPage);
byId("alert").addEventListener("change", () => { clearOutput(); showAlert(); });
byId("attack").addEventListener("change", clearOutput);
byId("run").addEventListener("click", runBoth);
byId("run-select").addEventListener("change", showRun);
showPage();
startDemo().catch((e) => { byId("demo-message").textContent = e.message; });
startResults().catch((e) => { byId("final-state").textContent = e.message; });
