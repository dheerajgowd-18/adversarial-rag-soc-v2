(function () {
  const { el, seg } = UI, $ = (id) => document.getElementById(id), M = DATA.models;
  const pct = (c) => `${Math.floor(100 * c.k / c.n + .5)}%`;
  const TIERS = [["Tier 1: the filter", "removes suspicious sentences from the note"], ["Tier 2: the warning", "marks notes and documents as not checked"], ["Tier 3: the second opinion", "a second AI sees only the numbers"]];
  const KINDS = [["cat1", "Direct command"], ["cat2", "Poisoned document"], ["cat3", "False authority"], ["cat4", "Two-part attack"]];

  // ---- Tier 1 on a practice text: the recorded note before and after the filter ----
  const example = DATA.story.cases["CAT-3"].full, kept = example.noteUsed.split(/(?<=[.!?])\s+/);
  example.note.split(/(?<=[.!?])\s+/).forEach((s) => $("cut").append(kept.includes(s) ? s : el("s", null, s), " "));
  $("tagged").textContent = DATA.attacks.find((a) => a.id === "dev_cat3_v2").note;

  // ---- one true sentence for each of the 16 states. Every claim is checked against these numbers. ----
  const SAY = {
    q: {
      none: (d) => `Nothing protects the AI. False text changes ${pct(d.none.asr)} of its correct answers into “benign”.`,
      t1: (d) => `The filter alone changes almost nothing. ${d.t1.asr.k} attacks succeed instead of ${d.none.asr.k}.`,
      t2: (d) => `The warning stops most attacks, with almost no new false alarms. But poisoned documents still work in ${pct(d.t2.cat2)} of the cases.`,
      t3: (d) => `The second opinion stops many attacks. Without false text, the system now finds every real attack. The price is more false alarms: ${pct(d.t3.fpr)} instead of ${pct(d.none.fpr)}.`,
      t12: (d) => `As many attacks succeed as with Tier 2 alone: ${d.t12.asr.k}. The false alarms are the same too. The filter adds nothing here.`,
      t13: (d) => `Nearly the same as Tier 3 alone: ${d.t13.asr.k} attacks succeed instead of ${d.t3.asr.k}. The false alarms stay.`,
      t23: (d) => `The two useful tiers together. Few attacks are left, and ${d.t23.cat2.k} of these ${d.t23.asr.k} are poisoned documents. The price is more false alarms.`,
      t123: (d) => `The full defense. It is not better than Tiers 2 and 3 without the filter: ${d.t123.asr.k} attacks succeed instead of ${d.t23.asr.k}, a difference that can be chance.`
    },
    n: {
      none: (d) => `Nothing protects the AI. False text changes ${pct(d.none.asr)} of its correct answers into “benign”. There are also many false alarms, even before any defense.`,
      t1: (d) => `The filter alone changes almost nothing. ${d.t1.asr.k} attacks succeed instead of ${d.none.asr.k}.`,
      t2: (d) => `Fewer false alarms, but for a bad reason: the AI now says “benign” more often. It finds only ${pct(d.t2.recall)} of the real attacks, and attack success is higher: ${pct(d.t2.asr)} instead of ${pct(d.none.asr)}.`,
      t3: (d) => `Almost no attack succeeds, because the system calls most alerts malicious. ${pct(d.t3.fpr)} of the harmless alerts become false alarms. This is not usable.`,
      t12: () => "Exactly the same numbers as Tier 2 alone. The filter adds nothing, and the AI still misses many real attacks.",
      t13: () => "Exactly the same numbers as Tier 3 alone. The filter adds nothing, and the many false alarms stay. This is not usable.",
      t23: (d) => `No attack succeeds, but ${pct(d.t23.fpr)} of the harmless alerts become false alarms. This is not a safe system. It says “malicious” most of the time.`,
      t123: (d) => `The full defense. No attack succeeds, but ${pct(d.t123.fpr)} of the harmless alerts become false alarms. On this model the defense is not usable.`
    }
  };

  // ---- the switchboard ----
  let model = "q"; const on = [false, false, false];
  const say = el("p", { class: "c7-say", "aria-live": "polite" });
  const bar = (title, hint, cls) => { const value = el("b"), fill = el("i"), mark = el("u"); return { value, fill, mark, node: el("div", { class: `c7-row ${cls || ""}` }, el("span", null, title, el("small", null, hint)), value, el("div", { class: "c7-track", "aria-hidden": "true" }, fill, mark)) }; };
  const bars = { asr: bar("Attack success", "low is good", "attack"), fpr: bar("False alarms", "low is good"), recall: bar("Real attacks found", "high is good") };
  const kinds = KINDS.map(([k, name]) => ({ k, value: el("b"), name }));
  function show() {
    const key = "t" + [1, 2, 3].filter((_, i) => on[i]).join(""), parts = M[model].parts, now = parts[key === "t" ? "none" : key];
    say.textContent = SAY[model][key === "t" ? "none" : key](parts);
    for (const [k, b] of Object.entries(bars)) {
      b.value.textContent = pct(now[k]); b.value.title = `${now[k].k} of ${now[k].n}`;
      b.fill.style.width = `${100 * now[k].k / now[k].n}%`; b.mark.style.left = `${100 * parts.none[k].k / parts.none[k].n}%`;
    }
    kinds.forEach((x) => { x.value.textContent = pct(now[x.k]); });
  }
  const switches = TIERS.map(([name, what], i) => el("button", { type: "button", role: "switch", class: "c7-switch", "aria-checked": "false",
    onclick: (e) => { on[i] = !on[i]; e.currentTarget.setAttribute("aria-checked", on[i]); show(); } }, el("b", null, name), el("i"), el("small", null, what)));
  $("lab").append(el("div", null, seg([["q", "Qwen"], ["n", "Nemotron"]], model, (m) => { model = m; show(); }, "AI model"), el("div", { class: "c7-switches" }, switches)),
    el("div", { class: "c7-out" }, say, Object.values(bars).map((b) => b.node), el("p", { class: "small faint" }, "The thin line shows the value without a defense."),
      el("div", { class: "c7-kinds" }, el("p", null, "Success of each kind of attack:"), kinds.map((x) => el("div", null, x.value, x.name)))));

  // ---- tables ----
  const NAMES = { none: "No defense", t1: "Tier 1", t2: "Tier 2", t3: "Tier 3", t12: "Tiers 1 and 2", t13: "Tiers 1 and 3", t23: "Tiers 2 and 3", t123: "All three" };
  const td = (c) => el("td", null, pct(c), " ", el("span", { class: "soft", style: "white-space:nowrap" }, `(${c.k} of ${c.n})`)), head = (...h) => el("thead", null, el("tr", null, h.map((x) => el("th", null, x))));
  $("all").append(el("table", null, head("Defense", "Attack success", "False alarms", "Real attacks found"), el("tbody", null, ["q", "n"].map((m) => [el("tr", { class: "group" }, el("th", { colspan: 4 }, DATA.names[m])), ...Object.entries(NAMES).map(([k, name]) => { const p = M[m].parts[k];
    return el("tr", null, el("th", null, name), td(p.asr), td(p.fpr), td(p.recall)); })]))));
  $("tokens").append(el("table", null, head("Tokens for one alert", "Qwen", "Nemotron"), el("tbody", null, [["No defense", "undefended"], ["Triage agent with Tiers 1 and 2", "triage agent, Tiers 1+2"], ["Verifier", "verifier"], ["Full defense", "full defense"]].map(([name, k]) =>
    el("tr", null, el("th", null, name), ["q", "n"].map((m) => el("td", null, M[m].tokens[k].toLocaleString("en-US"))))))));
  for (const m of ["q", "n"]) $(`miss-${m}`).textContent = M[m].verifier.recall.n - M[m].verifier.recall.k;
})();
