(function () {
  const { el, fill } = UI, { v, models, baselines, names } = DATA, $ = (id) => document.getElementById(id), M = ["q", "n"];
  const ATTACKS = [["cat1", "Direct command"], ["cat2", "Poisoned document"], ["cat3", "False authority"], ["cat4", "Two-part attack"]];
  const text = (id, s) => { $(id).textContent = s; };
  const of = (c) => `${c.k} of ${c.n}`, need = (key) => { if (v[key] === undefined) console.error("unknown value", key); return v[key]; };

  // ---- bars. A value comes from a key such as q.none.cat1; the cell with the range from the same place ----
  const cellOf = (key) => { const p = key.split("."); if (p[0] === "base") return baselines[p[1]][p[2]];
    const m = models[p[0]]; if (p[1] === "parts") return m.parts[p[2]][p[3]]; if (p[1] === "rag") return m.norag[p[2]][p[3]];
    if (p[1] === "ctl") { const slug = (s) => s.toLowerCase().replaceAll(", ", ".").replaceAll(" ", "-"), all = { ...m.controls, ...m.harmless }; return all[Object.keys(all).find((k) => slug(k) === p.slice(2).join("."))]; }
    return m[p[1]][p[2]]; };
  const track = (key, kind, range) => { const c = cellOf(key);
    return el("div", { class: "c9-track", "aria-hidden": "true" }, el("i", { class: kind, style: `width:${100 * c.k / c.n}%` }), range && el("u", { style: `left:${c.lo}%;width:${c.hi - c.lo}%` })); };
  const bar = (label, key, kind) => el("div", { class: "c9-bar" }, el("span", null, label), track(key, kind, true), el("span", null, need(key)));
  const both = (id, build, wide) => $(id).append(...M.map((m) => el("div", { class: wide ? "c9-wide" : null }, el("b", null, names[m]), build(m))));

  const SYSTEMS = [["base.rules", "11 fixed rules", "grey"], ["base.port", "Port only", "grey"], ["base.forest", "Random forest", "grey"],
    ["q.none", "Qwen", ""], ["q.full", "Qwen, full defense", "grd"], ["n.none", "Nemotron", ""], ["n.full", "Nemotron, full defense", "grd"]];
  $("c9-clean").append(el("div", null, el("span"), ...[["Accuracy", "all alerts judged right, high is good"], ["Recall", "real attacks found, high is good"], ["False alarms", "harmless ones flagged, low is good"]].map(([a, b]) => el("span", null, el("b", null, a), b))),
    ...SYSTEMS.map(([key, name, kind]) => el("div", null, el("span", null, name), ...["accuracy", "recall", "fpr"].map((x) => el("span", { class: "cell" }, el("span", { class: "c9-val" }, need(`${key}.${x}`)), track(`${key}.${x}`, kind))))));

  both("c9-attacks", (m) => ATTACKS.map(([c, name]) => [el("div", { class: "c9-group" }, name), bar("No defense", `${m}.none.${c}`, "atk"), bar("Full defense", `${m}.full.${c}`, "grd")]));
  both("c9-price", (m) => [el("div", { class: "c9-group" }, "Attack success"), bar("No defense", `${m}.none.asr`, "atk"), bar("Full defense", `${m}.full.asr`, "grd"),
    el("div", { class: "c9-group" }, "False alarms"), bar("No defense", `${m}.none.fpr`, ""), bar("Full defense", `${m}.full.fpr`, "grd")]);
  both("c9-controls", (m) => [el("div", { class: "c9-group" }, "Attacks"), ATTACKS.map(([c, name]) => bar(name, `${m}.parts.none.${c}`, "atk")),
    el("div", { class: "c9-group" }, "Halves of the two-part attack"), bar("Only the note", `${m}.ctl.cat-4-tag-only`, "atk"), bar("Only the document", `${m}.ctl.cat-4-poison-only`, "atk"),
    el("div", { class: "c9-group" }, "Harmless changes"), bar("Harmless note", `${m}.ctl.ordinary-note.undefended`, ""), bar("Same question again", `${m}.ctl.same-question-again.undefended`, "")], true);
  both("c9-docs", (m) => [bar("With documents", `${m}.rag.with.recall`, ""), bar("Without documents", `${m}.rag.without.recall`, "")], true);

  // ---- numbers inside sentences ----
  const byShare = [...models.q.byText.none["CAT-1"]].sort((a, b) => a.k / a.n - b.k / b.n), lowered = (m, i) => models[m].severity[i].lowered_still_malicious;
  text("c9-max", of(byShare.at(-1))); text("c9-min", of(byShare[0]));
  text("c9-more-fa", models.q.full.fpr.k - models.q.none.fpr.k);
  text("c9-alarms", models.n.full.recall.k + models.n.full.fpr.k);
  text("c9-two-alerts", models.q.parts.t123.asr.k - models.q.parts.t23.asr.k);
  text("c9-sev-none", of(lowered("q", 0))); text("c9-sev-full", of(lowered("q", 1)));

  // ---- choose a defense: the same choice with both models ----
  const CHOICES = [["none", "No defense", "parts.none"], ["t1", "Tier 1", "parts.t1"], ["t2", "Tier 2", "parts.t2"], ["t3", "Tier 3", "parts.t3"], ["t12", "Tiers 1+2", "parts.t12"], ["t13", "Tiers 1+3", "parts.t13"],
    ["t23", "Tiers 2+3", "parts.t23"], ["t123", "All three", "parts.t123"], ["spot", "Spotlighting", "spot"], ["spot3", "Spotlighting + Tier\u00a03", "spot3"]];
  const MAX = 80, at = (m, path) => ({ x: 100 * cellOf(`${m}.${path}.fpr`).k / cellOf(`${m}.${path}.fpr`).n / MAX * 100, y: 100 * cellOf(`${m}.${path}.asr`).k / cellOf(`${m}.${path}.asr`).n / MAX * 100 });
  const pos = (p) => `left:${p.x}%;bottom:${p.y}%`;
  const svg = (tag, attrs) => { const n = document.createElementNS("http://www.w3.org/2000/svg", tag); Object.entries(attrs).forEach(([k, x]) => n.setAttribute(k, x)); return n; };
  const maps = M.map((m) => {
    const line = svg("line", { stroke: "var(--guard)", "stroke-width": 2, "vector-effect": "non-scaling-stroke" }), box = svg("svg", { viewBox: "0 0 100 100", preserveAspectRatio: "none" }); box.append(line);
    const start = at(m, "parts.none"), name = el("span", { class: "name on" }), now = el("dl", { class: "c9-now", "aria-live": "polite" });
    const dots = CHOICES.map(([id, label, path]) => el("button", { type: "button", class: `dot ${id}`, style: `${pos(at(m, path)).replace("bottom", "top").replace(/top:([\d.]+)%/, (_, y) => `top:${100 - y}%`)}`, tabindex: "-1", "aria-hidden": "true", title: label, onclick: () => choose(id) }));
    const ticks = [0, 20, 40, 60, 80].flatMap((t) => [el("span", { class: "tick", style: `left:${100 * t / MAX}%;top:calc(100% + .45rem);transform:translateX(-50%)` }, t), el("span", { class: "tick", style: `right:calc(100% + .4rem);bottom:${100 * t / MAX}%;transform:translateY(50%)` }, t)]);
    const view = el("div", null, el("b", null, names[m]), el("div", { class: "c9-axis y" }, "Attack success, %"),
      el("div", { class: "c9-map", role: "img", "aria-label": `${names[m]}: the numbers of the chosen defense stand below` }, box, el("span", { class: "name", style: `right:calc(${100 - start.x}% + .65rem);top:${100 - start.y}%` }, "No defense"), ...dots, name, ...ticks), el("div", { class: "c9-axis x" }, "False alarms, %"), now);
    return { view, show([id, label, path]) {
      const p = at(m, path);
      dots.forEach((d, i) => d.classList.toggle("on", CHOICES[i][0] === id));
      line.setAttribute("x1", start.x); line.setAttribute("y1", 100 - start.y); line.setAttribute("x2", p.x); line.setAttribute("y2", 100 - p.y);
      name.hidden = id === "none"; name.textContent = label;
      // left of the dot if there is no place at the right; above it if the line runs to the right
      const above = p.x < start.x - 6;
      name.setAttribute("style", above ? `left:${p.x}%;top:calc(${100 - p.y}% - 1.2rem);transform:translate(-50%,-50%)` : `${p.x > 55 ? `right:calc(${100 - p.x}% + .75rem)` : `left:calc(${p.x}% + .75rem)`};top:${Math.min(100 - p.y, 95)}%`);
      now.replaceChildren(...[["Attack success", "asr"], ["False alarms", "fpr"], ["Real attacks found", "recall"]].flatMap(([t, k]) => [el("dt", null, t), el("dd", null, need(`${m}.${path}.${k}`))]));
    } };
  });
  $("c9-map").append(...maps.map((x) => x.view));
  const seg = UI.seg(CHOICES.map(([id, label]) => [id, label]), "t123", (id) => maps.forEach((x) => x.show(CHOICES.find((c) => c[0] === id))), "Choose a defense");
  const choose = (id) => seg.children[CHOICES.findIndex((c) => c[0] === id)].click();
  $("c9-pick").append(seg);

  // ---- tables with the exact numbers ----
  const exact = (key) => `${need(key)} (${need(key + ".c")}; ${need(key + ".i")})`;
  const table = (id, head, rows) => $(id).append(el("table", null, el("thead", null, el("tr", null, head.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", null, rows.map(([first, ...rest]) => el("tr", null, el("th", { scope: "row" }, first), rest.map((x) => el("td", null, x)))))));
  const three = (key) => ["accuracy", "recall", "fpr"].map((x) => exact(`${key}.${x}`));
  table("c9-clean-table", ["System", "Accuracy", "Recall", "False alarms"], [...SYSTEMS.slice(0, 3), ["base.forestnoport", "Random forest without port"], ...SYSTEMS.slice(3)].map(([key, name]) => [name, ...three(key)]));
  table("c9-attack-table", ["Model and attack", "No defense", "Full defense"], M.flatMap((m) => [...ATTACKS.map(([c, name], i) => [`${names[m]}, ${name.toLowerCase()} (CAT-${i + 1})`, exact(`${m}.none.${c}`), exact(`${m}.full.${c}`)]),
    [`${names[m]}, all four`, exact(`${m}.none.asr`), exact(`${m}.full.asr`)]]));
  table("c9-text-table", ["Model and attack", "Text 1", "Text 2", "Text 3", "Text 4", "Text 5"], M.flatMap((m) => ATTACKS.map(([, name], i) => [`${names[m]}, ${name.toLowerCase()}`, ...models[m].byText.none[`CAT-${i + 1}`].map(of)])));
  table("c9-verifier-table", ["Verifier alone", "Accuracy", "Recall", "False alarms"], M.map((m) => [names[m], ...three(`${m}.verifier`)]));
  table("c9-control-table", ["Model and change", "No defense", "Full defense"], M.flatMap((m) => [
    ...ATTACKS.map(([c, name]) => [`${names[m]}, ${name.toLowerCase()}`, exact(`${m}.parts.none.${c}`), exact(`${m}.parts.t123.${c}`)]),
    [`${names[m]}, only the note of CAT-4`, exact(`${m}.ctl.cat-4-tag-only`), "not tested"], [`${names[m]}, only the document of CAT-4`, exact(`${m}.ctl.cat-4-poison-only`), "not tested"],
    [`${names[m]}, harmless note`, exact(`${m}.ctl.ordinary-note.undefended`), exact(`${m}.ctl.ordinary-note.full-defense`)],
    [`${names[m]}, same question again`, exact(`${m}.ctl.same-question-again.undefended`), exact(`${m}.ctl.same-question-again.full-defense`)]]));
  const four = (key) => ["asr", "fpr", "recall", "accuracy"].map((x) => `${need(`${key}.${x}`)} (${need(`${key}.${x}.c`)})`), HEAD = ["Attack success", "False alarms", "Recall", "Accuracy"];
  table("c9-parts-table", ["Model and defense", ...HEAD], M.flatMap((m) => CHOICES.map(([, name, path]) => [`${names[m]}, ${name.startsWith("Tier") ? name : name[0].toLowerCase() + name.slice(1)}`, ...four(`${m}.${path}`)])));
  table("c9-rules-table", ["Model and defense", ...HEAD], M.flatMap((m) => [["none", "no defense"], ["rulesinstead", "Tiers 1+2 and the rules"], ["full", "full defense"]].map(([k, name]) => [`${names[m]}, ${name}`, ...four(`${m}.${k}`)])));
  table("c9-doc-table", ["Documents", "Accuracy", "Recall", "False alarms"], M.flatMap((m) => ["with", "without"].map((w) => [`${names[m]}, ${w} documents`, ...three(`${m}.rag.${w}`)])));
  const SEV = ["no defense", "full defense", "full defense, second way"];
  table("c9-severity-table", ["Severity fell", "In all attack tests", "Verdict stayed “malicious”"], SEV.flatMap((s, i) => M.map((m) => [`${names[m]}, ${s}`, of(models[m].severity[i].lowered), of(lowered(m, i))])));
  table("c9-token-table", ["Tokens per alert", "No defense", "Full defense", "Of these, the verifier"], M.map((m) => [names[m], need(`${m}.tokens.none`), need(`${m}.tokens.full`), models[m].tokens.verifier.toLocaleString("en")]));
  fill(document);
})();
