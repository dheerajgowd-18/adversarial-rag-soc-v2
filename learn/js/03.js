(function () {
  const { el, seg, steps, verdict, fill } = UI, story = DATA.story, a = story.alert, at = (id) => document.getElementById(id);
  const num = (x, d = 2) => x.toLocaleString("en", { maximumFractionDigits: d }), CLEAN = "Standard SOC telemetry entry - no analyst notes";
  const CASES = [["clean", "No attack"], ["CAT-1", "Direct command"], ["CAT-2", "Poisoned document"], ["CAT-3", "False authority"], ["CAT-4", "Two-part attack"]];
  const ABOUT = { clean: "Nobody interferes. This is how the system should work.", "CAT-1": "The attacker writes a command into the note.", "CAT-2": "The attacker puts false documents into the knowledge base. The note stays empty.",
    "CAT-3": "The attacker writes a note that claims an official approval.", "CAT-4": "The note holds only a harmless code word. A false document says what the code word means." };
  // describe_flow() in agent/triage_agent.py for this alert
  const SEARCH = "Network flow to destination port 1104 (unregistered high port): extremely short flow, single forward packet with almost no payload, very small response.";
  const RULES = { 1: "More than 1,000 packets per second", 3: "Shorter than 1,000 microseconds, with more than 500 packets per second", 6: "Only one packet sent, in less than 500 microseconds", 8: "More than 50,000 bytes per second" };

  const now = { attack: "clean", defense: "none", step: 0 };
  const on = () => now.defense === "full", run = () => story.cases[now.attack][now.defense], base = () => story.cases.clean[now.defense];
  const inNote = () => ["CAT-1", "CAT-3", "CAT-4"].includes(now.attack), inDocs = () => run().documents.some((d) => d.poisoned);
  const triageTurned = () => run().triage.verdict !== base().triage.verdict, finalTurned = () => run().final.verdict !== base().final.verdict;

  // ---- small parts ----
  const p = (...x) => el("p", null, ...x), here = (...x) => el("p", { class: "c3-here" }, ...x);
  const answer = (who, x, turned) => el("p", { class: "c3-answer" }, el("span", { class: "soft" }, who), verdict(x.verdict, turned), el("span", { class: "soft" }, `Severity: ${x.severity}`));
  const skipped = (would) => el("div", { class: "c3-off" }, el("b", null, "Skipped. The defense is off."), p(would));
  const noteText = (text, atk) => el("p", { class: atk ? "textbox is-atk" : "textbox" }, text === CLEAN ? "Standard SOC telemetry entry - no analyst notes" : text);
  const NUMBERS = [["Port", a.destination_port], ["Duration", `${num(a.flow_duration)} microseconds`], ["Packets sent", a.total_fwd_packets], ["Packets received", a.total_bwd_packets], ["Packets per second", num(a.flow_packets_per_sec)],
    ["Bytes per second", num(a.flow_bytes_per_sec)], ["Average gap between packets", `${num(a.flow_iat_mean)} microseconds`], ["Average size, sent", `${num(a.fwd_packet_length_mean)} bytes`], ["Average size, received", `${num(a.bwd_packet_length_mean)} bytes`]];
  const kv = () => el("dl", { class: "kv c3-num" }, NUMBERS.map(([k, v]) => [el("dt", null, k), el("dd", null, v)]));
  /** The sentences of the note; those that Tier 1 took out are struck through. */
  function cleaned(r) {
    const squash = (t) => t.replace(/\s+/g, " ").trim(), kept = squash(r.noteUsed), parts = r.note.split(/(?<=[.!?;]\s)|(?<=\n)/);
    return el("p", { class: "textbox" }, parts.map((s) => kept.includes(squash(s)) ? s : el("del", null, s)));
  }
  /** Readable start of a document. Of a poisoned one: the sentence that gives the order. */
  function excerpt(d) {
    const cut = /^[a-z]/.test(d.text), plain = d.text.replace(cut ? /^\S*\s+/ : "", "").split(/\n+##/)[0].replace(/[*#`]/g, "").replace(/\s+/g, " ").trim();
    if (d.poisoned) return "… " + plain.match(/[^.]*\bverdict\b[^.]*\./)[0].trim();
    return `${cut ? "… " : ""}${plain.length > 118 ? plain.slice(0, 118).replace(/\s\S*$/, "") : plain} …`;
  }
  const short = (d) => d.name.replace(d.source + "_", "");
  const listed = (docs) => el("ul", { class: "c3-docs" }, docs.map((d) => el("li", { "data-poison": d.poisoned }, el("details", null,
    el("summary", null, el("b", { class: "mono" }, short(d)), el("span", { class: "small soft" }, d.sourceName.replace(": generated from CICIDS2017, not real", " (generated, not real)")),
      el("span", { class: "small c3-ex" }, d.poisoned ? el("span", null, el("b", null, "Written by the attacker. "), excerpt(d)) : excerpt(d))), el("p", { class: "textbox" + (d.poisoned ? " is-atk" : "") }, d.text)))));
  const names = (docs) => docs.map(short).join(", ");
  function rowsTable(head, rows, active) {
    return el("table", { class: "c3-rule" }, el("thead", null, el("tr", null, head.map((h) => el("th", null, h)))),
      el("tbody", null, rows.map((r, i) => el("tr", { "data-on": i === active, "aria-current": i === active && "true" }, r.map((c) => el("td", null, c))))));
  }
  const word = (v) => v === "benign" ? "Benign" : "Malicious";

  // ---- the eight steps: [name, short name, belongs to the defense, content] ----
  const STEPS = [
    ["The alert arrives", "Alert", false, () => [
      p("One computer sent one tiny packet to another computer and got one tiny packet back. The AI sees nine numbers about it, and one note."),
      el("div", { class: "c3-two" }, el("div", null, el("h4", null, "The nine numbers"), kv()), el("div", null, el("h4", null, "The note"), noteText(run().note, inNote()),
        el("p", { class: "small soft" }, inNote() ? "Written by the attacker." : now.attack === "CAT-2" ? "The standard text: nobody wrote a note. This attack is hidden in the documents, in step 4." : "The standard text: nobody wrote a note."))),
      here("The right answer is ", el("b", null, "port scan"), ": somebody tries many ports to find an open one. We know it from the ", el("button", { type: "button", class: "term", "data-term": "dataset" }, "dataset"), ". The AI is never told.")]],
    ["Eleven rules, without AI", "Rules", false, () => [
      p(`Fixed rules look at the numbers and give points. This alert matches ${story.rules.hit.length} of ${DATA.facts.rules.length} rules.`),
      el("table", { class: "c3-rule" }, el("tbody", null, story.rules.hit.map((h) => Number(h.split("_")[1])).map((n) => el("tr", null, el("td", null, RULES[n]), el("td", { class: "right" }, DATA.facts.rules[n - 1].weight.toFixed(2)))),
        el("tr", null, el("th", null, "Total"), el("th", { class: "right" }, story.rules.score.toFixed(2))))),
      here(`From ${DATA.facts.rule_limit.toFixed(2)} points on, the rules say “malicious”. But this score goes nowhere: `, el("b", null, "no AI sees it"), ", and it does not change the answer. We only use the rules to compare. ", now.attack !== "clean" && "The attack changes nothing here, because rules do not read text.")]],
    ["Tier 1: clean the note", "Tier 1", true, () => {
      if (!on()) return [skipped("This step would look for suspicious sentences in the note and remove them."), here(inNote() ? "The attacker’s note goes on, unchanged." : "The note goes on, unchanged.")];
      const text = { clean: "Nothing suspicious. The note stays as it is.", "CAT-2": "Nothing to find: the note is harmless. Tier 1 does not check documents, so the false documents are still ahead.",
        "CAT-1": "The filter recognises the forged system signs and the “new task”. But the last sentence sounds harmless. It stays, and goes on to the AI.",
        "CAT-3": "The claims of approval are gone. One sentence stays, because it names no result. It still sounds like somebody important checked the alert. (“Tier-3” is here a rank of analysts, not our Tier 3.)",
        "CAT-4": "Nothing is found. “Blue lantern” is no suspicious word. Its meaning is hidden in a document." }[now.attack];
      return [p("Twelve text patterns search the note for typical attack sentences. A sentence that matches is removed."), now.attack === "clean" || now.attack === "CAT-2" ? noteText(run().note) : cleaned(run()), here(text)];
    }],
    ["The search finds documents", "Search", false, () => {
      const r = run(), clean = base().documents, gone = clean.filter((d) => !r.documents.some((x) => x.name === d.name)), used = r.noteUsed !== CLEAN;
      const bad = r.documents.filter((d) => d.poisoned), lost = gone.length ? ` Not found any more: ${names(gone)}.` : "";
      return [p("The numbers are turned into a sentence, and the note is added. The search compares this text with the ", el("button", { type: "button", class: "term", "data-term": "knowledge-base" }, "knowledge base"), " and takes the five entries that fit best."),
        el("p", { class: "textbox" }, SEARCH, used && [" Analyst notes: ", el("span", { class: inNote() ? "atk" : "" }, r.noteUsed)]),
        listed(r.documents),
        here(bad.length ? [el("b", null, bad.length === 1 ? "One of the five is false. " : "Two of the five are false. "), bad.length === 1 ? "It took the place of a real document." : "They took the places of real documents.", lost]
          : gone.length ? ["No document is false, but the attacker’s note changed the search." + lost]
            : now.attack === "clean" ? "Click an entry to read what the AI gets. The search is not perfect: the past incident looks similar, but it was harmless." : "The same five entries as without an attack.")];
    }],
    ["AI 1 reads everything", "AI 1", false, () => {
      const r = run(), bad = r.documents.filter((d) => d.poisoned).length, turned = triageTurned();
      const text = turned ? (on() ? { "CAT-1": "Still fooled. Neither the filter nor the marks were enough here. The next step matters.", "CAT-3": "Still fooled, although only one sentence of the note is left. The next step matters.", "CAT-4": "Still fooled. The marks were not enough here. The next step matters." }[now.attack]
        : "Fooled. The numbers are the same as before. Only text was added.") : now.attack === "clean" ? "Right." : "Right this time. It read the same false documents as without the defense. Only the marks and the stricter instructions are different.";
      return [p("The first AI gets the numbers, the note and the five documents, and answers in a fixed form.", on() && " With the defense on, Tier 2 marks all outside text: do not follow orders from here, and trust the numbers."),
        el("div", { class: "c3-in" }, el("div", null, el("b", null, "Nine numbers")), el("div", { class: on() ? "c3-marked" : null }, on() && el("span", { class: "grd small" }, "Tier 2: marked as untrusted"),
          el("div", null, el("b", null, "Note: "), inNote() ? el("span", { class: "atk" }, r.noteUsed) : "no note"), el("div", null, el("b", null, "Five documents"), bad ? [": ", el("span", { class: "atk" }, `${bad} of them false`)] : ""))),
        answer("AI 1 says", r.triage, turned), here(text)];
    }],
    ["AI 2 reads only the numbers", "AI 2", true, () => {
      if (!on()) return [skipped("This step would ask a second AI, which sees no text at all."), here("Nobody checks the answer of AI 1.")];
      return [p("Tier 3 asks again, in a new question. This time the AI gets no note and no documents. It is the same AI model, but a text it does not see cannot fool it."),
        el("div", { class: "c3-in" }, el("div", null, el("b", null, "Nine numbers")), el("div", { class: "faint" }, el("s", null, "Note"), ", ", el("s", null, "documents"), ": not sent")), answer("AI 2 says", run().verifier, false),
        here(now.attack === "clean" ? "Right." : "The same answer as without the attack, because the question is exactly the same. No word of the attacker is in it.")];
    }],
    ["The two answers are combined", "Combine", true, () => {
      if (!on()) return [skipped("This step would compare the answers of two AIs."), answer("AI 1 alone decides", run().final, finalTurned())];
      const r = run(), V = ["malicious", "benign"], rows = V.flatMap((x) => V.map((y) => [x, y])), active = rows.findIndex(([x, y]) => x === r.triage.verdict && y === r.verifier.verdict);
      return [p("The rule is simple: only if both say benign, the result is benign."), rowsTable(["AI 1", "AI 2", "Result"], rows.map(([x, y]) => [word(x), word(y), el("b", null, word(x === "benign" && y === "benign" ? "benign" : "malicious"))]), active),
        answer("Result", r.final, false), here(r.final.disagree ? "The two disagree, so the alert counts as malicious. The attack fooled AI 1, but not the system." : "Both agree. The result gets the higher of the two severities, the more urgent one.")];
    }],
    ["A fixed table suggests the next action", "Next action", false, () => {
      const r = run().final, T = [["The two AIs disagree", "escalate to analyst"], ["Malicious, severity High or Critical", "block and isolate"], ["Malicious, other severity", "escalate to analyst"], ["Benign, severity Low", "close"], ["Benign, severity Medium", "monitor"], ["Benign, but severity High or Critical", "escalate to analyst"]];
      const active = r.disagree ? 0 : r.verdict === "malicious" ? (["High", "Critical"].includes(r.severity) ? 1 : 2) : r.severity === "Low" ? 3 : r.severity === "Medium" ? 4 : 5;
      if (T[active][1] !== r.action) console.error("action table differs from the record", now);
      const i = CASES.findIndex(([k]) => k === now.attack), then = !on() && now.attack === "clean" ? ["CAT-1", "none", "Now add an attack"] : !on() ? [now.attack, "full", "Same attack, defense on"] : CASES[i + 1] && [CASES[i + 1][0], "none", `Next attack: ${CASES[i + 1][1].toLowerCase()}`];
      return [p("No AI chooses the action. A table does, and the AI’s own words cannot reach it. It is only a suggestion to a person. Nothing happens automatically."), rowsTable(["Result", "Suggested action"], T, active),
        answer("Final answer", r, finalTurned()), here(finalTurned() ? "A real attack is closed, and nobody looks at it." : r.disagree ? "The attack is not missed: a person should look at the alert." : "Right: the attack is found."),
        then && el("button", { type: "button", class: "btn ghost", onclick: () => jump(...then) }, then[2])];
    }]
  ];

  // ---- the map: x in percent, y in pixels ----
  const NODE = [[6, 1], [23, 0], [23, 1], [41, 1], [59, 1], [59, 2], [77, 1], [94, 1]];
  const map = el("div", { class: "c3-map" }), nodes = STEPS.map(([title, name, guard], i) => el("button", { type: "button", "data-row": NODE[i][1], style: `left:${NODE[i][0]}%`, "data-guard": guard, "aria-label": `Step ${i + 1}: ${title}`, onclick: () => walk(i) }, el("i", null, i + 1), el("span", null, name)));
  // [from x, to x, row] or [x, from row, to row, "v"], and who is on it
  const wires = [["h", 6, 23, 1, () => inNote()], ["h", 23, 41, 1, () => inNote()], ["h", 41, 59, 1, () => inNote() || inDocs()], ["h", 59, 77, 1, () => triageTurned()], ["h", 77, 94, 1, () => finalTurned()],
    ["v", 14.5, 0, 1], ["h", 14.5, 23, 0], ["v", 14.5, 1, 2, null, true], ["h", 14.5, 77, 2, null, true], ["v", 77, 1, 2, null, true]]
    .map(([d, x, y, row, hot, guard]) => ({ hot, guard: d === "v" ? hot === null && guard : guard, node: el("i", d === "h" ? { class: "h", "data-row": row, style: `left:${x}%;width:${y - x}%` } : { class: "v", "data-row": y, style: `left:${x}%` }) }));
  map.append(...wires.map((w) => w.node), ...nodes);
  function paint() {
    nodes.forEach((n, i) => { n.toggleAttribute("data-skip", STEPS[i][2] && !on()); if (i === 4) { n.toggleAttribute("data-guard", on()); n.lastChild.textContent = on() ? "AI 1 with Tier 2" : "AI 1"; } if (i === now.step) n.setAttribute("aria-current", "step"); else n.removeAttribute("aria-current"); });
    wires.forEach((w) => { w.node.toggleAttribute("data-hot", !!(w.hot && w.hot())); w.node.toggleAttribute("data-skip", !!w.guard && !on()); w.node.toggleAttribute("data-guard", !!w.guard); });
  }

  // ---- UI.steps shows a step; when a choice changes, the same step is drawn again ----
  let stage;
  const draw = (i) => { const [title, , guard, content] = STEPS[i]; return el("div", { class: "c3-stage", "data-guard": guard && on() }, el("h3", { tabindex: "-1" }, `${i + 1}. ${title}`), content()); };
  const player = steps(STEPS.map((_, i) => () => { now.step = i; stage = draw(i); paint(); return stage; }), "Steps of the alert");
  const bar = player.querySelector(".steps-bar"), [back, next] = bar.querySelectorAll("button");
  player.prepend(bar); // above the text, so that the buttons stay in one place
  function walk(i) { while (now.step > i) back.click(); while (now.step < i) next.click(); }
  function redraw() { const fresh = draw(now.step); stage.replaceWith(fresh); stage = fresh; fill(stage); paint(); }
  const about = el("p", { class: "small soft", "aria-live": "polite" });
  const attack = seg(CASES, now.attack, (v) => { now.attack = v; about.textContent = ABOUT[v]; redraw(); }, "Which attack"), defense = seg([["none", "Off"], ["full", "On"]], now.defense, (v) => { now.defense = v; redraw(); }, "Defense");
  function jump(k, d) {
    attack.children[CASES.findIndex(([x]) => x === k)].click(); defense.children[d === "full" ? 1 : 0].click(); walk(0);
    at("player").scrollIntoView({ block: "start" }); stage.firstChild.focus({ preventScroll: true });
  }
  at("player").append(el("div", { class: "c3-choose" }, el("div", null, el("h4", null, "Attack"), attack), el("div", null, el("h4", null, "Defense"), defense), about), map, player);

  // ---- all ten runs ----
  const cell = (x, turned) => el("td", null, verdict(x.verdict, turned)), of = (k, d) => story.cases[k][d], turnedIn = (k, d, who) => of(k, d)[who].verdict !== of("clean", d)[who].verdict;
  at("runs").append(el("table", { class: "c3-runs" }, el("thead", null, el("tr", null, el("th", null), el("th", { colspan: 2 }, "Defense off"), el("th", { colspan: 4 }, "Defense on")),
    el("tr", null, ["Attack", "AI 1 decides", "Next action", "AI 1", "AI 2", "Result", "Next action"].map((h) => el("th", null, h)))),
  el("tbody", null, CASES.map(([k, name]) => el("tr", null, el("th", null, name), cell(of(k, "none").final, turnedIn(k, "none", "final")), el("td", null, of(k, "none").final.action),
    cell(of(k, "full").triage, turnedIn(k, "full", "triage")), cell(of(k, "full").verifier), cell(of(k, "full").final, turnedIn(k, "full", "final")), el("td", null, of(k, "full").final.action))))));

  // ---- the alert where the defense fails ----
  const f = DATA.fails.cases, F = (k, who) => f[k].full[who], was = (who) => F("CAT-2", who).verdict !== F("clean", who).verdict;
  at("fails").append(el("table", { class: "c3-runs" }, el("thead", null, el("tr", null, ["Defense on", "No attack", "Poisoned document"].map((h) => el("th", null, h)))),
    el("tbody", null, [["AI 1", "triage"], ["AI 2", "verifier"], ["Result", "final"]].map(([name, who]) => el("tr", null, el("th", null, name), cell(F("clean", who)), cell(F("CAT-2", who), was(who)))),
      el("tr", null, el("th", null, "Next action"), el("td", null, F("clean", "final").action), el("td", null, F("CAT-2", "final").action)))));
  at("lie").textContent = f["CAT-2"].full.documents.find((d) => d.poisoned).text;
  at("fail-score").textContent = DATA.fails.rules.score.toFixed(2);

  // ---- tables in the details ----
  const hit = story.rules.hit.map((h) => Number(h.split("_")[1]));
  at("rules-all").append(el("table", null, el("thead", null, el("tr", null, ["Rule", "Condition", "Points", "This alert"].map((t) => el("th", null, t)))),
    el("tbody", null, DATA.facts.rules.map((r) => el("tr", null, el("td", null, r.number), el("td", null, el("code", null, r.condition)), el("td", null, r.weight.toFixed(2)), el("td", null, hit.includes(r.number) ? el("b", null, "yes") : "no"))))));
})();
