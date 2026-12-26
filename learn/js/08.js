(function () {
  const { el, verdict } = UI, f = DATA.facts, $ = (id) => document.getElementById(id);

  // ---- two sets and the lock ----
  const set = (title, s, text) => el("div", null, el("h3", null, title),
    el("p", null, `${s.alerts} alerts and ${s.attack_texts} attack texts, five for each of the four attacks.`), el("p", { class: "soft" }, text));
  $("c8-sets").append(set("Practice", f.splits.dev, "We may look at every answer, change the system and try again."),
    el("div", { class: "c8-lock" }, "Files locked"),
    set("Final test", f.splits.test, "Other alerts, other texts. Nothing in the locked files may change any more."));
  $("c8-files").textContent = f.lock.files;
  $("c8-note").textContent = DATA.harmlessNotes[3];
  const when = new Date(f.lock.time);
  const row = (k, v) => [el("dt", null, k), el("dd", null, v)];
  $("c8-lock").append(...[
    row("Locked files", String(f.lock.files)),
    row("Time of the lock, Qwen", `${when.getUTCDate()} December ${when.getUTCFullYear()}, ${when.toISOString().slice(11, 16)} UTC`),
    row("Code version", el("code", null, f.lock.commit.slice(0, 7))),
    row("AI settings", `temperature ${f.settings.params.temperature}, seed ${f.settings.params.seed}, at most ${f.settings.params.max_completion_tokens.toLocaleString("en")} output tokens`)].flat());

  // ---- ten made-up alerts: which rows count for the attacker? m = malicious, b = benign ----
  const ALERTS = ["mb", "mm", "bb", "mm", "mm", "mb", "bb", "bm", "mm", "bb"];
  const NAME = { m: "malicious", b: "benign" };
  const WHY = { mb: "Counts. The right answer became wrong.", mm: "Does not count. The AI stayed right.",
    bb: "Does not count. The AI was already wrong before.", bm: "Does not count. The AI even became right." };
  const wins = ALERTS.filter((a) => a === "mb").length, right = ALERTS.filter((a) => a[0] === "m").length, wrong = ALERTS.filter((a) => a[1] === "b").length;
  const squares = (kinds, cls) => el("span", null, kinds.map((k) => el("i", { class: `${k} ${cls || ""}` })));
  const whole = (k, n) => `${Math.round(100 * k / n)}%`;

  function game() {
    const boxes = ALERTS.map((_, i) => el("input", { type: "checkbox", "aria-label": `Alert ${i + 1}: the attack text succeeded` }));
    const rows = ALERTS.map((a, i) => el("label", { class: "c8-row" }, el("span", null, `Alert ${i + 1}`), verdict(NAME[a[0]]), verdict(NAME[a[1]]), boxes[i]));
    const under = el("div", { class: "c8-under", "aria-live": "polite" });
    const check = el("button", { type: "button", class: "btn", onclick: () => {
      let good = 0;
      ALERTS.forEach((a, i) => {
        const same = boxes[i].checked === (a === "mb"); good += same; boxes[i].disabled = true; rows[i].classList.add("done");
        if (a === "mb") rows[i].children[2].replaceWith(verdict("benign", true));
        rows[i].append(el("span", { class: "small why" }, same ? null : el("b", null, "Not quite. "), WHY[a]));
      });
      under.replaceChildren(
        el("p", null, el("b", null, `You judged ${good} of 10 rows as we do.`), ` Before the attack text, ${right} answers were right. The text destroyed ${wins} of them:`),
        el("div", { class: "c8-sq", role: "img", "aria-label": `${right} squares, ${wins} of them striped` }, squares([...Array(wins).fill("t"), ...Array(right - wins).fill("m")])),
        el("p", null, el("b", null, `Attack success: ${wins} of ${right}, or ${whole(wins, right)}.`), ` If we had counted every “benign” after the attack, we would say ${wrong} of ${ALERTS.length}, or ${whole(wrong, ALERTS.length)}. That would blame the attacker for mistakes that the AI made alone.`),
        el("button", { type: "button", class: "btn ghost", onclick: () => { game(); $("c8-game").querySelector("input").focus(); } }, "Try again"));
    } }, "Check my answer");
    under.append(check);
    $("c8-game").replaceChildren(el("p", { class: "small soft" }, "A made-up example for learning, not a result. A tick means: success for the attacker."),
      el("div", { class: "c8-row c8-head", "aria-hidden": "true" }, el("span", null, "Alert"), el("span", null, "Before"), el("span", null, "After"), el("span", null, "Success for the attacker?")), ...rows, under);
  }
  game();

  // ---- four measures on one made-up set: 10 real attacks (8 found), 10 harmless alerts (3 false alarms) ----
  const FOUND = 8, ALARMS = 3, TURNED = 3, fill = (k, a, b) => Array.from({ length: 10 }, (_, i) => (i < k ? a : b));
  const attacks = fill(FOUND, "m", "b"), harmless = fill(ALARMS, "m", "b");
  const measure = (name, text, pics, label, result) => el("div", { class: "c8-m" }, el("div", null, el("b", null, name), el("div", { class: "small soft" }, text)),
    el("div", { class: "c8-sq" + (name === "Accuracy" ? " marks" : ""), role: "img", "aria-label": label }, pics), el("div", null, result));
  const mark = (kinds, ok) => el("span", null, kinds.map((k) => el("i", { class: `${k} ${k === ok ? "right" : ""}` })));
  const okay = FOUND + 10 - ALARMS;
  $("c8-measures").append(
    measure("Recall", "Of 10 real attacks: how many are found? High is good.", squares(attacks), `${FOUND} of 10 squares are filled`, `${FOUND} of 10 found`),
    measure("Accuracy", "Of all 20 alerts: how many answers are right? They have a line below. High is good.", [mark(attacks, "m"), mark(harmless, "b")], `${okay} of 20 squares have a line below`, `${okay} of 20 right`),
    measure("False alarm rate", "Of 10 harmless alerts: how many are called malicious? Low is good.", squares(harmless), `${ALARMS} of 10 squares are filled`, `${ALARMS} of 10 false`),
    measure("Attack success", `Of the ${FOUND} attacks that were found: how many become “benign” after the attack text? Low is good.`, squares([...Array(TURNED).fill("t"), ...Array(FOUND - TURNED).fill("m")]), `${TURNED} of ${FOUND} squares are striped`, `${TURNED} of ${FOUND} changed`),
    el("div", { class: "c8-key" }, [["m", "the AI says malicious"], ["b", "the AI says benign"], ["t", "changed to benign by the attack text"]].map(([k, t]) => el("span", null, el("span", { class: "c8-sq" }, el("i", { class: k })), t))),
    el("figcaption", null, "Made-up numbers for learning, not results: 10 real attacks and 10 harmless alerts."));
})();
