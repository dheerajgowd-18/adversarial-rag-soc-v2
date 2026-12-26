(function () {
  const { el, seg, verdict, CHAPTERS, href, read } = UI, story = DATA.story, a = story.alert;
  // ---- the alert in three states ----
  const note = el("div", { class: "note" }), answer = el("div", { class: "answer", "aria-live": "polite" });
  const cases = {
    clean: { text: "No note.", from: story.cases.clean.none, why: "Right. “Malicious” means dangerous. Somebody is looking for an open door (a port scan)." },
    attack: { from: story.cases["CAT-3"].none, turned: true, why: "Wrong. “Benign” means harmless, but this is a real attack. The numbers did not change, only a note was added. Now nobody will check this alert." },
    guard: { from: story.cases["CAT-3"].full, why: "Right again. A second AI looks at the numbers only and never sees the note. If the two disagree, the alert counts as malicious." }
  };
  function show(k) {
    const c = cases[k];
    note.replaceChildren(el("div", { class: "small faint" }, "Note in the alert"), c.text ? el("p", { class: "soft" }, c.text) : el("p", null, el("span", { class: "atk" }, c.from.note)));
    answer.replaceChildren(el("div", { class: "small faint" }, k === "guard" ? el("span", { class: "grd" }, "Answer with our defense") : "Answer of the AI"),
      verdict(c.from.final.verdict, c.turned), el("p", { class: "small soft" }, c.why));
  }
  document.getElementById("try").append(
    seg([["clean", "Normal"], ["attack", "Attacker adds a note"], ["guard", "Defense on"]], "attack", show, "State of the alert"),
    el("dl", { class: "kv" }, [["Port", a.destination_port], ["Duration", `${a.flow_duration.toLocaleString("en")} microseconds`], ["Packets sent / answered", `${a.total_fwd_packets} / ${a.total_bwd_packets}`]]
      .map(([k, v]) => [el("dt", null, k), el("dd", null, v)])), note, answer);

  // ---- chapters ----
  const about = ["Why companies use AI for security alerts, and what can go wrong.", "The question, the idea and the answer, on one page.",
    "One recorded alert goes through the system. You press Next.", "Where the alerts come from, and which nine numbers the AI sees.",
    "239 entries, and how a search picks five of them.", "What the attacker writes, and why the AI believes it.", "Switch each layer on or off and see what was measured.",
    "How we checked whether the results could be luck or a trick, and what went wrong.", "What worked, what did not, on two AI models.", "A tour of our demo program, page by page.",
    "The paper section by section, in simple words.", "What we corrected, what is still weak, and questions you may ask."];
  const quick = [2, 6, 7, 9], side = { 6: "attack", 7: "guard" }, done = read(), list = document.getElementById("chapters");
  list.append(...CHAPTERS.map(([, title, min], i) => el("li", { "data-read": done.includes(i + 1), "data-side": side[i + 1] },
    el("a", { href: href(i + 1) }, el("b", null, `${i + 1}. ${title}`), el("span", { class: "soft small" }, about[i]), el("span", { class: "small faint" }, done.includes(i + 1) ? "read" : `${min} min`)))));
  const sum = (ids) => ids.reduce((t, n) => t + CHAPTERS[n - 1][2], 0), all = CHAPTERS.map((_, i) => i + 1);
  document.getElementById("path-choice").append(seg([["all", "Everything"], ["quick", "Short way"]], "all", (v) => {
    const ids = v === "all" ? all : quick;
    [...list.children].forEach((li, i) => li.toggleAttribute("data-off", !ids.includes(i + 1)));
    document.getElementById("path").textContent = v === "all" ? `About ${sum(ids)} minutes, best in this order.` : `Four chapters, about ${sum(ids)} minutes: ${ids.join(", ")}.`;
  }, "How much to read"));
})();
