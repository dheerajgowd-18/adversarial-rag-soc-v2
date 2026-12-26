(function () {
  const { el } = UI, m = DATA.models;
  const field = (title, c) => { const k = Math.round(100 * c.k / c.n);
    return el("div", null, el("b", null, title), el("div", { class: "grid", role: "img", "aria-label": `${k} of 100 squares are orange` }, Array.from({ length: 100 }, (_, i) => el("i", { class: i < k ? "turned" : "" }))), el("div", { class: "small soft", style: "margin-top:.4rem" }, `${k} of 100 changed`)); };
  document.getElementById("bars-attack").append(field("Qwen, no defense", m.q.none.asr), field("Nemotron, no defense", m.n.none.asr),
    el("figcaption", null, `Each square stands for one in 100 correct answers. Orange: it became “benign” after the attack. Counted: ${m.q.none.asr.k} of ${m.q.none.asr.n} and ${m.n.none.asr.k} of ${m.n.none.asr.n}.`));
  document.getElementById("bars-defense").append(field("Qwen, full defense", m.q.full.asr), field("Nemotron, full defense", m.n.full.asr),
    el("figcaption", null, `The same attacks with the defense on. Counted: ${m.q.full.asr.k} of ${m.q.full.asr.n} and ${m.n.full.asr.k} of ${m.n.full.asr.n}.`));
})();
