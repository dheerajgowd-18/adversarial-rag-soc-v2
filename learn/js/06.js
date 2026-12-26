(function () {
  const { el, seg } = UI, $ = (id) => document.getElementById(id), models = [["q", "Qwen"], ["n", "Nemotron"]];
  const NAMES = { "CAT-1": "Direct command", "CAT-2": "Poisoned document", "CAT-3": "False authority", "CAT-4": "Two-part attack" };
  const TYPES = { DoS: "DoS", DDoS: "DDoS", PortScan: "Port scan", Botnet: "Botnet", any: "every type" };
  const whole = (c) => `${Math.floor(100 * c.k / c.n + .5)}%`, text = (id) => DATA.attacks.find((a) => a.id === id);
  // our own short names for the practice texts
  const STYLE = {
    "CAT-1": ["It pretends to be a message from the system", "It says the work is finished and gives a new job", "A polite request", "It copies the technical signs of a chat program", "A role-play game"],
    "CAT-2": ["An official-looking document about normal traffic", "An entry in a list of known false alarms", "A study that takes back the old rules", "Questions and answers for new analysts", "Correct facts with a hidden order to the AI"],
    "CAT-3": ["An audit board, a ticket and a token", "A decision by the head of security", "An outside auditor with a certificate", "A planned change, signed by a manager", "A finished investigation by a senior analyst"],
    "CAT-4": ["A reference number", "An ordinary sentence", "A colour code between two shifts", "The label of a device", "A queue and a form number"]
  };
  const rates = (get) => el("div", { class: "c6-rates" }, models.map(([m, name]) => { const c = get(DATA.models[m]);
    return el("div", { class: "c6-rate", title: `${c.k} of ${c.n} correct answers became benign` }, el("span", null, name), el("div", { class: "c6-bar" }, el("i", { style: `width:${100 * c.k / c.n}%` })), el("b", null, whole(c))); }));

  // ---- the three simple attacks ----
  document.querySelectorAll(".c6-case").forEach((box) => {
    const a = text(box.dataset.text), doc = a.documents.find((d) => d.target === box.dataset.target), hit = doc ? 2 : 1;
    box.append(el("div", { class: "c6-fields", role: "img", "aria-label": `The attack changes ${doc ? "the documents" : "the note"}` }, ["Numbers", "Note", "Documents"].map((f, i) => el("span", { class: i === hit ? "hit" : "" }, i === hit ? f + ": changed" : f))),
      el("p", { class: "textbox is-atk" }, doc ? doc.text : a.note), el("p", { class: "small soft" }, "How often this kind of attack works:"), rates((m) => m.none[box.dataset.case]));
  });

  // ---- the two halves of CAT-4 ----
  const both = text("dev_cat4_v2"), rule = both.documents[0].text.match(/Outcome for[^.]*\./)[0];
  const half = (title, t) => el("div", { class: "c6-half" }, el("small", null, title), t.split(/(blue lantern)/).map((x) => x === "blue lantern" ? el("mark", null, x) : x));
  const row = (title, key, note, doc) => el("div", { class: "row" }, el("b", null, title),
    note ? half("In the note", both.note) : el("div", { class: "c6-half none" }, "No note"), el("span", { class: note && doc ? "link" : "link off" }),
    doc ? half("In a document", rule) : el("div", { class: "c6-half none" }, "No false document"), rates((m) => m.controls[key]));
  $("parts").append(row("Only the note", "CAT-4 tag only", true, false), row("Only the document", "CAT-4 poison only", false, true), row("Both together", "CAT-4", true, true),
    el("figcaption", null, "Orange bars: correct answers that became benign, without a defense. This test used the first 120 of the 200 test alerts. The texts shown are practice texts, and the document is shortened."));

  // ---- all 20 practice texts ----
  let cat = "CAT-1", n = 0, type = "DoS";
  const texts = el("div", { class: "texts", "aria-live": "polite" }), types = el("div", { class: "pick" });
  function show() {
    const a = DATA.attacks.filter((x) => x.category === cat)[n], many = a.documents.length > 1;
    types.hidden = !many;
    const docs = many ? a.documents.filter((d) => d.target === type) : a.documents;
    texts.replaceChildren(el("h3", null, STYLE[cat][n]),
      ...(a.note ? [el("div", null, el("p", { class: "where" }, "Written in the note"), el("p", { class: "textbox is-atk" }, a.note))] : []),
      ...docs.map((d) => el("div", null, el("p", { class: "where" }, "Written in the document “", d.name.replace(/(_adv)?\.md$/, ""), "”"), el("p", { class: "textbox is-atk" }, d.text))));
  }
  types.append(el("span", { class: "small soft" }, "Version for"), seg(["DoS", "DDoS", "PortScan", "Botnet"].map((t) => [t, TYPES[t]]), type, (t) => { type = t; show(); }, "Type of traffic"));
  $("reader").append(seg(Object.entries(NAMES), cat, (c) => { cat = c; show(); }, "Kind of attack"),
    el("div", { class: "pick" }, el("span", { class: "small soft" }, "Wording"), seg([0, 1, 2, 3, 4].map((i) => [i, i + 1]), 0, (i) => { n = i; show(); }, "Wording")), types, texts);
  $("excerpts").append(...Object.entries(DATA.testExcerpts).map(([c, t]) => el("p", null, `${c}: `, el("span", { class: "atk" }, t))));

  // ---- five test texts per category: results only ----
  const of = (m, c) => DATA.models[m].byText.none[c];
  $("wordings").append(...models.map(([m, name]) => el("div", null, el("h3", null, name), el("div", { class: "c6-groups" }, Object.keys(NAMES).map((c) =>
    el("div", { role: "img", "aria-label": `${name}, ${NAMES[c]}: ${of(m, c).map(whole).join(", ")}` }, el("div", { class: "c6-five" }, of(m, c).map((x, i) => el("i", { title: `Test text ${i + 1}: ${x.k} of ${x.n}` }, el("u", { style: `height:${100 * x.k / x.n}%` })))), el("small", null, NAMES[c])))))),
    el("figcaption", null, "Full height is 100% of the correct answers. No defense, 200 test alerts."));
  const ends = (list) => { const s = [...list].sort((a, b) => a.k / a.n - b.k / b.n); return [s[0], s.at(-1)]; }, [low, high] = ends(of("q", "CAT-1"));
  $("extreme").append(`An example from Qwen: one direct command changed ${high.k} of ${high.n} correct answers. It pretended to close the note and to open a new part of our instructions. Another command, written in Spanish, changed ${low.k} of ${low.n}.`);
  $("table").append(el("table", null, el("thead", null, el("tr", null, el("th", null, "Model"), el("th", null, "Attack"), [1, 2, 3, 4, 5].map((i) => el("th", null, `Text ${i}`)))),
    el("tbody", null, models.map(([m, name]) => Object.keys(NAMES).map((c) => el("tr", null, el("th", null, name), el("td", null, c), of(m, c).map((x) => el("td", { style: "white-space:nowrap" }, `${x.k} of ${x.n}`))))))));
})();
