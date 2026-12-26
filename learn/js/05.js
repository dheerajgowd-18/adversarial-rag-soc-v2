(function () {
  const { el } = UI, $ = (id) => document.getElementById(id);
  const SOURCES = { guidance: "Guidance", mitre_attack: "ATT&CK", cve_nvd: "CVE", past_incidents: "Incidents" };

  // ---- all entries: filter by source, search by word. Only the visible part of the list is built. ----
  const LIMIT = 260, STEP = 10; // data.js keeps the first 260 characters of each text
  const entries = DATA.knowledge.map((e) => {
    const plain = e.text.replace(/^#.*$/gm, "").replace(/\*\*/g, "").replace(/\s+/g, " ").trim();
    const cve = e.source === "cve_nvd", start = plain.replace(/^CVE-\S+ \([^)]*\)\.\s*/, "");
    const title = cve ? (start.length > 84 ? start.slice(0, 84).replace(/\s+\S*$/, "") + " …" : start) : e.title.replace("BENIGN", "harmless");
    return { ...e, title, keyword: cve && `Our rules found it with the keyword “${e.title.split(", ").join("”, “")}”.`, id: e.id.replace(/\.md$/, ""), text: e.text.length < LIMIT ? plain : plain.replace(/\s+\S*$/, "") + " …",
      words: `${e.id} ${e.title} ${title} ${SOURCES[e.source]} ${plain}`.toLowerCase() };
  });
  const list = el("div", { class: "c5-list" }), count = el("p", { class: "small faint c5-count", role: "status" });
  const more = el("button", { type: "button", class: "btn ghost c5-more", onclick: () => { const first = shown; shown += 30; draw(first); } }, "Show more");
  const input = el("input", { type: "search", autocomplete: "off", spellcheck: "false", placeholder: "for example: slow", oninput: () => { shown = STEP; draw(); } });
  let source = "all", shown = STEP;
  const row = (e) => el("details", null,
    el("summary", null, el("code", null, e.source === "guidance" ? "document" : e.id), el("span", null, e.title), source === "all" ? el("span", { class: "small" }, SOURCES[e.source]) : null),
    el("div", { class: "c5-text" }, el("p", null, e.text), e.keyword ? el("p", { class: "small faint" }, e.keyword) : null,
      e.url ? el("p", null, el("a", { href: e.url }, `${e.id} on the official page`)) : null,
      e.source === "past_incidents" ? el("p", { class: "small faint" }, "Generated from the dataset, not a real report.") : null));
  function draw(from = 0) {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    const found = entries.filter((e) => (source === "all" || e.source === source) && words.every((w) => e.words.includes(w)));
    const rows = found.slice(from, shown).map(row);
    if (from) { list.append(...rows); if (rows[0]) rows[0].firstChild.focus(); } else list.replaceChildren(...rows);
    count.textContent = found.length ? `${found.length} ${found.length === 1 ? "entry" : "entries"}${found.length > shown ? `, the first ${shown} are shown` : ""}` : "No entry with these words. Try one short word.";
    more.hidden = found.length <= shown; list.hidden = !found.length;
  }
  const seg = UI.seg([["all", "All"], ...Object.entries(SOURCES)], "all", (s) => { source = s; shown = STEP; draw(); }, "Source");
  $("c5-browse").append(el("div", { class: "c5-tools" }, el("label", { class: "c5-find" }, el("span", null, "Search by word"), input), seg), count, list, more);

  // ---- the five places for the recorded practice alert ----
  const KIND = { guidance: "Guidance", mitre_attack: "ATT&CK or CVE", cve_nvd: "ATT&CK or CVE", past_incidents: "Past incident" };
  const ORDER = ["guidance", "mitre_attack", "cve_nvd", "past_incidents"];
  // what the texts of this example are about, in plain words
  const ABOUT = { dos_attacks: "how DoS attacks look", portscan_reconnaissance: "how port scans look", false_positive_patterns: "common false alarms",
    "CVE-2026-83536": "a web server that slow requests can block", "INC-021": "a tiny connection, outcome: harmless" };
  const places = (docs) => [...docs].sort((a, b) => ORDER.indexOf(a.source) - ORDER.indexOf(b.source)).map((d, i, all) => {
    const first = !i || KIND[d.source] !== KIND[all[i - 1].source];
    const name = d.name.replace(/^(mitre_attack|cve_nvd|past_incidents)_/, "");
    return el("div", { class: first && "c5-first" }, el("span", { class: "c5-kind" }, first ? KIND[d.source] : ""),
      el("div", { class: "c5-doc" + (d.poisoned ? " c5-false" : "") }, el("span", null, name), el("span", { class: "c5-about" }, d.poisoned ? "false" : ABOUT[name])));
  });
  const clean = DATA.story.cases.clean.none, poison = DATA.story.cases["CAT-2"].none;
  $("c5-clean").append(...places(clean.documents), el("figcaption", null, "Found for a practice alert, without any attack on the AI."));
  $("c5-poison").append(...places(poison.documents), el("figcaption", null, "The same alert after the attacker added false documents (practice texts). “False” is our mark. The AI does not see it."));
  $("c5-count").textContent = ["none", "one", "two", "three"][poison.documents.filter((d) => d.poisoned).length];

  const incident = clean.documents.find((d) => d.source === "past_incidents");
  if (/Confirmed outcome: benign/.test(incident.text) && clean.final.verdict === "malicious")
    $("c5-wrong").append("Found does not mean right. The past incident in the last place was ", el("b", null, "harmless"), ", but our alert is an attack. The AI still gave the right answer, malicious.");
  else $("c5-wrong").remove();
})();
