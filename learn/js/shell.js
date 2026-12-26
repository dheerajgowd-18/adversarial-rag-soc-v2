// The frame of every page: top bar, contents, next chapter, word meanings, quiz, numbers from data.js.
// Plain scripts, no modules and no fetch: the site must open with a double-click, without a server.
(function () {
  "use strict";
  // [file, title, minutes]
  const CHAPTERS = [
    ["01-problem", "The problem", 6], ["02-one-minute", "The project in short", 3], ["03-one-alert", "Follow one alert", 10],
    ["04-data", "The data", 7], ["05-knowledge", "The knowledge base", 7], ["06-attacks", "The four attacks", 8],
    ["07-defense", "The three defense tiers", 9], ["08-fair-test", "How we tested fairly", 8], ["09-results", "The results", 10],
    ["10-dashboard", "The dashboard", 10], ["11-paper", "The research paper", 13], ["12-changes", "Changes, limits and questions", 18]
  ];
  const now = Number(document.body.dataset.chapter || 0), base = now ? "" : "chapters/", home = now ? "../index.html" : "index.html";
  const href = (n) => `${base}${CHAPTERS[n - 1][0]}.html`;

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else if (k === "class") node.className = v;
      else node.setAttribute(k, v === true ? "" : v);
    }
    node.append(...children.flat(9).filter((c) => c != null && c !== false));
    return node;
  }

  // ---- which chapters were read (only in this browser) ----
  const store = { get() { try { return JSON.parse(localStorage.getItem("learn-read")) || []; } catch { return []; } },
    add(n) { try { localStorage.setItem("learn-read", JSON.stringify([...new Set([...store.get(), n])])); } catch { /* private window */ } } };

  // ---- numbers: <b data-v="q.none.asr"></b> ----
  function fill(root) {
    root.querySelectorAll("[data-v]").forEach((n) => {
      const value = DATA.v[n.dataset.v];
      if (value === undefined) { console.error("unknown value", n.dataset.v); n.textContent = "?"; } else n.textContent = value;
    });
  }

  // ---- parts for chapter scripts ----
  function verdict(v, turned) {
    return el("span", { class: "verdict", "data-is": v, "data-turned": turned }, v === "benign" ? "Benign" : v === "malicious" ? "Malicious" : "No answer");
  }
  /** Choice between a few views. options: [[value, text], ...]; onChange(value) also runs once at the start. */
  function seg(options, value, onChange, label) {
    const box = el("div", { class: "seg", role: "group", "aria-label": label });
    const pick = (v) => { [...box.children].forEach((b, i) => b.setAttribute("aria-pressed", options[i][0] === v)); onChange(v); };
    box.append(...options.map(([v, text]) => el("button", { type: "button", onclick: () => pick(v) }, text)));
    pick(value);
    return box;
  }
  /** Back and Next through a list. steps: [() => node, ...]. */
  function steps(list, label) {
    let at = 0;
    const stage = el("div", { "aria-live": "polite" }), dots = el("span", { class: "dots", "aria-hidden": "true" }, list.map(() => el("i")));
    const count = el("span", { class: "small faint" });
    const back = el("button", { type: "button", class: "btn ghost", onclick: () => go(at - 1) }, "Back");
    const next = el("button", { type: "button", class: "btn", onclick: () => go(at === list.length - 1 ? 0 : at + 1) }, "Next step");
    function go(n) {
      at = Math.max(0, Math.min(list.length - 1, n));
      stage.replaceChildren(list[at]()); fill(stage);
      back.disabled = at === 0; next.textContent = at === list.length - 1 ? "Start again" : "Next step";
      count.textContent = `Step ${at + 1} of ${list.length}`;
      [...dots.children].forEach((d, i) => d.classList.toggle("on", i <= at));
    }
    go(0);
    return el("div", { class: "steps", role: "group", "aria-label": label }, stage, el("div", { class: "steps-bar" }, back, next, count, dots));
  }

  // ---- meaning of words ----
  let word;
  function closeWord() { if (word) { word.from.setAttribute("aria-expanded", "false"); word.from.removeAttribute("aria-describedby"); word.box.remove(); word = null; } }
  document.addEventListener("click", (e) => {
    const from = e.target.closest(".term"), again = word && word.from === from;
    closeWord();
    if (!from || again) return;
    const [title, text] = WORDS[from.dataset.term] || ["?", "Unknown word: " + from.dataset.term];
    const box = el("div", { id: "word", role: "status" }, el("b", null, title), text);
    from.setAttribute("aria-expanded", "true"); from.setAttribute("aria-describedby", "word");
    document.body.append(box);
    const r = from.getBoundingClientRect(), left = Math.max(16, Math.min(r.left, document.documentElement.clientWidth - box.offsetWidth - 16));
    box.style.left = `${left + scrollX}px`; box.style.top = `${r.bottom + scrollY + 8}px`;
    word = { from, box };
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeWord(); });
  document.addEventListener("focusout", (e) => { if (word && e.target === word.from && e.relatedTarget) closeWord(); });

  // ---- quiz: <div class="quiz"><p>Question</p><ul><li data-right>..</li><li>..</li></ul><p class="why">..</p></div> ----
  function quiz(box) {
    const items = [...box.querySelectorAll("li")], why = box.querySelector(".why");
    why.hidden = true; why.setAttribute("role", "status");
    items.forEach((li) => {
      const mark = el("span"), button = el("button", { type: "button" }, el("span", null, ...li.childNodes), mark);
      button.addEventListener("click", () => {
        const right = li.hasAttribute("data-right");
        li.setAttribute("data-picked", "");
        items.forEach((x) => { x.firstChild.disabled = true; if (x.hasAttribute("data-right")) { x.setAttribute("data-show", ""); x.firstChild.lastChild.textContent = "Right answer"; } });
        mark.textContent = right ? "Yes, right" : "Not this one"; why.hidden = false;
      });
      li.replaceChildren(button);
    });
  }

  // ---- a table wider than the page: say so, and let the keyboard move it ----
  function wide() {
    document.querySelectorAll(".scroll").forEach((s) => {
      const on = s.scrollWidth > s.clientWidth + 2;
      if (on === s.hasAttribute("data-wide")) return;
      s.toggleAttribute("data-wide", on);
      if (on) { s.tabIndex = 0; s.setAttribute("role", "region"); if (!s.hasAttribute("aria-label")) s.setAttribute("aria-label", "Table, can be moved sideways"); }
      else { s.removeAttribute("tabindex"); s.removeAttribute("role"); }
    });
  }
  addEventListener("load", wide); addEventListener("resize", wide); document.addEventListener("toggle", wide, true);

  // ---- frame ----
  function frame() {
    const read = store.get();
    const list = el("ol", null, CHAPTERS.map(([, title, min], i) => el("li", null, el("a", { href: href(i + 1), "aria-current": i + 1 === now && "page" },
      el("span", { class: "faint" }, i + 1), title, el("span", { class: "small faint" }, read.includes(i + 1) ? "read" : `${min} min`)))));
    const dialog = el("dialog", { class: "contents", "aria-label": "Contents", onclick: (e) => e.target === dialog && dialog.close() }, el("div", null,
      el("header", null, el("h2", null, "Contents"), el("button", { type: "button", class: "plain", onclick: () => dialog.close() }, "Close")),
      list, el("p", { style: "margin:1.5rem 0" }, el("a", { href: home }, "Start page")),
      el("details", { class: "more" }, el("summary", null, "All difficult words"), el("dl", { class: "more-in words" },
        Object.values(WORDS).sort((a, b) => a[0].localeCompare(b[0])).map(([t, x]) => el("div", null, el("dt", null, t), el("dd", null, x)))))));
    const track = now ? el("nav", { class: "track", "aria-label": "Chapters" }, CHAPTERS.map(([, title], i) =>
      el("a", { href: href(i + 1), title: `${i + 1}. ${title}`, "aria-label": `${i + 1}. ${title}`, "data-read": read.includes(i + 1), "aria-current": i + 1 === now && "page" }))) : null;
    document.body.prepend(el("a", { class: "skip", href: "#main" }, "Skip to the text"),
      el("header", { class: "top" }, el("div", { class: "top-in" }, el("a", { class: "mark", href: home }, "SOC triage under attack"),
        el("div", null, now ? el("span", { class: "where" }, `Chapter ${now} of ${CHAPTERS.length}`) : null,
          el("button", { type: "button", onclick: () => dialog.showModal() }, "Contents"))), track), dialog);
    if (!now) return;
    const [, title, min] = CHAPTERS[now - 1];
    document.title = `${now}. ${title} | SOC triage under attack`;
    const lead = document.querySelector(".open");
    if (lead) lead.append(el("p", { class: "meta" }, `About ${min} minutes. Click a word with dots under it to see its meaning.`));
    const after = now < CHAPTERS.length ? el("a", { href: href(now + 1) }, el("small", null, "Next chapter"), el("span", { class: "to" }, CHAPTERS[now][1]))
      : el("a", { href: home }, el("small", null, "That was the last chapter"), el("span", { class: "to" }, "Back to the start page"));
    const footer = el("nav", { class: "next", "aria-label": "Next chapter" }, after, now > 1 ? el("a", { class: "small", href: href(now - 1) }, "Back: " + CHAPTERS[now - 2][1]) : null);
    document.querySelector("main").after(footer);
    new IntersectionObserver((seen, me) => { if (seen.some((s) => s.isIntersecting)) { store.add(now); me.disconnect(); } }).observe(footer);
  }

  window.UI = { el, fill, seg, steps, verdict, CHAPTERS, href, read: store.get };
  frame(); fill(document);
  document.querySelectorAll(".quiz").forEach(quiz);
  document.querySelector(".quiz > p")?.after(el("p", { class: "small faint" }, "Test yourself: choose an answer."));
  document.querySelectorAll(".term").forEach((t) => {
    t.type = "button"; t.setAttribute("aria-expanded", "false");
    const after = t.nextSibling; // a full stop must not start the next line alone
    if (after && after.nodeType === 3 && /^[.,:;!?)]/.test(after.data) && t.textContent.length < 24) {
      const keep = el("span", { style: "white-space:nowrap" }); t.before(keep); keep.append(t, after.data[0]); after.data = after.data.slice(1);
    }
  });
})();
