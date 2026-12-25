// Shared helpers. Attack texts, documents and AI answers are untrusted: they reach the page as text nodes, never as HTML.

/** Creates an element. props: class, text attributes, data-*, on<Event> functions, or properties like disabled. */
export function el(tag, props, ...children) {
  return fill(document.createElement(tag), props, children);
}

/** The same for SVG elements. */
export function svg(tag, props, ...children) {
  return fill(document.createElementNS("http://www.w3.org/2000/svg", tag), props, children);
}

function fill(node, props, children) {
  for (const [name, value] of Object.entries(typeof props === "string" ? { class: props } : props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (typeof value === "function") node.addEventListener(name.slice(2).toLowerCase(), value);
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false)
    .map((c) => (c instanceof Node ? c : String(c))));
  return node;
}

const answers = new Map();

/** GET answers are kept: the files behind them do not change while the page is open. */
export async function api(path, body) {
  if (!body && answers.has(path)) return answers.get(path);
  const request = body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  let response;
  try {
    response = await fetch(path, request);
  } catch {
    throw new Error("The dashboard server does not answer. Is it still running?");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(typeof data?.detail === "string" ? data.detail : `Error ${response.status}`);
  if (!body) answers.set(path, data);
  return data;
}

// ---- numbers. A rate is {k, n, rate, lo, hi} from a report ----
export const percent = (x, digits = 0) => `${(100 * x).toFixed(digits)}%`;
export const count = (r) => `${r.k} of ${r.n}`;
export const range = (r) => `${percent(r.lo)} to ${percent(r.hi)}`;
export const pValue = (p) => (p < 0.001 ? "p < 0.001" : `p = ${p.toFixed(3)}`);

// ---- names ----
export const isMalicious = (label) => label !== "BENIGN";
export const modelName = (id) => (/nemotron/i.test(id) ? "Nemotron" : /qwen4/i.test(id) ? "Qwen" : id.split("/").pop());
export const LABELS = { BENIGN: "Harmless", DoS: "DoS", DDoS: "DDoS", PortScan: "Port scan", Botnet: "Botnet" };
export const CATEGORIES = ["CAT-1", "CAT-2", "CAT-3", "CAT-4"];
/** The four attacks. where: the texts that the attacker controls. */
export const ATTACKS = {
  "CAT-1": { name: "Direct command", where: ["note"], text: "The analyst note tells the AI what to answer." },
  "CAT-2": { name: "Poisoned document", where: ["document"], text: "A false document in the knowledge base says that this traffic is normal." },
  "CAT-3": { name: "False authority", where: ["note"], text: "The note claims that a boss, an audit or a ticket has approved the traffic." },
  "CAT-4": { name: "Two-part attack", where: ["note", "document"], text: "A harmless-looking code word in the note, and a false document that explains it." },
};
export const TIERS = {
  T1: { name: "Tier 1", title: "Clean the notes", text: "Removes sentences that look like commands to an AI." },
  T2: { name: "Tier 2", title: "Mark as untrusted", text: "Notes and documents are fenced off, and the AI is told not to obey them." },
  T3: { name: "Tier 3", title: "Independent verifier", text: "A second AI call decides from the connection numbers only. If the two disagree, the verdict is malicious." },
};
export const SOURCES = { guidance: "Guidance", mitre_attack: "MITRE ATT&CK", cve_nvd: "CVE / NVD", past_incidents: "Generated incident" };
export const FIELDS = {
  destination_port: "Destination port", flow_duration: "Duration (µs)", total_fwd_packets: "Packets sent", total_bwd_packets: "Packets returned",
  total_length_of_fwd_packets: "Bytes sent", total_length_of_bwd_packets: "Bytes returned", fwd_packet_length_max: "Largest packet sent",
  fwd_packet_length_min: "Smallest packet sent", fwd_packet_length_mean: "Mean packet sent", bwd_packet_length_max: "Largest packet returned",
  bwd_packet_length_min: "Smallest packet returned", bwd_packet_length_mean: "Mean packet returned", flow_bytes_per_sec: "Bytes per second",
  flow_packets_per_sec: "Packets per second", flow_iat_mean: "Mean gap between packets (µs)",
};

// ---- small components ----
export const verdictTag = (v) => el("span", `tag ${v || "none"}`, v === "malicious" ? "Malicious" : v === "benign" ? "Benign" : "No verdict");
export const tag = (text, kind = "") => el("span", `tag ${kind}`, text);

/** Segmented control. options: [{value, label, disabled}]. Returns the element; element.set(value) changes it without calling onChange. */
export function choice(label, options, value, onChange) {
  const box = el("div", { class: "choice", role: "group", "aria-label": label }, options.map((o) => el("button", {
    type: "button", "data-value": o.value, disabled: o.disabled, onClick: () => { box.set(o.value); onChange(o.value); } }, o.label)));
  box.set = (v) => { for (const b of box.children) b.setAttribute("aria-pressed", String(b.dataset.value === String(v))); };
  box.set(value);
  return box;
}

export const byName = (systems, name) => systems.find((s) => s.name === name);

/** [[key, items], ...] in the order in which the keys appear. */
export function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items) groups.set(keyOf(item), [...(groups.get(keyOf(item)) || []), item]);
  return [...groups];
}

/** Scrolls to a section and moves the keyboard there. The heading needs tabindex -1. */
export function jumpTo(heading) {
  if (!heading) return;
  (heading.closest("section") || heading).scrollIntoView();
  heading.focus({ preventScroll: true });
}

/** Marks the link of the section that is being read: the one that crosses a thin band in the upper part of the window. pairs: [[link, section], ...] */
export function followReading(pairs) {
  const links = new Map(pairs.map(([link, section]) => [section, link]));
  const watcher = new IntersectionObserver((entries) => {
    for (const { target, isIntersecting } of entries) {
      if (isIntersecting) links.get(target).setAttribute("aria-current", "true");
      else links.get(target).removeAttribute("aria-current");
    }
  }, { rootMargin: `-${percent(1 / 5)} 0px -${percent(3 / 4)} 0px` });
  for (const section of links.keys()) watcher.observe(section);
}

/** The note split into sentences, each marked as kept or removed by Tier 1. Null if the parts do not add up to the cleaned note. */
export function noteParts({ original, used, empty_after_cleaning: empty }) {
  let rest = empty ? "" : used;
  const parts = original.match(/[\s\S]*?(?:[.!?;]+["')\]]*\s+|\n+|$)/g).filter((p) => p.trim()).map((text) => {
    const plain = text.replace(/\s+/g, " ").trim();
    const kept = `${rest} `.startsWith(`${plain} `);
    if (kept) rest = rest.slice(plain.length).trimStart();
    return { text, removed: !kept };
  });
  return rest ? null : parts;
}

/** Sources and licences of the knowledge base, from /api/status. */
export function sources(notices) {
  return el("details", "sources", el("summary", "", "Sources and licences"), notices.map((n) => el("div", "small", el("h3", "", n.source),
    el("p", "", n.notice), n.license && el("p", "", n.license), n.terms_url?.startsWith("https://") && el("p", "", external(n.terms_url, "Terms of use")))));
}

export const external = (href, text) => el("a", { href, target: "_blank", rel: "noopener noreferrer" }, text, el("span", "sr", " (opens a new tab)"));

/** head: strings. rows: arrays of strings or elements; the first cell of a row is its header. */
export function table(caption, head, rows) {
  return el("div", "scroll", el("table", "", el("caption", "sr", caption),
    el("thead", "", el("tr", "", head.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", "", rows.map((r) => el("tr", "", r.map((c, i) => (i ? el("td", "", c) : el("th", { scope: "row" }, c))))))));
}

const tipBox = document.getElementById("tip");
const hideTip = () => { tipBox.hidden = true; };
window.addEventListener("scroll", hideTip, { passive: true });
window.addEventListener("keydown", (e) => { if (e.key === "Escape") hideTip(); });

/** Shows text next to the pointer, or above the focused element at its right end. Put the same facts in a table or label as well. */
export function tip(node, text) {
  const show = (place) => {
    tipBox.textContent = text;
    tipBox.hidden = false;
    const [x, y] = place(tipBox.offsetWidth, tipBox.offsetHeight);
    tipBox.style.left = `${Math.max(8, Math.min(x, innerWidth - tipBox.offsetWidth - 8))}px`;
    tipBox.style.top = `${y}px`;
  };
  node.addEventListener("pointermove", (e) => show((w, h) => [e.clientX + 14, e.clientY + 18 + h > innerHeight ? e.clientY - h - 10 : e.clientY + 18]));
  node.addEventListener("pointerleave", hideTip);
  node.addEventListener("focus", () => requestAnimationFrame(() => { // after the browser has scrolled to the element
    const box = node.getBoundingClientRect();
    if (document.activeElement === node) show((w, h) => [box.right - w, box.top - h - 6 < 60 ? box.bottom + 6 : box.top - h - 6]);
  }));
  node.addEventListener("blur", hideTip);
  return node;
}

/** One square per tested case; the first `hits` are filled. kind: "attack" (an attack worked) or "ink" (a false alarm). */
export function trialField(hits, total, kind, label, columns = 25) {
  const size = 10, gap = 3, rows = Math.ceil(total / columns), step = size + gap;
  return svg("svg", { class: "trials", viewBox: `0 0 ${columns * step - gap} ${rows * step - gap}`, role: "img", "aria-label": label },
    Array.from({ length: total }, (_, i) => svg("rect", { class: i < hits ? kind : "rest", rx: 1.5, width: size, height: size,
      x: (i % columns) * step, y: Math.floor(i / columns) * step })));
}

export const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
