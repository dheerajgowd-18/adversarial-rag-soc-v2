// The three charts of the results page: dot rows, the trade-off plot, and the case matrix.
import { el, svg, tip, percent, count, range, trialField, groupBy } from "./core.js";

/** Whole percent, or one decimal where rounding would hide a half. */
export const exact = (r) => percent(r.rate, 1).replace(/\.0(?=%)/, "");
/** Count, percent and range in words, for tooltips and screen readers. */
const spoken = (r) => `${count(r)}, ${exact(r)} (range ${range(r)})`;

/** Makes a chart part readable by mouse, keyboard and screen reader with the same text. */
function readable(node, text) {
  node.setAttribute("role", "img");
  node.setAttribute("tabindex", "0");
  node.setAttribute("aria-label", text);
  return tip(node, text);
}

// ---- dot rows ----
const LANE = 18, QUARTERS = [0, 1, 2, 3, 4].map((i) => i / 4);

/** One line per lane: a band for the range and a dot for the measured rate. Percent coordinates, so it fits any width. */
function track(lanes) {
  const height = lanes.length * LANE + 14;
  const box = el("div", "re-track", svg("svg", { "aria-hidden": "true" },
    QUARTERS.map((t) => svg("line", { class: "re-grid", x1: percent(t), x2: percent(t), y1: 0, y2: percent(1) })),
    svg("svg", { class: "re-lanes", y: percent(1 / 2) }, lanes.map(({ r, kind }, i) => {
      const y = LANE * (i + 0.5 - lanes.length / 2);
      return svg("g", { class: `re-lane ${kind}` },
        svg("rect", { class: "re-band", x: percent(r.lo, 2), width: percent(r.hi - r.lo, 2), y: y - 4, height: 8, rx: 4 }),
        svg("circle", { class: "re-dot", cx: percent(r.rate, 2), cy: y, r: 5 }));
    }))));
  box.style.minHeight = `${height}px`;
  return box;
}

/** columns: headings. rows: {group} or {name, about, cells: one list of lanes {r, kind, name} per column}. */
export function dotRows(label, columns, rows) {
  const line = (kind, first, cells) => {
    const node = el("div", `re-row ${kind}`, el("div", "re-name", first), cells);
    node.style.setProperty("--columns", columns.length);
    return node;
  };
  return el("div", { class: "re-dots", role: "group", "aria-label": label },
    line("head", "", columns.map((c) => el("div", "re-column", c))),
    rows.map((row) => {
      if (row.group) return el("p", "re-group", row.group);
      const values = row.cells.flatMap((lanes, i) => lanes.map((l) => `${columns[i]}${l.name ? `, ${l.name}` : ""}: ${spoken(l.r)}`));
      return readable(line("", [row.name, row.about ? el("small", "", row.about) : null], row.cells.map((lanes) => el("div", "re-cell", track(lanes),
        el("div", "re-values num", lanes.map((l) => el("span", "", exact(l.r))))))), [row.name, ...values].join("\n"));
    }),
    line("axis", "", columns.map(() => el("div", "re-scale num", el("span", "", "0"), el("span", "", "50"), el("span", "", percent(1))))));
}

/** Explains the marks. marks: [kind, text]. band: the words for the range, or null if the chart does not draw it. */
export function marksKey(marks, band = "95% Wilson range") {
  const sign = (kind, shape, width = 12) => svg("svg", { width, height: 12, class: `re-lane ${kind}`, "aria-hidden": "true" }, shape);
  return el("p", "key", marks.map(([kind, text]) => el("span", "", sign(kind, svg("circle", { class: "re-dot", cx: 6, cy: 6, r: 5 })), text)),
    band ? el("span", "", sign("ink", svg("rect", { class: "re-band", width: 26, y: 2, height: 8, rx: 4 }), 26), band) : null);
}

// ---- trade-off plot ----
const LEFT = 40, RIGHT = 10, TOP = 12, BOTTOM = 44, TALL = 420, LINE = 17;
const FIFTHS = [0, 1, 2, 3, 4, 5].map((i) => i / 5), TOP_RATE = FIFTHS[4]; // no version is above it
/** Tier 1 changes almost nothing, so a version with it and the same version without it share one label. */
const FAMILIES = { none: ["No defense", "also Tier 1 alone"], T2: ["Tier 2", "also with Tier 1"], T3: ["Tier 3", "also with Tier 1"],
  "T2+T3": ["Full defense", "also without Tier 1"] };
const TOGETHER = 40; // pixels

function frame(points, margin) {
  const xs = points.map((p) => p.x), ys = points.map((p) => p.y), x = Math.min(...xs), y = Math.min(...ys);
  return { x: x - margin, y: y - margin, w: Math.max(...xs) - x + 2 * margin, h: Math.max(...ys) - y + 2 * margin };
}
const overlap = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
/** A line as many small boxes, so that it can be checked like a box. */
const along = (a, b) => Array.from({ length: 41 }, (_, i) => frame([{ x: a.x + (i / 40) * (b.x - a.x), y: a.y + (i / 40) * (b.y - a.y) }], 2));

/** What gets a label. If all versions with Tier 3 lie together, they share a ring, a label and a tooltip. */
function labelled(points) {
  const verifier = points.filter((p) => /T3|verifier/.test(p.version)), area = frame(verifier, 0);
  const ring = area.w < TOGETHER && area.h < TOGETHER;
  const families = groupBy(points, (p) => p.version.replace(/^T1\+?/, "") || "none")
    .map(([key, members]) => ({ points: members, lines: FAMILIES[key] || [members[0].name] }));
  if (!ring) return families;
  return [...families.filter((f) => f.points.some((p) => p.main) || !verifier.includes(f.points[0])),
    { points: verifier, lines: [`All ${verifier.length} versions with Tier 3`], ring: frame(verifier, 13) }];
}

const pen = document.createElement("canvas").getContext("2d");
function textWidth(text) {
  pen.font = "650 13px Archivo, Segoe UI, sans-serif";
  return pen.measureText(text).width + 4;
}

/** Looks around a group, nearest places first, until its label covers nothing in `taken` and its line crosses nothing in `closed`. */
function place(group, lines, taken, closed, width) {
  const area = group.ring || frame(group.points, 9);
  const w = Math.max(...lines.map(textWidth)), h = lines.length * LINE;
  for (const far of [3, 14, 24, 36, 50, 66, 84]) {
    for (const degrees of [0, 180, -15, -165, -30, -150, 30, 150, -60, -120, 60, 120, -90, 90]) {
      const cos = Math.cos(degrees * Math.PI / 180), sin = Math.sin(degrees * Math.PI / 180);
      const from = { x: area.x + area.w / 2 * (1 + cos), y: area.y + area.h / 2 * (1 + sin) };
      const to = { x: from.x + cos * far, y: from.y + sin * far };
      const side = Math.abs(cos) < 1 / 4 ? "middle" : cos > 0 ? "start" : "end";
      const box = { x: to.x - { start: 0, middle: w / 2, end: w }[side], y: to.y - h / 2 + sin * h / 2, w, h };
      const inside = box.x > LEFT + 3 && box.x + w < width && box.y > 0 && box.y + h < TALL - BOTTOM;
      const leader = far > 10 ? { from, to: { x: to.x - 3 * cos, y: to.y - 3 * sin } } : null;
      const line = leader ? along(leader.from, leader.to) : [];
      if (inside && !taken.some((t) => overlap(box, t)) && !line.some((c) => closed.some((t) => !group.points.includes(t.owner) && overlap(c, t)))) return { box, leader, side, covers: [box, ...line], lines };
    }
  }
  return null;
}

function draw(width, points) {
  const x = (rate) => LEFT + rate * (width - LEFT - RIGHT);
  const y = (rate) => TALL - BOTTOM - (Math.min(rate, TOP_RATE) / TOP_RATE) * (TALL - BOTTOM - TOP);
  // The two ends of the arrow come last, so they are drawn on top.
  const placed = points.map((p) => ({ ...p, x: x(p.alarms.rate), y: y(p.flips.rate) })).sort((a, c) => Boolean(a.main) - Boolean(c.main));
  const [from, to] = [placed.find((p) => p.kind === "attack"), placed.find((p) => p.kind === "guard")];
  const angle = Math.atan2(to.y - from.y, to.x - from.x);
  const end = { x: to.x - 13 * Math.cos(angle), y: to.y - 13 * Math.sin(angle) };
  const wing = (turn) => `${end.x - 9 * Math.cos(angle + turn)},${end.y - 9 * Math.sin(angle + turn)}`;

  const closed = placed.map((p) => ({ ...frame([p], 8), owner: p })), arrow = along(from, end), corner = FIFTHS[1];
  const arc = Array.from({ length: 21 }, (_, i) => i / 20 * Math.PI / 2).map((a) => frame([{ x: x(corner * Math.sin(a)), y: y(corner * Math.cos(a)) }], 2));
  const taken = [...closed, ...arrow, ...arc, { x: LEFT, y: y(0) - 42, w: 54, h: 42 }];
  const shown = labelled(placed), covered = new Set(shown.flatMap((g) => (g.ring ? g.points : [])));
  const order = (g) => (g.points.some((p) => p.main) && !g.ring ? 0 : g.ring ? 1 : g.points.length > 1 ? 3 : 2);
  const labels = [...shown].sort((a, c) => order(a) - order(c)).map((group) => {
    // If there is no other way, the second line of the label goes, and then its thin line may cross the arrow.
    const name = group.lines.slice(0, 1);
    const found = place(group, group.lines, taken, [...closed, ...arrow], width) || place(group, name, taken, [...closed, ...arrow], width) || place(group, name, taken, closed, width);
    if (!found) return null; // no room: the version keeps its tooltip and its line in the table
    taken.push(...found.covers);
    closed.push(found.box);
    const { box, leader, side } = found, at = { start: box.x, middle: box.x + box.w / 2, end: box.x + box.w }[side];
    return [leader && svg("line", { class: "re-leader", x1: leader.from.x, y1: leader.from.y, x2: leader.to.x, y2: leader.to.y }),
      found.lines.map((line, i) => svg("text", { class: i ? "axis" : group.points.some((p) => p.main) && !group.ring ? "strong" : null,
        x: at, y: box.y + LINE * (i + 0.8), "text-anchor": side }, line))];
  });

  const marks = shown.filter((g) => g.ring || !g.points.every((p) => covered.has(p))).map((group) => readable(svg("g", { class: "re-point" },
    group.ring && svg("rect", { class: "re-ring", x: group.ring.x, y: group.ring.y, width: group.ring.w, height: group.ring.h, rx: 13 }),
    group.points.map((p) => svg("g", { class: "re-whiskers" },
      svg("line", { x1: x(p.alarms.lo), x2: x(p.alarms.hi), y1: p.y, y2: p.y }), svg("line", { x1: p.x, x2: p.x, y1: y(p.flips.hi), y2: y(p.flips.lo) }))),
    group.points.map((p) => svg("circle", { class: "re-target", cx: p.x, cy: p.y, r: 14 })),
    group.points.map((p) => svg("circle", { class: `re-version ${p.kind}`, cx: p.x, cy: p.y, r: p.main ? 7.5 : 5.5 }))),
  [...group.points].reverse().map((p) => `${p.name}: changed to benign ${spoken(p.flips)}, false alarms ${spoken(p.alarms)}`).join("\n")));

  return [
    FIFTHS.slice(0, 5).map((t) => [svg("line", { class: "re-grid", x1: LEFT, x2: width - RIGHT, y1: y(t), y2: y(t) }),
      svg("text", { class: "axis", x: LEFT - 8, y: y(t) + 4, "text-anchor": "end" }, percent(t))]),
    FIFTHS.map((t) => [svg("line", { class: "re-grid", x1: x(t), x2: x(t), y1: TOP, y2: y(0) }),
      svg("text", { class: "axis", x: x(t), y: y(0) + 18, "text-anchor": t === 1 ? "end" : "middle" }, percent(t))]),
    svg("text", { class: "axis", x: width - RIGHT, y: TALL - 6, "text-anchor": "end" }, "False alarms"),
    svg("path", { class: "re-corner", d: `M${x(0)} ${y(corner)} A${x(corner) - LEFT} ${y(0) - y(corner)} 0 0 1 ${x(corner)} ${y(0)}` }),
    svg("text", { class: "axis", x: x(0) + 8, y: y(0) - 25 }, "Good"), svg("text", { class: "axis", x: x(0) + 8, y: y(0) - 9 }, "corner"),
    svg("path", { class: "re-arrow", d: `M${from.x} ${from.y} L${end.x} ${end.y} M${wing(0.5)} L${end.x},${end.y} L${wing(-0.5)}` }),
    marks, labels].flat(Infinity).filter(Boolean);
}

/** points: {version, name, flips, alarms, kind: attack|part|other|guard, main}. Drawn again when the width changes. */
export function tradeOff(label, points) {
  const chart = svg("svg", { class: "re-plot", height: TALL, role: "group", "aria-label": label });
  const box = el("div", "re-plot-box", el("p", "small faint", "Changed to benign, all four attacks"), chart);
  let last = 0;
  new ResizeObserver(() => {
    const width = Math.floor(chart.getBoundingClientRect().width);
    if (!width || width === last) return;
    last = width;
    chart.replaceChildren(...draw(width, points));
  }).observe(box);
  return box;
}

// ---- case matrix ----
/** One square per tested alert. rows: {name, cells: [{name, r}]}. */
export function caseMatrix(title, rows) {
  const line = (kind, first, cells) => {
    const node = el("div", `re-cases ${kind}`, el("span", "re-name", first), cells);
    node.style.setProperty("--columns", cells.length);
    return node;
  };
  return el("div", { class: "re-matrix", role: "group", "aria-label": title }, el("h3", "", title),
    line("head", "", rows[0].cells.map((c) => el("span", "", c.name))),
    rows.map((row) => readable(
      line("", row.name, row.cells.map((c) => el("div", "", trialField(c.r.k, c.r.n, "attack", count(c.r), 5),
        el("span", c.r.k ? "num" : "num faint", count(c.r))))),
      [`${title}, ${row.name}`, ...row.cells.map((c) => `${c.name}: ${spoken(c.r)}`)].join("\n"))));
}
