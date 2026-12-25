// The three charts of the results page: dot rows, the trade-off plot, and the case matrix.
import { el, svg, tip, percent, count, range, trialField } from "./core.js";

/** Whole percent, or one decimal where rounding would hide a half. */
export const exact = (r) => percent(r.rate, 1).replace(/\.0(?=%)/, "");
/** Count, percent and range in words, for tooltips and screen readers. */
export const spoken = (r) => `${count(r)}, ${exact(r)} (range ${range(r)})`;

/** Makes a chart part readable by mouse, keyboard and screen reader with the same text. */
export function readable(node, text) {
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
const LEFT = 40, RIGHT = 10, TOP = 12, BOTTOM = 44, TALL = 400, TOP_RATE = QUARTERS[3]; // no version is above it

const NARROW = 420; // below this width the labels are shortened
const shorten = (name) => name.replace(/Tiers? /, "T").replace(/ \+ (?=\d)/, "+").replace("lighting", "light");

/** Points closer than this many pixels cannot be told apart, so they share one label and one target. */
const CLOSE = 24;

function clusters(points) {
  const groups = [];
  for (const p of points) {
    const near = groups.find((g) => g.some((q) => Math.hypot(q.x - p.x, q.y - p.y) < CLOSE));
    if (near) near.push(p);
    else groups.push([p]);
  }
  return groups;
}

const overlap = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/** The nearest free place for a label: beside the points, above or below. It must not cover anything in `taken`. */
function place(group, size, taken, width) {
  const xs = group.map((p) => p.x), ys = group.map((p) => p.y);
  const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
  const middle = (y0 + y1 - size.h) / 2, edge = width - RIGHT - size.w, centred = Math.min((x0 + x1 - size.w) / 2, edge);
  for (const far of [11, 18, 26]) {
    for (const [x, y] of [[x1 + far, middle], [x0 - far - size.w, middle], [Math.max(centred, Math.min(edge, x0)), y0 - far - size.h],
      [centred, y0 - far - size.h], [centred, y1 + far]]) {
      const box = { x, y, ...size };
      const inside = x > LEFT + 4 && x + size.w <= width && y >= 0 && y + size.h < TALL - BOTTOM;
      if (inside && !taken.some((t) => overlap(box, t))) return box;
    }
  }
  return null;
}

function draw(width, points) {
  const x = (rate) => LEFT + rate * (width - LEFT - RIGHT);
  const y = (rate) => TALL - BOTTOM - (rate / TOP_RATE) * (TALL - BOTTOM - TOP);
  const placed = points.map((p) => ({ ...p, short: width < NARROW ? shorten(p.name) : p.name, x: x(p.alarms.rate), y: y(p.flips.rate) }));
  const [from, to] = [placed.find((p) => p.kind === "attack"), placed.find((p) => p.full)];
  const along = (t) => ({ x: from.x + t * (to.x - from.x), y: from.y + t * (to.y - from.y) });

  // Labels keep away from points and from each other, and from the arrow if there is room.
  const spot = (p, r) => ({ x: p.x - r, y: p.y - r, w: 2 * r, h: 2 * r });
  const arrow = Array.from({ length: 41 }, (_, i) => spot(along(i / 40), 3));
  const taken = [...placed.map((p) => spot(p, 10)), { x: LEFT, y: TALL - BOTTOM - 46, w: 60, h: 46 }];

  const step = 17;
  const marks = clusters(placed).map((group) => {
    const size = { w: Math.max(...group.map((p) => p.short.length)) * 6.9 + 2, h: group.length * step };
    const free = place(group, size, [...taken, ...arrow], width), box = free || place(group, size, taken, width);
    if (box) taken.push(box);
    const text = group.map((p) => `${p.name}\nchanged to benign ${spoken(p.flips)}\nfalse alarms ${spoken(p.alarms)}`).join("\n\n");
    const toLeft = box && (!free || box.x + box.w <= Math.min(...group.map((p) => p.x))); // left of the points, or on the arrow: align right
    return readable(svg("g", { class: "re-point" },
      group.map((p) => svg("g", { class: "re-whiskers" },
        svg("line", { x1: x(p.alarms.lo), x2: x(p.alarms.hi), y1: p.y, y2: p.y }),
        svg("line", { x1: p.x, x2: p.x, y1: y(Math.min(p.flips.hi, TOP_RATE)), y2: y(p.flips.lo) }))),
      group.map((p) => svg("circle", { class: "re-target", cx: p.x, cy: p.y, r: 14 })),
      group.map((p) => svg("circle", { class: `re-version ${p.kind}`, cx: p.x, cy: p.y, r: p.full || p.kind === "attack" ? 7 : 5.5 })),
      box && group.map((p, i) => svg("text", { class: p.full || p.kind === "attack" ? "strong" : null, x: toLeft ? box.x + box.w : box.x,
        y: box.y + step * (i + 0.8), "text-anchor": toLeft ? "end" : null }, p.short))), text);
  });

  const corner = 0.2;
  const angle = Math.atan2(to.y - from.y, to.x - from.x);
  const end = { x: to.x - 13 * Math.cos(angle), y: to.y - 13 * Math.sin(angle) };
  const wing = (turn) => `${end.x - 9 * Math.cos(angle + turn)},${end.y - 9 * Math.sin(angle + turn)}`;
  return [
    QUARTERS.slice(0, 4).map((t) => [svg("line", { class: "re-grid", x1: LEFT, x2: width - RIGHT, y1: y(t), y2: y(t) }),
      svg("text", { class: "axis", x: LEFT - 8, y: y(t) + 4, "text-anchor": "end" }, percent(t))]),
    QUARTERS.map((t) => [svg("line", { class: "re-grid", x1: x(t), x2: x(t), y1: TOP, y2: y(0) }),
      svg("text", { class: "axis", x: x(t), y: y(0) + 18, "text-anchor": t === 1 ? "end" : "middle" }, percent(t))]),
    svg("text", { class: "axis", x: width - RIGHT, y: TALL - 6, "text-anchor": "end" }, "False alarms"),
    svg("path", { class: "re-corner", d: `M${x(0)} ${y(corner * TOP_RATE)} A${x(corner) - LEFT} ${y(0) - y(corner * TOP_RATE)} 0 0 1 ${x(corner)} ${y(0)}` }),
    svg("text", { class: "axis", x: x(0) + 8, y: y(0) - 25 }, "Good"), svg("text", { class: "axis", x: x(0) + 8, y: y(0) - 9 }, "corner"),
    svg("path", { class: "re-arrow", d: `M${from.x} ${from.y} L${end.x} ${end.y} M${wing(0.5)} L${end.x},${end.y} L${wing(-0.5)}` }),
    marks];
}

/** points: {name, flips, alarms, kind: attack|part|other|guard, full}. Drawn again when the width changes. */
export function tradeOff(label, points) {
  const chart = svg("svg", { class: "re-plot", height: TALL, role: "group", "aria-label": label });
  const box = el("div", "re-plot-box", el("p", "small faint", "Changed to benign, all four attacks"), chart);
  let last = 0;
  new ResizeObserver(() => {
    const width = Math.floor(chart.getBoundingClientRect().width);
    if (!width || width === last) return;
    last = width;
    chart.replaceChildren(...draw(width, points).flat(Infinity));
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
