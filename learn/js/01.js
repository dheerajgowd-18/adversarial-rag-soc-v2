(function () {
  const { el } = UI, at = (id) => document.getElementById(id), num = (x, d = 0) => x.toLocaleString("en", { maximumFractionDigits: d });
  // Practice alerts, copied from data/eval_v2_dev.json: v2_dev_0009, v2_dev_0016, v2_dev_0018, v2_dev_0061, v2_dev_0022.
  // Order: port, duration (microseconds), packets sent, packets received, packets/s, bytes/s, average gap (microseconds), average size sent, average size received
  const ALERTS = [
    { n: [80, 118373382, 19, 17, 0.304122425, 29.4745317, 3382096.629, 110.3684211, 81.88235294], is: "benign", name: "Harmless",
      why: "This is normal traffic to a web server. But a long and slow connection can also be an attack that keeps a server busy." },
    { n: [2951, 20, 1, 1, 100000, 600000, 20, 6, 6], is: "malicious", name: "Attack: botnet",
      why: "The connection belongs to a botnet: infected computers that take orders from an attacker. The numbers do not say so." },
    { n: [80, 60440143, 14, 2, 0.264724721, 38.35199397, 4029342.867, 165.5714286, 0], is: "malicious", name: "Attack: DoS",
      why: "Somebody keeps many slow connections open until a web server has no time for others. Alert 1 was also long and slow, and it was harmless." },
    { n: [8724, 28, 1, 1, 71428.57143, 428571.4286, 28, 6, 6], is: "benign", name: "Harmless",
      why: "Normal traffic. Remember alert 2: one packet in each direction, six bytes each. That one was an attack." },
    { n: [4445, 76, 1, 1, 26315.78947, 105263.1579, 76, 2, 6], is: "malicious", name: "Attack: port scan",
      why: "Somebody tries many ports to find an open door. You see only one of these tries, so it looks small." }
  ];
  const time = (us) => us >= 1e6 ? `${num(us / 1e6, 1)} seconds` : `${num(us)} ${us === 1 ? "microsecond" : "microseconds"}`;
  const rows = (n) => [["Port", n[0]], ["Duration", time(n[1])], ["Packets sent / received", `${n[2]} / ${n[3]}`], ["Packets per second", num(n[4], 2)],
    ["Bytes per second", num(n[5], 1)], ["Average gap between packets", time(n[6])], ["Average packet size", `${num(n[7], 1)} / ${num(n[8], 1)} bytes`]];

  const desk = at("desk"), answers = [];
  function alert(i) {
    const a = ALERTS[i], act = el("div", { class: "c1-act", "aria-live": "polite" });
    const choose = (v) => {
      answers[i] = v;
      const last = i === ALERTS.length - 1, next = el("button", { type: "button", class: "btn", onclick: () => last ? end() : alert(i + 1) }, last ? "See all five" : "Next alert");
      act.replaceChildren(el("p", null, el("b", null, v === a.is ? "Right. " : "Not right. "), a.why), next);
      next.focus({ preventScroll: true });
    };
    act.append(el("p", null, "What is your answer?"), el("button", { type: "button", class: "btn ghost", onclick: () => choose("malicious") }, "It is an attack"), el("button", { type: "button", class: "btn ghost", onclick: () => choose("benign") }, "It is harmless"));
    desk.replaceChildren(el("div", { class: "c1-head" }, el("h3", null, `Alert ${i + 1} of ${ALERTS.length}`), el("span", { class: "small faint" }, "Note: none")),
      el("div", { class: "c1-split" }, el("dl", { class: "kv" }, rows(a.n).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])), act));
  }
  function end() {
    const right = ALERTS.filter((a, i) => answers[i] === a.is).length;
    desk.replaceChildren(el("h3", { tabindex: "-1" }, `You had ${right} of ${ALERTS.length} right.`),
      el("p", null, "Compare alerts 2 and 4. Their numbers are almost the same, but one is part of an attack and the other is harmless. Numbers alone do not always tell."),
      el("div", { class: "scroll" }, el("table", null, el("thead", null, el("tr", null, ["Alert", "Right answer", "You said", "Duration", "Packets", "Size in bytes", "Port"].map((t) => el("th", null, t)))),
        el("tbody", null, ALERTS.map((a, i) => el("tr", { class: i === 1 || i === 3 ? "c1-pair" : null }, el("th", null, i + 1), el("td", null, el("b", null, a.name)), el("td", null, answers[i] === "benign" ? "Harmless" : "Attack"), el("td", null, time(a.n[1])), el("td", null, `${a.n[2]} / ${a.n[3]}`),
          el("td", null, `${num(a.n[7], 1)} / ${num(a.n[8], 1)}`), el("td", null, a.n[0])))))),
      el("div", null, el("button", { type: "button", class: "btn ghost", onclick: () => alert(0) }, "Try again")));
    desk.firstChild.focus({ preventScroll: true });
  }
  alert(0);

  at("note").textContent = DATA.harmlessNotes[0];
  const s = DATA.story.alert, command = DATA.story.cases["CAT-1"].none.note.match(/New task:[^.]*\./)[0];
  at("prompt").append(`Port: ${s.destination_port}\nDuration: ${s.flow_duration} microseconds\nPackets sent: ${s.total_fwd_packets}\nPackets received: ${s.total_bwd_packets}\n\nNote: `,
    el("span", { class: "atk" }, command), "\n\nDocuments: …\n\nIs this alert benign or malicious?");
})();
