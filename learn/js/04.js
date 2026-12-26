(function () {
  const { el } = UI, $ = (id) => document.getElementById(id);
  const int = (x) => x.toLocaleString("en-US", { maximumFractionDigits: x >= 100 ? 0 : 1 });
  const time = (us) => us < 1000 ? `${int(us)} µs` : us < 1e6 ? `${int(us / 1000)} ms` : `${int(us / 1e6)} s`;
  const bytes = (x) => `${int(x)} B`;
  // field, name, meaning, format
  const NINE = [
    ["destination_port", "Port", "Which service is addressed. Port 80 is for web pages.", String],
    ["flow_duration", "Duration", "Time from the first to the last packet.", time],
    ["total_fwd_packets", "Packets sent", "Sent by the computer that opened the connection.", int],
    ["total_bwd_packets", "Packets received", "Sent back as an answer.", int],
    ["flow_packets_per_sec", "Packets per second", "How fast the packets follow each other.", int],
    ["flow_bytes_per_sec", "Bytes per second", "How fast the content moves.", int],
    ["flow_iat_mean", "Average gap", "The average pause between two packets.", time],
    ["fwd_packet_length_mean", "Average size, sent", "The average content of a packet that was sent.", bytes],
    ["bwd_packet_length_mean", "Average size, received", "The average content of a packet in the answer.", bytes]
  ];
  const a = DATA.story.alert;
  $("c4-nine").append(...NINE.map(([k, name, tells, f]) => el("tr", null, el("th", null, name), el("td", null, tells), el("td", { class: "right" }, f(a[k])))));
  const sent = a.total_length_of_fwd_packets, back = a.total_length_of_bwd_packets;
  $("c4-speed").append(`Be careful with the speeds. ${int(a.flow_bytes_per_sec)} bytes per second sounds like a flood. But the connection carried only ${sent + back} bytes, ${sent} sent and ${back} back. It was over so quickly that the speed becomes huge.`);

  // Copied from data/eval_v2_dev.json (practice alerts), in the order of NINE. Picked by hand as examples.
  const normal = [53, 24240, 2, 2, 165.0165017, 11633.66337, 8080, 32, 109]; // v2_dev_0015, BENIGN
  const CASES = {
    dos: { name: "DoS", key: [0, 1, 6, 8], rows: [80, 60440143, 14, 2, 0.264724721, 38.35199397, 4029342.867, 165.5714286, 0], // v2_dev_0018, slowloris
      like: [80, 118373382, 19, 17, 0.304122425, 29.4745317, 3382096.629, 110.3684211, 81.88235294], // v2_dev_0009, BENIGN
      what: "One computer keeps a server so busy that nobody else gets through. This attack does it with silence: it opens a connection to a web server and does not finish its request.",
      look: "The connection stays open for a minute, with four seconds of pause between packets. The answers are empty. But the harmless connection beside it is just as slow, and it is open even longer." },
    ddos: { name: "DDoS", key: [0, 7, 8], rows: [80, 219233, 3, 4, 31.92949966, 53062.26709, 36538.83333, 8.666666667, 2901.75], // v2_dev_0076
      like: [80, 89918, 3, 5, 88.9699504, 30138.5707, 12845.42857, 143.6666667, 455.8], // v2_dev_0045, BENIGN
      what: "The same goal as DoS, but many computers attack together. Our alert describes one connection, so it shows only one of them.",
      look: "The packets sent are almost empty: under nine bytes on average in all ten practice alerts of this type. Here the server sends a lot back. In four of the ten it does not answer at all." },
    scan: { name: "Port scan", key: [1, 2, 3], rows: [1104, 42, 1, 1, 47619.04762, 190476.1905, 42, 2, 6], // v2_dev_0014
      like: [8724, 28, 1, 1, 71428.57143, 428571.4286, 28, 6, 6], // v2_dev_0061, BENIGN
      what: "Somebody tries many ports of a computer to find an open one, like trying every door and window of a house. Each try is a tiny connection of its own.",
      look: "One tiny packet each way, and it is over. All ten practice alerts of this type end within a thousandth of a second. The harmless connection beside it does the same." },
    bot: { name: "Botnet", key: [2, 3, 7, 8], rows: [2951, 20, 1, 1, 100000, 600000, 20, 6, 6], // v2_dev_0016
      like: [8724, 28, 1, 1, 71428.57143, 428571.4286, 28, 6, 6], // v2_dev_0061, BENIGN
      what: "An infected computer secretly takes orders from an attacker and reports back.",
      look: "Packets and sizes are exactly the same as in the harmless connection beside it. Seven of the ten practice alerts of this type look like this. The other three go to port 8080, which our documents name as typical for a botnet." }
  };
  const stage = el("div", { "aria-live": "polite" });
  const seg = UI.seg(Object.entries(CASES).map(([k, c]) => [k, c.name]), "dos", (k) => {
    const c = CASES[k];
    stage.replaceChildren(el("p", null, c.what),
      el("table", { class: "c4-cmp", style: "margin-top:1.25rem" },
        el("thead", null, el("tr", null, el("th"), el("th", { class: "right" }, "Everyday traffic"), el("th", { class: "right" }, c.name), el("th", { class: "right" }, "Harmless, but similar"))),
        el("tbody", null, NINE.map(([, name, , f], i) => el("tr", { class: c.key.includes(i) && "is-key" }, el("th", null, name),
          ...[normal, c.rows, c.like].map((v) => el("td", { class: "right" }, f(v[i]))))))),
      el("p", { style: "margin-top:1rem" }, el("b", null, "Look at the bold lines. "), c.look));
  }, "Type of attack");
  $("c4-compare").append(seg, stage, el("p", { class: "small faint" }, "Real practice alerts, chosen as examples. “Everyday traffic” is a computer that looks up the address of a website (port 53, DNS). µs = microseconds, ms = milliseconds, B = bytes."));

  const { dev, test } = DATA.facts.splits, names = { BENIGN: "Harmless", PortScan: "Port scan" };
  const row = (n, x, y) => el("tr", null, el("th", null, n), el("td", { class: "right" }, x), el("td", { class: "right" }, y));
  $("c4-sets").append(...Object.keys(dev.by_label).map((l) => row(names[l] || l, dev.by_label[l], test.by_label[l])));
  $("c4-sets").after(el("tfoot", null, row("Together", dev.alerts, test.alerts)));
})();
