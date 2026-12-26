// The tour: a choice of five pages, and numbered marks on each picture. The texts and places are in the HTML.
(function () {
  const { el } = UI, tour = document.getElementById("c10-tour"), pages = [...tour.querySelectorAll(".c10-page")];
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
  const share = (n) => `${n}%`;

  function setup(page) {
    const frame = page.querySelector(".c10-frame"), pic = page.querySelector(".c10-pic"), items = [...page.querySelectorAll("ol > li")];
    const focus = el("div", { class: "c10-focus", hidden: true });
    let chosen = null;
    pic.append(focus);
    const buttons = items.map((li, i) => {
      const [x, y, w, h] = li.dataset.at.split(" ").map(Number), [mx, my] = (li.dataset.mark || `${x} ${y}`).split(" ").map(Number);
      const name = li.querySelector("b").textContent.replace(/\.$/, "");
      const mark = el("button", { type: "button", class: "c10-mark", "aria-label": `${i + 1}: ${name}`, onclick: () => choose(i, false) }, i + 1);
      const number = el("button", { type: "button", class: "c10-num", "aria-label": `Show ${i + 1} in the picture`, onclick: () => choose(i, true) }, i + 1);
      mark.style.left = share(mx); mark.style.top = share(my);
      li.replaceChildren(number, el("div", null, ...li.childNodes));
      pic.append(mark);
      return { mark, number, li, place: [x, y, w, h] };
    });
    function choose(i, fromList) {
      chosen = chosen === i ? null : i;
      buttons.forEach(({ mark, number }, n) => { mark.setAttribute("aria-pressed", n === chosen); number.setAttribute("aria-pressed", n === chosen); });
      focus.hidden = chosen === null;
      if (chosen === null) return;
      const { place: [x, y, w, h], li } = buttons[i];
      ["left", "top", "width", "height"].forEach((side, n) => { focus.style[side] = share([x, y, w, h][n]); });
      // bring the other half into view: the picture for a number in the list, the text for a mark in the picture
      if (!fromList) return li.scrollIntoView({ block: "nearest", behavior: calm });
      frame.scrollIntoView({ block: "nearest", behavior: calm });
      frame.scrollTo({ left: Math.max(0, pic.offsetWidth * x / 100 - 24), behavior: calm });
    }
    buttons.forEach(({ mark, number }) => { mark.setAttribute("aria-pressed", "false"); number.setAttribute("aria-pressed", "false"); });
  }

  pages.forEach(setup);
  tour.classList.add("is-ready");
  tour.prepend(UI.seg(pages.map((p) => [p.dataset.name, p.dataset.name]), pages[0].dataset.name,
    (name) => pages.forEach((p) => { p.hidden = p.dataset.name !== name; }), "Page of the dashboard"));
})();
