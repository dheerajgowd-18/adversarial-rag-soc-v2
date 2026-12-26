(function () {
  const { el } = UI;
  // questions: show one level at a time
  const items = [...document.querySelectorAll("#c12-questions details")];
  document.getElementById("c12-filter").append(UI.seg([["all", "All"], ["simple", "Simple"], ["technical", "Technical"], ["critical", "Critical"]], "all",
    (level) => items.forEach((d) => { d.hidden = level !== "all" && d.dataset.level !== level; d.open = false; }), "Which questions"));

  // final check: a result when all questions are answered, with the chapters to read again
  const quizzes = [...document.querySelectorAll("#final .quiz")], score = document.getElementById("c12-score");
  document.getElementById("final").addEventListener("click", () => {
    const picked = quizzes.map((q) => q.querySelector("li[data-picked]"));
    if (score.firstChild || picked.includes(null)) return;
    const wrong = quizzes.filter((q, i) => !picked[i].hasAttribute("data-right"));
    const links = [...new Map(wrong.map((q) => q.querySelector(".why a")).map((a) => [a.getAttribute("href"), a.textContent]))];
    score.append(el("p", { class: "big" }, `${quizzes.length - wrong.length} of ${quizzes.length} right`),
      el("p", null, wrong.length ? "These chapters help with the rest:" : "You can now explain this project to somebody else."));
    if (links.length) score.append(el("ul", null, links.map(([href, text]) => el("li", null, el("a", { href }, text)))));
  });
})();
