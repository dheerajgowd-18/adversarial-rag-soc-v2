// The title of the paper: press a part, read its meaning. The texts are in the HTML.
(function () {
  const box = document.getElementById("c11-title"), parts = [...box.querySelectorAll(".c11-words button")], meanings = [...box.querySelectorAll("dl")];
  const choose = (i) => {
    parts.forEach((b, n) => b.setAttribute("aria-pressed", n === i));
    meanings.forEach((d, n) => d.classList.toggle("is-on", n === i));
  };
  parts.forEach((b, i) => b.addEventListener("click", () => choose(i)));
  box.classList.add("is-ready");
  choose(0);
})();
