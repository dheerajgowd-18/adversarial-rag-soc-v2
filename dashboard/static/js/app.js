// Chooses the page from the address: #page or #page/argument/argument.
import { el } from "./core.js";

const PAGES = ["overview", "demo", "results", "system", "method"];
const started = {};

const TITLE = document.title;

/** A broken address such as #%E0 stays as it is and leads to the overview. */
function decode(part) {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

async function show() {
  const [name, ...rest] = location.hash.slice(1).split("/").map(decode);
  if (name === "main" && document.querySelector(".page:not([hidden])")) return; // the skip link: stay on the page
  const page = PAGES.includes(name) ? name : "overview";
  const changed = document.getElementById(`page-${page}`).hidden;
  for (const p of PAGES) document.getElementById(`page-${p}`).hidden = p !== page;
  for (const a of document.querySelectorAll(".top nav a")) {
    if (a.hash !== `#${page}`) a.removeAttribute("aria-current");
    else {
      a.setAttribute("aria-current", "page");
      document.title = `${a.textContent}: ${TITLE}`;
    }
  }
  if (changed) window.scrollTo(0, 0);
  const root = document.getElementById(`page-${page}`);
  try {
    const module = await import(`./${page}.js`); // loaded when needed, so an error in one page cannot stop the others
    started[page] ??= module.mount(root);
    await started[page];
    await module.show?.(rest);
  } catch (e) {
    delete started[page];
    root.replaceChildren(el("p", { class: "error", role: "alert" }, e.message));
  }
}

for (const a of document.querySelectorAll(".top a")) a.addEventListener("click", () => window.scrollTo(0, 0));
window.addEventListener("hashchange", show);
show();
