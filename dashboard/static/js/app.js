// Chooses the page from the address: #page or #page/argument/argument.
import { el } from "./core.js";
import * as overview from "./overview.js";
import * as demo from "./demo.js";
import * as results from "./results.js";
import * as system from "./system.js";
import * as method from "./method.js";

const PAGES = { overview, demo, results, system, method };
const started = {};

async function show() {
  const [name, ...rest] = location.hash.slice(1).split("/").map(decodeURIComponent);
  if (name === "main") return;
  const page = Object.hasOwn(PAGES, name) ? name : "overview";
  const changed = document.getElementById(`page-${page}`).hidden;
  for (const p of Object.keys(PAGES)) document.getElementById(`page-${p}`).hidden = p !== page;
  for (const a of document.querySelectorAll(".top nav a")) {
    if (a.hash === `#${page}`) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  if (changed) window.scrollTo(0, 0);
  const root = document.getElementById(`page-${page}`);
  try {
    started[page] ??= PAGES[page].mount(root);
    await started[page];
    await PAGES[page].show?.(rest);
  } catch (e) {
    delete started[page];
    root.replaceChildren(el("p", { class: "error", role: "alert" }, e.message));
  }
}

window.addEventListener("hashchange", show);
show();
