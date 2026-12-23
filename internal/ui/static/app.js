// Everything on the page is a link that works without this script. It keeps
// the page fresh, opens stories in place and copies commands.

const screen = document.getElementById("screen");
const stale = document.getElementById("stale");
let latest = 0;

async function show(address, { focus, push } = {}) {
  const mine = ++latest;
  const url = new URL(address, location.href);
  const response = await fetch("/screen" + url.search, { headers: { Accept: "text/html" } });
  if (!response.ok) throw new Error(await response.text());
  const html = await response.text();
  // A later click has overtaken this answer.
  if (mine !== latest) return;
  if (push) history.pushState(null, "", url.pathname + url.search);
  const active = document.activeElement;
  const kept = active && active.id && screen.contains(active) ? { id: active.id, value: active.value, at: active.selectionStart } : null;
  screen.innerHTML = html;
  document.title = screen.querySelector("h1").textContent + " · Vigil";
  dress();
  if (focus) {
    const target = document.getElementById(focus);
    if (target) {
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    }
  } else if (kept) {
    const again = document.getElementById(kept.id);
    if (again) {
      if (kept.value !== undefined) again.value = kept.value;
      again.focus({ preventScroll: true });
      if (kept.at != null) again.setSelectionRange(kept.at, kept.at);
    }
  }
}

function fail(error) {
  console.error(error);
  stale.hidden = false;
}

// Without the script there is nothing to copy with, so the buttons only
// appear now.
function dress() {
  for (const button of screen.querySelectorAll("[data-copy]")) button.hidden = !navigator.clipboard;
}

document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-copy]");
  if (button) {
    navigator.clipboard.writeText(button.dataset.copy).then(() => {
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = "Copy"; }, 1600);
    }, fail);
    return;
  }
  const link = event.target.closest("a");
  if (!link || event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
  const href = link.getAttribute("href");
  if (!href || !href.startsWith("/?")) return;
  event.preventDefault();
  const opens = new URL(href, location.href).searchParams;
  const focus = link.classList.contains("close") ? null : opens.get("story") && !link.id ? "story-title" : link.id || null;
  show(href, { focus, push: true }).catch(() => { location.href = href; });
});

document.addEventListener("submit", (event) => {
  const query = new URLSearchParams(new FormData(event.target));
  event.preventDefault();
  show("/?" + query, { focus: "answer-title", push: true }).catch(fail);
});

document.addEventListener("keydown", (event) => {
  const typing = event.target.closest && event.target.closest("input, textarea");
  if (event.key === "/" && !typing) {
    event.preventDefault();
    document.getElementById("why").focus();
  }
  if (event.key === "Escape") {
    const close = screen.querySelector(".close");
    if (close) close.click();
  }
});

addEventListener("popstate", () => show(location.href).catch(fail));

const news = new EventSource("/changes");
let first = true;
news.addEventListener("change", () => {
  stale.hidden = true;
  // The page was built a moment ago with the same.
  if (first) { first = false; return; }
  show(location.href).catch(fail);
});
news.addEventListener("error", () => { stale.hidden = false; });
news.addEventListener("open", () => { stale.hidden = true; });

// Times such as "2 minutes ago" go stale on their own.
setInterval(() => { if (!document.hidden) show(location.href).catch(fail); }, 60000);

const themes = ["system", "light", "dark"];
const toggle = document.getElementById("theme");
function theme(next) {
  if (next === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = next;
  toggle.textContent = "Theme: " + next;
}
theme(document.documentElement.dataset.theme || "system");
toggle.addEventListener("click", () => {
  const now = document.documentElement.dataset.theme || "system";
  const next = themes[(themes.indexOf(now) + 1) % themes.length];
  theme(next);
  try {
    if (next === "system") localStorage.removeItem("vigil-theme");
    else localStorage.setItem("vigil-theme", next);
  } catch { /* it lasts until the page is closed */ }
});

dress();
