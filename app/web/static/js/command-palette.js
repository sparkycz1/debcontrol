// Command palette: Ctrl+K (Cmd+K on a Mac), or the header's button,
// opens a box that searches as you type — actions first ("Add a
// machine", "Run a tune-up", ...), then machines, containers and the rest
// (app.services.global_search, the same results and permissions as the
// /search page, which it reads). ↑ ↓ choose, Enter opens, Esc closes.
//
// Every result is a link: the palette only ever navigates, the page it
// opens does the deed (with its own confirmation). Results are built with
// DOM calls and textContent, never as HTML strings.
(() => {
  "use strict";

  const dialog = document.getElementById("command-palette");
  if (!dialog) return;
  const input = dialog.querySelector("[data-palette-input]");
  const list = dialog.querySelector("[data-palette-list]");
  const status = dialog.querySelector("[data-palette-status]");
  const MIN_LENGTH = 2;
  const DELAY_MS = 150;
  const texts = {
    hint: status.textContent,
    nothing: dialog.dataset.nothing || "",
    loading: dialog.dataset.loading || "",
  };
  let timer = null;
  let controller = null;
  let options = [];
  let active = -1;

  function open() {
    if (dialog.open) return;
    dialog.showModal();
    input.select();
  }

  function setActive(index) {
    if (!options.length) return;
    active = (index + options.length) % options.length;
    options.forEach((option, i) => option.setAttribute("aria-selected", String(i === active)));
    const current = options[active];
    input.setAttribute("aria-activedescendant", current.id);
    current.scrollIntoView({ block: "nearest" });
  }

  function render(groups) {
    list.replaceChildren();
    options = [];
    active = -1;
    input.removeAttribute("aria-activedescendant");
    for (const group of groups) {
      const heading = document.createElement("li");
      heading.className = "command-palette-group";
      heading.setAttribute("role", "presentation");
      heading.textContent = group.title;
      list.append(heading);
      for (const hit of group.hits) {
        const item = document.createElement("li");
        item.setAttribute("role", "option");
        item.id = `command-palette-option-${options.length}`;
        item.setAttribute("aria-selected", "false");
        const link = document.createElement("a");
        link.href = hit.href;
        link.tabIndex = -1;
        const label = document.createElement("span");
        label.className = "command-palette-label";
        label.textContent = hit.label;
        link.append(label);
        if (hit.detail) {
          const detail = document.createElement("span");
          detail.className = "hint";
          detail.textContent = hit.detail;
          link.append(detail);
        }
        item.append(link);
        item.addEventListener("mousemove", () => setActive(options.indexOf(item)));
        list.append(item);
        options.push(item);
      }
    }
    status.textContent = options.length ? "" : texts.nothing;
    status.hidden = options.length > 0;
    if (options.length) setActive(0);
  }

  // The /search page, read back into groups of {label, detail, href}.
  function parse(doc) {
    const groups = [];
    for (const section of doc.querySelectorAll("main section.panel")) {
      const title = section.querySelector("h2");
      const hits = [];
      for (const entry of section.querySelectorAll(".search-results li")) {
        const link = entry.querySelector("a[href^='/']");
        if (!link) continue;
        const detail = entry.querySelector(".hint");
        hits.push({
          label: link.textContent.trim(),
          detail: detail ? detail.textContent.trim() : "",
          href: link.getAttribute("href"),
        });
      }
      if (hits.length) groups.push({ title: title ? title.textContent.trim() : "", hits });
    }
    return groups;
  }

  async function search(query) {
    if (controller) controller.abort();
    if (query.length < MIN_LENGTH) {
      list.replaceChildren();
      options = [];
      status.hidden = false;
      status.textContent = texts.hint;
      return;
    }
    controller = new AbortController();
    status.hidden = false;
    status.textContent = texts.loading;
    try {
      const response = await fetch(`/search?q=${encodeURIComponent(query)}`, {
        credentials: "same-origin",
        headers: { Accept: "text/html" },
        signal: controller.signal,
      });
      if (!response.ok || response.redirected) return;
      const doc = new DOMParser().parseFromString(await response.text(), "text/html");
      if (input.value.trim() === query) render(parse(doc));
    } catch (error) {
      if (error && error.name === "AbortError") return;
      status.textContent = texts.nothing;
    }
  }

  input.addEventListener("input", () => {
    window.clearTimeout(timer);
    const query = input.value.trim();
    timer = window.setTimeout(() => search(query), DELAY_MS);
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive(active + 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive(active - 1);
    } else if (event.key === "Enter") {
      event.preventDefault();
      const current = options[active];
      const link = current && current.querySelector("a");
      if (link) window.location.assign(link.href);
      else if (input.value.trim()) {
        window.location.assign(`/search?q=${encodeURIComponent(input.value.trim())}`);
      }
    }
  });

  // A click outside the box (on the backdrop) closes it.
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key.toLowerCase() !== "k" || !(event.ctrlKey || event.metaKey) || event.altKey) return;
    // The terminal and other widgets that read keys themselves.
    const target = event.target;
    if (target instanceof HTMLElement && target.closest(".xterm, [data-keys-own]")) return;
    event.preventDefault();
    open();
  });

  document.querySelectorAll("[data-palette-open]").forEach((button) => {
    button.addEventListener("click", open);
  });
})();
