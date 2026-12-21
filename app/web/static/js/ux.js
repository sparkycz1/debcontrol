// Small, page-wide interaction feedback (loaded from base.html):
//
// - A thin progress bar at the top while something the person asked for
//   is loading: an htmx request started by a click, a submit or a change
//   (not a panel's own background refresh), or a form posted the classic
//   way. Shown only after a short delay, so a fast answer never flickers.
// - The button that sent a request is disabled while that request runs,
//   so a second click can't send it twice: htmx requests until they end;
//   classic POST forms until the next page arrives (re-enabled when the
//   page is shown again from the back/forward cache, or after a while if
//   the answer was a download that never replaced the page).
//
// - A panel's background refresh (a poll or a live push) whose answer is
//   the same as the last one is not swapped in: no flash, no re-render
//   under the pointer. One that is keeps what the person opened, scrolled
//   and focused (keep-state.js).
//
// No inline script or style (CSP); the bar is an element in base.html.
(() => {
  "use strict";

  const SHOW_AFTER_MS = 150;
  // A POST whose answer is a file download leaves the page in place.
  const UNLOCK_CLASSIC_AFTER_MS = 15000;
  const USER_EVENTS = new Set(["click", "submit", "change", "keyup", "input", "search"]);

  const bar = document.getElementById("request-progress");
  let active = 0;
  let showTimer = null;

  function start() {
    active += 1;
    if (!bar || active > 1) return;
    showTimer = window.setTimeout(() => bar.classList.add("is-active"), SHOW_AFTER_MS);
  }

  function stop() {
    active = Math.max(0, active - 1);
    if (!bar || active > 0) return;
    window.clearTimeout(showTimer);
    bar.classList.remove("is-active");
  }

  function lockable(elt) {
    if (!elt) return [];
    if (elt instanceof HTMLButtonElement || elt instanceof HTMLInputElement) {
      return elt.type === "submit" || elt.type === "button" ? [elt] : [];
    }
    if (elt instanceof HTMLFormElement) {
      return Array.from(elt.querySelectorAll("button[type=submit], button:not([type])"));
    }
    return [];
  }

  // --- htmx ---
  const locked = new WeakMap();

  document.addEventListener("htmx:beforeRequest", (event) => {
    const config = event.detail && event.detail.requestConfig;
    const trigger = config && config.triggeringEvent;
    if (!trigger || !USER_EVENTS.has(trigger.type)) return;
    const elt = event.detail.elt;
    start();
    const buttons = lockable(elt).filter((button) => !button.disabled);
    buttons.forEach((button) => { button.disabled = true; });
    locked.set(event.detail.xhr, { buttons });
  });

  document.addEventListener("htmx:afterRequest", (event) => {
    const entry = event.detail && locked.get(event.detail.xhr);
    if (!entry) return;
    locked.delete(event.detail.xhr);
    entry.buttons.forEach((button) => { button.disabled = false; });
    stop();
  });

  // --- Background refreshes that changed nothing ---
  // What was last swapped into each panel (by id, else by element) and
  // from where. Any swap — a person's action too — replaces it, so only a
  // background refresh repeating the very same answer from the same URL is
  // skipped. The first refresh after a page load always swaps.
  const lastById = new Map();
  const lastByElement = new WeakMap();
  const kept = new WeakMap();

  document.addEventListener("htmx:beforeSwap", (event) => {
    const detail = event.detail;
    const config = detail && detail.requestConfig;
    const target = detail && detail.target;
    if (!config || !target || !detail.xhr) return;
    const seen = { path: `${config.verb} ${config.path}`, answer: detail.serverResponse };
    const previous = target.id ? lastById.get(target.id) : lastByElement.get(target);
    const trigger = config.triggeringEvent;
    const background = !trigger || !USER_EVENTS.has(trigger.type);
    if (
      background && detail.shouldSwap && detail.xhr.status === 200 && previous &&
      previous.path === seen.path && previous.answer === seen.answer
    ) {
      detail.shouldSwap = false;
      return;
    }
    if (target.id) lastById.set(target.id, seen);
    else lastByElement.set(target, seen);
    if (background && detail.shouldSwap && window.DebcontrolKeepState) {
      kept.set(detail.xhr, window.DebcontrolKeepState.capture(target.parentElement || target));
    }
  });

  // Open rows, scroll and focus survive a background refresh (keep-state.js).
  document.addEventListener("htmx:afterSwap", (event) => {
    const xhr = event.detail && event.detail.xhr;
    const snapshot = xhr && kept.get(xhr);
    if (!snapshot) return;
    kept.delete(xhr);
    window.DebcontrolKeepState.restore(snapshot);
  });

  // --- Classic form posts (a full page load follows) ---
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || event.defaultPrevented) return;
    if (form.method !== "post" || form.target || form.hasAttribute("hx-post")) return;
    if (form.hasAttribute("data-no-lock")) return;
    const submitter = event.submitter;
    start();
    // After this event: disabling the submitter now would drop its
    // name/value from the form data being built.
    window.setTimeout(() => {
      const buttons = submitter ? [submitter] : lockable(form);
      buttons.forEach((button) => {
        button.disabled = true;
        button.dataset.wasLocked = "";
      });
      window.setTimeout(() => {
        buttons.forEach((button) => {
          button.disabled = false;
          delete button.dataset.wasLocked;
        });
        stop();
      }, UNLOCK_CLASSIC_AFTER_MS);
    }, 0);
  });

  // Back to a page from the back/forward cache: nothing is loading.
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    active = 0;
    if (bar) bar.classList.remove("is-active");
    document.querySelectorAll("[data-was-locked]").forEach((button) => {
      button.disabled = false;
      delete button.dataset.wasLocked;
    });
  });
})();
