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

  // --- htmx (4) ---
  // htmx 4 hands every request event one context object (`detail.ctx`):
  // the element that asked, the DOM event that set it off, the request
  // and, once it is back, the response. It is also the key here.
  function byPerson(ctx) {
    const trigger = ctx && ctx.sourceEvent;
    return !!trigger && USER_EVENTS.has(trigger.type);
  }

  const locked = new WeakMap();

  document.addEventListener("htmx:before:request", (event) => {
    const ctx = event.detail && event.detail.ctx;
    if (!byPerson(ctx)) return;
    start();
    const buttons = lockable(ctx.sourceElement).filter((button) => !button.disabled);
    buttons.forEach((button) => { button.disabled = true; });
    locked.set(ctx, { buttons });
  });

  // finally: also after a network error or an abort.
  document.addEventListener("htmx:finally:request", (event) => {
    const ctx = event.detail && event.detail.ctx;
    const entry = ctx && locked.get(ctx);
    if (!entry) return;
    locked.delete(ctx);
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

  document.addEventListener("htmx:before:swap", (event) => {
    const ctx = event.detail && event.detail.ctx;
    const target = ctx && ctx.target;
    if (!ctx || !target || !ctx.request || !ctx.response) return;
    const seen = { path: `${ctx.request.method} ${ctx.request.action}`, answer: ctx.text };
    const previous = target.id ? lastById.get(target.id) : lastByElement.get(target);
    const background = !byPerson(ctx);
    const swapping = ctx.swap !== "none";
    if (
      background && swapping && ctx.response.status === 200 && previous &&
      previous.path === seen.path && previous.answer === seen.answer
    ) {
      event.preventDefault();
      return;
    }
    if (target.id) lastById.set(target.id, seen);
    else lastByElement.set(target, seen);
    if (background && swapping && window.DebcontrolKeepState) {
      kept.set(ctx, window.DebcontrolKeepState.capture(target.parentElement || target));
    }
  });

  // Open rows, scroll and focus survive a background refresh (keep-state.js).
  document.addEventListener("htmx:after:swap", (event) => {
    const ctx = event.detail && event.detail.ctx;
    const snapshot = ctx && kept.get(ctx);
    if (!snapshot) return;
    kept.delete(ctx);
    window.DebcontrolKeepState.restore(snapshot);
  });

  // A panel that refreshes itself asks for a brief highlight with a
  // `settle:` modifier on its hx-swap (htmx 2 kept `.htmx-settling` on it
  // that long; htmx 4 no longer does): `.is-refreshed` plays the flash in
  // style.css once, then goes.
  document.addEventListener("htmx:after:settle", (event) => {
    const task = event.detail && event.detail.task;
    const target = event.target;
    if (!task || !task.swapSpec || !task.swapSpec.settle || !(target instanceof Element)) return;
    target.classList.remove("is-refreshed");
    void target.offsetWidth; // restart the animation on a second refresh
    target.classList.add("is-refreshed");
    target.addEventListener("animationend", () => target.classList.remove("is-refreshed"), { once: true });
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
