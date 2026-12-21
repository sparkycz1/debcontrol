// What a person changed inside a panel survives the panel's background
// refresh (a poll or a live push re-rendering it from the server):
//
// - which <details> are open or closed (an expanded row, a log, a hint);
// - how far a scroll box inside it is scrolled (a wide table, a log);
// - which field has the focus, and the cursor in it.
//
// `DebcontrolKeepState.capture(scope)` before the swap,
// `DebcontrolKeepState.restore(snapshot)` after it. ux.js does this for
// htmx background refreshes, live-fleet.js for its own blocks. A piece of
// state is found again by its element's id, else a `data-keep` name, else
// (for <details>) its summary's text, else its position among its kind.
// htmx 4 could morph a panel instead (hx-swap="outerMorph"); the panels
// here still replace their content and keep-state puts this back, which
// works the same for live-fleet.js's own swaps.
(() => {
  "use strict";

  const SCROLLERS = "[data-keep], [id], .table-wrap, .table-cards-wrap, .monitoring-table-wrap, pre";

  function keyOf(element, index, kind) {
    if (element.id) return `#${element.id}`;
    const named = element.getAttribute("data-keep");
    if (named) return `@${named}`;
    if (kind === "details") {
      const summary = element.querySelector(":scope > summary");
      const text = summary && summary.textContent.trim().replace(/\s+/g, " ");
      if (text) return `s:${text}`;
    }
    return `${kind}:${index}`;
  }

  function capture(scope) {
    if (!scope) return null;
    const details = new Map();
    scope.querySelectorAll("details").forEach((element, index) => {
      details.set(keyOf(element, index, "details"), element.open);
    });
    const scrolls = new Map();
    scope.querySelectorAll(SCROLLERS).forEach((element, index) => {
      if (element.scrollTop || element.scrollLeft) {
        scrolls.set(keyOf(element, index, "scroll"), [element.scrollTop, element.scrollLeft]);
      }
    });
    let focus = null;
    const active = document.activeElement;
    if (active && active !== document.body && scope.contains(active)) {
      const key = active.id ? `#${active.id}` : active.name ? `[name="${CSS.escape(active.name)}"]` : null;
      if (key) {
        focus = { key, start: null, end: null };
        try {
          focus.start = active.selectionStart;
          focus.end = active.selectionEnd;
        } catch {
          // Not a text field: the focus alone.
        }
      }
    }
    return { scope, details, scrolls, focus };
  }

  function restore(snapshot) {
    if (!snapshot || !snapshot.scope.isConnected) return;
    const { scope, details, scrolls, focus } = snapshot;
    scope.querySelectorAll("details").forEach((element, index) => {
      const open = details.get(keyOf(element, index, "details"));
      if (open !== undefined && element.open !== open) element.open = open;
    });
    scope.querySelectorAll(SCROLLERS).forEach((element, index) => {
      const position = scrolls.get(keyOf(element, index, "scroll"));
      if (position) {
        element.scrollTop = position[0];
        element.scrollLeft = position[1];
      }
    });
    if (focus && document.activeElement === document.body) {
      const field = focus.key.startsWith("#")
        ? document.getElementById(focus.key.slice(1))
        : scope.querySelector(focus.key);
      if (field && scope.contains(field)) {
        field.focus({ preventScroll: true });
        if (focus.start !== null) {
          try {
            field.setSelectionRange(focus.start, focus.end);
          } catch {
            // The field type changed: the focus alone.
          }
        }
      }
    }
  }

  window.DebcontrolKeepState = { capture, restore };
})();
