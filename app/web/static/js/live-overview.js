// The machine Overview's popovers (machines/detail.html). A popover with
// `data-clear-on-close="<selector>"` puts that element back to its
// "Loading…" text when it closes — for the top processes this removes the
// element that asks again every few seconds, so nothing keeps polling the
// machine once the list is out of sight.
(() => {
  "use strict";

  document.querySelectorAll("[popover][data-clear-on-close]").forEach((popover) => {
    const target = document.querySelector(popover.dataset.clearOnClose);
    if (!target) return;
    // Copies of the nodes, not an HTML string: no HTML parsing sink.
    const placeholder = Array.from(target.childNodes, (node) => node.cloneNode(true));
    popover.addEventListener("toggle", (event) => {
      if (event.newState === "closed") {
        target.replaceChildren(...placeholder.map((node) => node.cloneNode(true)));
      }
    });
  });
})();
