// `table.table-cards` turns into a list of cards when its box gets narrow
// (a phone, half a screen; see `.table-cards-wrap` in style.css). A card has
// no header row, so each cell gets its column's name as `data-label`, unless
// the template set one, and style.css shows it in front of the value.

(function () {
  function labelCells(table) {
    const head = table.tHead && table.tHead.rows[0];
    if (!head) return;
    // A heading only a screen reader gets ("Actions") names nothing in a card.
    const labels = Array.from(head.children).map((th) =>
      th.querySelector(":scope > .visually-hidden") ? "" : th.textContent.trim());
    Array.from(table.tBodies).forEach((body) => {
      Array.from(body.rows).forEach((tr) => {
        if (tr.classList.contains("group-row")) return;
        Array.from(tr.children).forEach((cell, index) => {
          // A cell over several columns belongs to none of them, and an
          // empty one has nothing to name.
          const named = cell.colSpan === 1 && (cell.children.length || cell.textContent.trim());
          if (named && !cell.hasAttribute("data-label") && labels[index]) {
            cell.setAttribute("data-label", labels[index]);
          }
        });
      });
    });
  }

  function labelAll(root) {
    if (root.matches && root.matches("table.table-cards")) labelCells(root);
    root.querySelectorAll("table.table-cards").forEach(labelCells);
  }

  labelAll(document);
  document.body.addEventListener("htmx:after:settle", (event) => {
    const target = event.target;
    if (target && typeof target.querySelectorAll === "function") labelAll(target);
  });
})();
