// "Snooze": every button with `data-snooze` opens the page's one dialog
// (#snooze-dialog, partials/_snooze.html) for its own problem. The form
// then posts the classic way to the URL the button carries.
(() => {
  "use strict";

  const dialog = document.getElementById("snooze-dialog");
  if (!dialog) return;
  const form = dialog.querySelector("form");

  // On the document: the buttons come and go with the panels htmx redraws.
  document.addEventListener("click", (event) => {
    const button = event.target.closest && event.target.closest("[data-snooze]");
    if (!button || dialog.open) return;
    form.action = button.dataset.snooze;
    for (const name of ["key", "group", "origin"]) {
      const value = button.dataset["snooze" + name[0].toUpperCase() + name.slice(1)] || "";
      form.elements[name].value = value;
      form.elements[name].disabled = !value;
    }
    form.elements.note.value = "";
    dialog.querySelector("[data-snooze-what]").textContent = button.dataset.snoozeTitle || "";
    dialog.showModal();
    form.elements.duration.focus();
  });

  dialog.addEventListener("click", (event) => {
    if (event.target === dialog || event.target.closest("[data-snooze-cancel]")) dialog.close();
  });
})();
