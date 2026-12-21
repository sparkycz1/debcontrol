// "Are you sure?" for destructive actions, as a native <dialog> instead of
// the browser's own window.confirm (which can't be styled, blocks the whole
// tab and on some browsers offers to silence the page). No inline event
// handlers anywhere: the CSP here has no 'unsafe-inline' for script-src.
//
// Three ways to ask:
// - `data-confirm="Question?"` on a <form>: asked before it submits;
// - `data-confirm` on a submit button: asked only for that button;
// - `hx-confirm="Question?"` on an htmx element: asked before its request
//   (htmx's `htmx:confirm` event).
// The confirm button reads `data-confirm-button` when set, else the
// asking button's own words, else the translated "Confirm"; it is red when the button that asked is
// `.button-danger`. Escape, Cancel or a click outside answer "no". The
// texts come from the <template id="confirm-dialog"> in base.html.
(() => {
  "use strict";

  let dialog = null;

  function build() {
    if (dialog) return dialog;
    const template = document.getElementById("confirm-dialog");
    dialog = document.createElement("dialog");
    dialog.className = "confirm-dialog";
    dialog.setAttribute("aria-labelledby", "confirm-dialog-message");
    const message = document.createElement("p");
    message.id = "confirm-dialog-message";
    message.className = "confirm-dialog-message";
    const actions = document.createElement("form");
    actions.method = "dialog";
    actions.className = "confirm-dialog-actions";
    const cancel = document.createElement("button");
    cancel.type = "submit";
    cancel.value = "cancel";
    cancel.className = "button button-secondary";
    cancel.textContent = (template && template.dataset.cancel) || "Cancel";
    const ok = document.createElement("button");
    ok.type = "submit";
    ok.value = "ok";
    ok.className = "button";
    ok.dataset.defaultLabel = (template && template.dataset.confirm) || "Confirm";
    actions.append(cancel, ok);
    dialog.append(message, actions);
    // A click on the backdrop (the dialog element itself, outside its box).
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close("cancel");
    });
    document.body.appendChild(dialog);
    return dialog;
  }

  // `data-confirm-button`, else the words on the button that asked
  // ("Delete", "Run"), so the answer names the action.
  function confirmLabel(origin) {
    if (!origin || !origin.dataset) return "";
    if (origin.dataset.confirmButton) return origin.dataset.confirmButton;
    const button =
      origin instanceof HTMLFormElement
        ? origin.querySelector("button[type=submit], button:not([type])")
        : origin;
    const text = button && button.matches("button") ? button.textContent.trim() : "";
    return text.length <= 40 ? text : "";
  }

  // Resolves true when confirmed.
  function ask(question, origin) {
    const box = build();
    if (box.open) return Promise.resolve(false);
    box.querySelector(".confirm-dialog-message").textContent = question;
    const ok = box.querySelector('button[value="ok"]');
    ok.textContent = confirmLabel(origin) || ok.dataset.defaultLabel;
    const danger = !!(origin && origin.closest && origin.closest(".button-danger, [data-confirm-danger]"));
    ok.classList.toggle("button-danger", danger);
    box.returnValue = "cancel";
    return new Promise((resolve) => {
      box.addEventListener("close", () => resolve(box.returnValue === "ok"), { once: true });
      box.showModal();
      // The safe answer has the focus: Enter alone never confirms.
      box.querySelector('button[value="cancel"]').focus();
    });
  }

  // Set while re-submitting a form the person already confirmed.
  const confirmed = new WeakSet();

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || form.method === "dialog") return;
    if (confirmed.has(form)) {
      confirmed.delete(form);
      return;
    }
    const submitter = event.submitter || null;
    const question =
      (submitter && submitter.dataset && submitter.dataset.confirm) || form.dataset.confirm;
    if (!question) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(question, submitter || form).then((yes) => {
      if (!yes) return;
      confirmed.add(form);
      if (submitter && submitter.form === form) form.requestSubmit(submitter);
      else form.requestSubmit();
    });
  }, true);

  // hx-confirm: htmx asks us instead of calling window.confirm. htmx 2
  // puts the question and the element on the event itself, htmx 4 in its
  // request context (and wants a "no" answered too, with dropRequest).
  document.addEventListener("htmx:confirm", (event) => {
    const detail = event.detail || {};
    const ctx = detail.ctx || null;
    const question = detail.question || (ctx && ctx.confirm);
    if (!question) return;
    event.preventDefault();
    ask(question, detail.elt || (ctx && ctx.sourceElement)).then((yes) => {
      if (yes) detail.issueRequest(true);
      else if (typeof detail.dropRequest === "function") detail.dropRequest();
    });
  });
})();
