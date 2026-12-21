// htmx 4 hardening, a second line of defence behind the CSP (loaded right
// after htmx.min.js, before htmx starts on DOMContentLoaded).
//
// htmx 2 had two switches for this (`allowEval`, `allowScriptTags`); htmx 4
// dropped them and hands an extension the means instead:
//
// - No expression evaluation: htmx 4 compiles `hx-on:*`, `js:` values and
//   trigger filters (`hx-trigger="click[...]"`) with the Function
//   constructor. Here that constructor is replaced with one that refuses,
//   so even a page served without its CSP (a proxy that dropped the
//   header) never runs an expression that came in an attribute.
//   tests/test_htmx_hardening.py keeps templates free of all three.
// - No scripts from a response: htmx 4 re-creates every <script> it finds
//   in a swapped fragment. With Trusted Types enforced (app.main), setting
//   such a script's text or src needs a TrustedScript / TrustedScriptURL,
//   and the default policy (trusted-types.js) creates neither, so the
//   browser refuses and the swap stops. No fragment here carries a script.
//
// Only this extension may register: base.html's htmx-config lists it as
// the one allowed name (`extensions`).
(() => {
  "use strict";
  if (!window.htmx || typeof window.htmx.registerExtension !== "function") return;

  function refuse() {
    throw new Error("htmx: expression evaluation is disabled in debcontrol");
  }

  window.htmx.registerExtension("debcontrol-hardening", {
    init(api) {
      api.initSecurity(null, refuse, refuse);
    },
  });
})();
