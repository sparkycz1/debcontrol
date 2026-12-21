// Trusted Types, enforced (`require-trusted-types-for 'script';
// trusted-types default` in the Content-Security-Policy set by app.main).
//
// With Trusted Types on, the browser refuses a plain string at every DOM
// sink that can turn text into markup or code (innerHTML, script text and
// src, eval and the like) unless a policy vouches for it. This page has
// one policy, `default`, which the browser consults for every such string.
// It vouches for exactly two sinks, both of which parse a same-origin,
// server-rendered and autoescaped answer into an inert document (no script
// runs there):
//
// - `Document parseHTMLUnsafe` / `DOMParser parseFromString`: how htmx 4
//   reads every fragment it swaps in (the former where the browser has it),
//   and how live-fleet.js and command-palette.js read the page they fetch.
//
// Everything else gets nothing back, so the browser blocks it and reports
// it to /csp-report (Health -> Problems). There is no createScript and no
// createScriptURL: a <script> arriving in a swapped fragment can never be
// re-created by htmx (see htmx-hardening.js).
//
// Loaded first and synchronously in <head>, before htmx.
(() => {
  "use strict";
  if (!window.trustedTypes || !window.trustedTypes.createPolicy) return;
  const ALLOWED_HTML_SINKS = new Set(["Document parseHTMLUnsafe", "DOMParser parseFromString"]);
  try {
    window.trustedTypes.createPolicy("default", {
      createHTML: (input, _type, sink) => (ALLOWED_HTML_SINKS.has(sink) ? input : null),
    });
  } catch (_error) {
    // A policy named "default" exists already: leave it.
  }
})();
