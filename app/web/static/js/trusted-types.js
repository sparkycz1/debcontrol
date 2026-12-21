// Trusted Types, report-only for now (`Content-Security-Policy-Report-Only:
// require-trusted-types-for 'script'`, set by app.main).
//
// The `default` policy is what a browser calls when a string reaches an
// HTML sink (innerHTML and the like, the DOM parser). It lets one
// sink through: DOMParser.parseFromString, which is how htmx 2 and
// live-fleet.js read this app's own server-rendered fragments (parsed
// inert, no scripts run: htmx's allowScriptTags is off). Every other sink
// gets nothing back, so the browser reports it to /csp-report and it
// shows on Health -> Problems — a list of what still has to change before
// Trusted Types can be enforced (with htmx 4). Report-only: nothing is
// blocked yet, the original string is still used.
//
// Loaded first and synchronously in <head>, before htmx.
(() => {
  "use strict";
  if (!window.trustedTypes || !window.trustedTypes.createPolicy) return;
  const ALLOWED_HTML_SINKS = new Set(["DOMParser parseFromString"]);
  try {
    window.trustedTypes.createPolicy("default", {
      createHTML: (input, _type, sink) => (ALLOWED_HTML_SINKS.has(sink) ? input : null),
    });
  } catch (_error) {
    // A policy named "default" exists already: leave it.
  }
})();
