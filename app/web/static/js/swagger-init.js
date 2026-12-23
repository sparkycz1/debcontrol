// Boots Swagger UI against this app's own OpenAPI schema. Kept as its own
// file (not inlined in api_docs.html) because this app's CSP forbids
// inline scripts — see app/web/routes/api_docs.py.
window.addEventListener("DOMContentLoaded", function () {
  // Swagger UI's stylesheet has a dark version behind this class; it follows
  // the app's theme (base.html's `data-theme`, dark without one).
  var root = document.documentElement;
  var system = window.matchMedia("(prefers-color-scheme: dark)");
  function followTheme() {
    var theme = root.dataset.theme || "dark";
    root.classList.toggle("dark-mode", theme === "dark" || (theme === "system" && system.matches));
  }
  followTheme();
  system.addEventListener("change", followTheme);

  var mount = document.getElementById("swagger-ui");
  window.ui = SwaggerUIBundle({
    url: mount.dataset.openapiUrl,
    dom_id: "#swagger-ui",
    // BaseLayout: without the top bar for opening some other API's schema,
    // which is all the separate "standalone" bundle would add.
    presets: [SwaggerUIBundle.presets.apis],
    layout: "BaseLayout",
    // No third-party spec validator call (validator.swagger.io) — this is
    // an internal admin tool's API shape, not something to hand to an
    // outside service, and it would be silently blocked by connect-src
    // 'self' anyway.
    validatorUrl: null,
    docExpansion: "list",
    persistAuthorization: true,
  });
});
