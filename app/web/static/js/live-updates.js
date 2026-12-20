// "Something changed, go check" — the browser half of app/services/
// live_updates.py and app/web/routes/live_ws.py. Opens one WebSocket per
// machine page (Overview, Monitoring, Updates — anywhere with a
// `[data-live-machine-id]` element) and turns each `{"kind": "..."}`
// message it receives into a plain DOM event (`live-<kind>`) dispatched on
// `document.body`. Every htmx panel that used to poll on a fixed interval
// now also listens for its matching event (`hx-trigger="every 60s,
// live-facts from:body"`, say) — the interval stays only as a fallback for
// a missed/dropped push, so panels update within roughly a second of a
// background job finishing instead of waiting out the old ~20s poll.
//
// Also offers a browser Notification for the same event when this tab is
// backgrounded (`document.visibilityState === "hidden"`) and the viewer
// opted in via the toggle button this script injects next to the page
// heading — see `notifyIfBackgrounded`/`buildToggle` below. Deliberately
// the plain Notification API, not the Push API: no service worker, no
// server-side subscription storage, nothing that would still fire with
// the tab fully closed. It only ever surfaces something this same open
// tab already received over the WebSocket above.
//
// No-ops entirely on a page with no `[data-live-machine-id]` anchor —
// nothing loads this unconditionally, each machine-scoped page opts in by
// including it (see machines/detail.html, monitoring.html,
// update_history.html, machines/docker/_layout.html).
(() => {
  "use strict";

  const anchor = document.querySelector("[data-live-machine-id]");
  const machineId = anchor && anchor.getAttribute("data-live-machine-id");
  if (!machineId) return;
  // Translated strings from partials/_js_i18n.html (English fallback if
  // the block is missing or unreadable).
  let i18n = {};
  try {
    i18n = JSON.parse(document.getElementById("js-i18n").textContent);
  } catch {
    i18n = {};
  }
  const tr = (key, fallback) => i18n["live." + key] || fallback;
  const machineName =
    anchor.getAttribute("data-live-machine-name") || tr("notify.this_machine", "This machine");

  const scheme = window.location.protocol === "https:" ? "wss" : "ws";
  const url = `${scheme}://${window.location.host}/machines/${encodeURIComponent(machineId)}/live/ws`;

  const INITIAL_RETRY_MS = 1000;
  const MAX_RETRY_MS = 30000;
  let retryDelayMs = INITIAL_RETRY_MS;
  let retryTimer = null;

  function scheduleReconnect() {
    if (retryTimer !== null) return; // already scheduled
    retryTimer = window.setTimeout(() => {
      retryTimer = null;
      connect();
    }, retryDelayMs);
    retryDelayMs = Math.min(retryDelayMs * 2, MAX_RETRY_MS);
  }

  function handleMessage(event) {
    let payload;
    try {
      payload = JSON.parse(event.data);
    } catch {
      return; // not JSON — ignore rather than crash the socket handler
    }
    if (!payload || typeof payload.kind !== "string") return;
    document.body.dispatchEvent(new Event(`live-${payload.kind}`));
    notifyIfBackgrounded(payload.kind);
  }

  function connect() {
    let socket;
    try {
      socket = new WebSocket(url);
    } catch {
      scheduleReconnect();
      return;
    }
    socket.addEventListener("open", () => {
      retryDelayMs = INITIAL_RETRY_MS; // a successful connection resets backoff
    });
    socket.addEventListener("message", handleMessage);
    socket.addEventListener("close", scheduleReconnect);
    // A socket that errors also fires "close" right after — closing it
    // explicitly here just avoids waiting on the browser's own timeout.
    socket.addEventListener("error", () => socket.close());
  }

  connect();

  // A backgrounded tab's WebSocket can go stale (some browsers/proxies
  // silently drop long-idle connections without ever firing "close") —
  // reconnecting on visibility is cheap insurance, not a fix for anything
  // observed, and the server-side idle cap is the real backstop either way.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      retryDelayMs = INITIAL_RETRY_MS;
    }
  });

  // --- Browser notifications ------------------------------------------

  const NOTIFY_PREF_KEY = "debcontrol:notifications-enabled";

  const KIND_MESSAGES = {
    status: tr("kind.status", "Reachability status changed"),
    facts: tr("kind.facts", "Facts refreshed"),
    packages: tr("kind.packages", "Installed packages refreshed"),
    services: tr("kind.services", "Services refreshed"),
    updates: tr("kind.updates", "Update availability changed"),
    docker: tr("kind.docker", "Docker changed"),
    "update-run": tr("kind.update_run", "System update started or finished"),
    audit: tr("kind.audit", "Security audit started or finished"),
  };

  function notificationsWanted() {
    try {
      return window.localStorage.getItem(NOTIFY_PREF_KEY) === "1";
    } catch {
      return false; // private browsing / storage blocked — just skip it
    }
  }

  function setNotificationsWanted(value) {
    try {
      window.localStorage.setItem(NOTIFY_PREF_KEY, value ? "1" : "0");
    } catch {
      // Nothing to persist to — the toggle still reflects the in-memory
      // choice for the rest of this page view, it just won't survive a
      // reload. Not worth surfacing an error for.
    }
  }

  // Rung after every monitoring sample — redraws the live cards, but far
  // too often to be worth a notification.
  const SILENT_KINDS = new Set(["monitoring"]);

  function notifyIfBackgrounded(kind) {
    if (SILENT_KINDS.has(kind)) return;
    if (!("Notification" in window)) return;
    if (Notification.permission !== "granted") return;
    if (!notificationsWanted()) return;
    if (document.visibilityState !== "hidden") return; // tab is frontmost — the DOM update is enough
    const body = KIND_MESSAGES[kind] || tr("kind.other", "Something changed");
    let notification;
    try {
      notification = new Notification(machineName, { body, tag: `debcontrol-${machineId}` });
    } catch {
      return; // some browsers throw if constructed from a background/service context
    }
    notification.onclick = () => {
      window.focus();
      notification.close();
    };
  }

  // --- The toggle button, injected next to the page heading rather than
  // duplicated in three separate templates. ---

  function buildToggle() {
    if (!("Notification" in window)) return; // unsupported browser — nothing to offer
    // Blocked in this browser's site settings: nothing the page can do
    // about it, so offer no control rather than a disabled "blocked" badge
    // on every machine page.
    if (Notification.permission === "denied") return;

    const button = document.createElement("button");
    button.type = "button";
    button.className = "link-button live-notify-toggle";

    function render() {
      if (Notification.permission === "denied") {
        button.remove(); // just refused in the browser's own prompt
        return;
      }
      if (Notification.permission === "granted" && notificationsWanted()) {
        button.textContent = "🔔 " + tr("notify.on", "Notifications on");
        button.title = tr(
          "notify.on_title",
          "Click to turn off background notifications for this machine's page.",
        );
      } else {
        button.textContent = "🔔 " + tr("notify.enable", "Enable notifications");
        button.title = tr(
          "notify.enable_title",
          "Get a browser notification when this page updates while backgrounded.",
        );
      }
    }

    button.addEventListener("click", async () => {
      if (Notification.permission === "default") {
        let permission;
        try {
          permission = await Notification.requestPermission();
        } catch {
          return;
        }
        if (permission === "granted") setNotificationsWanted(true);
        render();
        return;
      }
      if (Notification.permission === "granted") {
        setNotificationsWanted(!notificationsWanted());
        render();
      }
    });

    render();
    anchor.appendChild(button);
  }

  buildToggle();
})();
