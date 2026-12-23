// "5 min ago": the server writes the text (`ago` in app/web/templating.py,
// the exact time in `title`); this keeps it true while the page stays
// open. The wording comes from <template id="relative-time"> in base.html.
(() => {
  "use strict";

  const words = document.getElementById("relative-time");
  if (!words) return;

  function text(seconds) {
    if (seconds < 60) return words.dataset.now;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return words.dataset.minutes.replace("{count}", minutes);
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return words.dataset.hours.replace("{count}", hours);
    const days = Math.floor(hours / 24);
    if (days > 30) return "";
    return (days === 1 ? words.dataset.day : words.dataset.days).replace("{count}", days);
  }

  function update() {
    if (document.hidden) return;
    const now = Date.now();
    for (const element of document.querySelectorAll("time[data-ago]")) {
      const shown = text((now - Date.parse(element.dateTime)) / 1000);
      if (shown && element.textContent !== shown) element.textContent = shown;
    }
  }

  window.setInterval(update, 30000);
  document.addEventListener("visibilitychange", update);
})();
