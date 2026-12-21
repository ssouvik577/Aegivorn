// Shows that something is happening: a bar at the top for every page change and
// request, a spinner in the button that was pressed, and a faded area where the
// result will appear. Short waits show nothing, see the delay in app.css.
(() => {
  "use strict";

  const root = document.documentElement;
  const requests = new Set();
  let leaving = null;

  const update = () => {
    const busy = requests.size > 0 || leaving !== null;
    root.classList.toggle("is-busy", busy);
    document.getElementById("main")?.setAttribute("aria-busy", String(busy));
  };

  const leave = () => {
    clearTimeout(leaving);
    // In case the person stops the page from loading.
    leaving = setTimeout(stay, 30000);
    update();
  };
  const stay = () => {
    clearTimeout(leaving);
    leaving = null;
    document.querySelectorAll(".is-loading").forEach((item) => item.classList.remove("is-loading"));
    update();
  };

  // Ordinary links and forms. HTMX prevents the default action of its own.
  document.addEventListener("click", (event) => {
    const link = event.target.closest("a[href]");
    if (!link || event.defaultPrevented || event.button !== 0) return;
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    if (link.target || link.hasAttribute("download") || link.origin !== location.origin) return;
    const samePage = link.pathname === location.pathname && link.search === location.search;
    if (samePage && link.hash) return;
    leave();
  });
  document.addEventListener("submit", (event) => {
    if (event.defaultPrevented) return;
    event.submitter?.classList.add("is-loading");
    leave();
  });
  // Also when the browser brings the page back from its memory.
  window.addEventListener("pageshow", stay);

  // Pages that refresh themselves are marked as quiet.
  const quiet = (event) => event.detail.elt.closest?.("[data-quiet]");
  document.addEventListener("htmx:beforeSend", (event) => {
    if (quiet(event)) return;
    requests.add(event.detail.xhr);
    event.detail.target?.classList.add("is-loading");
    update();
  });
  document.addEventListener("htmx:afterRequest", (event) => {
    const { xhr, target } = event.detail;
    if (!requests.delete(xhr)) return;
    target?.classList.remove("is-loading");
    if (xhr.getResponseHeader("HX-Redirect") || xhr.getResponseHeader("HX-Refresh")) leave();
    else update();
  });
})();
