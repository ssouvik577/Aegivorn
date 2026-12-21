// Opens and closes the dialog that HTMX fills, reports
// failed requests, and copies a new API key. All state lives on the server.
(() => {
  "use strict";

  const modal = document.getElementById("modal");

  document.body.addEventListener("htmx:afterSwap", (event) => {
    if (event.detail.target?.id === "modal-content" && !modal.open) modal.showModal();
  });

  modal?.addEventListener("close", () => {
    // After a key was issued the table behind the dialog is out of date.
    const stale = modal.querySelector("[data-reload-on-close]") !== null;
    document.getElementById("modal-content").replaceChildren();
    if (stale) window.location.reload();
  });

  document.addEventListener("click", async (event) => {
    if (event.target.closest("[data-modal-close]") && modal?.open) {
      event.preventDefault();
      modal.close();
      return;
    }
    const copyText = event.target.closest("[data-copy-text], [data-copy-code]");
    if (copyText) {
      const source = copyText.previousElementSibling;
      const text = copyText.dataset.copyText ?? source.textContent;
      try {
        await navigator.clipboard.writeText(text);
        if (copyText.dataset.done) return;
        copyText.dataset.done = "1";
        const icon = copyText.querySelector("use");
        const [before, title] = [icon.getAttribute("href"), copyText.title];
        icon.setAttribute("href", before.replace(/#.*/, "#circle-check"));
        copyText.title = "Copied";
        setTimeout(() => {
          icon.setAttribute("href", before);
          copyText.title = title;
          delete copyText.dataset.done;
        }, 1500);
      } catch {
        // The clipboard is unavailable over plain HTTP on a remote host: select it instead.
        getSelection().selectAllChildren(source);
      }
      return;
    }
    const copy = event.target.closest("[data-copy]");
    if (!copy) return;
    const source = document.getElementById(copy.dataset.copy);
    try {
      await navigator.clipboard.writeText(source.value);
      copy.textContent = "Copied";
    } catch {
      // The clipboard is unavailable over plain HTTP on a remote host.
      source.select();
    }
  });

  const showError = (message) => {
    const box = document.getElementById("request-error");
    box.querySelector("[data-message]").textContent = message;
    box.hidden = false;
    if (modal?.open) modal.close();
  };
  document.body.addEventListener("htmx:beforeRequest", () => {
    document.getElementById("request-error").hidden = true;
  });
  document.body.addEventListener("htmx:responseError", (event) => {
    showError(
      event.detail.xhr.status === 403
        ? "You do not have permission to do that, or the page is out of date. Reload and try again."
        : "The request failed. Reload the page and try again.",
    );
  });
  document.body.addEventListener("htmx:sendError", () => {
    showError("The server could not be reached. Check your connection and try again.");
  });
})();
