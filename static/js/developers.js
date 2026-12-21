// The developer pages: choice of language, search, and requests sent from the page.
(() => {
  "use strict";

  const root = document.documentElement;
  const choose = (language) => {
    root.dataset.language = language;
    document.querySelectorAll("[data-language]").forEach((button) => {
      if (button !== root) button.setAttribute("aria-pressed", String(button.dataset.language === language));
    });
    try {
      localStorage.setItem("aegivorn-language", language);
    } catch {
      // Not remembered then.
    }
  };
  let remembered = null;
  try {
    remembered = localStorage.getItem("aegivorn-language");
  } catch {
    // Storage can be switched off.
  }
  const known = document.querySelector(`button[data-language="${CSS.escape(remembered ?? "")}"]`);
  choose(known ? remembered : "python");
  document.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-language]");
    if (button) choose(button.dataset.language);
  });

  const filter = document.querySelector("[data-reference-filter]");
  filter?.addEventListener("input", () => {
    const words = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
    let any = false;
    document.querySelectorAll("[data-group]").forEach((group) => {
      let shown = false;
      group.querySelectorAll("[data-endpoint]").forEach((endpoint) => {
        const text = endpoint.dataset.endpoint.toLowerCase();
        endpoint.hidden = !words.every((word) => text.includes(word));
        shown ||= !endpoint.hidden;
      });
      group.hidden = !shown;
      any ||= shown;
    });
    document.querySelector("[data-reference-empty]").hidden = any;
  });

  // A link to one endpoint opens it.
  const open = () => {
    const target = location.hash && document.getElementById(location.hash.slice(1));
    if (target?.tagName === "DETAILS") target.open = true;
  };
  open();
  window.addEventListener("hashchange", open);

  const show = (form, status, time, text) => {
    const badge = form.querySelector("[data-status]");
    badge.textContent = status;
    badge.className = `badge ${/^2/.test(status) ? "badge-ok" : "badge-bad"}`;
    form.querySelector("[data-time]").textContent = time;
    // As text, never as HTML: an answer can quote what somebody else wrote.
    form.querySelector("[data-result]").textContent = text;
    form.querySelector("[data-answer]").hidden = false;
  };

  document.addEventListener(
    "submit",
    async (event) => {
      const form = event.target.closest("[data-try]");
      if (!form) return;
      event.preventDefault();
      const key = document.querySelector("[data-key]");
      if (!key.value.trim()) {
        show(form, "No key", "", "Enter your API key at the top of the page first.");
        key.focus();
        return;
      }
      let path = form.dataset.path;
      const query = new URLSearchParams();
      for (const field of form.querySelectorAll("[data-place]")) {
        const value = field.value.trim();
        if (field.dataset.place === "path") path = path.replace(`{${field.name}}`, encodeURIComponent(value));
        else if (value) query.set(field.name, value);
      }
      const options = {
        method: form.dataset.method,
        headers: { Authorization: `Bearer ${key.value.trim()}` },
        credentials: "omit",
      };
      const body = form.querySelector("[data-body]");
      if (body) {
        try {
          JSON.parse(body.value);
        } catch (error) {
          show(form, "Not sent", "", `This is not valid JSON: ${error.message}`);
          return;
        }
        options.body = body.value;
        options.headers["Content-Type"] = "application/json";
      }
      const file = form.querySelector('input[type="file"]');
      if (file) {
        options.body = new FormData();
        options.body.append("file", file.files[0]);
      }
      const button = form.querySelector('button[type="submit"]');
      button.classList.add("is-loading");
      const started = performance.now();
      try {
        const response = await fetch(query.size ? `${path}?${query}` : path, options);
        const text = await response.text();
        let shown = text || "(empty)";
        try {
          shown = JSON.stringify(JSON.parse(text), null, 2);
        } catch {
          // Shown as it came.
        }
        show(form, `${response.status} ${response.statusText}`.trim(), `${Math.round(performance.now() - started)} ms`, shown);
      } catch {
        show(form, "Failed", "", "The server could not be reached.");
      } finally {
        button.classList.remove("is-loading");
      }
    },
    true,
  );
})();
