// Draws the charts on the analytics page from the JSON next to them. Every number
// is also in a table, so nothing depends on this script.
(() => {
  "use strict";

  const COLORS = {
    passed: "#3d8f5f",
    masked: "#d99a1c",
    stopped: "#b3261e",
    threat: "#2b6a6c",
    p50: "#009094",
    p95: "#c2571a",
  };
  const INK = "#1e293b";
  const MUTED = "#5b6878";
  const GRID = "#e8ecef";
  let charts = [];

  const label = (time, hourly, long) => {
    const options = hourly
      ? { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }
      : { day: "numeric", month: "short" };
    if (long) Object.assign(options, { day: "numeric", month: "short", year: "numeric" });
    return new Intl.DateTimeFormat("en", { ...options, timeZone: "UTC" }).format(new Date(time));
  };

  const options = (times, hourly) => ({
    animation: false,
    maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: {
        position: "top",
        align: "start",
        labels: { color: INK, boxWidth: 10, boxHeight: 10, useBorderRadius: true, borderRadius: 2 },
      },
      tooltip: {
        backgroundColor: "#ffffff",
        borderColor: "#dde2e6",
        borderWidth: 1,
        titleColor: INK,
        bodyColor: INK,
        boxPadding: 4,
        callbacks: { title: (items) => label(times[items[0].dataIndex], hourly, true) },
      },
    },
    scales: {
      x: {
        stacked: false,
        grid: { display: false },
        border: { color: GRID },
        ticks: { color: MUTED, maxRotation: 0, autoSkipPadding: 16 },
      },
      y: {
        beginAtZero: true,
        grid: { color: GRID },
        border: { display: false },
        ticks: { color: MUTED, precision: 0, maxTicksLimit: 6 },
      },
    },
  });

  const draw = (id, config) => {
    const canvas = document.getElementById(id);
    if (canvas) charts.push(new Chart(canvas, config));
  };

  const decisions = (data) => {
    const times = data.decisions.map((step) => step.time);
    const settings = options(times, data.hourly);
    settings.scales.x.stacked = settings.scales.y.stacked = true;
    const names = { passed: "Passed", masked: "Masked", stopped: "Stopped" };
    draw("decisions-chart", {
      type: "bar",
      data: {
        labels: times.map((time) => label(time, data.hourly)),
        datasets: Object.entries(names).map(([key, name]) => ({
          label: name,
          data: data.decisions.map((step) => step[key]),
          backgroundColor: COLORS[key],
          maxBarThickness: 24,
          // A line in the color of the background separates the parts of a bar.
          borderColor: "#ffffff",
          borderWidth: { top: 2 },
          borderSkipped: false,
          borderRadius: 2,
        })),
      },
      options: settings,
    });
  };

  const threats = (data) => {
    const settings = options([], false);
    settings.indexAxis = "y";
    settings.interaction = { mode: "nearest", axis: "y", intersect: false };
    settings.plugins.legend.display = false;
    settings.plugins.tooltip.callbacks = {};
    settings.scales = {
      x: { ...settings.scales.y },
      y: { grid: { display: false }, border: { color: GRID }, ticks: { color: INK } },
    };
    const text = (name) =>
      name === "PII" ? "Personal data" : name.charAt(0) + name.slice(1).toLowerCase().replaceAll("_", " ");
    draw("threats-chart", {
      type: "bar",
      data: {
        labels: data.threats.map((row) => text(row.category)),
        datasets: [
          {
            label: "Scans",
            data: data.threats.map((row) => row.scans),
            backgroundColor: COLORS.threat,
            maxBarThickness: 18,
            borderRadius: 4,
          },
        ],
      },
      options: settings,
    });
  };

  const latency = (data) => {
    const times = data.latency.map((step) => step.time);
    const settings = options(times, data.hourly);
    settings.plugins.tooltip.callbacks.label = (item) =>
      `${item.dataset.label}: ${item.parsed.y} ms`;
    const names = { p95: "95% within", p50: "Median" };
    draw("latency-chart", {
      type: "line",
      data: {
        labels: times.map((time) => label(time, data.hourly)),
        datasets: Object.entries(names).map(([key, name]) => ({
          label: name,
          data: data.latency.map((step) => step[key]),
          borderColor: COLORS[key],
          backgroundColor: COLORS[key],
          borderWidth: 2,
          pointRadius: 4,
          pointBorderColor: "#ffffff",
          pointBorderWidth: 1,
          // Without scans there is no value, and a line across would invent one.
          spanGaps: false,
        })),
      },
      options: settings,
    });
  };

  const render = () => {
    charts.forEach((chart) => chart.destroy());
    charts = [];
    const source = document.getElementById("chart-data");
    if (!source) return;
    const data = JSON.parse(source.textContent);
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
    Chart.defaults.font.size = 12;
    decisions(data);
    threats(data);
    latency(data);
  };

  render();
  document.body.addEventListener("htmx:afterSettle", (event) => {
    if (event.detail.elt.matches?.("[data-charts]")) render();
  });
})();
