// Server status page smoke test: load the server-rendered page in
// jsdom with Chart stubbed out (jsdom has no canvas), execute the
// inline script, and verify it fetches the metrics API, fills the
// current-value cards, builds all four charts with axes configured,
// and refetches when the range pulldown changes.
//
// Usage: node server_status_smoke.mjs <page.html>
// Prints one JSON line: {"ok": bool, "errors": [...], "checks": {...}}
import pkg from "jsdom";
const { JSDOM, VirtualConsole } = pkg;
import fs from "node:fs";

const [pageFile] = process.argv.slice(2);
let html = fs.readFileSync(pageFile, "utf8");
html = html.replace(/<script src="[^"]*"><\/script>/g, "");
html = html.replace(/<link[^>]*>/g, "");

const errors = [];
process.on("unhandledRejection", () => {});
const vc = new VirtualConsole();
vc.on("jsdomError", (e) => errors.push("jsdomError: " + e.message));
vc.on("error", (m) => errors.push("console.error: " + m));

const charts = [];
const fetches = [];
const sample = {
  current: {
    ts: 1700000000, cpu: 23.4, mem: 61.2,
    mem_used: 5000000000, mem_total: 8000000000,
    disk_read: 4000000, disk_write: 2000000,
    net_rx: 8000000, net_tx: 3000000, load1: 0.82,
    uptime_s: 3600 * 30, disk_used: 46000000000, disk_total: 96000000000,
  },
  range: "1h",
  series: {
    ts: [1699996400, 1699998200, 1700000000],
    cpu: [20.0, 22.0, 23.4], mem: [60.0, 61.0, 61.2],
    mem_used: [4900000000, 4950000000, 5000000000],
    mem_total: [8000000000, 8000000000, 8000000000],
    disk_read: [3000000, 3500000, 4000000],
    disk_write: [1000000, 1500000, 2000000],
    net_rx: [7000000, 7500000, 8000000],
    net_tx: [2000000, 2500000, 3000000],
    load1: [0.7, 0.8, 0.82],
    disk_used: [46000000000, 46000000000, 46000000000],
    disk_total: [96000000000, 96000000000, 96000000000],
  },
};

const dom = new JSDOM(html, {
  url: "https://localhost/server-status",
  runScripts: "dangerously",
  pretendToBeVisual: true,
  virtualConsole: vc,
  beforeParse(window) {
    window.Chart = class {
      constructor(el, config) {
        this.el = el;
        this.config = config;
        this.data = config.data;
        charts.push(this);
      }
      update() {}
      destroy() {}
    };
    window.fetch = (url) => {
      fetches.push(String(url));
      return Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve(sample),
      });
    };
  },
});
dom.window.addEventListener("error", (e) =>
  errors.push("window.onerror: " + e.message),
);

await new Promise((r) => setTimeout(r, 800));
const doc = dom.window.document;
const checks = {};
checks.cpu_card = doc.getElementById("cur-cpu").textContent.includes("%");
checks.mem_card = doc.getElementById("cur-mem-sub").textContent.includes("/");
checks.four_charts = charts.length === 4;
checks.axes = charts.every(
  (c) => c.config.options.scales.x && c.config.options.scales.y.beginAtZero,
);
checks.fetched_1h = fetches.some((u) => u.includes("range=1h"));

const select = doc.getElementById("range");
select.value = "24h";
select.dispatchEvent(new dom.window.Event("change"));
await new Promise((r) => setTimeout(r, 800));
checks.refetched_24h = fetches.some((u) => u.includes("range=24h"));

const ok = errors.length === 0 && Object.values(checks).every(Boolean);
console.log(JSON.stringify({ ok, errors, checks }));
dom.window.close();
process.exit(ok ? 0 : 1);
