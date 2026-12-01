// Bot detail page smoke test: load the server-rendered page in
// jsdom, execute its inline scripts (vendor scripts inlined from
// the package's static files), click every tab, and report any
// synchronous script error. A page script that throws during load
// leaves later initialisation (including the tab handlers) dead;
// this harness exists because exactly that shipped once — the
// install-card factory omitted a method from its return value and
// every tab on the page stopped responding.
//
// Usage: node bot_detail_smoke.mjs <page.html> <botmgr-package-dir>
// Prints one JSON line: {"ok": bool, "errors": [...], "tabs": {...}}
import pkg from "jsdom";
const { JSDOM, VirtualConsole } = pkg;
import fs from "node:fs";
import path from "node:path";

const [pageFile, packageDir] = process.argv.slice(2);
let html = fs.readFileSync(pageFile, "utf8");
html = html.replace(/<script src="(\/static\/[^"]+)"><\/script>/g, (m, src) => {
  const file = path.join(packageDir, src);
  return "<script>\n" + fs.readFileSync(file, "utf8") + "\n</script>";
});
html = html.replace(/<link[^>]*>/g, "");

const errors = [];
// Async rejections are collected separately and never fail the
// run: the fetch stub answers with simplified shapes, so page code
// may reject on data it would never see from the real API. The
// class this harness guards is synchronous load-time errors and
// dead tab handlers.
process.on("unhandledRejection", () => {});
const vc = new VirtualConsole();
vc.on("jsdomError", (e) => {
  // xterm tries to paint on a canvas jsdom does not implement;
  // that notice is a jsdom limitation, not a page error.
  if (!String(e.message).includes("getContext")) {
    errors.push("jsdomError: " + e.message);
  }
});
vc.on("error", (m) => errors.push("console.error: " + m));

const dom = new JSDOM(html, {
  url: "https://localhost/bots/alpha",
  runScripts: "dangerously",
  pretendToBeVisual: true,
  virtualConsole: vc,
  beforeParse(window) {
    window.fetch = (url) => {
      let body = {};
      if (String(url).includes("/releases")) body = [];
      if (String(url).includes("install-log")) {
        body = { running: false, ok: null, output: "" };
      }
      if (String(url).includes("/command")) {
        body = { effective: [], override: null, default: null, friendly: [] };
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve(body),
        text: () => Promise.resolve(""),
      });
    };
    window.WebSocket = class {
      constructor() {}
      close() {}
      send() {}
    };
    window.matchMedia =
      window.matchMedia ||
      ((q) => ({
        matches: false,
        media: q,
        addListener() {},
        removeListener() {},
        addEventListener() {},
        removeEventListener() {},
      }));
  },
});
dom.window.addEventListener("error", (e) =>
  errors.push("window.onerror: " + e.message),
);

await new Promise((r) => setTimeout(r, 2500));
const doc = dom.window.document;
const tabs = {};
for (const btn of doc.querySelectorAll("[data-tab]")) {
  const name = btn.dataset.tab;
  try {
    btn.click();
  } catch (e) {
    errors.push(`click ${name} threw: ${e.message}`);
  }
  await new Promise((r) => setTimeout(r, 300));
  const panel = doc.querySelector(`[data-panel="${name}"]`);
  tabs[name] = Boolean(panel && !panel.hidden && btn.classList.contains("active"));
}
const ok = errors.length === 0 && Object.values(tabs).every(Boolean);
console.log(JSON.stringify({ ok, errors, tabs }));
dom.window.close();
process.exit(ok ? 0 : 1);
