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
    window.__fetchCalls = [];
    window.fetch = (url, options) => {
      window.__fetchCalls.push({ url: String(url), options });
      let body = {};
      if (String(url).includes("/files?")) {
        const q = new URLSearchParams(String(url).split("?")[1] || "");
        const zone = q.get("zone");
        const p = q.get("path") || "";
        const entry = (name, kind) => ({ name, kind, size: 3, mtime: 1 });
        if (zone !== "current") body = { entries: [] };
        else if (p === "") {
          body = {
            entries: [
              entry(".venv", "dir"),
              entry("install.sh", "file"),
              entry("sub", "dir"),
            ],
          };
        } else if (p === "sub") body = { entries: [entry("tool.py", "file")] };
        else if (p === ".venv") body = { entries: [entry("evil.py", "file")] };
        else body = { entries: [] };
      }
      if (String(url).includes("/releases/save-state")) {
        body = { show: true, reason: "differs" };
      } else if (String(url).includes("/releases")) {
        body = [
          {
            release_id: "0123456789abcdef",
            source_ref: "manual",
            created_at: 1764000000,
            active: false,
            comment: "smoke comment",
          },
        ];
      }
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
// The name-input modal replaces prompt(): opening "new folder"
// shows it, OK resolves with the typed name and issues the mkdir
// call, and the save-as-release button follows the save-state stub.
let modal = false;
try {
  doc.querySelector('[data-tab="files"]').click();
  await new Promise((r) => setTimeout(r, 300));
  doc.getElementById("file-newdir").click();
  await new Promise((r) => setTimeout(r, 100));
  const box = doc.getElementById("name-modal");
  const shown = box && !box.hidden;
  doc.getElementById("name-modal-input").value = "newdir";
  doc.getElementById("name-modal-ok").click();
  await new Promise((r) => setTimeout(r, 300));
  const mkdir = dom.window.__fetchCalls.some(
    (c) => c.url.includes("/files/mkdir") && String(c.options?.body || "").includes("newdir"),
  );
  const saveBtn = doc.getElementById("file-save-release");
  modal = Boolean(shown && box.hidden && mkdir && saveBtn && !saveBtn.hidden);
  if (!modal) errors.push("name modal flow failed");
} catch (e) {
  errors.push("modal check threw: " + e.message);
}
// The releases table shows the hash id, the creation time and the
// comment, and offers no delete action (releases cannot be deleted).
try {
  await new Promise((r) => setTimeout(r, 300));
  const tbody = doc.getElementById("release-rows");
  const text = tbody.textContent || "";
  if (!text.includes("0123456789abcdef")) {
    errors.push("releases table does not show the release id");
  }
  if (!text.includes("smoke comment")) {
    errors.push("releases table does not show the comment");
  }
  const buttons = [...tbody.querySelectorAll("button")].map((b) => b.textContent);
  if (buttons.some((label) => label.includes("release_delete"))) {
    errors.push("releases table still offers a delete button");
  }
} catch (e) {
  errors.push("releases check threw: " + e.message);
}
// The run-file picker must collect runnable files from current/
// (the data/ zone is gone), skipping the .venv subtree.
let runFile = false;
try {
  doc.getElementById("run-file-open").click();
  await new Promise((r) => setTimeout(r, 400));
  const options = [...doc.getElementById("run-file-select").options].map(
    (o) => o.value,
  );
  const box = doc.getElementById("run-file-box");
  const usedDataZone = dom.window.__fetchCalls.some((c) =>
    c.url.includes("zone=data"),
  );
  const fetchedVenv = dom.window.__fetchCalls.some((c) =>
    c.url.includes("path=.venv"),
  );
  runFile =
    !box.hidden &&
    !usedDataZone &&
    !fetchedVenv &&
    JSON.stringify(options) === JSON.stringify(["install.sh", "sub/tool.py"]);
  if (!runFile) {
    errors.push(
      "run-file picker failed: options=" + JSON.stringify(options) +
        " dataZone=" + usedDataZone + " venvFetched=" + fetchedVenv,
    );
  }
} catch (e) {
  errors.push("run-file check threw: " + e.message);
}
const ok = errors.length === 0 && Object.values(tabs).every(Boolean);
console.log(JSON.stringify({ ok, errors, tabs, modal, runFile }));
dom.window.close();
process.exit(ok ? 0 : 1);
