// Audit page smoke test: load the server-rendered page in jsdom,
// execute the inline script with fetch stubbed, and verify the
// pager: 15 rows per page, numbered page buttons that jump, and
// prev/next state at the ends. Search must reset to page 1.
//
// Usage: node audit_smoke.mjs <page.html>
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

const fetches = [];
function pagePayload(page) {
  const entries = [];
  for (let i = 0; i < 15; i++) {
    entries.push({
      time: "2026-12-08 00:00:00",
      actor: "admin@example.com",
      ip: "192.0.2.10",
      action:
        i === 0 ? "bot.start" : i === 1 ? "login.failure" : `act-p${page}-${i}`,
      target: "alpha",
      detail: i === 1 ? "totp" : `marker-p${page}-${i}`,
      hash: `hash-p${page}-${i}`,
      prev: "prevhash",
    });
  }
  return { entries, total: 45, page, pages: 3 };
}

const dom = new JSDOM(html, {
  url: "https://localhost/audit",
  runScripts: "dangerously",
  pretendToBeVisual: true,
  virtualConsole: vc,
  beforeParse(window) {
    window.fetch = (url) => {
      fetches.push(String(url));
      const parsed = new URL(String(url), "https://localhost");
      const page = Number(parsed.searchParams.get("page") || "1");
      return Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve(pagePayload(page)),
      });
    };
  },
});
dom.window.addEventListener("error", (e) =>
  errors.push("window.onerror: " + e.message),
);

const doc = dom.window.document;
const checks = {};
const rows = () => doc.querySelectorAll("#audit-rows tr");
const pageButtons = () =>
  [...doc.querySelectorAll("#audit-pages button")].map((b) => b.textContent);

await new Promise((r) => setTimeout(r, 800));
checks.fixed_layout =
  doc.querySelectorAll("#audit-table colgroup col").length === 6 &&
  [...doc.querySelectorAll("style")].some(
    (s) =>
      s.textContent.includes("#audit-table") &&
      s.textContent.includes("table-layout: fixed") &&
      s.textContent.includes("text-overflow: ellipsis"),
  );
checks.cell_titles =
  rows()[0].cells[0].title === rows()[0].cells[0].textContent &&
  rows()[0].cells[3].title.includes("bot.start");
rows()[0].click();
checks.detail_modal_open =
  doc.getElementById("audit-modal").hidden === false &&
  doc
    .getElementById("audit-detail-rows")
    .textContent.includes("marker-p1-0") &&
  doc.getElementById("audit-detail-rows").textContent.includes("hash-p1-0");
doc.getElementById("audit-modal-close").click();
checks.detail_modal_closed = doc.getElementById("audit-modal").hidden === true;
checks.first_page_rows = rows().length === 15;
checks.first_row = rows()[0].textContent.includes("marker-p1-0");
checks.first_row_ip = rows()[0].textContent.includes("192.0.2.10");
checks.first_row_label =
  rows()[0].textContent.includes("Bot started") &&
  rows()[0].textContent.includes("bot.start");
checks.second_row_outcome =
  rows()[1].textContent.includes("Login failed") &&
  !rows()[1].textContent.includes(" Failed") &&
  rows()[1].textContent.includes("second factor");
checks.number_buttons = pageButtons().join(",") === "1,2,3";
checks.prev_disabled_first = doc.getElementById("audit-prev").disabled === true;
checks.next_enabled_first = doc.getElementById("audit-next").disabled === false;
checks.total_shown = doc.getElementById("audit-page-info").textContent.includes("45");

doc.querySelectorAll("#audit-pages button")[2].click();
await new Promise((r) => setTimeout(r, 800));
checks.jump_fetched_page3 = fetches.some((u) => u.includes("page=3"));
checks.third_page_rows = rows()[0].textContent.includes("marker-p3-0");
checks.next_disabled_last = doc.getElementById("audit-next").disabled === true;
checks.prev_enabled_last = doc.getElementById("audit-prev").disabled === false;

doc.getElementById("audit-prev").click();
await new Promise((r) => setTimeout(r, 800));
checks.prev_fetched_page2 = fetches.some((u) => u.includes("page=2"));
checks.second_page_rows = rows()[0].textContent.includes("marker-p2-0");

doc.getElementById("audit-q").value = "deploy";
doc.getElementById("audit-search").dispatchEvent(
  new dom.window.Event("submit", { cancelable: true }),
);
await new Promise((r) => setTimeout(r, 800));
checks.search_resets_page = fetches.some(
  (u) => u.includes("q=deploy") && u.includes("page=1"),
);

const ok = errors.length === 0 && Object.values(checks).every(Boolean);
console.log(JSON.stringify({ ok, errors, checks }));
dom.window.close();
process.exit(ok ? 0 : 1);
