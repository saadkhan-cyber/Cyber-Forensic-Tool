/* Shared helpers (used by the main app and the admin dashboard). Everything is rendered with
   textContent, never innerHTML with data, so scanned content can't inject HTML/JS. */
const TOKEN = "BZU-SEC-2026";
const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}
function add(parent, ...kids) { kids.forEach(k => k && parent.appendChild(k)); return parent; }

let adminToken = sessionStorage.getItem("adminToken") || "";
function setAdminToken(t) { adminToken = t || ""; t ? sessionStorage.setItem("adminToken", t) : sessionStorage.removeItem("adminToken"); }

async function api(path, opts = {}) {
  const headers = { "X-Forensic-Token": TOKEN, ...(opts.headers || {}) };
  if (adminToken) headers["X-Admin-Token"] = adminToken;
  let body = opts.body;
  if (body && !opts.raw && typeof body === "object") { body = JSON.stringify(body); headers["Content-Type"] = "application/json"; }
  const res = await fetch(path, { method: opts.method || (body ? "POST" : "GET"), headers, body });
  if (opts.blob && res.ok) return res.blob();
  let data = null;
  try { data = await res.json(); } catch (e) { /* not json */ }
  if (!res.ok) {
    const err = new Error((data && (data.detail || data.message)) || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

let toastTimer;
function toast(msg) {
  const t = $("toast"); if (!t) return;
  t.textContent = msg; t.classList.add("show");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), 2600);
}
function copyText(text) {
  const done = () => toast("Copied");
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, done); else done();
}

function countUp(node, to, ms = 900) {
  const start = performance.now(), from = 0;
  const fmt = (v) => Math.round(v).toLocaleString();
  function tick(now) {
    const p = Math.min(1, (now - start) / ms), e = 1 - Math.pow(1 - p, 3);
    node.textContent = fmt(from + (to - from) * e);
    if (p < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

const LEVEL_COLOR = { High: "var(--high)", Medium: "var(--med)", Low: "var(--low)", Info: "var(--info)" };
function badge(level) { return el("span", `badge b-${level || "Info"}`, level || "Info"); }

function gauge(score, level, caption) {
  const R = 60, C = 2 * Math.PI * R;
  const wrap = el("div", "gauge");
  wrap.innerHTML = `<svg width="150" height="150" viewBox="0 0 150 150"><circle class="bg" cx="75" cy="75" r="${R}"/><circle class="fg" cx="75" cy="75" r="${R}" stroke-dasharray="${C}" stroke-dashoffset="${C}"/></svg>`;
  const fg = wrap.querySelector(".fg");
  fg.style.stroke = LEVEL_COLOR[level] || "var(--info)";
  const val = el("div", "val"); const num = el("span", "", "0"); add(val, num, el("small", "", caption || "RISK SCORE"));
  wrap.appendChild(val);
  requestAnimationFrame(() => requestAnimationFrame(() => {
    fg.style.strokeDashoffset = C * (1 - Math.max(2, score) / 100);
    countUp(num, score, 1000);
  }));
  return wrap;
}

function fmtTime(iso) { return (iso || "").replace("T", " ").slice(0, 19); }
function fmtBytes(n) { return n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB"; }

/* clickable table row + hidden detail row */
function expandableRow(tbody, cells, detail) {
  const tr = el("tr", "clk"); cells.forEach(c => tr.appendChild(c));
  const dtr = el("tr", "detail hidden"); const td = el("td"); td.colSpan = cells.length;
  if (detail.reasons && detail.reasons.length) td.appendChild(el("p", "why", "Why it was flagged: " + detail.reasons.join(" · ")));
  if (detail.suggestion) td.appendChild(el("p", "todo", "What to do: " + detail.suggestion));
  td.appendChild(el("pre", "json", JSON.stringify(detail.raw, null, 2)));
  dtr.appendChild(td);
  tr.addEventListener("click", () => dtr.classList.toggle("hidden"));
  tbody.appendChild(tr); tbody.appendChild(dtr);
}
const cell = (text, cls) => { const td = el("td", cls || ""); td.appendChild(el("span", "wrap", text === 0 ? "0" : (text || "—"))); return td; };
const riskCell = (level) => { const td = el("td"); td.appendChild(badge(level)); return td; };
function table(headers) {
  const wrap = el("div", "table-wrap"), t = el("table"), thead = el("thead"), tr = el("tr");
  headers.forEach(h => tr.appendChild(el("th", "", h)));
  thead.appendChild(tr); const tbody = el("tbody"); add(t, thead, tbody); wrap.appendChild(t);
  return { wrap, tbody };
}
function signalList(signals, goodWhenNegative = true) {
  const box = el("div");
  signals.forEach(s => {
    const good = s.weight < 0;
    const row = el("div", "sig " + (good ? "good" : "badx"));
    add(row, el("span", "ic", good ? "✅" : s.weight >= 25 ? "⚠️" : "•"), el("span", "", s.text));
    box.appendChild(row);
  });
  if (!signals.length) box.appendChild(el("p", "muted", "No warning signs found."));
  return box;
}
function bulletList(items, cls) { const ul = el("ul", "clean " + (cls || "")); (items || []).forEach(t => ul.appendChild(el("li", "", t))); return ul; }
