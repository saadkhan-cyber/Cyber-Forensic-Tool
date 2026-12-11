const KIND_LABEL = { forensic_scan: "🖥️ PC scan", link_check: "🔗 Link check", password_check: "🔑 Password check", malware_scan: "🦠 Malware scan" };
const TABS = ["overview", "records", "supabase", "audit", "agent"];
let page = 0; const PAGE = 25;

function showTab(n) {
  TABS.forEach(t => $("view-" + t).classList.toggle("active", t === n));
  document.querySelectorAll("#appView .tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === n));
  if (n === "overview") loadOverview(); if (n === "records") loadRecords(); if (n === "supabase") loadSupabase(); if (n === "audit") loadAudit();
}
document.querySelectorAll("#appView .tab-btn").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));

// ---------------------------------------------------------------- login
async function boot() {
  if (!adminToken) return showLogin();
  try { await api("/api/admin/stats"); showApp(); } catch (e) { setAdminToken(""); showLogin(); }
}
function showLogin() { $("appView").classList.add("hidden"); $("loginView").classList.remove("hidden"); $("loginPw").focus(); }
function showApp() { $("loginView").classList.add("hidden"); $("appView").classList.remove("hidden"); showTab("overview"); loadPill(); }
async function login() {
  $("loginErr").textContent = ""; $("loginBtn").disabled = true;
  try { const r = await api("/api/admin/login", { body: { password: $("loginPw").value } }); setAdminToken(r.token); $("loginPw").value = ""; showApp(); }
  catch (e) { $("loginErr").textContent = e.message; } finally { $("loginBtn").disabled = false; }
}
$("loginBtn").addEventListener("click", login);
$("loginPw").addEventListener("keydown", e => e.key === "Enter" && login());
$("logoutBtn").addEventListener("click", async () => { try { await api("/api/admin/logout", { method: "POST" }); } catch (e) {} setAdminToken(""); showLogin(); });
async function guard(fn) { try { return await fn(); } catch (e) { if (e.status === 401) { setAdminToken(""); showLogin(); } else toast(e.message); } }

async function loadPill() {
  const s = await guard(() => api("/api/admin/supabase/status")); if (!s) return;
  $("sbPillText").textContent = s.connected && s.table_ok ? "Supabase connected" : s.configured ? "Supabase: needs attention" : "Local only";
  document.querySelector("#sbPill .dot").className = "dot " + (s.connected && s.table_ok ? "ok" : "warn");
}

// ---------------------------------------------------------------- overview
function hbars(node, data, colors) {
  node.textContent = "";
  const max = Math.max(1, ...Object.values(data).map(d => d.n));
  Object.entries(data).forEach(([label, d]) => {
    const row = el("div", "hbar"), t = el("div", "t"), bar = el("i"), v = el("div", "v", String(d.n));
    bar.style.background = d.color; add(t, bar); add(row, el("div", "l", label), t, v); node.appendChild(row);
    requestAnimationFrame(() => requestAnimationFrame(() => bar.style.width = (d.n / max * 100) + "%"));
  });
}
async function loadOverview() {
  const s = await guard(() => api("/api/admin/stats")); if (!s) return;
  const cards = $("statCards"); cards.textContent = "";
  [["Total records", s.total, "", "everything saved"], ["High risk", s.by_risk.High || 0, "c-high", "need attention"], ["Today", s.today, "c-info", "new records"],
   ["Not synced", s.unsynced, s.unsynced ? "c-med" : "c-low", s.supabase_configured ? "waiting for Supabase" : "Supabase not connected"]]
    .forEach(([l, n, cls, sub]) => { const c = el("div", "card stat lift reveal"); const num = el("div", "num " + cls, "0"); add(c, el("div", "label", l), num, el("div", "sub", sub)); cards.appendChild(c); countUp(num, n); });
  hbars($("kindBars"), Object.fromEntries(Object.entries(KIND_LABEL).map(([k, l]) => [l, { n: s.by_kind[k] || 0, color: "linear-gradient(90deg,var(--cyan),var(--violet))" }])));
  hbars($("riskBars"), { High: { n: s.by_risk.High || 0, color: "var(--high)" }, Medium: { n: s.by_risk.Medium || 0, color: "var(--med)" }, Low: { n: s.by_risk.Low || 0, color: "var(--low)" } });
  const days = $("dayBars"); days.textContent = ""; const max = Math.max(1, ...s.per_day.map(d => d.count));
  s.per_day.forEach(d => { const b = el("div", "b"), i = el("i"); i.style.height = "0"; i.title = `${d.day}: ${d.count}`; add(b, el("span", "", d.count || ""), i, el("span", "", d.day.slice(8))); days.appendChild(b); requestAnimationFrame(() => requestAnimationFrame(() => i.style.height = (d.count / max * 100) + "%")); });
  const latest = $("latest"); latest.textContent = "";
  if (!s.latest.length) latest.appendChild(el("p", "muted", "Nothing saved yet. Run a scan or use one of the tools and it will show up here."));
  s.latest.forEach(r => { const row = el("div", "sig"); add(row, badge(r.risk_level), el("span", "grow", `${KIND_LABEL[r.kind] || r.kind}: ${r.summary || r.title}`), el("span", "faint small", fmtTime(r.created_at))); row.style.cursor = "pointer"; row.onclick = () => openRecord(r.id); latest.appendChild(row); });
}
$("goRecords").addEventListener("click", () => showTab("records"));

// ---------------------------------------------------------------- records
async function loadRecords() {
  const qs = new URLSearchParams({ kind: $("fKind").value, risk: $("fRisk").value, q: $("fQ").value, limit: PAGE, offset: page * PAGE });
  const r = await guard(() => api("/api/admin/records?" + qs)); if (!r) return;
  const t = table(["When (UTC)", "Type", "Risk", "Summary", "Cloud"]);
  r.records.forEach(x => {
    const tr = el("tr", "clk"); add(tr, cell(fmtTime(x.created_at), "mono dim"), cell(KIND_LABEL[x.kind] || x.kind), riskCell(x.risk_level), cell(x.summary || x.title, "dim"), cell(x.synced ? "✔ synced" : (x.sync_error ? "✖ error" : "…"), x.synced ? "c-low" : "dim"));
    tr.onclick = () => openRecord(x.id); t.tbody.appendChild(tr);
  });
  if (!r.records.length) { const tr = el("tr"); const td = el("td", "dim", "No records match."); td.colSpan = 5; tr.appendChild(td); t.tbody.appendChild(tr); }
  $("recTable").textContent = ""; $("recTable").appendChild(t.wrap);
  $("recCount").textContent = `${r.total} record(s) · page ${page + 1} of ${Math.max(1, Math.ceil(r.total / PAGE))}`;
  $("prevPg").disabled = page === 0; $("nextPg").disabled = (page + 1) * PAGE >= r.total;
}
["fKind", "fRisk"].forEach(id => $(id).addEventListener("change", () => { page = 0; loadRecords(); }));
let qT; $("fQ").addEventListener("input", () => { clearTimeout(qT); qT = setTimeout(() => { page = 0; loadRecords(); }, 300); });
$("prevPg").onclick = () => { page = Math.max(0, page - 1); loadRecords(); };
$("nextPg").onclick = () => { page++; loadRecords(); };
async function exportData(fmt) {
  const blob = await guard(() => api(`/api/admin/export?format=${fmt}&kind=${$("fKind").value}`, { blob: true })); if (!blob) return;
  const a = el("a"); a.href = URL.createObjectURL(blob); a.download = "records." + fmt; a.click();
}
$("expCsv").onclick = () => exportData("csv"); $("expJson").onclick = () => exportData("json");

async function openRecord(id) {
  const r = await guard(() => api("/api/admin/records/" + id)); if (!r) return;
  const bg = el("div", "drawer-bg"), dr = el("div", "drawer"); bg.appendChild(dr);
  bg.addEventListener("click", e => e.target === bg && bg.remove());
  const head = el("div", "row"); head.style.justifyContent = "space-between";
  add(head, el("h2", "", KIND_LABEL[r.kind] || r.kind), (() => { const b = el("button", "btn ghost sm", "✕ Close"); b.onclick = () => bg.remove(); return b; })());
  add(dr, head, el("p", "muted", r.title), el("p", "", ""));
  dr.lastChild.appendChild(badge(r.risk_level));
  const dl = el("dl", "kv gap"); [["When (UTC)", fmtTime(r.created_at)], ["Computer", r.hostname], ["Risk score", String(r.risk_score)], ["Summary", r.summary], ["Cloud sync", r.synced ? "Synced to Supabase" : (r.sync_error || "Not synced yet")], ["ID", r.id]]
    .forEach(([k, v]) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); });
  dr.appendChild(dl);
  const p = r.payload || {};
  if (p.signals) { dr.appendChild(el("h3", "gap2", "Findings")); dr.appendChild(signalList(p.signals)); }
  if (p.advice) { dr.appendChild(el("h3", "gap", "Advice")); dr.appendChild(bulletList(p.advice)); }
  if (p.executive_summary) { dr.appendChild(el("h3", "gap2", "Key findings")); dr.appendChild(bulletList(p.executive_summary.key_findings)); dr.appendChild(el("h3", "gap", "Recommended actions")); dr.appendChild(bulletList(p.executive_summary.recommended_actions)); }
  dr.appendChild(el("h3", "gap2", "Raw data")); dr.appendChild(el("pre", "json", JSON.stringify(p, null, 2).slice(0, 60000)));
  const del = el("button", "btn danger sm gap2", "🗑 Delete this record");
  del.onclick = async () => { if (!confirm("Delete this record (also from Supabase)?")) return; await guard(() => api("/api/admin/records/" + id, { method: "DELETE" })); bg.remove(); toast("Deleted"); showTab($("view-records").classList.contains("active") ? "records" : "overview"); };
  dr.appendChild(del); document.body.appendChild(bg);
}

// ---------------------------------------------------------------- supabase
function paintSb(s) {
  $("sbDot").className = "dot " + (s.connected && s.table_ok ? "ok" : "warn");
  $("sbMsg").textContent = s.message;
  $("sbUnsynced").textContent = s.unsynced ? `${s.unsynced} record(s) are waiting to be uploaded.` : "All records are uploaded.";
  loadPill();
}
async function loadSupabase() {
  const s = await guard(() => api("/api/admin/supabase/status")); if (s) paintSb(s);
  try { const r = await fetch("/static/supabase_schema.sql"); $("sqlBox").textContent = await r.text(); } catch (e) {}
}
$("sbTest").onclick = loadSupabase;
$("sbSync").onclick = async () => { $("sbSync").disabled = true; const r = await guard(() => api("/api/admin/supabase/sync", { method: "POST" })); $("sbSync").disabled = false; if (r) { toast(r.message); loadSupabase(); } };
$("sbSave").onclick = async () => {
  $("sbSave").disabled = true;
  const s = await guard(() => api("/api/admin/supabase/config", { body: { url: $("sbUrl").value, key: $("sbKey").value } }));
  $("sbSave").disabled = false; if (s) { paintSb(s); $("sbKey").value = ""; toast(s.connected && s.table_ok ? "Connected!" : "Saved. See the status message."); }
};
$("sqlCopy").onclick = () => copyText($("sqlBox").textContent);

// ---------------------------------------------------------------- audit
async function loadAudit() { const r = await guard(() => api("/api/admin/audit-log?lines=150")); if (r) $("auditBox").textContent = r.lines.join("\n") || "No activity yet."; }

boot();
