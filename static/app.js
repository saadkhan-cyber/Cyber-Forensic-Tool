/* Main app: tabs, PC scan, link / password / malware tools */

// ---------------------------------------------------------------- tabs & status
const TABS = ["scan", "links", "password", "malware"];
function showTab(name) {
  if (!TABS.includes(name)) name = "scan";
  TABS.forEach(t => $("view-" + t).classList.toggle("active", t === name));
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  history.replaceState(null, "", "#" + name);
  window.scrollTo({ top: 0, behavior: "smooth" });
}
document.querySelectorAll(".tab-btn").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
window.addEventListener("hashchange", () => showTab(location.hash.slice(1)));

async function loadStatus() {
  try {
    const s = await api("/api/status");
    $("storeText").textContent = s.supabase_configured ? "Saving to Supabase + this PC" : "Saving on this PC only";
    document.querySelector("#storePill .dot").className = "dot " + (s.supabase_configured ? "ok" : "warn");
  } catch (e) { $("storeText").textContent = "Offline"; }
}

// ---------------------------------------------------------------- PC scan
const STEPS = ["Looking at open ports", "Checking programs that start with Windows", "Checking internet connections",
  "Verifying digital signatures", "Reading browser activity", "Checking USB history and logs", "Scoring and writing your report"];
let lastReport = null, progTimer = null;

function startProgress() {
  $("scanHero").classList.add("hidden"); $("scanResults").classList.add("hidden"); $("scanProgress").classList.remove("hidden");
  const list = $("scanList"); list.textContent = "";
  STEPS.forEach(s => list.appendChild(el("li", "", "○  " + s)));
  let i = 0, pct = 4;
  const paint = () => {
    [...list.children].forEach((li, k) => {
      li.className = k < i ? "done" : k === i ? "now" : "";
      li.textContent = (k < i ? "✔  " : k === i ? "◔  " : "○  ") + STEPS[k];
    });
    $("scanMsg").textContent = STEPS[Math.min(i, STEPS.length - 1)] + "…";
  };
  paint();
  clearInterval(progTimer);
  progTimer = setInterval(() => {
    if (i < STEPS.length - 1) i++;
    pct = Math.min(92, pct + (92 - pct) * 0.22);
    $("progFill").style.width = pct + "%"; paint();
  }, 2800);
  $("progFill").style.width = "6%";
}
function stopProgress() { clearInterval(progTimer); $("progFill").style.width = "100%"; }

async function startScan() {
  $("scanBtn").disabled = true;
  startProgress();
  try {
    const data = await api("/api/full-report");
    stopProgress(); await new Promise(r => setTimeout(r, 450));
    lastReport = data;
    renderReport(data);
  } catch (err) {
    stopProgress();
    $("scanProgress").classList.add("hidden"); $("scanHero").classList.remove("hidden");
    alert("The scan could not finish: " + err.message);
  } finally { $("scanBtn").disabled = false; }
}
$("scanBtn").addEventListener("click", startScan);

const STATUS_TEXT = {
  "Clean": ["✅ Looks healthy", "Good news: we did not find anything worrying. Keep Windows and your antivirus up to date."],
  "Needs Review": ["👀 A few things to look at", "Nothing here looks like an attack. A few items are worth a quick look (shown in orange). Most of the time they are normal settings, for example a database that other devices on your network can reach."],
  "Suspicious": ["⚠️ Some items look risky", "Some findings look risky. Check the red items below and follow the recommended actions. If you do not recognise them, disconnect from the network first."],
  "Critical": ["🚨 Serious warnings", "Several serious warnings were found. Disconnect this PC from the network, do not enter passwords, and ask a technician to check it."],
};
const FRIENDLY_WARN = [
  ["Not running as Administrator", "Tip: close the app and run it as Administrator to read login history and see every program's name."],
  ["Event log:", "Windows login history could not be read (needs Administrator)."],
  ["Digital-signature check", "Digital signatures could not be checked, so risk is based on file location and port only."],
];
function friendlyWarning(w) { const m = FRIENDLY_WARN.find(([k]) => w.includes(k)); return m ? m[1] : w; }

function section(title, intro, tableEl, extraHead) {
  const card = el("div", "card reveal gap2");
  const head = el("div", "sec-head"); head.appendChild(el("h2", "", title));
  if (extraHead) head.appendChild(extraHead);
  card.appendChild(head);
  card.appendChild(Object.assign(el("div", "explain"), { innerHTML: "<b>In simple words:</b> " }));
  card.lastChild.appendChild(document.createTextNode(intro));
  card.appendChild(tableEl);
  return card;
}
function onlyFlaggedToggle(onChange) {
  const lab = el("label", "chk no-print"); const cb = el("input"); cb.type = "checkbox";
  cb.addEventListener("change", () => onChange(cb.checked));
  add(lab, cb, el("span", "", "Only show items that need attention"));
  return lab;
}

function renderReport(d) {
  const root = $("scanResults"); root.textContent = "";
  const s = d.summary || {}, m = d.meta || {}, ex = d.executive_summary || {};
  const status = ex.overall_threat_status || "Clean";
  const key = status.replace(/\s/g, "");
  const [title, simple] = STATUS_TEXT[status] || STATUS_TEXT.Clean;

  // top bar
  const bar = el("div", "row reveal"); bar.style.justifyContent = "space-between";
  const left = el("div"); add(left, el("h1", "", "Your PC report"), el("div", "muted small", `${m.hostname || "This PC"} · ${fmtTime(d.generated_at)} UTC · scan took ${m.collection_seconds ?? "?"}s · Administrator: ${m.run_as_admin ? "Yes" : "No"}`));
  const btns = el("div", "row no-print");
  const pdf = el("button", "btn", "📄 Save as PDF"); pdf.onclick = () => window.print();
  const json = el("button", "btn ghost", "⬇ Download JSON"); json.onclick = () => downloadJson(d);
  const again = el("button", "btn ghost", "🔄 Scan again"); again.onclick = () => { root.classList.add("hidden"); $("scanHero").classList.remove("hidden"); window.scrollTo({ top: 0 }); };
  add(btns, pdf, json, again); add(bar, left, btns); root.appendChild(bar);

  if ((m.warnings || []).length) {
    const w = el("div", "warn-box gap"); m.warnings.forEach(t => w.appendChild(el("div", "", "⚠️ " + friendlyWarning(t))));
    root.appendChild(w);
  }

  // verdict
  const v = el("div", `card verdict gap v-${key} reveal`);
  const info = el("div", "grow");
  add(info, el("span", `big-badge bb-${key}`, title), el("p", "simple", simple),
    el("p", "muted", `We checked ${s.total_events ?? 0} things. ${s.high_risk_count || 0} need urgent attention, ${s.medium_risk_count || 0} deserve a quick look and ${s.low_risk_count || 0} look normal.`));
  if ((ex.status_reasons || []).length) info.appendChild(bulletList(ex.status_reasons, "muted small"));
  v.appendChild(info); root.appendChild(v);

  // stat cards
  const stats = el("div", "grid g4 gap");
  [["Checked", s.total_events, "c-info", "things looked at"], ["High risk", s.high_risk_count, "c-high", "need action now"],
   ["Medium risk", s.medium_risk_count, "c-med", "worth a look"], ["Open to network", s.exposed_ports, "", `of ${s.open_ports || 0} open ports`]]
    .forEach(([label, n, cls, sub]) => {
      const c = el("div", "card stat lift reveal"); const num = el("div", "num " + cls, "0");
      add(c, el("div", "label", label), num, el("div", "sub", sub)); stats.appendChild(c); countUp(num, n || 0);
    });
  root.appendChild(stats);

  // findings + actions
  const two = el("div", "grid g2 gap");
  const f = el("div", "card reveal"); add(f, el("h3", "", "What we found"), bulletList(ex.key_findings));
  const a = el("div", "card reveal"); add(a, el("h3", "", "What you should do"), bulletList(ex.recommended_actions));
  add(two, f, a); root.appendChild(two);

  renderPorts(root, d.open_ports || []);
  renderPersistence(root, d.persistence || []);
  renderNetwork(root, d.network || []);
  renderTimeline(root, d.timeline || []);
  renderUsb(root, d.usb_devices || []);

  const hashes = el("div", "card reveal gap2");
  add(hashes, el("h2", "", "Evidence integrity"), el("p", "muted small", "Digital fingerprints (SHA-256) prove the report was not changed after it was created."));
  const dl = el("dl", "kv"); dl.appendChild(el("dt", "", "Whole report")); dl.appendChild(el("dd", "hash", d.sha256_hash));
  Object.entries(d.artifact_hashes || {}).forEach(([k, val]) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "hash", val)); });
  hashes.appendChild(dl); root.appendChild(hashes);

  $("scanProgress").classList.add("hidden"); root.classList.remove("hidden");
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function downloadJson(d) {
  const a = el("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(d, null, 2)], { type: "application/json" }));
  a.download = `forensic-report-${(d.meta || {}).hostname || "pc"}.json`; a.click();
}

function filled(tbody, rows, build, onlyFlagged) {
  tbody.textContent = "";
  const shown = rows.filter(r => !onlyFlagged || r.risk_level !== "Low");
  shown.forEach(build);
  if (!shown.length) { const tr = el("tr"); const td = el("td", "dim", "Nothing to show here."); td.colSpan = 8; tr.appendChild(td); tbody.appendChild(tr); }
}

function renderPorts(root, rows) {
  const t = table(["Port", "Who can reach it", "Program", "Risk", "Advice"]);
  const draw = (only) => filled(t.tbody, rows, p => expandableRow(t.tbody, [
    cell(`${p.port}${p.service ? " (" + p.service + ")" : ""}`, "mono"),
    (() => { const td = el("td", p.exposed ? "reach-net" : "dim", p.exposed ? "Other devices (network)" : "Only this PC"); return td; })(),
    cell(`${p.process_name}${p.pid ? " [" + p.pid + "]" : ""}`), riskCell(p.risk_level), cell(p.suggestion, "dim"),
  ], { reasons: p.reasons, raw: p }), only);
  draw(false);
  root.appendChild(section("🚪 Open ports", "Ports are like doors on your PC. Programs open a door to receive data. If a door is open to the network, other devices can knock on it; 'Only this PC' doors are private. Normal Windows doors are expected and marked Low.", t.wrap, onlyFlaggedToggle(draw)));
}

function renderPersistence(root, rows) {
  const t = table(["Name", "Where it is set", "Signed by", "Risk", "Program"]);
  const draw = (only) => filled(t.tbody, rows, e => expandableRow(t.tbody, [
    cell(e.name), cell(`${e.hive}\\${(e.key_path || "").split("\\").pop()}`, "dim"),
    cell(e.signature === "Valid" ? (e.publisher || "Yes") : e.signature === "Unknown" ? "Not checked" : e.signature, e.signature === "Valid" ? "c-low" : "dim"),
    riskCell(e.risk_level), cell(e.exe || e.path, "dim"),
  ], { reasons: e.reasons, raw: e }), only);
  draw(false);
  root.appendChild(section("⚡ Programs that start with Windows", "These programs launch by themselves when you switch the PC on. Malware likes to hide here so it comes back after every restart. A valid signature from a known company is a good sign.", t.wrap, onlyFlaggedToggle(draw)));
}

function renderNetwork(root, rows) {
  const t = table(["Program", "Talking to", "Owner", "Times", "Risk"]);
  const draw = (only) => filled(t.tbody, rows, g => expandableRow(t.tbody, [
    cell(g.process_name + (g.attributed_to ? " ≈ " + g.attributed_to : "")), cell(`${g.remote_ip}:${g.remote_port}`, "mono"),
    cell([g.org, g.hostname].filter(Boolean).join(" · ") || "unknown owner", "dim"), cell("×" + g.count), riskCell(g.risk_level),
  ], { reasons: g.reasons, raw: g }), only);
  draw(false);
  root.appendChild(section("🌐 Internet connections right now", "This shows which programs on your PC were talking to which servers on the internet at the moment of the scan. Most are Windows, Chrome or OneDrive. We only worry about unknown programs or strange destinations. '(closed socket)' means the connection had just finished.", t.wrap, onlyFlaggedToggle(draw)));
}

let timelineEvents = [];
function detailText(e) {
  const d = e.details || {};
  if (e.source === "usb_history") return `${d.device_name || "?"} (${d.serial_number || "?"})`;
  if (e.source === "security_log") return `Event ${d.event_id || "?"}: ${(d.message || "").substring(0, 140)}`;
  if (e.source === "temp_suspicious") return d.path || "?";
  if (e.event_type === "Download") return `${d.file_name || "?"} ← ${d.url || ""}`;
  return d.url || JSON.stringify(d).substring(0, 160);
}
function renderTimeline(root, rows) {
  timelineEvents = rows;
  const filters = el("div", "row no-print");
  const rf = el("select"); ["", "High", "Medium", "Low"].forEach(x => { const o = el("option", "", x || "All risks"); o.value = x; rf.appendChild(o); });
  const sf = el("select"); const o0 = el("option", "", "All sources"); o0.value = ""; sf.appendChild(o0);
  [...new Set(rows.map(r => r.source))].sort().forEach(x => { const o = el("option", "", x); o.value = x; sf.appendChild(o); });
  const q = el("input"); q.type = "search"; q.placeholder = "Search…"; q.style.width = "190px";
  add(filters, rf, sf, q);
  const t = table(["Time (UTC)", "From", "What", "Risk", "Details"]);
  const count = el("span", "faint small", "");
  const draw = () => {
    const term = q.value.toLowerCase();
    const list = rows.filter(e => (!rf.value || e.risk_level === rf.value) && (!sf.value || e.source === sf.value) && (!term || JSON.stringify(e).toLowerCase().includes(term)));
    t.tbody.textContent = "";
    list.forEach(e => expandableRow(t.tbody, [cell(fmtTime(e.timestamp), "mono dim"), cell(e.source, "dim"), cell(e.event_type), riskCell(e.risk_level), cell(detailText(e), "dim")], { reasons: e.reasons, raw: e.details }));
    if (!list.length) { const tr = el("tr"); const td = el("td", "dim", "No events match."); td.colSpan = 5; tr.appendChild(td); t.tbody.appendChild(tr); }
    count.textContent = `(${list.length} of ${rows.length})`;
  };
  [rf, sf].forEach(x => x.addEventListener("change", draw)); q.addEventListener("input", draw); draw();
  const head = el("div", "row"); head.appendChild(filters);
  const sec = section("🕘 Activity timeline", "A diary of what happened on this PC, newest at the bottom: websites opened, downloads and logins, each with its date and time. Click any row for the full details and the reason it got its risk colour.", t.wrap, head);
  sec.querySelector("h2").append(" ", count);
  root.appendChild(sec);
}

function renderUsb(root, rows) {
  if (!rows.length) return;
  const t = table(["Device", "Serial number", "Last connected (approx.)"]);
  rows.forEach(u => expandableRow(t.tbody, [cell(u.device_name), cell(u.serial_number, "mono dim"), cell(fmtTime(u.registry_last_write), "dim")], { reasons: [], raw: u }));
  root.appendChild(section("🔌 USB devices", "Pen drives and external disks that have been plugged into this PC. Unknown devices you do not remember are worth a thought.", t.wrap));
}

// ---------------------------------------------------------------- shared result shell for tools
function resultShell(r, scoreCaption) {
  const key = r.level;
  const card = el("div", `card verdict v-${key} reveal`);
  const info = el("div", "grow");
  add(info, el("span", `big-badge bb-${key}`, r.verdict), el("p", "simple", r.explanation));
  add(card, gauge(r.score, r.level, scoreCaption || "RISK SCORE"), info);
  return card;
}
function adviceCard(advice, saved) {
  const c = el("div", "card reveal gap"); add(c, el("h3", "", "What you should do"), bulletList(advice));
  if (saved) c.appendChild(el("p", "faint small gap", "✔ Saved to your history."));
  return c;
}
function busy(node, text) {
  node.textContent = "";
  const c = el("div", "card scan-wrap"); add(c, el("div", "radar"), el("div", "scan-msg", text)); node.appendChild(c);
}

// ---------------------------------------------------------------- link checker
async function checkLink() {
  const url = $("linkInput").value.trim(); if (!url) return toast("Paste a link first");
  const out = $("linkResult"); busy(out, "Checking the link…"); $("linkBtn").disabled = true;
  try {
    const r = await api("/api/tools/link-check", { body: { url, expand: $("linkExpand").checked } });
    out.textContent = ""; out.appendChild(resultShell(r));
    const grid = el("div", "grid g2 gap");
    const where = el("div", "card reveal"); where.appendChild(el("h3", "", "Where does it really go?"));
    if (r.is_shortener) where.appendChild(el("p", "muted small", "This is a short link, so the real destination was hidden."));
    const chain = el("div", "chain");
    const hops = r.chain.length ? r.chain : [{ url: r.url, status: null, note: "Not opened (redirect following is off)." }];
    hops.forEach((h, i) => {
      const row = el("div", "hop" + (i === hops.length - 1 ? " last" : ""));
      const body = el("div"); add(body, el("div", "u", h.url), el("div", "faint small", (h.status ? "Answer: " + h.status + " " : "") + (h.note || "")));
      add(row, el("div", "pt", String(i + 1)), body); chain.appendChild(row);
    });
    where.appendChild(chain);
    if (r.final_domain) where.appendChild(el("p", "small gap", "Final website: " + r.final_domain));
    const why = el("div", "card reveal"); add(why, el("h3", "", "Why we think so"), signalList(r.signals));
    add(grid, where, why); out.appendChild(grid);
    out.appendChild(adviceCard(r.advice, !!r.record_id));
  } catch (e) { out.textContent = ""; out.appendChild(el("div", "warn-box", "⚠️ " + e.message)); }
  finally { $("linkBtn").disabled = false; }
}
$("linkBtn").addEventListener("click", checkLink);
$("linkInput").addEventListener("keydown", e => { if (e.key === "Enter") checkLink(); });
document.querySelectorAll("[data-example]").forEach(c => c.addEventListener("click", () => { $("linkInput").value = c.dataset.example; $("linkExpand").checked = false; checkLink(); }));

// ---------------------------------------------------------------- password checker
const PW_COLORS = ["var(--high)", "var(--high)", "var(--med)", "var(--low)", "var(--low)"];
let pwSeq = 0, pwTimer;
function paintPw(r, fromSave) {
  $("pwMeter").style.width = ((r.score + 1) / 5 * 100) + "%"; $("pwMeter").style.background = PW_COLORS[r.score];
  $("pwLabel").textContent = r.label; $("pwLabel").style.color = PW_COLORS[r.score];
  $("pwCrack").textContent = `Cracked in ${r.crack_time}`;
  const d = $("pwDetails"); d.textContent = ""; d.appendChild(el("h3", "", "Result"));
  const sub = el("p", "muted small", `${r.length} characters · about ${r.entropy_bits} bits of strength · ${r.crack_note}`); d.appendChild(sub);
  r.good.forEach(t => d.appendChild(Object.assign(el("div", "sig good"), {})).append(el("span", "ic", "✅"), el("span", "", t)));
  r.bad.forEach(t => d.appendChild(el("div", "sig badx")).append(el("span", "ic", "⚠️"), el("span", "", t)));
  d.appendChild(el("h3", "gap", "How to improve")); d.appendChild(bulletList(r.tips));
  if (fromSave) d.appendChild(el("p", "faint small gap", "✔ Verdict saved to history (the password itself is never stored)."));
}
async function livePw() {
  const pw = $("pwInput").value, my = ++pwSeq;
  if (!pw) { $("pwMeter").style.width = "0"; $("pwLabel").textContent = "Start typing…"; $("pwLabel").style.color = ""; $("pwCrack").textContent = ""; return; }
  try { const r = await api("/api/tools/password-check", { body: { password: pw } }); if (my === pwSeq) paintPw(r, false); } catch (e) { /* ignore while typing */ }
}
$("pwInput").addEventListener("input", () => { clearTimeout(pwTimer); pwTimer = setTimeout(livePw, 280); });
$("pwShow").addEventListener("click", () => { const i = $("pwInput"); i.type = i.type === "password" ? "text" : "password"; $("pwShow").textContent = i.type === "password" ? "Show" : "Hide"; });
$("pwCheck").addEventListener("click", async () => {
  const pw = $("pwInput").value; if (!pw) return toast("Type a password first");
  $("pwCheck").disabled = true;
  try { paintPw(await api("/api/tools/password-check", { body: { password: pw, check_breach: $("pwBreach").checked, save: true } }), true); }
  catch (e) { toast(e.message); } finally { $("pwCheck").disabled = false; }
});
$("pwGen").addEventListener("click", async () => {
  const r = await api("/api/tools/password-generate?length=18"); $("pwInput").value = r.password;
  $("pwInput").type = "text"; $("pwShow").textContent = "Hide"; livePw(); toast("New password generated. Copy it into a password manager.");
});
$("pwCopy").addEventListener("click", () => $("pwInput").value && copyText($("pwInput").value));

// ---------------------------------------------------------------- malware scanner
async function scanFile(fileOrBlob, name) {
  const out = $("malwareResult"); busy(out, `Analysing ${name}…`);
  try {
    const r = await api(`/api/tools/malware-scan?filename=${encodeURIComponent(name)}`, { method: "POST", raw: true, body: fileOrBlob, headers: { "Content-Type": "application/octet-stream" } });
    out.textContent = ""; out.appendChild(resultShell(r, "THREAT SCORE"));
    const grid = el("div", "grid g2 gap");
    const info = el("div", "card reveal"); info.appendChild(el("h3", "", "About this file"));
    const dl = el("dl", "kv gap");
    [["Name", r.filename], ["Real type", r.type_name], ["Size", fmtBytes(r.size)], ["Randomness", r.entropy + " / 8"], ["SHA-256", r.sha256], ["SHA-1", r.sha1], ["MD5", r.md5]]
      .forEach(([k, v]) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", k.startsWith("S") || k === "MD5" ? "hash" : "", v)); });
    info.appendChild(dl);
    const cp = el("button", "btn ghost sm gap", "Copy SHA-256"); cp.onclick = () => copyText(r.sha256); info.appendChild(cp);
    if (r.virustotal && r.virustotal.found === false) info.appendChild(el("p", "faint small gap", "VirusTotal has never seen this exact file."));
    const why = el("div", "card reveal"); add(why, el("h3", "", "What we found"), signalList(r.signals));
    if (r.urls.length) { why.appendChild(el("h3", "gap", "Web addresses inside the file")); r.urls.forEach(u => why.appendChild(el("div", "hash", u))); }
    if (r.archive_files.length) { why.appendChild(el("h3", "gap", "Files inside the archive")); why.appendChild(el("div", "hash", r.archive_files.join(", "))); }
    add(grid, info, why); out.appendChild(grid); out.appendChild(adviceCard(r.advice, !!r.record_id));
  } catch (e) { out.textContent = ""; out.appendChild(el("div", "warn-box", "⚠️ " + e.message)); }
}
const drop = $("drop");
drop.addEventListener("click", () => $("fileInput").click());
$("fileInput").addEventListener("change", e => { const f = e.target.files[0]; if (f) scanFile(f, f.name); e.target.value = ""; });
["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", e => { const f = e.dataTransfer.files[0]; if (f) scanFile(f, f.name); });
$("eicarBtn").addEventListener("click", () => {
  // The standard, harmless antivirus test string, assembled in memory (never written to disk).
  const s = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-" + "TEST-FILE!$H+H*";
  scanFile(new Blob([s]), "eicar-test.txt");
});

// ---------------------------------------------------------------- init
loadStatus();
showTab(location.hash.slice(1) || "scan");
