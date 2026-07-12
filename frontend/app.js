/* SHIELD — Dashboard JS */

const API = "http://localhost:5000/api";
let donutChart, lineChart;

// ── Tab navigation ─────────────────────────────────────────────────────────
function showTab(name) {
  document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
  document.querySelectorAll(".nav-link").forEach(l => l.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  document.querySelector(`[data-tab="${name}"]`).classList.add("active");
  if (name === "alerts")  loadAlerts();
  if (name === "traffic") loadTraffic();
  if (name === "blocked") loadBlocked();
  if (name === "audit")   loadAudit();
}

// ── Overview ───────────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const data = await fetch(`${API}/stats`).then(r => r.json());
    document.getElementById("stat-total").textContent    = data.total    ?? 0;
    document.getElementById("stat-critical").textContent = data.critical  ?? 0;
    document.getElementById("stat-high").textContent     = data.high      ?? 0;
    document.getElementById("stat-pending").textContent  = data.pending   ?? 0;
    document.getElementById("stat-blocked").textContent  = data.blocked_count ?? 0;
    document.getElementById("stat-conf").textContent     = (data.avg_confidence ?? 0) + "%";
    document.getElementById("last-updated").textContent  = "Updated " + new Date().toLocaleTimeString();
    renderDonut(data.by_type  || []);
    renderLine (data.timeline || []);
  } catch(e) { console.error(e); }
}

function renderDonut(byType) {
  const ctx = document.getElementById("donut-chart").getContext("2d");
  const clrs = ["#EF4444","#F97316","#EAB308","#00B4D8","#8B5CF6","#22C55E","#EC4899","#14B8A6","#F59E0B","#6366F1","#84CC16"];
  if (donutChart) donutChart.destroy();
  donutChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels:   byType.map(d => d.type.toUpperCase().replace(/_/g," ")),
      datasets: [{ data: byType.map(d => d.count), backgroundColor: clrs, borderWidth: 0 }],
    },
    options: { plugins: { legend: { labels: { color: "#8899AA", font: { size: 10 } } } }, cutout: "65%" },
  });
}

function renderLine(timeline) {
  const ctx = document.getElementById("line-chart").getContext("2d");
  if (lineChart) lineChart.destroy();
  lineChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels:   timeline.map(d => d.day),
      datasets: [{ label: "Alerts", data: timeline.map(d => d.count),
        backgroundColor: "rgba(0,180,216,0.3)", borderColor: "#00B4D8",
        borderWidth: 2, borderRadius: 4 }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#8899AA", font: { size: 10 } }, grid: { color: "rgba(255,255,255,0.05)" } },
        y: { ticks: { color: "#8899AA", font: { size: 10 } }, grid: { color: "rgba(255,255,255,0.05)" }, beginAtZero: true },
      },
    },
  });
}

// ── Analyze ────────────────────────────────────────────────────────────────
async function analyzeRequest() {
  const payload = {
    method:  document.getElementById("req-method").value,
    url:     document.getElementById("req-url").value.trim(),
    body:    document.getElementById("req-body").value.trim(),
    headers: document.getElementById("req-headers").value.trim(),
    src_ip:  document.getElementById("req-ip").value.trim() || "127.0.0.1",
  };
  if (!payload.url) { alert("Please enter a URL."); return; }
  const btn = document.querySelector(".btn-analyze");
  btn.textContent = "Analyzing..."; btn.disabled = true;
  try {
    const data = await fetch(`${API}/analyze`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).then(r => r.json());
    renderAnalyzeResult(data);
  } catch(e) { alert("Error connecting to SHIELD backend."); }
  finally { btn.textContent = "🔍 Analyze"; btn.disabled = false; }
}

function renderAnalyzeResult(data) {
  const el = document.getElementById("analyze-result");
  el.style.display = "block";
  if (!data.flagged) {
    el.className = "card result-card result-clean";
    el.innerHTML = `<div class="result-header"><span style="font-size:20px">✅</span><span style="color:var(--green);font-weight:700;font-size:15px">Request is Clean</span><span class="result-badge badge-clean">SAFE</span></div><div style="color:var(--muted);font-size:13px">No attack patterns detected.</div>`;
    return;
  }
  const sev  = data.severity || "MEDIUM";
  const bcls = { CRITICAL:"badge-critical", HIGH:"badge-high", MEDIUM:"badge-medium" }[sev] || "badge-medium";
  const geo  = data.geo || {};
  el.className = "card result-card result-flagged";
  el.innerHTML = `
    <div class="result-header">
      <span style="font-size:20px">🚨</span>
      <span style="color:var(--red);font-weight:700;font-size:15px">Attack Detected</span>
      <span class="result-badge ${bcls}">${sev}</span>
    </div>
    <div class="result-row"><span class="result-key">Attack Type</span><span class="result-val">${(data.attack_type||"").toUpperCase().replace(/_/g," ")}</span></div>
    <div class="result-row"><span class="result-key">ML Confidence</span><span class="result-val">${data.confidence || 0}%</span></div>
    <div class="result-row"><span class="result-key">Source IP</span><span class="result-val">${data.src_ip} ${geo.flag||""} ${geo.city||""}, ${geo.country||""}</span></div>
    <div class="result-row"><span class="result-key">ISP</span><span class="result-val">${geo.isp||"—"}</span></div>
    <hr style="border-color:var(--border);margin:12px 0"/>
    <div class="result-row"><span class="result-key">Description</span><span class="result-val">${data.description||""}</span></div>
    <div class="result-row" style="margin-top:8px"><span class="result-key">Recommendation</span><span class="result-val" style="color:var(--cyan)">${data.recommendation||""}</span></div>`;
}

// ── Alerts ─────────────────────────────────────────────────────────────────
async function loadAlerts() {
  const container = document.getElementById("alerts-container");
  container.innerHTML = `<div class="empty-state">Loading...</div>`;
  const params = new URLSearchParams({
    limit: 100,
    attack_type: document.getElementById("filter-attack")?.value || "all",
    severity:    document.getElementById("filter-severity")?.value || "all",
    status:      document.getElementById("filter-status")?.value || "all",
    date_from:   document.getElementById("filter-date")?.value || "",
  });
  try {
    const alerts = await fetch(`${API}/alerts?${params}`).then(r => r.json());
    if (!alerts.length) {
      container.innerHTML = `<div class="empty-state">No alerts match the current filters.</div>`;
      return;
    }
    container.innerHTML = alerts.map(a => {
      const ts     = (a.timestamp||"").slice(0,16).replace("T"," ");
      const type   = (a.attack_type||"").toUpperCase().replace(/_/g," ");
      const status = a.status || "Pending";
      const ss     = {
        "Resolved": { border:"var(--green)",  bg:"rgba(34,197,94,0.06)",   icon:"✅" },
        "Blocked":  { border:"var(--red)",    bg:"rgba(239,68,68,0.06)",   icon:"🚫" },
        "Ignored":  { border:"var(--muted)",  bg:"rgba(136,153,170,0.06)", icon:"🔕" },
        "Pending":  { border:null,            bg:null,                     icon:"🚨" },
      }[status] || { border:null, bg:null, icon:"🚨" };
      const sevClr = { CRITICAL:"var(--red)", HIGH:"var(--orange)", MEDIUM:"var(--yellow)" }[a.severity]||"var(--muted)";
      const bdrClr = ss.border || sevClr;
      const bgImg  = ss.bg ? `linear-gradient(to right, ${ss.bg} 0%, transparent 40%)` : "none";

      return `
        <div class="alert-item" id="alert-${a.id}" style="border-left-color:${bdrClr};background-image:${bgImg};transition:all 0.4s">
          <div class="alert-top">
            <span class="alert-type">${ss.icon} ${type}</span>
            <span style="display:flex;align-items:center;gap:8px">
              ${a.confidence ? `<span style="color:var(--cyan);font-size:11px">ML ${a.confidence}%</span>` : ""}
              <span class="status-badge status-${status.toLowerCase()}">${status}</span>
              <span class="alert-time">${ts}</span>
            </span>
          </div>
          <div class="alert-url">${a.method} ${a.url}</div>
          <div style="font-size:11px;color:var(--muted);margin-bottom:4px">
            🌍 ${a.src_ip || "—"}
          </div>
          <div class="alert-desc">${a.description||""}</div>

          <div class="alert-expand">
            <button class="expand-btn" onclick="toggleExpand('why-${a.id}')">🔎 Why flagged?</button>
            <button class="expand-btn" onclick="toggleExpand('mit-${a.id}')">🛡️ Mitigation steps</button>
          </div>
          <div id="why-${a.id}" class="expand-content">
            <div class="expand-label">Why this was flagged</div>
            ${a.why_flagged || "Rule-based pattern match detected in request."}
          </div>
          <div id="mit-${a.id}" class="expand-content">
            <div class="expand-label">Advisory Mitigation</div>
            ${(a.mitigation||"").replace(/\n/g,"<br/>")}
          </div>

          <div class="alert-actions" style="margin-top:10px">
            <button class="btn-action resolve ${status==='Resolved'?'active-btn':''}" onclick="setStatus(${a.id},'Resolved')">✔ Resolve</button>
            <button class="btn-action block   ${status==='Blocked' ?'active-btn':''}" onclick="setStatus(${a.id},'Blocked')">🚫 Block IP</button>
            <button class="btn-action ignore  ${status==='Ignored' ?'active-btn':''}" onclick="setStatus(${a.id},'Ignored')">🔕 Ignore</button>
          </div>
          ${status==='Blocked'  ? `<div style="font-size:11px;color:var(--red);margin-top:6px">🚫 IP <b>${a.src_ip}</b> has been added to blocklist. All future requests from this IP will be auto-flagged.</div>` : ""}
          ${status==='Resolved' ? `<div style="font-size:11px;color:var(--green);margin-top:6px">✅ Marked resolved — threat has been investigated and closed.</div>` : ""}
          ${status==='Ignored'  ? `<div style="font-size:11px;color:var(--muted);margin-top:6px">🔕 Alert dismissed — flagged as non-threatening or false positive. Will not re-alert for this pattern.</div>` : ""}
        </div>`;
    }).join("");
  } catch(e) {
    container.innerHTML = `<div class="empty-state">Could not load alerts.</div>`;
  }
}

function toggleExpand(id) {
  const el = document.getElementById(id);
  if (el) el.classList.toggle("show");
}

async function setStatus(id, status) {
  await fetch(`${API}/alerts/${id}`, {
    method: "PATCH", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  const card = document.getElementById("alert-" + id);
  if (card) {
    const ss = {
      "Resolved": { border:"var(--green)",  bg:"rgba(34,197,94,0.06)",   icon:"✅" },
      "Blocked":  { border:"var(--red)",    bg:"rgba(239,68,68,0.06)",   icon:"🚫" },
      "Ignored":  { border:"var(--muted)",  bg:"rgba(136,153,170,0.06)", icon:"🔕" },
    }[status];
    if (ss) {
      card.style.borderLeftColor = ss.border;
      card.style.backgroundImage = `linear-gradient(to right, ${ss.bg} 0%, transparent 40%)`;
      const badge = card.querySelector(".status-badge");
      if (badge) { badge.textContent = status; badge.className = `status-badge status-${status.toLowerCase()}`; }
      card.querySelectorAll(".btn-action").forEach(b => b.classList.remove("active-btn"));
      const map = { "Resolved":"Resolve", "Blocked":"Block", "Ignored":"Ignore" };
      const clicked = [...card.querySelectorAll(".btn-action")].find(b => b.textContent.includes(map[status]||""));
      if (clicked) clicked.classList.add("active-btn");
    }
  }
  if (status === "Blocked") loadBlocked();
}

// ── Demo ───────────────────────────────────────────────────────────────────
async function fireDemo(type) {
  const el = document.getElementById("demo-result");
  el.innerHTML = `<div class="card"><div class="card-title">Firing ${type}...</div></div>`;
  try {
    const data = await fetch(`${API}/demo/${type}`, { method: "POST" }).then(r => r.json());
    const geo  = data.geo || {};
    el.innerHTML = `
      <div class="card result-flagged" style="max-width:620px">
        <div class="card-title" style="color:var(--red)">🚨 ${(data.attack_type||"").toUpperCase().replace(/_/g," ")} Detected</div>
        <div class="result-row"><span class="result-key">Severity</span><span class="result-val" style="color:var(--red)">${data.severity}</span></div>
        <div class="result-row"><span class="result-key">ML Confidence</span><span class="result-val">${data.confidence}%</span></div>
        <div class="result-row"><span class="result-key">Source IP</span><span class="result-val">${data.src_ip} ${geo.flag||""} ${geo.city||""}, ${geo.country||""}</span></div>
        <div class="result-row"><span class="result-key">ISP</span><span class="result-val">${geo.isp||"—"}</span></div>
        <div class="result-row"><span class="result-key">Alert ID</span><span class="result-val">#${data.alert_id}</span></div>
        <hr style="border-color:var(--border);margin:10px 0"/>
        <div class="result-row"><span class="result-key">Description</span><span class="result-val">${data.description}</span></div>
        <div style="margin-top:10px;font-size:11px;color:var(--muted)">Alert saved → check the Alerts tab.</div>
      </div>`;
  } catch(e) {
    el.innerHTML = `<div class="card"><div style="color:var(--red)">Error. Is the backend running?</div></div>`;
  }
}

// ── Traffic ────────────────────────────────────────────────────────────────
async function loadTraffic() {
  const container = document.getElementById("traffic-container");
  container.innerHTML = `<div class="empty-state">Loading...</div>`;
  const typeFilter = document.getElementById("traffic-filter-type")?.value || "all";
  const dateFrom   = document.getElementById("traffic-date-from")?.value || "";
  const dateTo     = document.getElementById("traffic-date-to")?.value || "";

  const params = new URLSearchParams({ limit: 200 });
  if (typeFilter !== "all" && typeFilter !== "clean") params.set("attack_type", typeFilter);
  if (typeFilter === "clean") params.set("attack_type", "clean");
  if (dateFrom) params.set("date_from", dateFrom);
  if (dateTo)   params.set("date_to",   dateTo);

  try {
    const traffic = await fetch(`${API}/traffic?${params}`).then(r => r.json());
    if (!traffic.length) {
      container.innerHTML = `<div class="empty-state">No traffic yet. Run proxy: python backend/proxy.py — then set Firefox proxy to localhost:8080</div>`;
      return;
    }
    const clean   = traffic.filter(t => !t.flagged).length;
    const flagged = traffic.filter(t =>  t.flagged).length;
    container.innerHTML = `
      <div class="card">
        <div style="display:flex;gap:8px;margin-bottom:14px;font-size:11px">
          <span style="background:rgba(34,197,94,0.1);color:var(--green);padding:3px 10px;border-radius:12px">✅ Clean: ${clean}</span>
          <span style="background:rgba(239,68,68,0.1);color:var(--red);padding:3px 10px;border-radius:12px">🚨 Flagged: ${flagged}</span>
          <span style="background:rgba(0,180,216,0.1);color:var(--cyan);padding:3px 10px;border-radius:12px">Total: ${traffic.length}</span>
        </div>
        <table class="traffic-table">
          <thead><tr>
            <th>Time</th><th>Method</th><th>Status</th><th>URL</th>
            <th>IP</th><th>Location</th><th>ISP</th>
          </tr></thead>
          <tbody>
            ${traffic.map(t => {
              const ts   = (t.timestamp||"").slice(11,19);
              const flag = t.flagged;
              const type = flag ? (t.attack_type||"").toUpperCase().replace(/_/g," ") : "CLEAN";
              const cls  = flag ? "attack" : "clean";
              const url  = (t.url||"").length > 50 ? (t.url||"").slice(0,50)+"..." : (t.url||"");
              const loc  = t.country ? `${t.flag||""} ${t.city||""}, ${t.country}` : "—";
              return `<tr>
                <td style="color:var(--muted)">${ts}</td>
                <td style="color:var(--cyan)">${t.method||"GET"}</td>
                <td class="${cls}">${flag?"🚨":"✅"} ${type}</td>
                <td title="${t.url||""}" style="color:var(--white)">${url}</td>
                <td style="color:var(--muted);font-family:monospace">${t.src_ip||"—"}</td>
                <td style="color:var(--muted)">${loc}</td>
                <td style="color:var(--muted)">${t.isp||"—"}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>`;
  } catch(e) {
    container.innerHTML = `<div class="empty-state">Could not load traffic.</div>`;
  }
}

// ── Blocked IPs ────────────────────────────────────────────────────────────
async function loadBlocked() {
  const container = document.getElementById("blocked-container");
  container.innerHTML = `<div class="empty-state">Loading...</div>`;
  try {
    const blocked = await fetch(`${API}/blocked`).then(r => r.json());
    if (!blocked.length) {
      container.innerHTML = `<div class="empty-state">No blocked IPs. Block an IP from the Alerts tab.</div>`;
      return;
    }
    container.innerHTML = blocked.map(b => `
      <div class="blocked-item" id="blocked-${b.ip.replace(/\./g,'-')}">
        <div class="blocked-ip">🚫 ${b.ip}</div>
        <div class="blocked-info">
          <div class="blocked-reason">${b.reason || "Manually blocked"}</div>
          <div>Blocked on: ${(b.timestamp||"").slice(0,16).replace("T"," ")} &nbsp;|&nbsp; By: ${b.blocked_by||"analyst"}</div>
        </div>
        <button class="btn-unblock" onclick="unblockIP('${b.ip}')">✔ Unblock</button>
      </div>`).join("");
  } catch(e) {
    container.innerHTML = `<div class="empty-state">Could not load blocked IPs.</div>`;
  }
}

async function unblockIP(ip) {
  await fetch(`${API}/blocked/${encodeURIComponent(ip)}/unblock`, { method: "POST" });
  loadBlocked();
  loadStats();
}

// ── Audit ──────────────────────────────────────────────────────────────────
async function loadAudit() {
  const container = document.getElementById("audit-container");
  container.innerHTML = `<div class="empty-state">Loading...</div>`;
  try {
    const logs = await fetch(`${API}/audit`).then(r => r.json());
    if (!logs.length) {
      container.innerHTML = `<div class="empty-state">No audit entries yet.</div>`;
      return;
    }
    const card = document.createElement("div");
    card.className = "card";
    card.innerHTML = `<div class="card-title">Analyst Actions</div>` +
      logs.map(l => `
        <div class="audit-item">
          <span class="audit-time">${(l.timestamp||"").slice(0,16).replace("T"," ")}</span>
          <span class="audit-id">Alert #${l.alert_id||"—"}</span>
          <span class="audit-action">${l.action}</span>
          <span style="color:var(--muted);font-size:10px;margin-left:auto;max-width:200px;text-align:right">${l.detail||""}</span>
        </div>`).join("");
    container.innerHTML = "";
    container.appendChild(card);
  } catch(e) {
    container.innerHTML = `<div class="empty-state">Could not load audit log.</div>`;
  }
}

// ── Report & auto-refresh ──────────────────────────────────────────────────
function downloadReport() { window.open(`${API}/report`, "_blank"); }

loadStats();
setInterval(loadStats, 8000);
setInterval(() => {
  if (document.getElementById("tab-traffic")?.classList.contains("active")) loadTraffic();
}, 5000);
