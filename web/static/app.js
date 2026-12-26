const titles = {
  overview: ["نمای کلی سیستم", "پایش لحظه‌ای سرورها، تانل‌های چندگانه و وضعیت خودترمیمی"],
  servers: ["مدیریت سرورها", "وضعیت سلامت، منابع و شبیه‌سازی Failover و بازگشت به Standby"],
  tunnels: ["تانل‌ها و مسیرها", "کشف خودکار و خودترمیمی تانل‌های WireGuard، Gaming WG، Local-IP، IPX، TLS و سایر تانل‌ها"],
  topology: ["توپولوژی پویای شبکه", "گراف زنده ارتباط بین سرورها و کیفیت مسیرهای اصلی و پشتیبان"],
  cloudflare: ["Cloudflare DNS", "تعویض خودکار و دستی رکورد ساب‌دامنه‌ها با Rollback و رمزنگاری توکن"],
  lb: ["توزیع بار چندسروری", "به‌صورت پیش‌فرض خاموش است؛ فقط با فعال‌سازی صریح اعمال می‌شود"],
  backups: ["پشتیبان‌گیری و بازیابی", "Snapshotهای رمزنگاری‌شده با AES-256-GCM و تأیید صحت SHA-256"],
  events: ["مرکز رویدادها", "هشدارها، تغییرات مسیر، Failover و عملیات امنیتی"],
  settings: ["تنظیمات سیستم", "فاصله پایش تطبیقی، سیاست Failover و آستانه‌های خودترمیمی"],
};

function esc(v) {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function getToken() {
  return sessionStorage.getItem("sentinel_token") || "";
}

function showLogin() {
  document.getElementById("login-overlay").classList.remove("hidden");
}

function hideLogin() {
  document.getElementById("login-overlay").classList.add("hidden");
}

function submitLogin(ev) {
  ev.preventDefault();
  const tok = document.getElementById("login-token").value.trim();
  if (!tok) return;
  sessionStorage.setItem("sentinel_token", tok);
  hideLogin();
  refreshAll();
  connectWS();
}

document.querySelectorAll("#nav button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#nav button").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    document.getElementById("tab-" + tab).classList.add("active");
    document.getElementById("page-title").textContent = titles[tab][0];
    document.getElementById("page-subtitle").textContent = titles[tab][1];
    refreshAll();
  });
});

// Bind static UI controls via addEventListener (strict CSP compliant — no inline handlers)
document.getElementById("login-form")?.addEventListener("submit", submitLogin);
document.getElementById("btn-refresh")?.addEventListener("click", refreshAll);
document.getElementById("btn-backup-now")?.addEventListener("click", createBackup);
document.getElementById("btn-toggle-add-server")?.addEventListener("click", toggleAddServer);
document.getElementById("add-server-form")?.addEventListener("submit", addServer);
document.getElementById("cf-account-form")?.addEventListener("submit", addCFAccount);
document.getElementById("lb-enabled")?.addEventListener("change", saveLB);
document.getElementById("lb-strategy")?.addEventListener("change", saveLB);
document.getElementById("lb-affinity")?.addEventListener("change", saveLB);
document.getElementById("btn-create-backup")?.addEventListener("click", createBackup);
document.getElementById("settings-form")?.addEventListener("submit", saveSettings);
document.getElementById("ssl-form")?.addEventListener("submit", submitSSL);
document.getElementById("notify-form")?.addEventListener("submit", saveNotifications);
document.getElementById("provider-form")?.addEventListener("submit", saveProvider);
document.getElementById("provision-form")?.addEventListener("submit", runProvision);
document.getElementById("bootstrap-form")?.addEventListener("submit", runBootstrap);
document.getElementById("btn-detect-xui")?.addEventListener("click", detectXUI);
document.getElementById("xui-form")?.addEventListener("submit", saveXUI);

const latencyHistory = [];

// Event delegation for dynamically rendered row buttons
document.addEventListener("click", (ev) => {
  const el = ev.target.closest("[data-action]");
  if (!el) return;
  const act = el.dataset.action;
  const id = el.dataset.id || "";
  if (act === "sim-fail") simFail(id);
  else if (act === "recover") recoverSrv(id);
  else if (act === "heal-tun") healTunnel(id);
  else if (act === "activate-tun") activateTunnel(id);
  else if (act === "switch-dns") switchDNS(id);
  else if (act === "rollback-dns") rollbackDNS(id);
  else if (act === "verify-bkp") verifyBkp(id);
  else if (act === "restore-bkp") restoreBkp(id);
});

async function api(url, opts = {}) {
  const tok = getToken();
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (tok) headers["Authorization"] = "Bearer " + tok;
  const res = await fetch(url, { ...opts, headers });
  if (res.status === 401) {
    showLogin();
    throw new Error("unauthorized");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function statusPill(st) {
  const map = {
    healthy: ["pill-ok", "سالم"],
    failover_active: ["pill-warn", "فعال (Failover)"],
    standby: ["pill-info", "Standby"],
    suspect: ["pill-warn", "مشکوک"],
    degraded: ["pill-warn", "تضعیف‌شده"],
    failed: ["pill-danger", "خراب"],
    down: ["pill-danger", "قطع"],
    recovering: ["pill-warn", "در حال بازیابی"],
    verified: ["pill-ok", "تأییدشده"],
    restored: ["pill-info", "بازیابی‌شده"],
    unknown: ["pill-info", "نامشخص"],
  };
  const [cls, label] = map[st] || ["pill-info", esc(st)];
  return `<span class="pill ${cls}">${esc(label)}</span>`;
}

async function refreshAll() {
  try {
    const [summary, servers, tunnels, topo, cfAccs, cfRecs, lb, backups, events, settings] = await Promise.all([
      api("/api/v1/summary"),
      api("/api/v1/servers"),
      api("/api/v1/tunnels"),
      api("/api/v1/topology"),
      api("/api/v1/cloudflare/accounts"),
      api("/api/v1/cloudflare/records"),
      api("/api/v1/lb"),
      api("/api/v1/backups"),
      api("/api/v1/events"),
      api("/api/v1/settings"),
    ]);
    hideLogin();
    renderOverview(summary, servers, events);
    renderServers(servers);
    renderTunnels(tunnels);
    renderTopology(topo);
    renderCloudflare(cfAccs, cfRecs);
    renderLB(lb, servers);
    renderBackups(backups);
    renderEvents(events);
    renderSettings(settings);
  } catch (e) {
    if (e.message !== "unauthorized") console.error("refresh error:", e);
  }
}

function renderOverview(s, servers, events) {
  document.getElementById("sim-badge").textContent = s.simulation_mode
    ? "حالت توسعه / شبیه‌سازی"
    : "حالت عملیاتی (Live)";
  const kpis = [
    ["کل سرورها", s.total_servers],
    ["سرورهای سالم", s.healthy_servers],
    ["سرورهای خراب", s.failed_servers],
    ["تانل‌های فعال", s.active_tunnels],
    ["تانل‌های قطع/ضعیف", s.failed_tunnels + s.degraded_tunnels],
    ["ترافیک کل", `${Number(s.total_traffic_mbps).toFixed(1)} Mbps`],
    ["میانگین CPU", `${Number(s.avg_cpu_percent).toFixed(1)}%`],
    ["Load Balancing", s.lb_enabled ? "روشن" : "خاموش (پیش‌فرض)"],
  ];
  document.getElementById("kpi-cards").innerHTML = kpis
    .map(([l, v]) => `<div class="card"><div class="kpi-label">${esc(l)}</div><div class="kpi-value">${esc(v)}</div></div>`)
    .join("");

  document.getElementById("overview-servers").innerHTML = servers
    .map((x) => `<div class="mini-row"><div><strong>${esc(x.name)}</strong><div class="muted">${esc(x.ip)} • ${esc(x.role)}</div></div>${statusPill(x.status)}</div>`)
    .join("");

  document.getElementById("overview-events").innerHTML = events.slice(0, 6)
    .map((e) => `<div class="event-item"><div><div>${esc(e.message)}</div><div class="muted">${esc(new Date(e.created_at).toLocaleString("fa-IR"))}</div></div>${e.simulated ? '<span class="pill pill-warn">شبیه‌سازی</span>' : ''}</div>`)
    .join("");

  // Update lightweight SVG latency sparkline
  const avgLat = servers.length
    ? servers.reduce((acc, x) => acc + Number((x.metrics && x.metrics.latency_ms) || 0), 0) / servers.length
    : 0;
  latencyHistory.push(avgLat);
  if (latencyHistory.length > 30) latencyHistory.shift();
  const latestEl = document.getElementById("latency-latest");
  if (latestEl) latestEl.textContent = avgLat.toFixed(1) + " ms";
  const spark = document.getElementById("latency-sparkline");
  if (spark && latencyHistory.length > 0) {
    const maxV = Math.max(50, ...latencyHistory) * 1.15;
    const pts = latencyHistory.map((v, i) => {
      const x = latencyHistory.length === 1 ? 300 : (i / (latencyHistory.length - 1)) * 580 + 10;
      const y = 80 - (v / maxV) * 68;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    spark.innerHTML = `<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="${pts}" />`;
  }
}

function renderServers(servers) {
  document.getElementById("servers-tbody").innerHTML = servers.map((s) => `
    <tr>
      <td><strong>${esc(s.name)}</strong> ${s.simulated ? '<span class="pill pill-warn">Sim</span>' : ''}</td>
      <td>${esc(s.ip)}:${esc(s.ssh_port)}</td>
      <td>${esc(s.role)}</td>
      <td>${statusPill(s.status)}</td>
      <td>${Number(s.metrics.cpu_percent).toFixed(1)}% / ${Number(s.metrics.ram_percent).toFixed(1)}%</td>
      <td>${Number(s.metrics.latency_ms).toFixed(1)}ms / ${Number(s.metrics.packet_loss_percent).toFixed(1)}%</td>
      <td>
        <button class="btn btn-sm btn-danger" data-action="sim-fail" data-id="${esc(s.id)}">شبیه‌سازی خرابی</button>
        <button class="btn btn-sm btn-ok" data-action="recover" data-id="${esc(s.id)}">بازیابی</button>
      </td>
    </tr>`).join("");
}

function renderTunnels(tunnels) {
  const sorted = [...tunnels].sort((a, b) => Number(b.score || 0) - Number(a.score || 0));
  const best = sorted.find((t) => t.status === "healthy");
  const bestText = document.getElementById("best-tunnel-text");
  const bestScore = document.getElementById("best-tunnel-score");
  if (best && bestText && bestScore) {
    bestScore.textContent = `امتیاز: ${Number(best.score).toFixed(1)} / 100`;
    bestText.textContent = `بهترین مسیر فعلی: ${best.name} (${best.type}) — Latency: ${Number(best.latency_ms).toFixed(1)}ms | Jitter: ${Number(best.jitter_ms).toFixed(1)}ms | ترافیک: ${Number(best.throughput_mbps || 0).toFixed(1)} Mbps`;
  }

  document.getElementById("tunnels-tbody").innerHTML = sorted.map((t) => `
    <tr>
      <td><strong>${esc(t.name)}</strong> ${t.is_primary ? '<span class="pill pill-ok">فعال اصلی</span>' : ''}</td>
      <td><span class="pill pill-info">${esc(t.type)}</span></td>
      <td>${statusPill(t.status)}</td>
      <td><strong>${Number(t.throughput_mbps || 0).toFixed(1)} Mbps</strong></td>
      <td>${Number(t.score).toFixed(1)} / 100</td>
      <td>${Number(t.latency_ms).toFixed(1)}ms / ${Number(t.jitter_ms).toFixed(1)}ms / ${Number(t.packet_loss_percent).toFixed(1)}%</td>
      <td>
        ${t.status !== "down" && !t.is_primary ? `<button class="btn btn-sm btn-primary" data-action="activate-tun" data-id="${esc(t.id)}">اتصال دستی</button>` : ''}
        <button class="btn btn-sm btn-ok" data-action="heal-tun" data-id="${esc(t.id)}">خودترمیمی</button>
      </td>
    </tr>`).join("");
}

function renderTopology(topo) {
  const svg = document.getElementById("topology-svg");
  const pos = {};
  const cx = 410, cy = 190, rx = 280, ry = 120;
  topo.nodes.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(1, topo.nodes.length) - Math.PI / 2;
    pos[n.id] = { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) };
  });

  const edgeSvg = topo.edges.map((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return "";
    const color = e.status === "healthy" ? "#22c55e" : e.status === "degraded" ? "#f59e0b" : "#ef4444";
    const dash = e.is_backup ? 'stroke-dasharray="6,5"' : "";
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    return `
      <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${color}" stroke-width="${e.is_primary ? 3 : 2}" ${dash} opacity="0.85" />
      <text x="${mx}" y="${my - 6}" fill="#cbd5e1" font-size="11" text-anchor="middle">${esc(e.type)} (${Number(e.latency_ms).toFixed(0)}ms)</text>`;
  }).join("");

  const nodeSvg = topo.nodes.map((n) => {
    const p = pos[n.id];
    const fill = n.status === "failed" ? "#7f1d1d" : n.status === "standby" ? "#0c4a6e" : "#14532d";
    const stroke = n.status === "failed" ? "#ef4444" : n.status === "standby" ? "#38bdf8" : "#22c55e";
    return `
      <g>
        <rect x="${p.x - 82}" y="${p.y - 26}" width="164" height="52" rx="10" fill="${fill}" stroke="${stroke}" stroke-width="2" />
        <text x="${p.x}" y="${p.y - 4}" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">${esc(n.name)}</text>
        <text x="${p.x}" y="${p.y + 14}" fill="#cbd5e1" font-size="10" text-anchor="middle">${esc(n.ip)} • ${esc(n.role)}</text>
      </g>`;
  }).join("");

  svg.innerHTML = edgeSvg + nodeSvg;
  document.getElementById("topology-legend").textContent = `تعداد گره‌ها: ${topo.nodes.length} | تعداد مسیرهای تانل: ${topo.edges.length}`;
}

function renderCloudflare(accs, recs) {
  document.getElementById("cf-accounts").innerHTML = accs.map((a) => `
    <div class="mini-row">
      <div><strong>${esc(a.name)}</strong><div class="muted">${esc(a.domain)} • توکن: ${esc(a.masked_token)}</div></div>
      <span class="pill ${a.dry_run ? 'pill-warn' : 'pill-ok'}">${a.dry_run ? 'Dry-Run' : 'Live API'}</span>
    </div>`).join("");

  document.getElementById("cf-records").innerHTML = recs.map((r) => `
    <div class="cf-rec">
      <div><strong>${esc(r.name)}</strong> (${esc(r.type)}) → <code>${esc(r.content)}</code> ${r.simulated ? '<span class="pill pill-warn">Dry-Run</span>' : ''}</div>
      <div class="muted">قبلی: ${esc(r.previous_content || "—")} | Proxy: ${r.proxied ? "روشن" : "خاموش"} | Failover خودکار: ${r.auto_failover ? "بله" : "خیر"}</div>
      <div class="cf-rec-actions">
        <button class="btn btn-sm btn-primary" data-action="switch-dns" data-id="${esc(r.id)}">تعویض IP رکورد</button>
        <button class="btn btn-sm" data-action="rollback-dns" data-id="${esc(r.id)}">Rollback</button>
      </div>
    </div>`).join("");
}

function renderLB(lb, servers) {
  document.getElementById("lb-enabled").checked = !!lb.enabled;
  document.getElementById("lb-state-label").textContent = lb.enabled ? "روشن (فعال)" : "خاموش (پیش‌فرض امن)";
  document.getElementById("lb-strategy").value = lb.strategy || "weighted";
  document.getElementById("lb-affinity").checked = !!lb.session_affinity;
  const sMap = Object.fromEntries(servers.map((s) => [s.id, s.name]));
  document.getElementById("lb-tbody").innerHTML = (lb.members || []).map((m) => `
    <tr>
      <td>${esc(sMap[m.server_id] || m.server_id)}</td>
      <td>${m.active ? statusPill("healthy") : statusPill("failed")}</td>
      <td>${esc(m.weight)}</td>
      <td><strong>${Number(m.effective_percent).toFixed(1)}%</strong></td>
      <td>${Number(m.health_score).toFixed(1)}</td>
      <td>${esc(m.active_connections)}</td>
    </tr>`).join("");
}

function renderBackups(backups) {
  document.getElementById("backups-tbody").innerHTML = backups.map((b) => `
    <tr>
      <td>v${esc(b.version)}</td>
      <td>${esc(b.server_id)}</td>
      <td>${esc(b.category)}</td>
      <td>${esc(b.size_bytes)} B</td>
      <td>${statusPill(b.status)}</td>
      <td>${esc(new Date(b.created_at).toLocaleString("fa-IR"))}</td>
      <td>
        <button class="btn btn-sm" data-action="verify-bkp" data-id="${esc(b.id)}">تأیید SHA-256</button>
        <button class="btn btn-sm btn-primary" data-action="restore-bkp" data-id="${esc(b.id)}">بازیابی</button>
      </td>
    </tr>`).join("");
}

function renderEvents(events) {
  document.getElementById("events-list").innerHTML = events.map((e) => `
    <div class="event-item">
      <div>
        <strong>${esc(e.message)}</strong>
        <div class="muted">${esc(e.details || "")} • ${esc(new Date(e.created_at).toLocaleString("fa-IR"))} • ${esc(e.actor)}</div>
      </div>
      <span class="pill ${e.severity === 'critical' || e.severity === 'error' ? 'pill-danger' : e.severity === 'warning' ? 'pill-warn' : 'pill-info'}">${esc(e.severity)}</span>
    </div>`).join("");
}

function renderSettings(st) {
  document.getElementById("settings-form").innerHTML = `
    <div class="form-row">
      <label>پایش عادی (ثانیه): <input name="normal" type="number" value="${esc(st.monitor_normal_sec)}" /></label>
      <label>پایش ناهنجاری (ثانیه): <input name="fast" type="number" value="${esc(st.monitor_fast_sec)}" /></label>
      <label>Cooldown Failover (ثانیه): <input name="cooldown" type="number" value="${esc(st.failover.cooldown_sec)}" /></label>
      <label>حداکثر بکاپ‌ها: <input name="retention" type="number" value="${esc(st.backup_retention)}" /></label>
    </div>
    <div class="form-row">
      <label>حداقل بررسی مستقل: <input name="min_checks" type="number" value="${esc(st.failover.min_independent_checks)}" /></label>
      <label>آستانه بازیابی: <input name="recovery_thr" type="number" value="${esc(st.failover.recovery_threshold)}" /></label>
      <label>حداکثر Latency مجاز (ms): <input name="max_lat" type="number" value="${esc(st.failover.max_latency_ms)}" /></label>
      <label>حداکثر Loss مجاز (%): <input name="max_loss" type="number" value="${esc(st.failover.max_packet_loss_percent)}" /></label>
    </div>
    <div class="form-row">
      <label>سقف تلاش خودترمیمی در پنجره: <input name="max_attempts" type="number" value="${esc(st.recovery.max_attempts_per_window)}" /></label>
      <label>پنجره Circuit Breaker (ثانیه): <input name="window_sec" type="number" value="${esc(st.recovery.window_sec)}" /></label>
      <label>Rate Limit (درخواست/دقیقه): <input name="rate_limit" type="number" value="${esc(st.rate_limit_per_min)}" /></label>
    </div>
    <div class="form-row">
      <label class="checkbox-row"><input type="checkbox" name="cf_auto" ${st.failover.auto_switch_cloudflare ? "checked" : ""} /> تعویض خودکار Cloudflare هنگام Failover</label>
      <label class="checkbox-row"><input type="checkbox" name="bkp_first" ${st.recovery.require_backup_first ? "checked" : ""} /> الزام به بکاپ‌گیری قبل از هر تغییر</label>
      <label class="checkbox-row"><input type="checkbox" name="to_standby" ${st.recovery.auto_return_to_standby ? "checked" : ""} /> بازگشت سرور ترمیم‌شده به Standby قبل از ترافیک</label>
    </div>
    <button class="btn btn-primary" type="submit" style="width:fit-content">ذخیره تنظیمات حرفه‌ای</button>`;
}

function toggleAddServer() {
  document.getElementById("add-server-form").classList.toggle("hidden");
}

async function addServer(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  await api("/api/v1/servers", {
    method: "POST",
    body: JSON.stringify({
      name: f.get("name"), ip: f.get("ip"), ssh_port: Number(f.get("ssh_port")),
      role: f.get("role"), region: f.get("region"),
    }),
  });
  ev.target.reset();
  refreshAll();
}

async function simFail(id) {
  await api(`/api/v1/servers/${encodeURIComponent(id)}/simulate-failure`, { method: "POST" });
  refreshAll();
}
async function recoverSrv(id) {
  await api(`/api/v1/servers/${encodeURIComponent(id)}/recover`, { method: "POST" });
  refreshAll();
}
async function healTunnel(id) {
  await api(`/api/v1/tunnels/${encodeURIComponent(id)}/heal`, { method: "POST" });
  refreshAll();
}
async function activateTunnel(id) {
  await api(`/api/v1/tunnels/${encodeURIComponent(id)}/activate`, { method: "POST" });
  alert("مسیر اصلی با موفقیت (پس از بکاپ‌گیری) به این تانل منتقل شد.");
  refreshAll();
}
function fmtGB(bytes) {
  return (Number(bytes || 0) / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}
async function detectXUI() {
  const res = await api("/api/v1/integrations/xui/detect", { method: "POST" });
  document.getElementById("xui-detect-msg").textContent = res.message;
}
async function saveXUI(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  await api("/api/v1/integrations/xui", {
    method: "PUT",
    body: JSON.stringify({
      enabled: f.get("enabled") === "on",
      dry_run: f.get("dry_run") === "on",
      base_url: f.get("base_url"),
      username: f.get("username"),
      password: f.get("password"),
    }),
  });
  try {
    const list = await api("/api/v1/integrations/xui/inbounds");
    document.getElementById("xui-tbody").innerHTML = list.map((it) => `
      <tr>
        <td>${esc(it.remark)} ${it.simulated ? '<span class="pill pill-warn">Sim</span>' : ''}</td>
        <td>${esc(it.protocol)}</td>
        <td>${esc(it.port)}</td>
        <td>${fmtGB(it.up_bytes)}</td>
        <td>${fmtGB(it.down_bytes)}</td>
      </tr>`).join("");
  } catch (e) {
    document.getElementById("xui-detect-msg").textContent = e.message;
  }
}
async function addCFAccount(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  await api("/api/v1/cloudflare/accounts", {
    method: "POST",
    body: JSON.stringify({
      name: f.get("name"), domain: f.get("domain"), zone_id: f.get("zone_id"),
      api_token: f.get("api_token"), dry_run: f.get("dry_run") === "on",
    }),
  });
  ev.target.reset();
  refreshAll();
}
async function switchDNS(id) {
  const ip = prompt("آدرس IP جدید برای ساب‌دامنه را وارد کنید:");
  if (!ip) return;
  const res = await api(`/api/v1/cloudflare/records/${encodeURIComponent(id)}/switch`, {
    method: "POST",
    body: JSON.stringify({ new_content: ip, reason: "manual dashboard switch" }),
  });
  alert(res.message);
  refreshAll();
}
async function rollbackDNS(id) {
  const res = await api(`/api/v1/cloudflare/records/${encodeURIComponent(id)}/rollback`, { method: "POST" });
  alert(res.message);
  refreshAll();
}
async function saveLB() {
  const cur = await api("/api/v1/lb");
  cur.enabled = document.getElementById("lb-enabled").checked;
  cur.strategy = document.getElementById("lb-strategy").value;
  cur.session_affinity = document.getElementById("lb-affinity").checked;
  await api("/api/v1/lb", { method: "PUT", body: JSON.stringify(cur) });
  refreshAll();
}
async function createBackup() {
  await api("/api/v1/backups", { method: "POST", body: JSON.stringify({ server_id: "global", category: "full_config", description: "manual snapshot" }) });
  refreshAll();
}
async function verifyBkp(id) {
  const rec = await api(`/api/v1/backups/${encodeURIComponent(id)}/verify`, { method: "POST" });
  alert("وضعیت تأیید یکپارچگی: " + rec.status);
  refreshAll();
}
async function restoreBkp(id) {
  if (!confirm("آیا از بازیابی این نسخه پشتیبان مطمئن هستید؟")) return;
  await api(`/api/v1/backups/${encodeURIComponent(id)}/restore`, { method: "POST" });
  refreshAll();
}
async function saveSettings(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const st = await api("/api/v1/settings");
  st.monitor_normal_sec = Number(f.get("normal"));
  st.monitor_fast_sec = Number(f.get("fast"));
  st.backup_retention = Number(f.get("retention"));
  st.rate_limit_per_min = Number(f.get("rate_limit"));
  st.failover.cooldown_sec = Number(f.get("cooldown"));
  st.failover.min_independent_checks = Number(f.get("min_checks"));
  st.failover.recovery_threshold = Number(f.get("recovery_thr"));
  st.failover.max_latency_ms = Number(f.get("max_lat"));
  st.failover.max_packet_loss_percent = Number(f.get("max_loss"));
  st.failover.auto_switch_cloudflare = f.get("cf_auto") === "on";
  st.recovery.max_attempts_per_window = Number(f.get("max_attempts"));
  st.recovery.window_sec = Number(f.get("window_sec"));
  st.recovery.require_backup_first = f.get("bkp_first") === "on";
  st.recovery.auto_return_to_standby = f.get("to_standby") === "on";
  await api("/api/v1/settings", { method: "PUT", body: JSON.stringify(st) });
  alert("تنظیمات حرفه‌ای با موفقیت ذخیره شد.");
  refreshAll();
}

async function submitSSL(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    const st = await api("/api/v1/ssl/provision", {
      method: "POST",
      body: JSON.stringify({
        domain: f.get("domain"),
        email: f.get("email"),
        mode: f.get("mode"),
      }),
    });
    document.getElementById("ssl-status-text").textContent = `${st.domain} (${st.mode}) — ${st.message}`;
    alert("SSL با موفقیت روی پنل فعال شد.");
  } catch (e) {
    alert("خطا در صدور SSL: " + e.message);
  }
}

async function saveNotifications(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  await api("/api/v1/notifications", {
    method: "PUT",
    body: JSON.stringify({
      enabled: f.get("enabled") === "on",
      telegram_enabled: f.get("tg_enabled") === "on",
      telegram_token: f.get("tg_token"),
      telegram_chat_id: f.get("tg_chat_id"),
      webhook_enabled: f.get("wh_enabled") === "on",
      webhook_url: f.get("wh_url"),
      min_severity: "warning",
    }),
  });
  alert("تنظیمات اعلان ذخیره شد.");
}

async function saveProvider(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  await api("/api/v1/provider", {
    method: "PUT",
    body: JSON.stringify({
      enabled: f.get("enabled") === "on",
      provider: f.get("provider"),
      server_ref: f.get("server_ref"),
      api_token: f.get("api_token"),
      endpoint: f.get("endpoint"),
    }),
  });
  alert("تنظیمات Provider OOB ذخیره شد.");
}

async function runProvision(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const out = document.getElementById("provision-result");
  try {
    const res = await api("/api/v1/bootstrap/provision", {
      method: "POST",
      body: JSON.stringify({
        name: f.get("name"),
        location: f.get("location"),
        ip: f.get("ip"),
        ssh_port: Number(f.get("ssh_port")),
        username: f.get("username"),
        auth_secret: f.get("auth_secret"),
        dry_run: f.get("dry_run") === "on",
      }),
    });
    const list = (res.steps || []).map((st) => `• ${esc(st.step)} [${esc(st.status)}]: ${esc(st.details)}`).join("<br/>");
    out.innerHTML = `<strong>${esc(res.region)} (${esc(res.role)})</strong><br/>${list}`;
    ev.target.reset();
    refreshAll();
  } catch (e) {
    out.textContent = "خطا: " + e.message;
  }
}

async function runBootstrap(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const out = document.getElementById("bootstrap-result");
  try {
    const res = await api("/api/v1/bootstrap/discover", {
      method: "POST",
      body: JSON.stringify({
        ip: f.get("ip"),
        ssh_port: Number(f.get("ssh_port")),
        username: f.get("username"),
        dry_run: f.get("dry_run") === "on",
      }),
    });
    out.textContent = `${res.message} (${res.os})`;
  } catch (e) {
    out.textContent = "خطا: " + e.message;
  }
}

function connectWS() {
  const tok = getToken();
  if (!tok) return;
  const proto = location.protocol === "https:" ? "wss://" : "ws://";
  const ws = new WebSocket(proto + location.host + "/ws?token=" + encodeURIComponent(tok));
  const dot = document.getElementById("ws-status");
  ws.onopen = () => { dot.textContent = "● متصل (رمزنگاری‌شده)"; dot.style.color = "#22c55e"; };
  ws.onmessage = () => refreshAll();
  ws.onclose = () => { dot.textContent = "○ قطع — تلاش مجدد..."; dot.style.color = "#f59e0b"; setTimeout(connectWS, 3000); };
}

refreshAll();
connectWS();
