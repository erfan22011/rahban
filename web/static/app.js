// Custom glassmorphic in-page dialog (replaces ALL raw browser alert()/confirm()/prompt() with zero jumps)
function rbDialog(message, opts = {}) {
  return new Promise((resolve) => {
    const modal = document.getElementById("rb-dialog-modal");
    if (!modal) { resolve(opts.isPrompt ? null : !!opts.isAlert); return; }
    const titleEl = document.getElementById("rb-dialog-title");
    const msgEl = document.getElementById("rb-dialog-msg");
    const inpEl = document.getElementById("rb-dialog-input");
    const okBtn = document.getElementById("rb-dialog-ok");
    const cancelBtn = document.getElementById("rb-dialog-cancel");
    const closeBtn = document.getElementById("rb-dialog-close");
    const en = (typeof currentLang !== "undefined" && currentLang === "en");
    if (titleEl) {
      titleEl.textContent = opts.title || (opts.isPrompt ? (en ? "Input Required" : "ورودی اطلاعات") : (opts.isAlert ? (en ? "Notice" : "اعلان") : (en ? "Confirm Action" : "تأیید عملیات")));
    }
    if (msgEl) msgEl.textContent = String(message ?? "");
    if (inpEl) {
      if (opts.isPrompt) {
        inpEl.style.display = "block";
        inpEl.value = opts.defaultValue != null ? String(opts.defaultValue) : "";
        inpEl.placeholder = opts.placeholder || "";
      } else {
        inpEl.style.display = "none";
        inpEl.value = "";
      }
    }
    if (okBtn) okBtn.textContent = opts.okText || (opts.isAlert ? (en ? "OK" : "باشه") : (en ? "Confirm" : "تأیید"));
    if (cancelBtn) {
      cancelBtn.textContent = opts.cancelText || (en ? "Cancel" : "انصراف");
      cancelBtn.style.display = opts.isAlert ? "none" : "";
    }
    const done = (val) => {
      modal.classList.add("hidden");
      if (okBtn) okBtn.onclick = null;
      if (cancelBtn) cancelBtn.onclick = null;
      if (closeBtn) closeBtn.onclick = null;
      modal.onclick = null;
      document.removeEventListener("keydown", onKey);
      resolve(val);
    };
    const onKey = (ev) => {
      if (ev.key === "Escape") {
        ev.stopPropagation();
        done(opts.isPrompt ? null : false);
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        ev.stopPropagation();
        done(opts.isPrompt ? (inpEl?.value ?? "").trim() : true);
      }
    };
    if (okBtn) okBtn.onclick = () => done(opts.isPrompt ? (inpEl?.value ?? "").trim() : true);
    if (cancelBtn) cancelBtn.onclick = () => done(opts.isPrompt ? null : false);
    if (closeBtn) closeBtn.onclick = () => done(opts.isPrompt ? null : false);
    modal.onclick = (ev) => { if (ev.target === modal) done(opts.isPrompt ? null : false); };
    document.addEventListener("keydown", onKey);
    modal.classList.remove("hidden");
    requestAnimationFrame(() => {
      try {
        if (opts.isPrompt && inpEl) inpEl.focus({ preventScroll: true });
        else okBtn?.focus({ preventScroll: true });
      } catch { /* ignore */ }
    });
  });
}
const rbAlert = (msg, title) => rbDialog(msg, { isAlert: true, title });
const rbConfirm = (msg, title) => rbDialog(msg, { isAlert: false, title });
const rbPrompt = (msg, defaultValue = "", title, placeholder = "") =>
  rbDialog(msg, { isPrompt: true, defaultValue, title, placeholder });
window.alert = (msg) => { rbAlert(msg); };

const i18n = {
  fa: {
    dir: "rtl",
    langBtn: "EN",
    themeLight: "روشن",
    themeDark: "تاریک",
    nav: {
      overview: "نمای کلی",
      monitoring: "مانیتورینگ",
      servers: "سرورها",
      tunnels: "تانل‌ها",
      topology: "توپولوژی شبکه",
      cloudflare: "DNS (CF / Arvan)",
      lb: "توزیع بار (LB)",
      backups: "پشتیبان‌گیری",
      events: "مرکز رویدادها",
      settings: "تنظیمات",
    },
    titles: {
      overview: ["نمای کلی سیستم", "پایش لحظه‌ای سرورها، تانل‌های چندگانه و وضعیت خودترمیمی"],
      monitoring: ["مانیتورینگ زنده", "پایش لحظه‌ای کیفیت، ترافیک عبوری و زمان قطعی/وصلی تانل‌های راهبان"],
      servers: ["مدیریت سرورها", "وضعیت سلامت، منابع و شبیه‌سازی Failover و بازگشت به Standby"],
      tunnels: ["تانل‌ها و مسیرها", "کشف خودکار و خودترمیمی تانل‌های WireGuard، Gaming WG، Local-IP، IPX، TLS و سایر تانل‌ها"],
      topology: ["توپولوژی پویای شبکه", "گراف زنده ارتباط بین سرورها و کیفیت مسیرهای اصلی و پشتیبان"],
      cloudflare: ["DNS (Cloudflare & ArvanCloud)", "تعویض خودکار و دستی رکورد ساب‌دامنه‌ها با رله رمزنگاری‌شده mTLS، حفاظت ۱۰ دقیقه‌ای و Rollback"],
      lb: ["توزیع بار چندسروری", "به‌صورت پیش‌فرض خاموش است؛ فقط با فعال‌سازی صریح اعمال می‌شود"],
      backups: ["پشتیبان‌گیری و بازیابی", "Snapshotهای رمزنگاری‌شده با AES-256-GCM و تأیید صحت SHA-256"],
      events: ["مرکز رویدادها", "هشدارها، تغییرات مسیر، Failover و عملیات امنیتی"],
      settings: ["تنظیمات سیستم", "فاصله پایش تطبیقی، سیاست Failover و آستانه‌های خودترمیمی"],
    },
    refresh: "به‌روزرسانی",
    backupNow: "بکاپ فوری",
    subtitleBrand: "راهبان — زیرساخت هوشمند و خودترمیم",
    simMode: "حالت توسعه / شبیه‌سازی",
    liveMode: "حالت عملیاتی (Live)",
    wsConnected: "● متصل (رمزنگاری‌شده)",
    wsDisconnected: "○ قطع — تلاش مجدد...",
    latencyTitle: "روند لحظه‌ای میانگین Latency (ms)",
    ovServersTitle: "وضعیت سرورها",
    ovEventsTitle: "آخرین رویدادها",
    kpis: {
      total: "کل سرورها", healthy: "سرورهای سالم", failed: "سرورهای خراب",
      activeTun: "تانل‌های فعال", downTun: "تانل‌های قطع/ضعیف",
      traffic: "ترافیک کل", cpu: "میانگین CPU", lb: "توزیع بار (LB)",
    },
    lbOn: "روشن", lbOff: "خاموش", lbDefault: "پیش‌فرض",
    statuses: {
      healthy: "سالم", failover_active: "فعال (Failover)", standby: "Standby",
      suspect: "مشکوک", degraded: "تضعیف‌شده", failed: "خراب", down: "قطع",
      recovering: "در حال بازیابی", verified: "تأییدشده", restored: "بازیابی‌شده",
      unknown: "آفلاین / بی‌ارتباط",
    },
    btnSimFail: "شبیه‌سازی خرابی", btnRecover: "بازیابی",
    btnActivate: "اتصال دستی", btnHeal: "خودترمیمی",
    btnVerify: "تأیید SHA-256", btnRestore: "بازیابی",
  },
  en: {
    dir: "ltr",
    langBtn: "FA",
    themeLight: "Light",
    themeDark: "Dark",
    nav: {
      overview: "Overview",
      monitoring: "Monitoring",
      servers: "Servers",
      tunnels: "Tunnels",
      topology: "Topology",
      cloudflare: "DNS (CF / Arvan)",
      lb: "Load Balancing",
      backups: "Backups",
      events: "Event Center",
      settings: "Settings",
    },
    titles: {
      overview: ["System Overview", "Real-time server monitoring, multi-tunnel health & self-healing"],
      monitoring: ["Live Monitoring", "Real-time tunnel quality, throughput, and outage timeline"],
      servers: ["Server Inventory", "Health status, resources, failover controls & standby recovery"],
      tunnels: ["Tunnels & Paths", "Multi-protocol discovery, live throughput & manual path switching"],
      topology: ["Network Topology", "Dynamic live graph of servers, primary & backup tunnel routes"],
      cloudflare: ["DNS (Cloudflare & ArvanCloud)", "Automatic & manual DNS failover with encrypted mTLS relay, 10m grace period, and rollback"],
      lb: ["Load Balancing", "Disabled by default; enable explicitly for multi-server distribution"],
      backups: ["Backup & Restore", "AES-256-GCM encrypted snapshots with SHA-256 verification"],
      events: ["Event Center", "Alerts, route changes, failover & security audit events"],
      settings: ["Settings", "Adaptive monitoring, failover hysteresis, SSL, OOB & notifications"],
    },
    refresh: "Refresh",
    backupNow: "Backup Now",
    subtitleBrand: "Intelligent Self-Healing Infra",
    simMode: "Dev / Simulation Mode",
    liveMode: "Production Mode (Live)",
    wsConnected: "● Connected (Encrypted)",
    wsDisconnected: "○ Disconnected — retrying...",
    latencyTitle: "Live Average Latency Trend (ms)",
    ovServersTitle: "Server Status",
    ovEventsTitle: "Recent Events",
    kpis: {
      total: "Total Servers", healthy: "Healthy Servers", failed: "Failed Servers",
      activeTun: "Active Tunnels", downTun: "Down / Degraded",
      traffic: "Total Traffic", cpu: "Avg CPU", lb: "Load Balancing",
    },
    lbOn: "ON", lbOff: "OFF", lbDefault: "Default",
    statuses: {
      healthy: "Healthy", failover_active: "Failover Active", standby: "Standby",
      suspect: "Suspect", degraded: "Degraded", failed: "Failed", down: "Down",
      recovering: "Recovering", verified: "Verified", restored: "Restored",
      unknown: "Pending check",
    },
    btnSimFail: "Simulate Failure", btnRecover: "Recover",
    btnActivate: "Activate", btnHeal: "Auto-Heal",
    btnVerify: "Verify SHA-256", btnRestore: "Restore",
  },
};

let currentLang = localStorage.getItem("rahban_lang") || "fa";
let currentTZ = localStorage.getItem("rahban_tz") || "Asia/Tehran";
let currentCal = localStorage.getItem("rahban_cal") || "persian"; // persian | gregory
let currentTheme = localStorage.getItem("rahban_theme") || "dark";
const titles = i18n.fa.titles;

function applyThemeAndLang() {
  const dict = i18n[currentLang] || i18n.fa;
  document.documentElement.setAttribute("data-theme", currentTheme);
  document.documentElement.setAttribute("dir", dict.dir);
  document.documentElement.setAttribute("lang", currentLang);

  const themeBtn = document.getElementById("btn-theme-toggle");
  if (themeBtn) themeBtn.textContent = currentTheme === "dark" ? dict.themeLight : dict.themeDark;
  const langBtn = document.getElementById("btn-lang-toggle");
  if (langBtn) langBtn.textContent = dict.langBtn;

  document.querySelectorAll("#nav button").forEach((b) => {
    const key = b.dataset.tab;
    const lbl = b.querySelector(".nav-label");
    if (dict.nav[key]) {
      if (lbl) lbl.textContent = dict.nav[key];
      else b.textContent = dict.nav[key];
    }
  });
  const activeBtn = document.querySelector("#nav button.active");
  if (activeBtn && dict.titles[activeBtn.dataset.tab]) {
    const t = dict.titles[activeBtn.dataset.tab];
    document.getElementById("page-title").textContent = t[0];
    document.getElementById("page-subtitle").textContent = t[1];
  }
  const refBtn = document.getElementById("btn-refresh");
  if (refBtn) refBtn.textContent = dict.refresh;
  const bkpBtn = document.getElementById("btn-backup-now");
  if (bkpBtn) bkpBtn.textContent = dict.backupNow;
  const subEl = document.querySelector(".brand .subtitle");
  if (subEl) subEl.textContent = dict.subtitleBrand;
  const latTitle = document.getElementById("latency-card-title");
  if (latTitle) latTitle.textContent = dict.latencyTitle;
  const ovSrv = document.getElementById("ov-servers-title");
  if (ovSrv) ovSrv.textContent = dict.ovServersTitle;
  const ovEvt = document.getElementById("ov-events-title");
  if (ovEvt) ovEvt.textContent = dict.ovEventsTitle;
  const monTitle = document.getElementById("mon-title");
  if (monTitle) monTitle.textContent = currentLang === "en" ? "Tunnel Performance Benchmark & Comparison" : "تست عملکرد و مقایسه لحظه‌ای تانل‌ها";
  const monBtn = document.getElementById("btn-run-benchmark");
  if (monBtn) monBtn.textContent = currentLang === "en" ? "Benchmark All Tunnels" : "اجرای تست همه تانل‌ها";
  const monGlobal = document.getElementById("mon-global-title");
  if (monGlobal) monGlobal.textContent = currentLang === "en" ? "Edit Values, Pre-Test & Apply Tunnel Across All Servers" : "ویرایش مقادیر، پیش‌تست و اعمال تانل روی همه سرورها";
  const monTest = document.getElementById("btn-test-global-tunnel");
  if (monTest) monTest.textContent = currentLang === "en" ? "1. Pre-Test & Preview Route" : "۱. پیش‌تست و نمایش مسیر با این مقادیر";
  const monApply = document.getElementById("btn-apply-global-tunnel");
  if (monApply) monApply.textContent = currentLang === "en" ? "2. Confirm & Apply to All Servers" : "۲. تأیید و اعمال روی همه سرورها";

  // Translate all new sub-tabs & key controls when switching FA <-> EN
  const subtabLabels = {
    "tun-active": ["تانل‌های فعال", "Active Tunnels"],
    "tun-create": ["ساخت همزمان", "Concurrent Create"],
    "tun-split": ["تفکیک و چرخش", "Traffic Split & Rotate"],
    "tun-audit": ["ممیزی ترافیک", "Traffic Audit"],
    "tun-opt": ["BBR و 3X-UI", "BBR & 3X-UI"],
    "set-policy": ["پایش و خودترمیمی", "Monitoring & Heal"],
    "set-security": ["امنیت و SSL", "Security & SSL"],
    "set-notify": ["اعلان و بکاپ تلگرام", "Telegram & 12h Backup"],
    "set-infra": ["زیرساخت و Bootstrap", "Infra & Bootstrap"],
  };
  document.querySelectorAll("[data-subtab]").forEach((btn) => {
    const k = btn.getAttribute("data-subtab");
    const pair = subtabLabels[k];
    if (pair) btn.textContent = currentLang === "en" ? pair[1] : pair[0];
  });

  const setText = (sel, fa, en) => {
    const el = document.querySelector(sel);
    if (el) el.textContent = currentLang === "en" ? en : fa;
  };
  setText("#btn-discover-tunnels", "شناسایی خودکار تانل‌های فعلی", "Auto-Discover Existing Tunnels");
  setText("#concurrent-tunnel-card h3", "ساخت همزمان تانل اصلی / جایگزین (پورت کانفیگ مشترک)", "Create Concurrent Primary / Standby Tunnels (Shared Config Ports)");
  setText("#traffic-split-card h3", "تفکیک ارسال بین چند تانل (پیش‌فرض: خاموش)", "Multi-Tunnel Traffic Split (Default: OFF)");
  setText("#btn-split-save", "ذخیره تنظیمات تفکیک", "Save Split Settings");
  setText("#optimize-card h3", "بهینه‌سازی امن پکت‌ها و BBR هسته لینوکس", "Safe Linux Packet & BBR Optimization");
  setText("#btn-opt-inspect", "بررسی وضعیت زنده", "Inspect Live Status");
  setText("#btn-opt-apply", "اعمال بهینه‌سازی", "Apply Tuning");
  setText("#btn-opt-rollback", "بازگردانی پیش‌فرض", "Rollback Default");
  setText("#sub-set-notify h3", "اعلان‌های Telegram، آلارم‌ها و ارسال بکاپ ۱۲ ساعته (پیش‌فرض: خاموش)", "Telegram Alarms & 12h Backup Report (Default: OFF)");
  setText("#btn-send-tg-report", "ارسال گزارش و بکاپ تستی", "Send Test Report & Backup");
  setText("#sub-set-security h3", "تغییر رمز / توکن ورود به پنل", "Change Panel Admin Token");
  setText("#sub-set-policy h3", "سیاست‌های پایش تطبیقی، Failover و خودترمیمی", "Adaptive Monitoring, Failover & Self-Healing Policies");
  setText("#sub-set-infra h3", "بازیابی سطح Provider / OOB (پیش‌فرض: خاموش)", "Provider / OOB Power Recovery (Default: OFF)");
  setText("#best-tunnel-card h3", "پیشنهاد بهترین مسیر فعلی", "Best Active Route Recommendation");
  const tunActHeads = document.querySelectorAll("#sub-tun-active .card h3");
  if (tunActHeads[1]) {
    const titleSpan = tunActHeads[1].querySelector("span:not(.pill)");
    if (titleSpan) titleSpan.textContent = currentLang === "en" ? "Active Tunnels & Route Management" : "تانل‌های فعال و مدیریت مسیر";
  }
  const optHeads = document.querySelectorAll("#sub-tun-opt .card h3");
  if (optHeads[1]) optHeads[1].textContent = currentLang === "en" ? "Auto 3X-UI / Xray Monitor (Passwordless)" : "پایش خودکار 3X-UI / Xray (بدون نیاز به رمز)";
  const secHeads = document.querySelectorAll("#sub-set-security .card h3");
  if (secHeads[1]) secHeads[1].textContent = currentLang === "en" ? "Panel Domain SSL / TLS (Hot-Reload)" : "SSL / TLS دامنه پنل (Hot-Reload)";
  const infraHeads = document.querySelectorAll("#sub-set-infra .card h3");
  if (infraHeads[1]) infraHeads[1].textContent = currentLang === "en" ? "Iran / Foreign Server Setup Wizard" : "ویزارد نصب و ثبت خودکار سرور ایران / خارج";
  if (infraHeads[2]) infraHeads[2].textContent = currentLang === "en" ? "Read-Only SSH Bootstrap Discovery" : "کشف فقط-خواندنی سرور با SSH Bootstrap";

  // Translate remaining screenshots: Events, Backups, LB, Cloudflare, Topology, Servers, Monitoring, Traffic Audit
  const en = currentLang === "en";
  setText("#tab-events h3", "رویدادها، هشدارها و گزارش خودترمیمی", "Events, Alerts & Self-Healing Log");
  setText("#tab-backups h3", "مدیریت پشتیبان‌گیری رمزنگاری‌شده (AES-256-GCM + SHA-256)", "Encrypted Backup & Restore (AES-256-GCM + SHA-256)");
  setText("#btn-create-backup", "+ ایجاد Snapshot جدید", "+ New Snapshot");
  setText("#tab-lb h3", "توزیع بار چندسروری (پیش‌فرض: خاموش)", "Multi-Server Load Balancing (Default: OFF)");
  setText("#tab-topology h3", "گراف پویای توپولوژی شبکه", "Dynamic Network Topology Graph");
  setText("#tab-topology .card-head .muted", "سبز: سالم | نارنجی: تضعیف‌شده | قرمز: قطع | خط‌چین: مسیر پشتیبان", "Green: Healthy | Orange: Degraded | Red: Down | Dashed: Backup Path");
  setText("#tab-servers h3", "مدیریت سرورها", "Server Management");
  setText("#btn-toggle-add-server", "+ افزودن سرور", "+ Add Server");
  setText("#discover-tunnels-msg", "اسکن فقط‌خواندنی (read-only) اینترفیس‌ها و سرویس‌های تانل قبلی سرور — بدون تغییر پیکربندی‌های موجود.", "Read-only scan of existing server tunnel interfaces and services — never modifies current configs.");
  setText("#btn-generate-tunnel span", "تولید خودکار مقادیر (Generate)", "Auto-Generate Values");
  setText("#traffic-audit-card h3", "ممیزی مصرف ترافیک واقعی، سربار تانل و ضریب دیتاسنتر", "Real Traffic Audit, Tunnel Overhead & Datacenter Billing Ratio");
  setText("#ta-lbl-real", "ورودی زنده سرورها (Rx)", "Live Server Rx");
  setText("#ta-lbl-raw", "خروجی زنده سرورها (Tx)", "Live Server Tx");
  setText("#ta-lbl-ovh", "پهنای باند تانل‌ها", "Tunnel Throughput");
  setText("#ta-lbl-anom-text", "جمع ترافیک 3X-UI", "Total 3X-UI Traffic");
  setText("#ta-submit-btn", "ثبت و محاسبه", "Record & Audit");
  const cfHeads = document.querySelectorAll("#tab-cloudflare h3");
  if (cfHeads[0]) cfHeads[0].textContent = en ? "1. Connect DNS Account (Cloudflare & ArvanCloud)" : "۱. اتصال به حساب DNS (Cloudflare & ArvanCloud)";
  if (cfHeads[1]) cfHeads[1].textContent = en ? "2. Domain Records & Auto IP Failover (up to 5 IPs)" : "۲. رکوردهای دامنه و جایگزینی خودکار IP (تا ۵ IP جایگزین)";
  setText("#cf-account-form button[type='submit']", "اتصال و ذخیره حساب DNS", "Connect & Save DNS Account");
  setText("#cf-record-form button[type='submit']", "ثبت تنظیمات Failover رکورد", "Save Record Failover Settings");
  const tzBtn = document.getElementById("btn-tz-toggle");
  if (tzBtn) tzBtn.textContent = currentTZ === "Asia/Tehran" ? (en ? "Tehran (IRST)" : "تهران (IRST)") : "UTC";
  const calBtn = document.getElementById("btn-cal-toggle");
  if (calBtn) calBtn.textContent = currentCal === "persian" ? (en ? "Jalali (Solar)" : "شمسی") : (en ? "Gregorian" : "میلادی");
  const setHeaders = (sel, fa, enArr) => {
    const ths = document.querySelectorAll(sel);
    const arr = en ? enArr : fa;
    ths.forEach((th, i) => { if (arr[i]) th.textContent = arr[i]; });
  };
  setHeaders("#tab-backups thead th", ["نسخه", "سرور", "دسته", "حجم", "وضعیت", "تاریخ", "عملیات"], ["Version", "Server", "Category", "Size", "Status", "Date", "Actions"]);
  setHeaders("#tab-lb thead th", ["سرور", "فعال", "وزن", "سهم ترافیک", "امتیاز سلامت", "اتصالات فعال"], ["Server", "Enabled", "Weight", "Share", "Health Score", "Active Conns"]);
  // Tunnels section uses modern card grid (#tunnels-grid) instead of a table.
  setHeaders("#tab-servers thead th", ["نام", "IP", "نقش", "وضعیت", "خودترمیمی", "CPU / RAM", "Latency / Loss", "عملیات"], ["Name", "IP", "Role", "Status", "Auto-Heal", "CPU / RAM", "Latency / Loss", "Actions"]);
  setHeaders("#traffic-audit-card thead th", ["سرور / تانل", "Real (GB)", "Tunnel Raw (GB)", "Overhead", "DC Billed (GB)", "ضریب", "درصد ضریب", "وضعیت"], ["Server / Tunnel", "Real (GB)", "Tunnel Raw (GB)", "Overhead", "DC Billed (GB)", "Multiplier", "Multiplier %", "Status"]);
  const lbLbl = document.getElementById("lb-state-label");
  if (lbLbl) {
    const on = document.getElementById("lb-enabled")?.checked;
    lbLbl.textContent = en ? (on ? "Enabled (Active)" : "Disabled (Safe Default)") : (on ? "روشن (فعال)" : "خاموش (پیش‌فرض امن)");
  }
  if (typeof renderSettings === "function" && window._lastSettingsCache) {
    renderSettings(window._lastSettingsCache);
  }
}

document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
  currentTheme = currentTheme === "dark" ? "light" : "dark";
  localStorage.setItem("rahban_theme", currentTheme);
  applyThemeAndLang();
});
document.getElementById("btn-lang-toggle")?.addEventListener("click", () => {
  currentLang = currentLang === "fa" ? "en" : "fa";
  localStorage.setItem("rahban_lang", currentLang);
  applyThemeAndLang();
  refreshAll();
});
applyThemeAndLang();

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
    const dict = i18n[currentLang] || i18n.fa;
    document.getElementById("page-title").textContent = dict.titles[tab][0];
    document.getElementById("page-subtitle").textContent = dict.titles[tab][1];
    refreshAll();
  });
});

// Bind static UI controls via addEventListener (strict CSP compliant — no inline handlers)
document.getElementById("login-form")?.addEventListener("submit", submitLogin);
document.getElementById("btn-refresh")?.addEventListener("click", refreshAll);
document.getElementById("btn-backup-now")?.addEventListener("click", createBackup);
document.getElementById("btn-toggle-add-server")?.addEventListener("click", () => openServerForm(null));
document.getElementById("srv-cancel-btn")?.addEventListener("click", closeServerForm);
document.getElementById("add-server-form")?.addEventListener("submit", saveServer);
document.getElementById("cf-account-form")?.addEventListener("submit", addCFAccount);
document.getElementById("cf-record-form")?.addEventListener("submit", addCFRecord);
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
document.getElementById("change-token-form")?.addEventListener("submit", submitChangeToken);
document.getElementById("btn-run-benchmark")?.addEventListener("click", runTunnelBenchmark);
document.getElementById("global-tunnel-form")?.addEventListener("submit", applyGlobalTunnel);
document.getElementById("btn-test-global-tunnel")?.addEventListener("click", testGlobalTunnel);
document.getElementById("btn-generate-tunnel")?.addEventListener("click", generateTunnelParams);
document.getElementById("global-tunnel-select")?.addEventListener("change", fillTunnelParams);
document.getElementById("gt-type")?.addEventListener("change", syncProtocolToTunnel);
// Hide Confirm button whenever any parameter is edited so unverified values cannot be applied
["gt-local", "gt-remote", "gt-iface", "gt-routes", "gt-ports", "gt-family", "gt-type", "gt-src-server", "gt-dst-server", "global-tunnel-select"].forEach((id) => {
  document.getElementById(id)?.addEventListener("input", () => {
    document.getElementById("btn-apply-global-tunnel")?.classList.add("hidden");
  });
});
let lastTunnelsCache = [];

const latencyHistory = [];

document.addEventListener("change", (ev) => {
  const el = ev.target.closest("[data-toggle-heal]");
  if (!el) return;
  const id = el.dataset.toggleHeal;
  toggleServerAutoHeal(id, el.checked);
});

// Event delegation for dynamically rendered row buttons
document.addEventListener("click", (ev) => {
  const el = ev.target.closest("[data-action]");
  if (!el) return;
  const act = el.dataset.action;
  const id = el.dataset.id || "";
  if (act === "sim-fail") simFail(id);
  else if (act === "recover") recoverSrv(id);
  else if (act === "edit-srv") openServerForm(id);
  else if (act === "sync-srv") syncServer(id);
  else if (act === "upgrade-agent") upgradeAgent(id);
  else if (act === "delete-srv") deleteServer(id);
  else if (act === "edit-tun") openEditTunnel(id);
  else if (act === "heal-tun") healTunnel(id);
  else if (act === "activate-tun") activateTunnel(id);
  else if (act === "toggle-tun") toggleTunnel(id, el.dataset.disabled === "true");
  else if (act === "delete-tun") deleteTunnel(id);
  else if (act === "pick-gauge") {
    const sel = document.getElementById("global-tunnel-select");
    if (sel) { sel.value = id; fillTunnelParams(); renderMonitoring(lastTunnelsCache); }
  }
  else if (act === "switch-dns") switchDNS(id);
  else if (act === "rollback-dns") rollbackDNS(id);
  else if (act === "edit-dns-acc") startEditDNSAccount(id);
  else if (act === "toggle-dns-acc") toggleDNSAccountEnabled(id);
  else if (act === "delete-dns-acc") deleteDNSAccount(id);
  else if (act === "edit-dns-rec") startEditDNSRecord(id);
  else if (act === "delete-dns-rec") deleteDNSRecord(id);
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
  const dict = i18n[currentLang] || i18n.fa;
  const clsMap = {
    healthy: "pill-ok",
    failover_active: "pill-warn",
    standby: "pill-info",
    suspect: "pill-warn",
    degraded: "pill-warn",
    failed: "pill-danger",
    down: "pill-danger",
    recovering: "pill-warn",
    verified: "pill-ok",
    restored: "pill-info",
    unknown: "pill-info",
  };
  const cls = clsMap[st] || "pill-info";
  const label = (dict.statuses && dict.statuses[st]) || st;
  return `<span class="pill ${cls}">${esc(label)}</span>`;
}

async function refreshAll() {
  try {
    const [summary, servers, tunnels, topo, cfAccs, cfRecs, lb, backups, events, settings, commands] = await Promise.all([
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
      api("/api/v1/commands").catch(() => []),
    ]);
    hideLogin();
    lastEventsCache = events || [];
    lastBackupsCache = backups || [];
    renderOverview(summary, servers, events);
    renderServers(servers);
    renderTunnels(tunnels);
    renderCommands(commands || []);
    renderMonitoring(tunnels);
    renderTopology(topo);
    renderCloudflare(cfAccs, cfRecs);
    renderLB(lb, servers);
    loadClusterAndHealing();
    renderBackups(backups);
    renderEvents(events);
    renderSettings(settings);
    if (settings && Array.isArray(settings.selected_xui_inbounds)) {
      lastXUISelected = new Set(settings.selected_xui_inbounds);
    }
    syncConcurrentTunnelDropdowns();
    syncOptServerSelect();
    loadXUIState();
    loadTrafficSplit();
    loadTrafficAudit();
  } catch (e) {
    if (e.message !== "unauthorized") console.error("refresh error:", e);
  }
}

function roleLabel(role) {
  const r = String(role || "").toLowerCase();
  if (currentLang === "en") {
    if (r === "primary") return "Primary";
    if (r === "standby") return "Standby";
    if (r === "transit") return "Transit";
    if (r === "edge") return "Edge";
    return role || "—";
  }
  if (r === "primary") return "اصلی";
  if (r === "standby") return "پشتیبان";
  if (r === "transit") return "واسط / خارج";
  if (r === "edge") return "لبه شبکه";
  return role || "—";
}

function serverIssueReason(s) {
  if (!s) return "";
  if (s.status === "healthy" || s.status === "failover_active" || s.node_state === "healthy") return "";
  const en = currentLang === "en";
  if (s.last_heartbeat) {
    const dt = new Date(s.last_heartbeat);
    if (!Number.isNaN(dt.getTime()) && dt.getFullYear() > 2000) {
      const ageSec = Math.max(0, Math.round((Date.now() - dt.getTime()) / 1000));
      if (ageSec <= 90) return "";
      const mins = Math.floor(ageSec / 60);
      const ageTxt = mins >= 60 ? `${Math.floor(mins / 60)}h ${mins % 60}m` : `${mins}m ${ageSec % 60}s`;
      return en ? `No heartbeat for ${ageTxt} (agent offline)` : `هارت‌بیت متوقف شده (${ageTxt} پیش — آفلاین)`;
    }
  }
  if (s.status === "failed") {
    return en ? "Connection or health check failed" : "قطع ارتباط یا شکست بررسی سلامت";
  }
  if (s.metrics && Number(s.metrics.packet_loss_percent || 0) >= 50) {
    return en ? `High packet loss (${Number(s.metrics.packet_loss_percent).toFixed(0)}%)` : `پکت‌لاس بالا (${Number(s.metrics.packet_loss_percent).toFixed(0)}%)`;
  }
  return en ? "Waiting for first agent heartbeat" : "در انتظار دریافت اولین Heartbeat از ایجنت";
}

let _ovKpiSig = "", _ovSrvSig = "", _ovEvSig = "";
function renderOverview(s, servers, events) {
  const dict = i18n[currentLang] || i18n.fa;
  const simEl = document.getElementById("sim-badge");
  if (simEl) {
    simEl.textContent = s.simulation_mode ? dict.simMode : "Live";
    simEl.className = s.simulation_mode ? "pill pill-warn" : "pill pill-ok";
  }
  const lbValueHtml = s.lb_enabled
    ? `<span>${esc(dict.lbOn)}</span><span class="pill pill-ok">Active</span>`
    : `<span>${esc(dict.lbOff)}</span><span class="pill pill-info">${esc(dict.lbDefault)}</span>`;
  const ic = {
    srv: `<div class="kpi-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/></svg></div>`,
    ok: `<div class="kpi-icon ok"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg></div>`,
    err: `<div class="kpi-icon danger"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg></div>`,
    tun: `<div class="kpi-icon ok"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></div>`,
    warn: `<div class="kpi-icon warn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg></div>`,
    traf: `<div class="kpi-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></div>`,
    cpu: `<div class="kpi-icon indigo"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/></svg></div>`,
    lb: `<div class="kpi-icon indigo"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="3" x2="12" y2="21"/><polyline points="5 8 12 3 19 8"/></svg></div>`,
  };
  const kpis = [
    [dict.kpis.total, esc(s.total_servers), ic.srv],
    [dict.kpis.healthy, esc(s.healthy_servers), ic.ok],
    [dict.kpis.failed, esc(s.failed_servers), ic.err],
    [dict.kpis.activeTun, esc(s.active_tunnels), ic.tun],
    [dict.kpis.downTun, esc(s.failed_tunnels + s.degraded_tunnels), ic.warn],
    [dict.kpis.traffic, `<span class="ltr-num">${esc(`${Number(s.total_traffic_mbps).toFixed(1)} Mbps`)}</span>`, ic.traf],
    [dict.kpis.cpu, `<span class="ltr-num">${esc(`${Number(s.avg_cpu_percent).toFixed(1)}%`)}</span>`, ic.cpu],
    [dict.kpis.lb, lbValueHtml, ic.lb],
  ];
  const kpiHtml = kpis
    .map(([l, v, icon]) => `<div class="card kpi-card"><div class="kpi-top"><div class="kpi-label">${esc(l)}</div>${icon}</div><div class="kpi-value">${v}</div></div>`)
    .join("");
  if (kpiHtml !== _ovKpiSig) {
    document.getElementById("kpi-cards").innerHTML = kpiHtml;
    _ovKpiSig = kpiHtml;
  }

  const srvHtml = (servers || []).map((x) => {
    const cpu = Math.min(100, Math.max(0, Number((x.metrics && x.metrics.cpu_percent) || 0)));
    const ram = Math.min(100, Math.max(0, Number((x.metrics && x.metrics.ram_percent) || 0)));
    const err = serverIssueReason(x);
    return `<div class="ov-srv-row">
      <div class="ov-srv-main">
        <div class="ov-srv-head">
          <strong>${esc(x.name)}</strong>
          <span class="pill pill-info" style="font-size:10px;padding:1px 7px;">${esc(roleLabel(x.role))}</span>
          <span class="muted ltr-num" style="font-size:11px;">${esc(x.ip)}</span>
        </div>
        ${err ? `<div class="ov-err-line">${esc(err)}</div>` : `<div class="mini-bars">
          <div class="mini-bar"><span>CPU ${cpu.toFixed(0)}%</span><div class="mini-bar-track"><div class="mini-bar-fill" style="width:${cpu.toFixed(0)}%;background:#38bdf8;"></div></div></div>
          <div class="mini-bar"><span>RAM ${ram.toFixed(0)}%</span><div class="mini-bar-track"><div class="mini-bar-fill" style="width:${ram.toFixed(0)}%;background:#6366f1;"></div></div></div>
        </div>`}
      </div>
      ${statusPill(x.status)}
    </div>`;
  }).join("");
  if (srvHtml !== _ovSrvSig) {
    document.getElementById("overview-servers").innerHTML = srvHtml;
    _ovSrvSig = srvHtml;
  }

  const evHtml = (events || []).slice(0, 6).map((e) => {
    const sev = String(e.severity || "info").toLowerCase();
    const dotCls = sev === "error" || sev === "critical" ? "error" : sev === "warning" ? "warning" : sev === "ok" ? "ok" : "info";
    return `<div class="ov-ev-row">
      <span class="ov-ev-dot ${dotCls}"></span>
      <div class="ov-ev-body">
        <div class="ov-ev-msg">${esc(e.message)}</div>
        <div class="ov-ev-time ltr-num">${esc(fmtDate(e.created_at))}</div>
      </div>
      ${e.simulated ? '<span class="pill pill-warn" style="font-size:10px;">Sim</span>' : ''}
    </div>`;
  }).join("");
  if (evHtml !== _ovEvSig) {
    document.getElementById("overview-events").innerHTML = evHtml;
    _ovEvSig = evHtml;
  }

  // Upgrade overview latency sparkline to rich gradient Area Chart (only real online servers)
  const onlineServers = (servers || []).filter((x) => x.status === "healthy" || x.status === "failover_active" || x.status === "standby");
  const avgLat = onlineServers.length
    ? onlineServers.reduce((acc, x) => acc + Number((x.metrics && x.metrics.latency_ms) || 0), 0) / onlineServers.length
    : 0;
  latencyHistory.push(avgLat);
  if (latencyHistory.length > 24) latencyHistory.shift();
  const latestEl = document.getElementById("latency-latest");
  if (latestEl) latestEl.textContent = avgLat.toFixed(1) + " ms";
  renderAreaChart("latency-sparkline", latencyHistory, "#38bdf8", "ms", 100);
}

function fmtDate(d) {
  if (!d) return "—";
  const dt = new Date(d);
  if (Number.isNaN(dt.getTime())) return String(d);
  const locale = currentCal === "persian" ? "fa-IR-u-ca-persian" : (currentLang === "en" ? "en-GB-u-ca-gregory" : "fa-IR-u-ca-gregory");
  try {
    return new Intl.DateTimeFormat(locale, {
      timeZone: currentTZ,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(dt);
  } catch {
    return dt.toISOString();
  }
}

let lastServersCache = [];
function renderServers(servers) {
  lastServersCache = servers || [];
  // Keep global tunnel Source/Target server dropdowns synced with registered servers
  const srcSel = document.getElementById("gt-src-server");
  const dstSel = document.getElementById("gt-dst-server");
  if (srcSel && dstSel) {
    const prevSrc = srcSel.value;
    const prevDst = dstSel.value;
    const isIran = (s) => (s.location || "").toLowerCase() === "iran" || (s.region || "").toLowerCase().includes("iran");
    const opts = lastServersCache.map((s) => {
      const loc = isIran(s) ? (currentLang === "en" ? "IR" : "ایران") : (currentLang === "en" ? "EU/EXT" : "خارج");
      return `<option value="${esc(s.id)}">${esc(s.name)} — ${esc(s.ip)} [${loc}] (${esc(s.status)})</option>`;
    }).join("");
    const emptyOpt = `<option value="">${currentLang === "en" ? "Auto-select online server" : "انتخاب خودکار سرور آنلاین"}</option>`;
    srcSel.innerHTML = emptyOpt + opts;
    dstSel.innerHTML = emptyOpt + opts;
    if (prevSrc && lastServersCache.some((s) => s.id === prevSrc)) srcSel.value = prevSrc;
    if (prevDst && lastServersCache.some((s) => s.id === prevDst)) dstSel.value = prevDst;
  }
  const dict = i18n[currentLang] || i18n.fa;
  document.getElementById("servers-tbody").innerHTML = lastServersCache.map((s) => {
    const cpu = Math.min(100, Math.max(0, Number((s.metrics && s.metrics.cpu_percent) || 0)));
    const ram = Math.min(100, Math.max(0, Number((s.metrics && s.metrics.ram_percent) || 0)));
    const err = serverIssueReason(s);
    const locTxt = ((s.location || "").toLowerCase() === "iran" || (s.region || "").toLowerCase().includes("iran"))
      ? (currentLang === "en" ? "IR" : "ایران")
      : (currentLang === "en" ? "Foreign" : "خارج");
    return `
    <tr>
      <td><strong>${esc(s.name)}</strong> ${s.has_secret ? '<span class="pill pill-info" style="font-size:10px;">رمزنگاری</span>' : ''} ${s.simulated ? '<span class="pill pill-warn">Sim</span>' : ''}</td>
      <td><span class="ltr-num">${esc(s.ssh_user || "root")}@${esc(s.ip)}:${esc(s.ssh_port || 22)}</span></td>
      <td><span class="pill pill-info" style="font-size:10.5px;">${esc(roleLabel(s.role))}</span> <span class="muted" style="font-size:11px;">${esc(locTxt)}</span></td>
      <td>${statusPill(s.status)}${err ? `<div class="ov-err-line" style="font-size:10.5px;margin-top:3px;">${esc(err)}</div>` : ''}</td>
      <td><label class="checkbox-row" style="justify-content:center;"><input type="checkbox" data-toggle-heal="${esc(s.id)}" ${s.auto_heal_disabled ? "" : "checked"} /></label></td>
      <td style="min-width:130px;">
        <div class="mini-bars" style="margin-top:0;">
          <div class="mini-bar"><span>CPU ${cpu.toFixed(0)}%</span><div class="mini-bar-track"><div class="mini-bar-fill" style="width:${cpu.toFixed(0)}%;background:#38bdf8;"></div></div></div>
          <div class="mini-bar"><span>RAM ${ram.toFixed(0)}%</span><div class="mini-bar-track"><div class="mini-bar-fill" style="width:${ram.toFixed(0)}%;background:#6366f1;"></div></div></div>
        </div>
      </td>
      <td><span class="ltr-num">${Number(s.metrics.latency_ms).toFixed(1)}ms / ${Number(s.metrics.packet_loss_percent).toFixed(1)}%</span></td>
      <td><div class="act-group">
        <button class="btn btn-sm" data-action="edit-srv" data-id="${esc(s.id)}">${currentLang === "en" ? "Edit" : "ویرایش"}</button>
        <button class="btn btn-sm btn-primary" data-action="sync-srv" data-id="${esc(s.id)}">${currentLang === "en" ? "Sync" : "سینک"}</button>
        <button class="btn btn-sm" data-action="upgrade-agent" data-id="${esc(s.id)}">${currentLang === "en" ? "Upgrade Agent" : "ارتقای ایجنت"}</button>
        <button class="btn btn-sm btn-ok" data-action="recover" data-id="${esc(s.id)}">${esc(dict.btnRecover)}</button>
        <button class="btn btn-sm btn-danger" data-action="delete-srv" data-id="${esc(s.id)}">${currentLang === "en" ? "Delete" : "حذف"}</button>
      </div></td>
    </tr>`;
  }).join("");
}

let lastEventsCache = [];
let lastBackupsCache = [];
let bkpDayFilter = "all";
let evDayFilter = "all";

function fmtDurationSince(iso) {
  if (!iso) return "";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime()) || dt.getFullYear() < 2000) return "";
  const sec = Math.max(0, Math.round((Date.now() - dt.getTime()) / 1000));
  const en = currentLang === "en";
  if (sec < 60) return en ? `${sec}s` : `${sec} ثانیه`;
  const mins = Math.floor(sec / 60);
  if (mins < 60) return en ? `${mins}m` : `${mins} دقیقه`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return en ? `${hrs}h ${mins % 60}m` : `${hrs} ساعت و ${mins % 60} دقیقه`;
  const days = Math.floor(hrs / 24);
  return en ? `${days}d ${hrs % 24}h` : `${days} روز و ${hrs % 24} ساعت`;
}

function isValidTime(iso) {
  if (!iso) return false;
  const dt = new Date(iso);
  return !Number.isNaN(dt.getTime()) && dt.getFullYear() >= 2000;
}

function tzDayKey(dateObj) {
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: currentTZ,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(dateObj);
  } catch {
    return dateObj.toISOString().slice(0, 10);
  }
}

function filterByDayBucket(items, getDate, dayFilter) {
  if (dayFilter === "all") return items || [];
  const offsetDays = Number(dayFilter);
  const target = new Date(Date.now() - offsetDays * 86400000);
  const targetKey = tzDayKey(target);
  return (items || []).filter((it) => {
    const raw = getDate(it);
    if (!raw) return false;
    const dt = new Date(raw);
    if (Number.isNaN(dt.getTime())) return false;
    return tzDayKey(dt) === targetKey;
  });
}

function renderMonStatusTimeline(servers, tunnels) {
  const en = currentLang === "en";
  const srvBox = document.getElementById("mon-tl-servers");
  const tunBox = document.getElementById("mon-tl-tunnels");
  const srvCnt = document.getElementById("mon-tl-srv-count");
  const tunCnt = document.getElementById("mon-tl-tun-count");
  const evs = lastEventsCache || [];
  const srvNameById = Object.fromEntries((servers || []).map((s) => [s.id, s.name || s.ip]));

  if (srvCnt) srvCnt.textContent = String((servers || []).length);
  if (srvBox) {
    srvBox.innerHTML = (servers || []).map((s) => {
      const online = s.status === "healthy" || s.status === "failover_active" || s.status === "standby";
      const cls = online ? "is-ok" : "is-down";
      const dot = online ? "ok" : "down";
      const stateTxt = online ? (en ? "Connected" : "متصل") : (en ? "Offline" : "قطع / آفلاین");
      const lastHb = isValidTime(s.last_heartbeat) ? `${fmtDate(s.last_heartbeat)} (${fmtDurationSince(s.last_heartbeat)} ${en ? "ago" : "پیش"})` : (en ? "Never" : "ثبت نشده");
      const lastEv = evs.find((e) => e.server_id === s.id && /fail|stale|recover|down|online|offline/i.test(String(e.type || "")));
      const sinceTxt = isValidTime(s.last_state_change) ? `${fmtDate(s.last_state_change)}` : "—";
      const prevLine = lastEv
        ? `${en ? "Last transition" : "آخرین رویداد"}: ${esc(lastEv.message)} (${esc(fmtDate(lastEv.created_at))})`
        : `${en ? "State since" : "زمان تغییر وضعیت"}: ${esc(sinceTxt)}`;
      return `<div class="mon-tl-row ${cls}">
        <div style="min-width:0;flex:1;">
          <div><span class="mon-tl-dot ${dot}"></span><strong>${esc(s.name)}</strong> <span class="muted ltr-num" style="font-size:11px;">${esc(s.ip)}</span></div>
          <div class="mon-tl-meta">
            <div>${en ? "Last heartbeat" : "آخرین ارتباط"}: <span class="ltr-num">${esc(lastHb)}</span></div>
            <div>${prevLine}</div>
          </div>
        </div>
        <span class="pill ${online ? "pill-ok" : "pill-err"}">${stateTxt}</span>
      </div>`;
    }).join("") || `<div class="muted">${en ? "No servers registered." : "سروری ثبت نشده است."}</div>`;
  }

  const managed = (tunnels || []).filter((t) => !t.discovered);
  if (tunCnt) tunCnt.textContent = String(managed.length);
  if (tunBox) {
    tunBox.innerHTML = managed.map((t) => {
      const ok = !t.disabled && t.status === "healthy" && Number(t.packet_loss_percent || 0) < 50;
      const deg = !t.disabled && !ok && t.status === "degraded";
      const cls = ok ? "is-ok" : (t.disabled ? "" : "is-down");
      const dot = ok ? "ok" : deg ? "warn" : "down";
      const stateTxt = t.disabled ? (en ? "Paused" : "متوقف") : ok ? (en ? "Connected" : "متصل") : deg ? (en ? "Degraded" : "تضعیف‌شده") : (en ? "Down" : "قطع");
      const srcN = srvNameById[t.source_server_id] || "";
      const dstN = srvNameById[t.target_server_id] || "";
      const pair = dstN ? `${srcN} → ${dstN}` : srcN;
      const verTxt = isValidTime(t.last_verified) ? `${fmtDate(t.last_verified)}` : "—";
      const lastEv = evs.find((e) => e.tunnel_id === t.id && /recover|heal|fail|down|switch|updated|created|deploy/i.test(String(e.type || "")));
      const detailLine = (!ok && t.failure_reason)
        ? `<div class="ov-err-line" style="font-size:11px;">${en ? "Reason" : "علت"}: ${esc(t.failure_reason)}</div>`
        : (lastEv ? `<div>${en ? "Last event" : "آخرین رویداد"}: ${esc(lastEv.message)} (${esc(fmtDate(lastEv.created_at))})</div>` : "");
      return `<div class="mon-tl-row ${cls}">
        <div style="min-width:0;flex:1;">
          <div><span class="mon-tl-dot ${dot}"></span><strong>${esc(t.name)}</strong> <span class="pill pill-info" style="font-size:10px;padding:1px 6px;">${esc(t.type)}</span></div>
          <div class="mon-tl-meta">
            <div>${esc(pair)} • <span class="ltr-num">RTT ${Number(t.latency_ms || 0).toFixed(0)}ms • Loss ${Number(t.packet_loss_percent || 0).toFixed(0)}%</span></div>
            <div>${en ? "Last check" : "آخرین بررسی"}: <span class="ltr-num">${esc(verTxt)}</span></div>
            ${detailLine}
          </div>
        </div>
        <span class="pill ${ok ? "pill-ok" : deg ? "pill-warn" : "pill-err"}">${stateTxt}</span>
      </div>`;
    }).join("") || `<div class="muted">${en ? "No Rahban-managed tunnels yet." : "تانل مدیریت‌شده‌ای وجود ندارد."}</div>`;
  }
}

const monThrHistory = [];
const monLatHistory = [];

function renderAreaChart(svgId, series, color, unit, maxFloor) {
  const svg = document.getElementById(svgId);
  if (!svg || series.length === 0) return;
  const W = 420, H = 150, padL = 38, padR = 14, padT = 16, padB = 22;
  const innerW = W - padL - padR;
  const innerH = H - padT - padB;
  const maxV = Math.max(maxFloor, ...series) * 1.18;
  const gradId = svgId + "_grad";

  const pts = series.map((v, i) => {
    const x = series.length === 1 ? padL + innerW / 2 : padL + (i / (series.length - 1)) * innerW;
    const y = padT + innerH - (v / maxV) * innerH;
    return [x, y];
  });
  const lineD = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  const lastPt = pts[pts.length - 1];
  const firstPt = pts[0];
  const areaD = `${lineD} L ${lastPt[0].toFixed(1)} ${(padT + innerH).toFixed(1)} L ${firstPt[0].toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

  const gridLines = [0, 0.5, 1].map((f) => {
    const y = padT + innerH * (1 - f);
    const val = (maxV * f).toFixed(0);
    return `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.16)" stroke-dasharray="3,4" />
            <text x="${padL - 6}" y="${(y + 3).toFixed(1)}" fill="var(--muted)" font-size="9.5" text-anchor="end">${val}</text>`;
  }).join("");

  svg.innerHTML = `
    <defs>
      <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${color}" stop-opacity="0.38" />
        <stop offset="100%" stop-color="${color}" stop-opacity="0.02" />
      </linearGradient>
    </defs>
    ${gridLines}
    <path d="${areaD}" fill="url(#${gradId})" />
    <path d="${lineD}" fill="none" stroke="${color}" stroke-width="2.6" stroke-linejoin="round" stroke-linecap="round" />
    <circle cx="${lastPt[0].toFixed(1)}" cy="${lastPt[1].toFixed(1)}" r="4.5" fill="${color}" stroke="var(--surface)" stroke-width="2" />
    <text x="${W - padR}" y="${H - 5}" fill="${color}" font-size="11" font-weight="700" text-anchor="end">${Number(series[series.length - 1]).toFixed(1)} ${esc(unit)}</text>`;
}

function renderMonitoring(tunnels) {
  lastTunnelsCache = tunnels || [];
  const onlineSrvIds = new Set(
    (lastServersCache || [])
      .filter((s) => s.status === "healthy" || s.status === "standby" || s.status === "failover_active")
      .map((s) => s.id)
  );
  // Monitoring view shows ONLY Rahban-managed tunnels on currently active servers (never pre-existing discovered tunnels).
  const activeOnly = lastTunnelsCache.filter((t) => {
    if (t.discovered || t.disabled) return false;
    if (t.status !== "healthy" && t.status !== "degraded") return false;
    if (t.source_server_id && !onlineSrvIds.has(t.source_server_id)) return false;
    return true;
  });
  const sorted = [...activeOnly].sort((a, b) => Number(b.score || 0) - Number(a.score || 0));
  const selectedId = document.getElementById("global-tunnel-select")?.value || "";

  // 1. Creative Radial Gauge Cards
  const gaugesEl = document.getElementById("mon-gauges");
  if (gaugesEl) {
    const r = 38, circ = 2 * Math.PI * r;
    gaugesEl.innerHTML = sorted.length === 0
      ? `<div class="muted" style="grid-column:1 / -1;text-align:center;padding:24px 12px;border:1px dashed var(--border);border-radius:12px;">${currentLang === "en" ? "No active Rahban-managed tunnels on online servers." : "هیچ تانل فعال مدیریت‌شده توسط راهبان روی سرورهای آنلاین وجود ندارد."}</div>`
      : sorted.map((t, idx) => {
      const sc = Math.max(0, Math.min(100, Number(t.score || 0)));
      const loss = Number(t.packet_loss_percent || 0);
      const rtt = Number(t.latency_ms || 0);
      const thr = Number(t.throughput_mbps || 0);
      const unmeasured = rtt <= 0 && thr <= 0 && loss <= 0 && t.status !== "down";
      const offset = circ * (1 - sc / 100);
      const color = unmeasured ? "#94a3b8"
        : (t.status === "healthy" && loss < 20 && sc > 25) ? "#22c55e"
        : (t.status === "degraded" || (loss >= 20 && loss < 50)) ? "#f59e0b"
        : "#ef4444";
      const isSel = selectedId === t.id;
      return `
        <div class="gauge-card ${isSel ? "selected" : ""}" data-action="pick-gauge" data-id="${esc(t.id)}">
          <span class="gauge-rank">#${idx + 1}</span>
          ${t.is_primary ? '<span class="gauge-primary">PRIMARY</span>' : ''}
          <svg width="96" height="96" viewBox="0 0 96 96" dir="ltr">
            <circle cx="48" cy="48" r="${r}" fill="none" stroke="rgba(148,163,184,0.18)" stroke-width="8" />
            <circle cx="48" cy="48" r="${r}" fill="none" stroke="${color}" stroke-width="8" stroke-linecap="round"
              stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 48 48)" />
            <text x="48" y="50" fill="var(--text)" font-size="18" font-weight="800" text-anchor="middle">${unmeasured ? "—" : sc.toFixed(1)}</text>
            <text x="48" y="64" fill="var(--muted)" font-size="9" text-anchor="middle">${unmeasured ? "NO DATA" : "SCORE"}</text>
          </svg>
          <div style="text-align:center;">
            <strong style="font-size:13.5px;">${esc(t.name)}</strong>
            <div style="margin-top:4px;"><span class="pill pill-info">${esc(t.type)}</span></div>
          </div>
          <div class="gauge-meta">
            <div><span class="muted">RTT</span><strong>${unmeasured ? "—" : rtt.toFixed(0) + "ms"}</strong></div>
            <div><span class="muted">Traffic</span><strong>${unmeasured ? "—" : thr.toFixed(1) + "Mb"}</strong></div>
            <div><span class="muted">Loss</span><strong>${unmeasured ? "—" : loss.toFixed(1) + "%"}</strong></div>
          </div>
        </div>`;
    }).join("");
  }

  // 2. Live Rolling Area Charts
  const totalThr = sorted.reduce((s, t) => s + Number(t.throughput_mbps || 0), 0);
  const measured = sorted.filter((t) => Number(t.latency_ms || 0) > 0);
  const avgLat = measured.length ? measured.reduce((s, t) => s + Number(t.latency_ms || 0), 0) / measured.length : 0;
  monThrHistory.push(totalThr);
  monLatHistory.push(avgLat);
  if (monThrHistory.length > 24) monThrHistory.shift();
  if (monLatHistory.length > 24) monLatHistory.shift();
  renderAreaChart("mon-thr-svg", monThrHistory, "#38bdf8", "Mbps", 60);
  renderAreaChart("mon-lat-svg", monLatHistory, "#f59e0b", "ms", 100);

  // 3. Per-Server & Per-Tunnel Status / Outage / Recovery Timeline
  renderMonStatusTimeline(lastServersCache || [], lastTunnelsCache || []);

  const sel = document.getElementById("global-tunnel-select");
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = `<option value="">${currentLang === "en" ? "Select specific tunnel..." : "انتخاب تانل مشخص..."}</option>` +
      sorted.map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.type)} • ${Number(t.score || 0).toFixed(1)})</option>`).join("");
    if (prev) sel.value = prev;
  }
  const best = sorted.find((t) => t.status === "healthy" && Number(t.packet_loss_percent || 0) < 50 && Number(t.score || 0) > 25);
  const sumEl = document.getElementById("mon-summary");
  if (sumEl) {
    sumEl.textContent = best
      ? (currentLang === "en"
          ? `Best active managed tunnel: ${best.name} (${best.type}) — Score ${Number(best.score).toFixed(1)}/100 • RTT ${Number(best.latency_ms).toFixed(0)}ms • Loss ${Number(best.packet_loss_percent).toFixed(1)}%`
          : `بهترین تانل فعال راهبان: ${best.name} (${best.type}) — امتیاز ${Number(best.score).toFixed(1)}/100 • RTT ${Number(best.latency_ms).toFixed(0)}ms • Loss ${Number(best.packet_loss_percent).toFixed(1)}%`)
      : (currentLang === "en" ? "No healthy Rahban-managed tunnels with live metrics detected." : "هیچ تانل سالم مدیریت‌شده با آمار زنده یافت نشد.");
  }
}

const TUNNEL_CATALOG = [
  { id: "auto", label: "خودکار", transports: [{ v: "auto", label: "انتخاب خودکار بهترین مسیر" }] },
  {
    id: "stealth", label: "Rahban-Stealth (اختصاصی راهبان)",
    transports: [
      { v: "rahban_stealth_l3", label: "Rahban-Stealth L3 (GRE Primary + ICMP Backup • IP لوکال • TCP+UDP)" },
      { v: "rahban_stealth", label: "Rahban-Stealth TCP (Direct + Reverse Auto • IPv4/IPv6 • AES-256-GCM)" },
    ],
  },
  {
    id: "backhaul", label: "Backhaul",
    transports: [
      { v: "backhaul_tcpmux", label: "TCPMux" },
      { v: "backhaul_rev", label: "TCP Reverse" },
      { v: "backhaul_xtcpmux", label: "XTCPMux" },
      { v: "backhaul_ws", label: "WebSocket" },
      { v: "backhaul_wss", label: "WebSocket TLS" },
      { v: "backhaul_wsmux", label: "WSMux" },
      { v: "backhaul_wssmux", label: "WSSMux" },
      { v: "backhaul_xwsmux", label: "XWSMux" },
      { v: "backhaul_anytls", label: "AnyTLS" },
      { v: "backhaul_tun", label: "TUN" },
      { v: "backhaul_ipx_icmp", label: "IPX ICMP" },
      { v: "backhaul_ipx_gre", label: "IPX GRE" },
      { v: "backhaul_ipx_ipip", label: "IPX IPIP" },
      { v: "backhaul_ipx_udp", label: "IPX UDP" },
      { v: "backhaul_ipx_tcp", label: "IPX TCP" },
      { v: "backhaul_ipx_bip", label: "IPX BIP" },
    ],
  },
  {
    id: "kernel", label: "GRE / GRE6 / IPIP / VXLAN",
    transports: [
      { v: "gre_link", label: "GRE Link (IPv4 / IPv6 — 3 حالت)" },
      { v: "gre", label: "GRE (IPv4 + MSS Clamp)" },
      { v: "gre6", label: "GRE6 (IPv6)" },
      { v: "sit", label: "SIT (IPv6 over IPv4)" },
      { v: "ipip", label: "IPIP" },
      { v: "vxlan", label: "VXLAN" },
    ],
  },
  {
    id: "hashem", label: "FRP / SSH / Paqet",
    transports: [
      { v: "frp", label: "FRP (نصب خودکار + TLS + UDP)" },
      { v: "ssh", label: "SSH Forward (Bagher)" },
      { v: "paqet", label: "Paqet (نصب و کانفیگ خودکار)" },
    ],
  },
  {
    id: "vpn", label: "WireGuard / OpenVPN",
    transports: [
      { v: "wireguard", label: "WireGuard" },
      { v: "openvpn", label: "OpenVPN" },
    ],
  },
];

function findFamilyForTransport(transport) {
  for (const fam of TUNNEL_CATALOG) {
    if (fam.transports.some((tr) => tr.v === transport)) return fam.id;
  }
  return "auto";
}

function populateFamilySelectFor(famSelId, typeSelId, defaultFamily) {
  const famSel = document.getElementById(famSelId);
  if (!famSel) return;
  const prev = famSel.value || defaultFamily || "backhaul";
  famSel.innerHTML = TUNNEL_CATALOG.map((f) => `<option value="${esc(f.id)}">${esc(f.label)}</option>`).join("");
  famSel.value = TUNNEL_CATALOG.some((f) => f.id === prev) ? prev : "auto";
  populateTransportSelectFor(typeSelId, famSel.value);
}

function populateTransportSelectFor(typeSelId, familyId, preferredTransport) {
  const typeEl = document.getElementById(typeSelId);
  if (!typeEl) return;
  const fam = TUNNEL_CATALOG.find((f) => f.id === familyId) || TUNNEL_CATALOG[0];
  typeEl.innerHTML = fam.transports.map((tr) => `<option value="${esc(tr.v)}">${esc(tr.label)}</option>`).join("");
  if (preferredTransport && fam.transports.some((tr) => tr.v === preferredTransport)) {
    typeEl.value = preferredTransport;
  }
}

function populateFamilySelect() {
  populateFamilySelectFor("gt-family", "gt-type", "backhaul");
  populateFamilySelectFor("ct-family", "ct-type", "backhaul");
  populateFamilySelectFor("bt-family", "bt-type", "backhaul");
  populateFamilySelectFor("te-family", "te-type", "backhaul");
}

function populateTransportSelect(familyId, preferredTransport) {
  populateTransportSelectFor("gt-type", familyId, preferredTransport);
}

document.getElementById("gt-family")?.addEventListener("change", (ev) => {
  populateTransportSelect(ev.target.value);
  syncProtocolToTunnel();
});
document.getElementById("ct-family")?.addEventListener("change", (ev) => {
  populateTransportSelectFor("ct-type", ev.target.value);
});
document.getElementById("bt-family")?.addEventListener("change", (ev) => {
  populateTransportSelectFor("bt-type", ev.target.value);
});
const LOCAL_IP_TUNNEL_TYPES = new Set([
  "rahban_stealth_l3", "gre", "gre6", "gre_link", "ipip", "sit", "local_ip",
]);

async function autoRegenEditEndpointsForType(newType) {
  const localEl = document.getElementById("te-local-ep");
  const remoteEl = document.getElementById("te-remote-ep");
  const tunPortEl = document.getElementById("te-tun-port");
  const portsEl = document.getElementById("te-ports");
  const msgEl = document.getElementById("te-msg");
  const modal = document.getElementById("tunnel-edit-modal");
  const prevType = modal?.dataset?.lastType || modal?.dataset?.origType || "";
  if (modal) modal.dataset.lastType = newType;
  if (!newType || newType === prevType) return;

  const isLocal = LOCAL_IP_TUNNEL_TYPES.has(newType);
  const oldTunPort = String(tunPortEl?.value || "").trim();

  // Immediately clear stale public/local endpoints so old values never linger.
  if (localEl) localEl.value = "";
  if (remoteEl) remoteEl.value = "";
  if (isLocal && tunPortEl) tunPortEl.value = "0";
  if (isLocal && portsEl && oldTunPort && oldTunPort !== "0") {
    portsEl.value = portsEl.value
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s && s !== oldTunPort)
      .join(",");
  }

  try {
    const gen = await api("/api/v1/tunnels/generate", {
      method: "POST",
      body: JSON.stringify({ tunnel_type: newType }),
    });
    if (isLocal) {
      if (localEl) localEl.value = gen.local_endpoint || "";
      if (remoteEl) remoteEl.value = gen.remote_endpoint || "";
      if (tunPortEl) tunPortEl.value = "0";
      if (msgEl) {
        msgEl.textContent = currentLang === "en"
          ? `Generated local-IP endpoints for ${newType} (${gen.routing_deps?.join(", ") || ""}). Public IP:port cleared.`
          : `مقادیر IP لوکال برای «${newType}» به‌صورت خودکار تولید شد و IP:Port قبلی پاک شد (${gen.routing_deps?.join(", ") || ""}).`;
      }
    } else {
      if (localEl) localEl.value = gen.local_endpoint || "";
      if (remoteEl) remoteEl.value = gen.remote_endpoint || "";
      const portMatch = String(gen.local_endpoint || "").match(/:(\d+)$/);
      if (tunPortEl) tunPortEl.value = portMatch ? portMatch[1] : (tunPortEl.value || "0");
      if (msgEl) {
        msgEl.textContent = currentLang === "en"
          ? `Generated endpoint/port values for ${newType}.`
          : `مقادیر Endpoint و پورت برای «${newType}» به‌صورت خودکار بازتولید شد.`;
      }
    }
  } catch (e) {
    if (msgEl) msgEl.textContent = (currentLang === "en" ? "Auto-generate failed: " : "خطا در تولید خودکار مقادیر: ") + e.message;
  }
}

document.getElementById("te-family")?.addEventListener("change", (ev) => {
  populateTransportSelectFor("te-type", ev.target.value);
  const newType = document.getElementById("te-type")?.value || "";
  autoRegenEditEndpointsForType(newType);
});
document.getElementById("te-type")?.addEventListener("change", (ev) => {
  autoRegenEditEndpointsForType(ev.target.value);
});
populateFamilySelect();

function fillTunnelParams() {
  const id = document.getElementById("global-tunnel-select")?.value;
  const t = lastTunnelsCache.find((x) => x.id === id);
  if (!t) return;
  const famId = findFamilyForTransport(t.type || "auto");
  const famSel = document.getElementById("gt-family");
  if (famSel) famSel.value = famId;
  populateTransportSelect(famId, t.type || "auto");
  document.getElementById("gt-local").value = t.local_endpoint || "";
  document.getElementById("gt-remote").value = t.remote_endpoint || "";
  document.getElementById("gt-iface").value = t.interface_name || "";
  document.getElementById("gt-routes").value = (t.routing_deps || []).join(", ");
  const portsEl = document.getElementById("gt-ports");
  if (portsEl) portsEl.value = t.ports || "";
  document.getElementById("btn-apply-global-tunnel")?.classList.add("hidden");
}

function syncProtocolToTunnel() {
  const typ = document.getElementById("gt-type")?.value;
  if (!typ) return;
  const sel = document.getElementById("global-tunnel-select");
  const match = lastTunnelsCache.find((x) => x.type === typ);
  if (match && sel) {
    sel.value = match.id;
    fillTunnelParams();
  } else if (sel) {
    sel.value = "";
  }
}

async function generateTunnelParams() {
  const typ = document.getElementById("gt-type")?.value || "backhaul_rev";
  const previewEl = document.getElementById("global-tunnel-preview");
  try {
    const gen = await api("/api/v1/tunnels/generate", {
      method: "POST",
      body: JSON.stringify({ tunnel_type: typ }),
    });
    const sel = document.getElementById("global-tunnel-select");
    if (sel) sel.value = "";
    const famId = findFamilyForTransport(gen.tunnel_type);
    const famSel = document.getElementById("gt-family");
    if (famSel) famSel.value = famId;
    populateTransportSelect(famId, gen.tunnel_type);
    document.getElementById("gt-local").value = gen.local_endpoint || "";
    document.getElementById("gt-remote").value = gen.remote_endpoint || "";
    document.getElementById("gt-iface").value = gen.interface_name || "";
    document.getElementById("gt-routes").value = (gen.routing_deps || []).join(", ");
    const portsEl = document.getElementById("gt-ports");
    if (portsEl && gen.remote_endpoint && gen.remote_endpoint.includes(":")) {
      portsEl.value = gen.remote_endpoint.split(":").pop();
    }
    document.getElementById("btn-apply-global-tunnel")?.classList.add("hidden");
    const svgPin = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" style="vertical-align:-2px;"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>`;
    const svgArrow = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" style="vertical-align:-3px;"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`;
    if (previewEl) {
      previewEl.classList.remove("hidden");
      previewEl.innerHTML = `
        <div><strong>${currentLang === "en" ? "Real non-colliding values generated!" : "مقادیر واقعی بدون تداخل تولید شد!"}</strong></div>
        <div class="route-flow">
          <span class="route-chip">${svgPin} ${esc(gen.local_endpoint)}</span>
          <span style="color:var(--accent);display:inline-flex;align-items:center;gap:6px;">${esc(gen.tunnel_type)} / ${esc(gen.interface_name)} ${svgArrow}</span>
          <span class="route-chip">${svgPin} ${esc(gen.remote_endpoint)}</span>
        </div>`;
    }
  } catch (e) {
    if (previewEl) {
      previewEl.classList.remove("hidden");
      previewEl.textContent = e.message;
    }
  }
}

function buildGlobalTunnelPayload(dryRun) {
  const f = new FormData(document.getElementById("global-tunnel-form"));
  const routesRaw = String(f.get("routing_deps") || "").trim();
  const routing_deps = routesRaw ? routesRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];
  const tunnel_mode = String(f.get("tunnel_mode") || "primary").trim() || "primary";
  return {
    tunnel_id: String(f.get("tunnel_id") || ""),
    tunnel_type: String(f.get("tunnel_type") || ""),
    tunnel_mode,
    failover_group: String(f.get("failover_group") || "").trim(),
    priority: Number(f.get("priority") || (tunnel_mode === "backup" ? 20 : 10)),
    source_server_id: String(f.get("source_server_id") || ""),
    target_server_id: String(f.get("target_server_id") || ""),
    local_endpoint: String(f.get("local_endpoint") || "").trim(),
    remote_endpoint: String(f.get("remote_endpoint") || "").trim(),
    interface_name: String(f.get("interface_name") || "").trim(),
    ports: String(f.get("ports") || "").trim(),
    routing_deps,
    dry_run: dryRun,
  };
}

function setWizardTunnelMode(mode) {
  const m = (mode === "concurrent" || mode === "backup") ? mode : "primary";
  const sel = document.getElementById("gt-mode");
  if (sel && sel.value !== m) sel.value = m;
  const extra = document.getElementById("gt-mode-extra");
  const hint = document.getElementById("gt-mode-hint");
  const prioEl = document.getElementById("gt-priority");
  if (extra) extra.classList.toggle("hidden", m === "primary");
  if (prioEl) prioEl.value = m === "backup" ? "20" : "10";
  if (hint) {
    hint.textContent = m === "concurrent"
      ? "حالت همزمان: تانل موازی روی همان پورت‌های کانفیگ با پروتکل یا ترنسپورت متفاوت به سرور خارج ساخته می‌شود."
      : m === "backup"
        ? "حالت پشتیبان (Standby): با پروتکل یا ترنسپورت متفاوت ساخته می‌شود و در صورت قطع تانل اصلی خودکار فعال می‌گردد."
        : "حالت پیش‌فرض: ساخت تانل اصلی بین دو سرور انتخاب‌شده.";
  }
}
document.getElementById("gt-mode")?.addEventListener("change", (ev) => {
  setWizardTunnelMode(ev.target.value);
});

async function testGlobalTunnel() {
  const previewEl = document.getElementById("global-tunnel-preview");
  const payload = buildGlobalTunnelPayload(true);
  if (!payload.tunnel_id && !payload.tunnel_type) {
    previewEl.classList.remove("hidden");
    previewEl.textContent = currentLang === "en" ? "Select a tunnel or protocol first." : "ابتدا یک تانل یا پروتکل را انتخاب کنید.";
    return;
  }
  try {
    const res = await api("/api/v1/tunnels/apply-global", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    previewEl.classList.remove("hidden");
    const checks = (res.report && res.report.checks) || [];
    const checkRows = checks.map((c) => {
      const cls = c.status === "pass" ? "pill-ok" : c.status === "fail" ? "pill-danger" : "pill-warn";
      const icon = c.status === "pass" ? "PASS" : c.status === "fail" ? "FAIL" : "WARN";
      return `<tr><td><strong>${esc(c.name)}</strong></td><td><span class="pill ${cls}">${icon}</span></td><td>${esc(c.detail)}</td></tr>`;
    }).join("");
    const rttSummary = res.report && res.report.avg_rtt_ms > 0
      ? `RTT: <strong>${Number(res.report.avg_rtt_ms).toFixed(2)} ms</strong> • Jitter: <strong>${Number(res.report.jitter_ms).toFixed(2)} ms</strong> • Loss: <strong>${Number(res.report.packet_loss_percent).toFixed(1)}%</strong>`
      : `Target: <code>${esc((res.report && res.report.target_ip) || "—")}</code>`;
    const svgPin = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" style="vertical-align:-2px;"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>`;
    const svgArrow = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" style="vertical-align:-3px;"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`;
    const localLoc = (res.report && res.report.local_geo && res.report.local_geo.label) ? `<span class="pill pill-info">${esc(res.report.local_geo.label)}</span>` : "";
    const remoteLoc = (res.report && res.report.remote_geo && res.report.remote_geo.label) ? `<span class="pill pill-info">${esc(res.report.remote_geo.label)}</span>` : "";
    previewEl.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <strong>${esc(res.message)}</strong>
        <span class="muted">${rttSummary}</span>
      </div>
      <div class="route-flow">
        <span class="route-chip" style="display:inline-flex;align-items:center;gap:6px;">${svgPin} ${localLoc} ${esc(res.local_endpoint || "Local")}</span>
        <span style="color:var(--accent);display:inline-flex;align-items:center;gap:6px;">${esc(res.tunnel_type)} / ${esc(res.interface_name || "auto")} ${svgArrow}</span>
        <span class="route-chip" style="display:inline-flex;align-items:center;gap:6px;">${svgPin} ${remoteLoc} ${esc(res.remote_endpoint || "Remote")}</span>
      </div>
      ${checkRows ? `<div class="table-wrap" style="margin-top:10px;"><table><thead><tr><th>Check</th><th>Status</th><th>Measured Result</th></tr></thead><tbody>${checkRows}</tbody></table></div>` : ""}`;
    // Reveal Confirm button ONLY after pre-test passes
    if (res.status === "test_ok") {
      document.getElementById("btn-apply-global-tunnel")?.classList.remove("hidden");
    }
  } catch (e) {
    previewEl.classList.remove("hidden");
    previewEl.textContent = e.message;
    document.getElementById("btn-apply-global-tunnel")?.classList.add("hidden");
  }
}

async function runProbeMatrix() {
  const box = document.getElementById("probe-matrix-results");
  if (!box) return;
  const srcId = document.getElementById("gt-src-server")?.value || "";
  const dstId = document.getElementById("gt-dst-server")?.value || "";
  const ports = document.getElementById("gt-ports")?.value.trim() || "";
  box.classList.remove("hidden");
  box.innerHTML = `<div class="muted">${currentLang === "en" ? "Running real ICMP & TCP probes across all tunnel transports..." : "در حال اجرای تست واقعی ICMP و TCP روی همه تانل‌ها و ترنسپورت‌ها..."}</div>`;
  try {
    const res = await api("/api/v1/tunnels/probe-matrix", {
      method: "POST",
      body: JSON.stringify({ source_server_id: srcId, target_server_id: dstId, ports }),
    });
    const rows = (res.results || []).map((r, idx) => {
      const cls = r.status === "pass" ? "pill-ok" : r.status === "warn" ? "pill-warn" : "pill-danger";
      const badge = r.recommended ? ` <span class="pill pill-ok">#1 BEST</span>` : "";
      const fwdBadge = r.auto_forward ? `<span class="pill pill-info">${currentLang === "en" ? "Auto FWD" : "فوروارد خودکار"}</span>` : `<span class="muted">${currentLang === "en" ? "Manual" : "دستی"}</span>`;
      return `<tr>
        <td><strong>#${idx + 1}</strong></td>
        <td><strong>${esc(r.label)}</strong>${badge}<div class="muted" style="font-size:11px;">${esc(r.tunnel_type)} • ${esc(r.layer)}</div></td>
        <td><span class="pill ${cls}">${esc(r.status.toUpperCase())}</span></td>
        <td class="ltr-num"><strong>${Number(r.score).toFixed(1)}</strong></td>
        <td class="ltr-num">${r.rtt_ms > 0 ? Number(r.rtt_ms).toFixed(1) + "ms" : "—"} / ${Number(r.loss_pct).toFixed(0)}%</td>
        <td>${fwdBadge}</td>
        <td style="font-size:12px;">${esc(r.note)}</td>
        <td><button type="button" class="btn btn-sm btn-primary" data-pick-matrix="${esc(r.tunnel_type)}">${currentLang === "en" ? "Select" : "انتخاب"}</button></td>
      </tr>`;
    }).join("");
    const hdr = currentLang === "en"
      ? `Real probe: <strong>${esc(res.source_server)}</strong> → <strong>${esc(res.target_server)}</strong> (${esc(res.target_ip)}) • ICMP: <strong>${res.icmp_ok ? "OK" : "FAIL"}</strong> • TCP: <strong>${res.tcp_ok ? "OK" : "FAIL"}</strong>`
      : `تست واقعی: <strong>${esc(res.source_server)}</strong> → <strong>${esc(res.target_server)}</strong> (${esc(res.target_ip)}) • ICMP: <strong>${res.icmp_ok ? "OK" : "FAIL"}</strong> • TCP: <strong>${res.tcp_ok ? "OK" : "FAIL"}</strong>`;
    box.innerHTML = `<div style="margin-bottom:8px;">${hdr}</div>
      <div class="table-wrap"><table><thead><tr><th>#</th><th>${currentLang === "en" ? "Tunnel / Transport" : "تانل / ترنسپورت"}</th><th>Status</th><th>Score</th><th>RTT / Loss</th><th>Port FWD</th><th>Note</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
    box.querySelectorAll("[data-pick-matrix]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const chosen = btn.getAttribute("data-pick-matrix");
        if (chosen) {
          const famId = findFamilyForTransport(chosen);
          const famSel = document.getElementById("gt-family");
          if (famSel) famSel.value = famId;
          populateTransportSelect(famId, chosen);
          const typeSel = document.getElementById("gt-type");
          if (typeSel && typeSel.value !== chosen) {
            const opt = document.createElement("option");
            opt.value = chosen;
            opt.textContent = chosen;
            typeSel.appendChild(opt);
            typeSel.value = chosen;
          }
        }
        document.getElementById("btn-apply-global-tunnel")?.classList.add("hidden");
      });
    });
  } catch (e) {
    box.textContent = e.message;
  }
}

async function runTunnelBenchmark() {
  const sumEl = document.getElementById("mon-summary");
  try {
    const res = await api("/api/v1/tunnels/benchmark", { method: "POST" });
    renderMonitoring(res.results || []);
  } catch (e) {
    if (sumEl) sumEl.textContent = e.message;
  }
}

async function applyGlobalTunnel(ev) {
  ev.preventDefault();
  const out = document.getElementById("global-tunnel-result");
  const payload = buildGlobalTunnelPayload(false);
  if (!payload.tunnel_id && !payload.tunnel_type) {
    out.textContent = currentLang === "en" ? "Select a tunnel or protocol first." : "ابتدا یک تانل یا پروتکل را انتخاب کنید.";
    return;
  }
  if (!await rbConfirm(currentLang === "en" ? "Confirm applying these tunnel settings across all servers?" : "آیا از اعمال نهایی این تانل و مقادیر روی همه سرورها مطمئن هستید؟")) return;
  try {
    const res = await api("/api/v1/tunnels/apply-global", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const doneMsg = currentLang === "en"
      ? `Applied ${res.tunnel_type} across ${res.servers_queued} server(s) (Backup: ${res.backup_id}).`
      : `تانل ${res.tunnel_type} روی ${res.servers_queued} سرور ثبت و صف‌بندی شد (بکاپ: ${res.backup_id}).`;
    out.textContent = doneMsg;
    if (typeof closeTunnelWizardModal === "function") closeTunnelWizardModal();
    refreshAll();
    rbAlert(doneMsg);
  } catch (e) {
    out.textContent = e.message;
  }
}

function renderTunnels(tunnels) {
  // Stable deterministic ordering so cards NEVER jump position when RTT/score fluctuates by 1ms
  const sorted = [...tunnels].sort((a, b) => {
    if (!!a.is_primary !== !!b.is_primary) return a.is_primary ? -1 : 1;
    if (!!a.disabled !== !!b.disabled) return a.disabled ? 1 : -1;
    const na = String(a.name || "").toLowerCase();
    const nb = String(b.name || "").toLowerCase();
    if (na !== nb) return na < nb ? -1 : 1;
    return String(a.id || "").localeCompare(String(b.id || ""));
  });
  const countPill = document.getElementById("tunnel-count-pill");
  if (countPill) countPill.textContent = `${sorted.length} ${currentLang === "en" ? "tunnels" : "تانل"}`;
  const byScore = [...tunnels].sort((a, b) => Number(b.score || 0) - Number(a.score || 0));
  const best = byScore.find((t) => !t.discovered && !t.disabled && t.status === "healthy" && Number(t.packet_loss_percent || 0) < 50 && Number(t.score || 0) > 25);
  const bestText = document.getElementById("best-tunnel-text");
  const bestScore = document.getElementById("best-tunnel-score");
  if (best && bestText && bestScore) {
    bestScore.textContent = `${Number(best.score).toFixed(1)} / 100`;
    bestScore.className = "pill pill-ok ltr-num";
    bestText.innerHTML = `<strong>${esc(best.name)}</strong> <span class="pill pill-info">${esc(best.type)}</span> • <span class="ltr-num">RTT ${Number(best.latency_ms).toFixed(1)} ms</span> • <span class="ltr-num">Loss ${Number(best.packet_loss_percent || 0).toFixed(1)}%</span> • <span class="ltr-num">${Number(best.throughput_mbps || 0).toFixed(1)} Mbps</span>`;
  } else if (bestText && bestScore) {
    bestScore.textContent = "—";
    bestScore.className = "pill pill-warn ltr-num";
    bestText.textContent = currentLang === "en" ? "No verified healthy Rahban-managed tunnel available." : "هیچ تانل سالم و راستی‌آزمایی‌شده‌ای یافت نشد.";
  }

  const dict = i18n[currentLang] || i18n.fa;
  const icoDiscovered = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="vertical-align:-2px;opacity:.85;"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg>`;
  const icoManaged = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="vertical-align:-2px;opacity:.9;"><path d="M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4z"/></svg>`;
  const gridEl = document.getElementById("tunnels-grid");
  if (!gridEl) return;
  if (sorted.length === 0) {
    gridEl.innerHTML = `<div class="tun-empty-card">${currentLang === "en" ? "No active tunnels yet. Click \"+ Add / Test Tunnel\" to create one." : "هنوز تانلی ثبت نشده است. روی «+ افزودن / تست تانل» کلیک کنید."}</div>`;
    return;
  }
  const srvNameById = {};
  (lastServersCache || []).forEach((s) => { srvNameById[s.id] = s.name || s.ip; });
  const buildCardInner = (t) => {
    const sc = Math.max(0, Math.min(100, Number(t.score || 0)));
    const isDisc = !!t.discovered;
    const stClass = t.status === "healthy" ? "healthy" : t.status === "down" ? "down" : t.status === "degraded" ? "degraded" : "unknown";
    const fillColor = stClass === "healthy" ? "#22c55e" : stClass === "down" ? "#ef4444" : "#38bdf8";
    const originBadge = isDisc
      ? `<span class="pill pill-warn" title="${currentLang === "en" ? "Pre-existing read-only tunnel" : "تانل قبلی سرور (فقط‌خواندنی)"}">${icoDiscovered} ${currentLang === "en" ? "Discovered" : "قبلی"}</span>`
      : `<span class="pill pill-ok" title="${currentLang === "en" ? "Managed by Rahban" : "مدیریت‌شده توسط راهبان"}">${icoManaged} ${currentLang === "en" ? "Managed" : "راهبان"}</span>`;
    const srcName = srvNameById[t.source_server_id] || (t.source_server_id ? t.source_server_id.slice(0, 10) : "—");
    const dstName = srvNameById[t.target_server_id] || "";
    const arrowSvg = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2.2" style="flex-shrink:0;"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`;
    const pairHtml = dstName ? `<span>${esc(srcName)}</span>${arrowSvg}<span>${esc(dstName)}</span>` : `<span>${esc(srcName)}</span>`;
    const cidr = (t.routing_deps && t.routing_deps[0]) ? `<code class="ltr-num" style="font-size:11px;opacity:.85;">${esc(t.routing_deps[0])}</code>` : "";
    const tunPortBadge = t.tunnel_port > 0 ? `<span class="pill pill-info ltr-num" title="Tunnel Port">:${esc(t.tunnel_port)}</span>` : "";
    const fwdPortsBadge = t.ports ? `<span class="pill pill-ok ltr-num" title="Forward Ports">FWD ${esc(t.ports)}</span>` : "";
    const roleBadge = t.is_primary
      ? '<span class="pill pill-ok">Primary</span>'
      : (t.is_backup
          ? `<span class="pill pill-warn">${currentLang === "en" ? "Standby" : "پشتیبان"}</span>`
          : (!isDisc ? `<span class="pill pill-info">${currentLang === "en" ? "Concurrent" : "همزمان"}</span>` : ''));
    return {
      stClass,
      html: `
      <div class="tun-card-top">
        <div class="tun-card-title">
          <span class="tun-pulse-dot ${stClass}"></span>
          <span class="tun-name-text" title="${esc(t.name)}">${esc(t.name)}</span>
        </div>
        ${statusPill(t.status)}
      </div>
      <div class="tun-chips">
        ${originBadge}
        <span class="pill pill-info">${esc(t.type)}</span>
        ${roleBadge}
        ${t.disabled ? '<span class="pill pill-warn">Paused</span>' : ''}
        ${tunPortBadge}
        ${fwdPortsBadge}
      </div>
      <div class="tun-route-strip">
        <div class="tun-route-endpoints ltr-num">${pairHtml}</div>
        ${cidr || `<span class="muted" style="font-size:11px;">${esc(t.interface_name || "—")}</span>`}
      </div>
      <div class="tun-metrics-grid">
        <div class="tun-metric-box"><span>${currentLang === "en" ? "Score" : "امتیاز"}</span><strong class="ltr-num">${sc.toFixed(0)}</strong></div>
        <div class="tun-metric-box"><span>RTT</span><strong class="ltr-num">${Number(t.latency_ms).toFixed(0)}ms</strong></div>
        <div class="tun-metric-box"><span>Loss</span><strong class="ltr-num">${Number(t.packet_loss_percent).toFixed(0)}%</strong></div>
      </div>
      <div class="tun-score-track"><div class="tun-score-fill" style="width:${sc.toFixed(0)}%;background:${fillColor};"></div></div>
      <div class="tun-card-actions">
        <button class="btn btn-sm" data-action="edit-tun" data-id="${esc(t.id)}">${currentLang === "en" ? "Edit" : "ویرایش"}</button>
        <button class="btn btn-sm" data-action="toggle-tun" data-id="${esc(t.id)}" data-disabled="${t.disabled ? "false" : "true"}">${t.disabled ? (currentLang === "en" ? "On" : "روشن") : (currentLang === "en" ? "Pause" : "توقف")}</button>
        <button class="btn btn-sm btn-ok" data-action="heal-tun" data-id="${esc(t.id)}">${esc(dict.btnHeal)}</button>
        <button class="btn btn-sm btn-danger" data-action="delete-tun" data-id="${esc(t.id)}">${currentLang === "en" ? "Del" : "حذف"}</button>
      </div>`,
    };
  };

  // Patch existing DOM cards in-place by data-tun-id to prevent flicker/layout jump on polling
  const existing = new Map();
  gridEl.querySelectorAll(".tun-card[data-tun-id]").forEach((el) => {
    existing.set(el.getAttribute("data-tun-id"), el);
  });
  const emptyEl = gridEl.querySelector(".tun-empty-card");
  if (emptyEl) emptyEl.remove();

  const seenIds = new Set();
  sorted.forEach((t, idx) => {
    seenIds.add(t.id);
    const { stClass, html } = buildCardInner(t);
    let card = existing.get(t.id);
    if (!card) {
      card = document.createElement("div");
      card.className = `tun-card tun-card-enter st-${stClass}`;
      card.setAttribute("data-tun-id", t.id);
      card.innerHTML = html;
      card.setAttribute("data-render-sig", html);
    } else {
      card.className = `tun-card st-${stClass}`;
      if (card.getAttribute("data-render-sig") !== html) {
        card.innerHTML = html;
        card.setAttribute("data-render-sig", html);
      }
    }
    const atIdx = gridEl.children[idx];
    if (atIdx !== card) {
      gridEl.insertBefore(card, atIdx || null);
    }
  });
  existing.forEach((el, id) => {
    if (!seenIds.has(id)) el.remove();
  });
}

function renderTopology(topo) {
  const svg = document.getElementById("topology-svg");
  if (!svg) return;
  const W = 1000, H = 530;
  const CARD_W = 216, CARD_H = 112;
  const HALF_W = CARD_W / 2, HALF_H = CARD_H / 2;
  const nodes = topo.nodes || [];
  const edges = topo.edges || [];
  const pos = {};
  const en = currentLang === "en";

  const srvById = {};
  (lastServersCache || []).forEach((s) => { if (s && s.id) srvById[s.id] = s; });

  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);

  // Exact original radial/triangle layout with generous spacing so arcs & pills never crowd cards.
  if (nodes.length === 1) {
    pos[nodes[0].id] = { x: W / 2, y: H / 2 };
  } else if (nodes.length === 2) {
    pos[nodes[0].id] = { x: 175, y: H / 2 };
    pos[nodes[1].id] = { x: W - 175, y: H / 2 };
  } else {
    const cx = W / 2, cy = H / 2 + 16, rx = 320, ry = 192;
    nodes.forEach((n, i) => {
      const angle = (2 * Math.PI * i) / Math.max(1, nodes.length) - Math.PI / 2;
      pos[n.id] = { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) };
    });
  }

  // Track occupied boxes (cards + placed pills) so NO pill ever overlaps a card or another pill.
  const obstacles = nodes.map((n) => {
    const p = pos[n.id];
    return { x1: p.x - HALF_W - 10, y1: p.y - HALF_H - 10, x2: p.x + HALF_W + 10, y2: p.y + HALF_H + 10 };
  });
  const overlaps = (a, b) => !(a.x2 < b.x1 || a.x1 > b.x2 || a.y2 < b.y1 || a.y1 > b.y2);

  // Group parallel edges between the same pair so solid curved Bezier arcs fan out cleanly.
  const pairGroups = {};
  edges.forEach((e) => {
    const key = [e.source, e.target].sort().join("|");
    (pairGroups[key] = pairGroups[key] || []).push(e);
  });

  const defs = `
    <defs>
      <pattern id="topo-grid" width="28" height="28" patternUnits="userSpaceOnUse">
        <path d="M 28 0 L 0 0 0 28" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="1"/>
      </pattern>
      <filter id="glow-ok" filterUnits="userSpaceOnUse" x="0" y="0" width="${W}" height="${H}">
        <feGaussianBlur stdDeviation="2.5" result="blur"/>
        <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
    </defs>
    <rect width="${W}" height="${H}" fill="url(#topo-grid)" rx="12" />`;

  let edgeLinesSvg = "";
  let edgeLabelsSvg = "";
  Object.values(pairGroups).forEach((group) => {
    const total = group.length;
    group.forEach((e, idx) => {
      const rawA = pos[e.source], rawB = pos[e.target];
      if (!rawA || !rawB) return;
      // Order left-to-right for crisp symmetric side-border anchor points (exact original style).
      const a = rawA.x <= rawB.x ? rawA : rawB;
      const b = rawA.x <= rawB.x ? rawB : rawA;
      const startX = a.x + (Math.abs(b.x - a.x) > CARD_W ? HALF_W : 0);
      const endX = b.x - (Math.abs(b.x - a.x) > CARD_W ? HALF_W : 0);
      const spread = (idx - (total - 1) / 2) * 86;
      const startY = a.y + (spread * 0.22);
      const endY = b.y + (spread * 0.22);
      const cx = (startX + endX) / 2;
      const cy = ((startY + endY) / 2) + spread;
      let lx = (startX + 2 * cx + endX) / 4;
      let ly = (startY + 2 * cy + endY) / 4;

      const isDown = e.status === "down" || Number(e.packet_loss_percent || 0) >= 99;
      const isDegraded = e.status === "degraded" || (!isDown && Number(e.packet_loss_percent || 0) >= 20);
      const isBackup = !!e.is_backup && !e.is_primary;
      const isConcurrent = !e.is_primary && !e.is_backup;
      const color = isDown ? "#ef4444"
        : isDegraded ? "#f97316"
        : isBackup ? "#f59e0b"
        : isConcurrent ? "#6366f1"
        : "#22c55e";
      // Solid crisp lines for healthy tunnels; dashed ONLY for backup or down (exact original style).
      const dash = isBackup ? 'stroke-dasharray="7,5"' : (isDown ? 'stroke-dasharray="4,4"' : "");
      const pathId = `edge_${idx}_${Math.abs(Math.round(lx + ly))}`;
      const d = `M ${startX.toFixed(1)} ${startY.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${endX.toFixed(1)} ${endY.toFixed(1)}`;
      const dRev = `M ${endX.toFixed(1)} ${endY.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${startX.toFixed(1)} ${startY.toFixed(1)}`;
      const mbps = Number(e.throughput_mbps || 0);
      const dur = Math.max(1.4, 3.6 - mbps / 90).toFixed(1);
      const animDots = (!isDown && e.status !== "unknown")
        ? `<circle r="4" fill="${color}" filter="url(#glow-ok)"><animateMotion dur="${dur}s" repeatCount="indefinite" path="${d}" /></circle>
           <circle r="3.2" fill="#38bdf8" opacity="0.92"><animateMotion dur="${(Number(dur) + 0.5).toFixed(1)}s" begin="0.4s" repeatCount="indefinite" path="${dRev}" /></circle>`
        : "";
      const roleTag = isDown ? "قطع" : e.is_primary ? "اصلی" : isBackup ? "پشتیبان" : "همزمان";
      const enRoleTag = isDown ? "DOWN" : e.is_primary ? "P" : isBackup ? "B" : "C";
      const tag = en ? enRoleTag : roleTag;
      const rttVal = Number(e.latency_ms || 0);
      const lossVal = Number(e.packet_loss_percent || 0);
      const rttTxt = isDown ? "0ms" : `${rttVal.toFixed(0)}ms`;
      const lossTxt = `${lossVal.toFixed(0)}%`;
      const mbpsTxt = mbps > 0 ? ` • ⇅${mbps.toFixed(1)}Mb` : "";
      const plainText = `[${tag}] ${String(e.type || "")} • ${rttTxt} • L:${lossTxt}${mbpsTxt}`;
      const bw = Math.max(146, plainText.length * 6.0 + 26);
      const bh = 24;

      const roleColor = isDown ? "#dc2626" : e.is_primary ? "#16a34a" : isBackup ? "#d97706" : "#4f46e5";
      const nameColor = isDown ? "#dc2626" : (e.type === "rahban_stealth_l3" || e.type === "rahban_stealth") ? "#0f766e" : "var(--text)";
      const rttColor = isDown ? "#dc2626" : rttVal > 160 ? "#d97706" : "#0284c7";
      const lossColor = lossVal >= 50 ? "#dc2626" : lossVal > 0 ? "#d97706" : "#16a34a";

      // Exact deterministic non-overlapping vertical stack centered strictly between the pair's cards.
      const midX = (startX + endX) / 2;
      const midY = (a.y + b.y) / 2;
      const stride = bh + 7; // 31px guaranteed gap (>24px height = ZERO overlap ever!)
      const totalH = (total - 1) * stride;
      lx = Math.max(bw / 2 + 12, Math.min(W - bw / 2 - 12, midX));
      ly = Math.max(bh / 2 + 12, Math.min(H - bh / 2 - 12, midY - totalH / 2 + idx * stride));

      edgeLinesSvg += `
        <path id="${pathId}" d="${d}" fill="none" stroke="${color}" stroke-width="${e.is_primary ? 3.2 : 2.3}" ${dash} opacity="0.92" />
        ${animDots}`;
      edgeLabelsSvg += `
        <g direction="ltr">
          <rect x="${(lx - bw / 2).toFixed(1)}" y="${(ly - bh / 2).toFixed(1)}" width="${bw.toFixed(1)}" height="${bh}" rx="12" fill="var(--surface)" stroke="${color}" stroke-width="1.45" opacity="0.98"/>
          <text x="${lx.toFixed(1)}" y="${(ly + 3.8).toFixed(1)}" font-size="10.1" font-weight="600" text-anchor="middle"><tspan fill="${roleColor}" font-weight="700">[${tag}]</tspan> <tspan fill="${nameColor}" font-weight="700">${esc(e.type)}</tspan> <tspan fill="var(--muted)">•</tspan> <tspan fill="${rttColor}" font-weight="700">${rttTxt}</tspan> <tspan fill="var(--muted)">•</tspan> <tspan fill="${lossColor}" font-weight="700">L:${lossTxt}</tspan>${mbps > 0 ? ` <tspan fill="var(--muted)">•</tspan> <tspan fill="#7c3aed" font-weight="700">⇅${mbps.toFixed(1)}Mb</tspan>` : ""}</text>
        </g>`;
    });
  });

  let totalTx = 0, totalRx = 0;
  const nodeSvg = nodes.map((n) => {
    const p = pos[n.id];
    const srv = srvById[n.id];
    const tx = Number(srv?.metrics?.tx_mbps || 0);
    const rx = Number(srv?.metrics?.rx_mbps || 0);
    totalTx += tx;
    totalRx += rx;
    const stroke = n.status === "failed" ? "#ef4444" : n.status === "standby" ? "#38bdf8" : n.status === "unknown" ? "#94a3b8" : "#22c55e";
    const cpu = Math.min(100, Math.max(0, Number(n.cpu_percent || 0)));
    const ram = Math.min(100, Math.max(0, Number(n.ram_percent || 0)));
    const leftX = p.x - HALF_W;
    const topY = p.y - HALF_H;
    return `
      <g direction="ltr">
        <rect x="${leftX}" y="${topY}" width="${CARD_W}" height="${CARD_H}" rx="14" fill="var(--surface)" stroke="${stroke}" stroke-width="2.4" />
        <circle cx="${leftX + 20}" cy="${topY + 22}" r="5" fill="${stroke}">
          ${(n.status !== "failed" && n.status !== "unknown") ? `<animate attributeName="opacity" values="1;0.45;1" dur="2.2s" repeatCount="indefinite"/>` : ""}
        </circle>
        <text x="${p.x + 4}" y="${topY + 26}" fill="var(--text)" font-size="13" font-weight="700" text-anchor="middle">${esc(n.name)}</text>
        <text x="${p.x}" y="${topY + 44}" fill="var(--muted)" font-size="10.2" text-anchor="middle">${esc(roleLabel(n.role))} • ${esc(n.ip)}</text>
        <text x="${leftX + 16}" y="${topY + 64}" fill="var(--muted)" font-size="9.5" text-anchor="start">CPU ${cpu.toFixed(0)}%</text>
        <rect x="${leftX + 68}" y="${topY + 57}" width="130" height="6" rx="3" fill="rgba(148,163,184,0.22)" />
        <rect x="${leftX + 68}" y="${topY + 57}" width="${(1.30 * cpu).toFixed(1)}" height="6" rx="3" fill="#38bdf8" />
        <text x="${leftX + 16}" y="${topY + 80}" fill="var(--muted)" font-size="9.5" text-anchor="start">RAM ${ram.toFixed(0)}%</text>
        <rect x="${leftX + 68}" y="${topY + 73}" width="130" height="6" rx="3" fill="rgba(148,163,184,0.22)" />
        <rect x="${leftX + 68}" y="${topY + 73}" width="${(1.30 * ram).toFixed(1)}" height="6" rx="3" fill="#6366f1" />
        <text x="${leftX + 16}" y="${topY + 100}" fill="#16a34a" font-size="9.6" font-weight="700" text-anchor="start">↑ ${tx.toFixed(2)} Mbps</text>
        <text x="${leftX + CARD_W - 16}" y="${topY + 100}" fill="#0284c7" font-size="9.6" font-weight="700" text-anchor="end">↓ ${rx.toFixed(2)} Mbps</text>
      </g>`;
  }).join("");

  svg.innerHTML = defs + edgeLinesSvg + nodeSvg + edgeLabelsSvg;
  const priCount = edges.filter((e) => e.is_primary && e.status !== "down").length;
  const bakCount = edges.filter((e) => e.is_backup && !e.is_primary).length;
  const downCount = edges.filter((e) => e.status === "down" || Number(e.packet_loss_percent || 0) >= 99).length;
  const concCount = edges.filter((e) => !e.is_primary && !e.is_backup && e.status !== "down").length;
  const legend = document.getElementById("topology-legend");
  if (legend) {
    legend.innerHTML = `
      <span>${en ? `Nodes: <b>${nodes.length}</b> | Tunnels: <b>${edges.length}</b> (Primary: ${priCount} • Concurrent: ${concCount} • Backup: ${bakCount} • Down: ${downCount})`
        : `تعداد سرورها: <b>${nodes.length}</b> | کل تانل‌ها: <b>${edges.length}</b> (اصلی: ${priCount} • همزمان: ${concCount} • پشتیبان: ${bakCount} • قطع: ${downCount})`}</span>
      <span class="ltr-num" style="display:flex;gap:12px;font-weight:700;">
        <span style="color:#16a34a;">↑ ${en ? "Upload" : "آپلود"}: ${totalTx.toFixed(2)} Mbps</span>
        <span style="color:#0284c7;">↓ ${en ? "Download" : "دانلود"}: ${totalRx.toFixed(2)} Mbps</span>
      </span>`;
  }
}

let lastCFRemoteRecords = [];
let autoFetchedCFAccountID = "";
let selectedCFRemoteID = "";
let lastAllTunnelsCache = [];
let lastCFAccountsCache = [];
let lastCFRecordsCache = [];

async function syncCFTunnelOptions() {
  const tunSel = document.getElementById("cf-rec-tunnel");
  if (!tunSel) return;
  try {
    const all = await api("/api/v1/tunnels?include_discovered=1");
    lastAllTunnelsCache = Array.isArray(all) ? all : [];
  } catch { /* keep previous cache */ }
  const prev = tunSel.value;
  const priSrvID = document.getElementById("cf-rec-primary")?.value || "";
  const srvMap = Object.fromEntries((lastServersCache || []).map((s) => [s.id, s.name]));
  const filtered = lastAllTunnelsCache.filter((t) => {
    if (!priSrvID) return true;
    return t.source_server_id === priSrvID || t.target_server_id === priSrvID;
  });
  const baseOpt = `<option value="">${currentLang === "en" ? "All server tunnels (switch only when server offline)" : "همه تانل‌های سرور (فقط با قطع کامل سرور تعویض شود)"}</option>`;
  const opts = filtered.map((t) => {
    const tag = t.discovered ? (currentLang === "en" ? "[External]" : "[خارجی/فقط‌خواندنی]") : (currentLang === "en" ? "[Rahban]" : "[راهبان]");
    const st = t.status === "healthy" ? "●" : "○";
    const srvLbl = srvMap[t.source_server_id] ? ` — ${srvMap[t.source_server_id]}` : "";
    return `<option value="${esc(t.id)}">${st} ${tag} ${esc(t.name)} (${esc(t.type)})${esc(srvLbl)}</option>`;
  }).join("");
  tunSel.innerHTML = baseOpt + opts;
  if (prev && [...tunSel.options].some((o) => o.value === prev)) tunSel.value = prev;
}

function addCFFallbackIPRow(val = "") {
  const box = document.getElementById("cf-fallback-ips-list");
  if (!box) return;
  const existing = box.querySelectorAll(".cf-fb-ip-row").length;
  if (existing >= 5) {
    rbAlert(currentLang === "en" ? "Maximum 5 fallback IPs per subdomain." : "حداکثر ۵ IP جایگزین برای هر ساب‌دامنه مجاز است.");
    return;
  }
  const row = document.createElement("div");
  row.className = "cf-fb-ip-row";
  row.style.cssText = "display:flex;gap:6px;align-items:center;";
  const inp = document.createElement("input");
  inp.type = "text";
  inp.className = "cf-fb-ip-input";
  inp.dir = "ltr";
  inp.placeholder = `${existing + 1}. Fallback IP (e.g. 203.0.113.${10 + existing})`;
  inp.value = val;
  inp.style.flex = "1";
  const rm = document.createElement("button");
  rm.type = "button";
  rm.className = "btn btn-sm btn-danger";
  rm.textContent = "×";
  rm.style.padding = "4px 10px";
  rm.addEventListener("click", () => row.remove());
  row.appendChild(inp);
  row.appendChild(rm);
  box.appendChild(row);
}

function getCFFallbackIPs() {
  const box = document.getElementById("cf-fallback-ips-list");
  if (!box) return [];
  const out = [];
  for (const inp of box.querySelectorAll(".cf-fb-ip-input")) {
    const v = String(inp.value || "").trim();
    if (v) out.push(v);
  }
  return out.slice(0, 5);
}

async function fetchRemoteDNSRecords() {
  const picker = document.getElementById("cf-rec-account-picker");
  const statusEl = document.getElementById("cf-remote-status");
  const box = document.getElementById("cf-remote-records");
  const accID = picker?.value || document.getElementById("cf-rec-account")?.value || "";
  if (!accID) return;
  if (statusEl) statusEl.textContent = currentLang === "en" ? "Fetching records..." : "در حال دریافت رکوردهای دامنه...";
  try {
    const res = await api(`/api/v1/cloudflare/accounts/${encodeURIComponent(accID)}/records`);
    if (res.dry_run) {
      if (statusEl) statusEl.textContent = res.message || "Dry-Run active";
      if (box) box.innerHTML = "";
      return;
    }
    lastCFRemoteRecords = Array.isArray(res.records) ? res.records : [];
    if (statusEl) {
      statusEl.textContent = currentLang === "en"
        ? `Loaded ${lastCFRemoteRecords.length} record(s) — click one to configure failover.`
        : `${lastCFRemoteRecords.length} رکورد از دامنه دریافت شد — روی هر رکورد کلیک کنید تا برای Failover انتخاب شود.`;
    }
    if (!box) return;
    if (lastCFRemoteRecords.length === 0) {
      box.innerHTML = `<div class="muted" style="font-size:12px;">${currentLang === "en" ? "No A/AAAA/CNAME records found." : "رکورد A/AAAA/CNAME روی این دامنه پیدا نشد."}</div>`;
      return;
    }
    box.innerHTML = `<div class="table-wrap"><table><thead><tr><th style="text-align:center;width:54px;">انتخاب</th><th style="text-align:right;">ساب‌دامنه</th><th style="text-align:center;">نوع</th><th style="text-align:center;">IP / هدف فعلی</th><th style="text-align:center;">پروکسی</th></tr></thead><tbody>` +
      lastCFRemoteRecords.map((r, idx) => {
        const isSel = selectedCFRemoteID && selectedCFRemoteID === r.id;
        return `<tr style="${isSel ? 'background:rgba(59,130,246,0.08);' : ''}">
        <td style="text-align:center;"><input type="checkbox" class="cf-pick-remote" data-idx="${idx}" ${isSel ? "checked" : ""} /></td>
        <td style="text-align:right;" dir="ltr"><strong>${esc(r.name)}</strong></td>
        <td style="text-align:center;" dir="ltr">${esc(r.type)}</td>
        <td style="text-align:center;" dir="ltr"><code>${esc(r.content)}</code></td>
        <td style="text-align:center;">${r.proxied ? "ON" : "OFF"}</td>
      </tr>`;
      }).join("") + `</tbody></table></div>`;
  } catch (e) {
    if (statusEl) statusEl.textContent = "خطا: " + e.message;
  }
}

function renderCloudflare(accs, recs) {
  lastCFAccountsCache = Array.isArray(accs) ? accs : [];
  lastCFRecordsCache = Array.isArray(recs) ? recs : [];
  const cfAccBox = document.getElementById("cf-accounts");
  const accSel = document.getElementById("cf-rec-account");
  const picker = document.getElementById("cf-rec-account-picker");
  const priSel = document.getElementById("cf-rec-primary");
  const lockedMsg = document.getElementById("cf-locked-msg");
  const workspace = document.getElementById("cf-records-workspace");

  if (lockedMsg) lockedMsg.style.display = accs.length ? "none" : "";
  if (workspace) workspace.style.display = accs.length ? "" : "none";

  if (priSel) {
    const prevPri = priSel.value;
    priSel.innerHTML = `<option value="">${currentLang === "en" ? "Select primary server..." : "انتخاب سرور اصلی (برای Failover خودکار)..."}</option>` +
      lastServersCache.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.ip)})</option>`).join("");
    if (prevPri) priSel.value = prevPri;
  }
  const accOpts = accs.length
    ? accs.map((a) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.domain)})</option>`).join("")
    : `<option value="">${currentLang === "en" ? "Add an account first" : "ابتدا حساب اضافه کنید"}</option>`;
  if (accSel) {
    const prevAcc = accSel.value;
    accSel.innerHTML = accOpts;
    if (prevAcc && [...accSel.options].some((o) => o.value === prevAcc)) accSel.value = prevAcc;
  }
  if (picker) {
    const prevPick = picker.value;
    picker.innerHTML = accOpts;
    if (prevPick && [...picker.options].some((o) => o.value === prevPick)) picker.value = prevPick;
  }
  const fbBox = document.getElementById("cf-fallback-ips-list");
  if (fbBox && fbBox.children.length === 0 && accs.length > 0) {
    addCFFallbackIPRow("");
  }
  const activeAccID = picker?.value || (accs[0] && accs[0].id) || "";
  if (activeAccID && activeAccID !== autoFetchedCFAccountID) {
    autoFetchedCFAccountID = activeAccID;
    fetchRemoteDNSRecords();
  }
  syncCFTunnelOptions();

  if (!accs.length) {
    cfAccBox.innerHTML = `
      <div class="empty-state" style="padding:14px;">
        <strong>${currentLang === "en" ? "No DNS account connected" : "هنوز حساب DNS متصل نشده است"}</strong>
        <span class="muted">${currentLang === "en" ? "Click the token link below, copy your API token, and connect Cloudflare or ArvanCloud." : "روی لینک ساخت API کلیک کنید، توکن را کپی کنید و حساب Cloudflare یا ArvanCloud را متصل نمایید."}</span>
      </div>`;
  } else {
    cfAccBox.innerHTML = accs.map((a) => {
      const prov = (a.provider || "cloudflare").toLowerCase() === "arvancloud" ? "ArvanCloud" : "Cloudflare";
      const provCls = prov === "ArvanCloud" ? "pill-ok" : "pill-info";
      const isEnabled = a.enabled !== false;
      return `
      <div class="mini-row" style="gap:10px;align-items:center;padding:10px 12px;border-radius:10px;border:1px solid var(--border);margin-bottom:8px;${isEnabled ? "" : "opacity:0.7;"}">
        <div style="min-width:0;flex:1;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>${esc(a.name)}</strong>
            <span class="pill ${provCls}" style="font-size:10px;">${prov}</span>
            <span class="pill ${isEnabled ? "pill-ok" : "pill-err"}" style="font-size:10px;">${isEnabled ? "فعال" : "معلق"}</span>
            <span class="pill ${a.dry_run ? "pill-warn" : "pill-info"}" style="font-size:10px;">${a.dry_run ? "Dry-Run" : "Live API"}</span>
          </div>
          <div class="muted" style="font-size:11px;margin-top:2px;" dir="ltr">${esc(a.domain)} • Token: ${esc(a.masked_token)}</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button class="btn btn-sm" type="button" data-action="edit-dns-acc" data-id="${esc(a.id)}">ویرایش</button>
          <button class="btn btn-sm" type="button" data-action="toggle-dns-acc" data-id="${esc(a.id)}">${isEnabled ? "تعلیق" : "فعال‌سازی"}</button>
          <button class="btn btn-sm btn-danger" type="button" data-action="delete-dns-acc" data-id="${esc(a.id)}">حذف</button>
        </div>
      </div>`;
    }).join("");
  }

  const recBox = document.getElementById("cf-records");
  if (!recs.length) {
    recBox.innerHTML = `
      <div class="empty-state" style="padding:14px;">
        <strong>${currentLang === "en" ? "No subdomain failover rules saved yet" : "هنوز قانونی برای تعویض IP ساب‌دامنه ثبت نشده است"}</strong>
        <span class="muted">${currentLang === "en" ? "Load your domain records above or fill the form below with up to 5 fallback IPs." : "رکوردهای دامنه را از بالا بارگذاری کنید یا فرم پایین را با حداکثر ۵ IP جایگزین پر نمایید."}</span>
      </div>`;
  } else {
    recBox.innerHTML = recs.map((r) => {
      const fbs = Array.isArray(r.fallback_ips) && r.fallback_ips.length
        ? r.fallback_ips.map((ip) => `<code dir="ltr" style="font-size:11px;">${esc(ip)}</code>`).join(" ")
        : `<span class="muted">—</span>`;
      const priIP = r.primary_ip || r.content;
      const isSwitched = priIP && r.content && r.content !== priIP;
      const boundTun = r.preferred_tunnel
        ? (lastAllTunnelsCache.find((t) => t.id === r.preferred_tunnel || t.interface_name === r.preferred_tunnel)?.name || r.preferred_tunnel)
        : "همه تانل‌های سرور";
      return `
      <div class="cf-rec" style="padding:12px 14px;border-radius:12px;border:1px solid var(--border);display:flex;flex-direction:column;gap:8px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong dir="ltr" style="font-size:14px;">${esc(r.name)}</strong>
            <span class="pill pill-info" style="font-size:10px;">${esc(r.type)}</span>
            <span class="pill ${isSwitched ? "pill-warn" : "pill-ok"}" style="font-size:10px;">${isSwitched ? "روی IP جایگزین" : "در حالت اصلی"}</span>
            ${r.simulated ? '<span class="pill pill-warn" style="font-size:10px;">Dry-Run</span>' : ''}
          </div>
          <code dir="ltr" style="font-size:12px;font-weight:600;">${esc(r.content)}</code>
        </div>
        <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;font-size:12px;" class="muted">
          <span>اصلی: <code dir="ltr">${esc(priIP)}</code></span>
          <span>جایگزین: ${fbs}</span>
          <span>تانل: <strong>${esc(boundTun)}</strong></span>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <span class="pill ${r.proxied ? "pill-info" : ""}" style="font-size:10px;">Proxy: ${r.proxied ? "ON" : "OFF"}</span>
            <span class="pill ${r.auto_failover ? "pill-ok" : ""}" style="font-size:10px;">Failover: ${r.auto_failover ? "ON" : "OFF"}</span>
            <span class="pill ${r.auto_failback ? "pill-ok" : ""}" style="font-size:10px;">Failback: ${r.auto_failback ? "ON" : "OFF"}</span>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button class="btn btn-sm btn-primary" type="button" data-action="switch-dns" data-id="${esc(r.id)}">تعویض IP</button>
            <button class="btn btn-sm" type="button" data-action="edit-dns-rec" data-id="${esc(r.id)}">ویرایش</button>
            <button class="btn btn-sm" type="button" data-action="rollback-dns" data-id="${esc(r.id)}">Rollback</button>
            <button class="btn btn-sm btn-danger" type="button" data-action="delete-dns-rec" data-id="${esc(r.id)}">حذف</button>
          </div>
        </div>
      </div>`;
    }).join("");
  }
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

function buildBackupRowsHtml(list) {
  const dict = i18n[currentLang] || i18n.fa;
  return (list || []).map((b) => `
    <tr>
      <td>v${esc(b.version)}</td>
      <td>${esc(b.server_id)}</td>
      <td>${esc(b.category)}</td>
      <td>${esc(b.size_bytes)} B</td>
      <td>${statusPill(b.status)}</td>
      <td class="ltr-num">${esc(fmtDate(b.created_at))}</td>
      <td>
        <button class="btn btn-sm" data-action="verify-bkp" data-id="${esc(b.id)}">${esc(dict.btnVerify)}</button>
        <button class="btn btn-sm btn-primary" data-action="restore-bkp" data-id="${esc(b.id)}">${esc(dict.btnRestore)}</button>
      </td>
    </tr>`).join("") || `<tr><td colspan="7" class="muted">${currentLang === "en" ? "No backups for selected filter." : "بکاپی برای فیلتر انتخاب‌شده یافت نشد."}</td></tr>`;
}

async function loadClusterAndHealing() {
  try {
    const [clData, healData] = await Promise.all([
      api("/api/v1/cluster"),
      api("/api/v1/healing/status"),
    ]);
    const pill = document.getElementById("cluster-meta-pill");
    const cl = (clData && clData.cluster) || {};
    if (pill) pill.textContent = `Leader: ${cl.leader_id || "—"} • Epoch ${cl.epoch || 0} (${cl.scope || "single_controller"})`;
    const tb = document.getElementById("cluster-nodes-tbody");
    if (tb) {
      const en = currentLang === "en";
      tb.innerHTML = ((clData && clData.nodes) || []).map((n) => {
        const elig = n.eligibility || {};
        const eligHtml = elig.eligible
          ? `<span class="pill pill-ok">${en ? "Eligible" : "مجاز"}</span>`
          : `<span class="pill pill-err" title="${esc((elig.reasons || []).join(", "))}">${en ? "Blocked" : "مسدود"}</span> <span class="muted" style="font-size:10.5px;">${esc((elig.reasons || []).join(", "))}</span>`;
        const nsCls = n.node_state === "healthy" ? "pill-ok" : (n.node_state === "maintenance" || n.node_state === "degraded") ? "pill-warn" : "pill-err";
        return `<tr>
          <td><strong>${esc(n.name)}</strong> <span class="muted ltr-num">${esc(n.ip)}</span></td>
          <td><span class="pill pill-info">${esc(n.membership_state)}</span></td>
          <td><span class="pill ${nsCls}">${esc(n.node_state)}</span></td>
          <td>${eligHtml}</td>
          <td><div class="act-group">
            <button class="btn btn-sm" type="button" data-cl-act="approve" data-cl-id="${esc(n.id)}">${en ? "Approve" : "تأیید"}</button>
            <button class="btn btn-sm" type="button" data-cl-act="maintenance" data-cl-id="${esc(n.id)}">${n.maintenance ? (en ? "Exit Maint" : "خروج تعمیر") : (en ? "Maint" : "تعمیر")}</button>
            <button class="btn btn-sm" type="button" data-cl-act="isolate" data-cl-id="${esc(n.id)}">${n.isolated ? (en ? "Unisolate" : "رفع ایزوله") : (en ? "Isolate" : "ایزوله")}</button>
            <button class="btn btn-sm btn-danger" type="button" data-cl-act="revoke" data-cl-id="${esc(n.id)}">${en ? "Revoke" : "لغو"}</button>
          </div></td>
        </tr>`;
      }).join("");
    }
    const hPill = document.getElementById("healing-enabled-pill");
    const hBody = document.getElementById("healing-status-body");
    if (healData) {
      const pol = healData.policy || {};
      const st = healData.stats || {};
      if (hPill) {
        hPill.textContent = pol.enabled ? (currentLang === "en" ? "Active" : "فعال") : (currentLang === "en" ? "Disabled" : "خاموش");
        hPill.className = pol.enabled ? "pill pill-ok" : "pill pill-warn";
      }
      if (hBody) {
        hBody.textContent = currentLang === "en"
          ? `Max attempts/window: ${pol.max_attempts_per_window || 0} / ${pol.window_sec || 0}s • Backup first: ${pol.require_backup_first ? "ON" : "OFF"} • Tracked targets: ${st.tracked_targets ?? 0} • Active backoffs: ${st.active_backoffs ?? 0} • Learned patterns: ${st.learned_patterns ?? 0}`
          : `حداکثر تلاش در پنجره: ${pol.max_attempts_per_window || 0} در ${pol.window_sec || 0} ثانیه • بکاپ اجباری قبل از ترمیم: ${pol.require_backup_first ? "روشن" : "خاموش"} • اهداف پایش‌شده: ${st.tracked_targets ?? 0} • Backoff فعال: ${st.active_backoffs ?? 0} • الگوهای آموخته‌شده: ${st.learned_patterns ?? 0}`;
      }
    }
  } catch { /* ignore when not authed */ }
}

document.addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-cl-act]");
  if (!btn) return;
  const act = btn.getAttribute("data-cl-act");
  const id = btn.getAttribute("data-cl-id");
  if (!act || !id) return;
  if (act === "revoke" && !await rbConfirm(currentLang === "en" ? "Revoke node membership and isolate it from traffic?" : "عضویت این نود لغو و از ترافیک ایزوله شود؟")) return;
  try {
    await api(`/api/v1/cluster/nodes/${encodeURIComponent(id)}/${encodeURIComponent(act)}`, { method: "POST", body: "{}" });
    refreshAll();
  } catch (e) {
    await rbAlert(e.message);
  }
});

function renderBackups(backups) {
  const all = backups || [];
  const filtered = filterByDayBucket(all, (b) => b.created_at, bkpDayFilter);
  const shown = filtered.slice(0, 10);
  const sumEl = document.getElementById("bkp-summary-line");
  if (sumEl) {
    sumEl.textContent = currentLang === "en"
      ? `Showing ${shown.length} of ${filtered.length} matching backup(s) (total: ${all.length}).`
      : `نمایش ${shown.length} از ${filtered.length} بکاپ فیلترشده (کل: ${all.length} رکورد — محدود به ۱۰ رکورد اخیر).`;
  }
  document.getElementById("backups-tbody").innerHTML = buildBackupRowsHtml(shown);
}

function buildEventItemsHtml(list) {
  return (list || []).map((e) => `
    <div class="event-item">
      <div>
        <strong>${esc(e.message)}</strong>
        <div class="muted">${esc(e.details || "")} • <span class="ltr-num">${esc(fmtDate(e.created_at))}</span> • ${esc(e.actor)}</div>
      </div>
      <span class="pill ${e.severity === 'critical' || e.severity === 'error' ? 'pill-danger' : e.severity === 'warning' ? 'pill-warn' : 'pill-info'}">${esc(e.severity)}</span>
    </div>`).join("") || `<div class="muted" style="padding:12px 0;">${currentLang === "en" ? "No events for selected filter." : "رویدادی برای فیلتر انتخاب‌شده یافت نشد."}</div>`;
}

function renderEvents(events) {
  const all = events || [];
  const filtered = filterByDayBucket(all, (e) => e.created_at, evDayFilter);
  const shown = filtered.slice(0, 10);
  const pill = document.getElementById("events-count-pill");
  if (pill) pill.textContent = currentLang === "en" ? `Latest ${shown.length}` : `${shown.length} اخیر`;
  const sumEl = document.getElementById("ev-summary-line");
  if (sumEl) {
    sumEl.textContent = currentLang === "en"
      ? `Showing ${shown.length} of ${filtered.length} matching event(s).`
      : `نمایش ${shown.length} از ${filtered.length} رویداد فیلترشده (محدود به ۱۰ رکورد اخیر).`;
  }
  document.getElementById("events-list").innerHTML = buildEventItemsHtml(shown);
}

function openRecordsModal(title, bodyHtml) {
  const m = document.getElementById("records-viewer-modal");
  const t = document.getElementById("rvm-title");
  const b = document.getElementById("rvm-body");
  if (!m || !t || !b) return;
  t.textContent = title;
  b.innerHTML = bodyHtml;
  m.classList.remove("hidden");
  document.body.style.overflow = "hidden";
}
function closeRecordsModal() {
  document.getElementById("records-viewer-modal")?.classList.add("hidden");
  document.body.style.overflow = "";
}
document.getElementById("btn-close-rvm")?.addEventListener("click", closeRecordsModal);
document.getElementById("records-viewer-modal")?.addEventListener("click", (ev) => {
  if (ev.target && ev.target.id === "records-viewer-modal") closeRecordsModal();
});
document.querySelectorAll("#bkp-day-filters [data-bkp-day]").forEach((btn) => {
  btn.addEventListener("click", () => {
    bkpDayFilter = btn.getAttribute("data-bkp-day") || "all";
    document.querySelectorAll("#bkp-day-filters .day-pill").forEach((b) => b.classList.toggle("active", b === btn));
    renderBackups(lastBackupsCache);
  });
});
document.querySelectorAll("#ev-day-filters [data-ev-day]").forEach((btn) => {
  btn.addEventListener("click", () => {
    evDayFilter = btn.getAttribute("data-ev-day") || "all";
    document.querySelectorAll("#ev-day-filters .day-pill").forEach((b) => b.classList.toggle("active", b === btn));
    renderEvents(lastEventsCache);
  });
});
document.getElementById("btn-open-bkp-modal")?.addEventListener("click", () => {
  const n = Math.max(1, Math.min(500, Number(document.getElementById("bkp-modal-count")?.value || 100)));
  const filtered = filterByDayBucket(lastBackupsCache, (b) => b.created_at, bkpDayFilter).slice(0, n);
  const tbl = `<div class="table-wrap"><table><thead><tr><th>${currentLang === "en" ? "Version" : "نسخه"}</th><th>${currentLang === "en" ? "Server" : "سرور"}</th><th>${currentLang === "en" ? "Category" : "دسته"}</th><th>${currentLang === "en" ? "Size" : "حجم"}</th><th>${currentLang === "en" ? "Status" : "وضعیت"}</th><th>${currentLang === "en" ? "Date" : "تاریخ"}</th><th>${currentLang === "en" ? "Actions" : "عملیات"}</th></tr></thead><tbody>${buildBackupRowsHtml(filtered)}</tbody></table></div>`;
  openRecordsModal(currentLang === "en" ? `Backups (${filtered.length} shown)` : `نمایش ${filtered.length} بکاپ اخیر`, tbl);
});
document.getElementById("btn-open-ev-modal")?.addEventListener("click", async () => {
  const n = Math.max(1, Math.min(500, Number(document.getElementById("ev-modal-count")?.value || 100)));
  try {
    const fresh = await api(`/api/v1/events?limit=${n}`);
    const filtered = filterByDayBucket(fresh || [], (e) => e.created_at, evDayFilter).slice(0, n);
    openRecordsModal(currentLang === "en" ? `Events (${filtered.length} shown)` : `نمایش ${filtered.length} رویداد اخیر`, buildEventItemsHtml(filtered));
  } catch (e) {
    await rbAlert(e.message);
  }
});

function renderSettings(st) {
  window._lastSettingsCache = st;
  const en = currentLang === "en";
  document.getElementById("settings-form").innerHTML = `
    <div class="form-row">
      <label>${en ? "Normal Interval (s)" : "پایش عادی (ثانیه)"}: <input name="normal" type="number" value="${esc(st.monitor_normal_sec)}" /></label>
      <label>${en ? "Anomaly Interval (s)" : "پایش ناهنجاری (ثانیه)"}: <input name="fast" type="number" value="${esc(st.monitor_fast_sec)}" /></label>
      <label>${en ? "Failover Cooldown (s)" : "Cooldown Failover (ثانیه)"}: <input name="cooldown" type="number" value="${esc(st.failover.cooldown_sec)}" /></label>
      <label>${en ? "Backup Retention" : "حداکثر بکاپ‌ها"}: <input name="retention" type="number" value="${esc(st.backup_retention)}" /></label>
    </div>
    <div class="form-row">
      <label>${en ? "Min Independent Checks" : "حداقل بررسی مستقل"}: <input name="min_checks" type="number" value="${esc(st.failover.min_independent_checks)}" /></label>
      <label>${en ? "Recovery Threshold" : "آستانه بازیابی"}: <input name="recovery_thr" type="number" value="${esc(st.failover.recovery_threshold)}" /></label>
      <label>${en ? "Max Latency (ms)" : "حداکثر Latency مجاز (ms)"}: <input name="max_lat" type="number" value="${esc(st.failover.max_latency_ms)}" /></label>
      <label>${en ? "Max Loss (%)" : "حداکثر Loss مجاز (%)"}: <input name="max_loss" type="number" value="${esc(st.failover.max_packet_loss_percent)}" /></label>
    </div>
    <div class="form-row">
      <label>${en ? "Max Self-Heal Attempts" : "سقف تلاش خودترمیمی در پنجره"}: <input name="max_attempts" type="number" value="${esc(st.recovery.max_attempts_per_window)}" /></label>
      <label>${en ? "Circuit Window (s)" : "پنجره Circuit Breaker (ثانیه)"}: <input name="window_sec" type="number" value="${esc(st.recovery.window_sec)}" /></label>
      <label>${en ? "Rate Limit (req/min)" : "Rate Limit (درخواست/دقیقه)"}: <input name="rate_limit" type="number" value="${esc(st.rate_limit_per_min)}" /></label>
    </div>
    <div class="form-row" style="flex-wrap:wrap;gap:10px 18px;align-items:center;">
      <label class="checkbox-row"><input type="checkbox" name="cf_auto" ${st.failover.auto_switch_cloudflare ? "checked" : ""} /> ${en ? "Auto-switch Cloudflare / ArvanCloud on Failover" : "تعویض خودکار Cloudflare / ArvanCloud هنگام Failover"}</label>
      <label class="checkbox-row"><input type="checkbox" name="mesh_rotation" ${st.failover.mesh_rotation_enabled ? "checked" : ""} /> ${en ? "Same-Region Mesh Rotation (Default: OFF)" : "چرخش هوشمند هم‌منطقه (ایران↔ایران / خارج↔خارج — پیش‌فرض: خاموش)"}</label>
      <label class="checkbox-row"><input type="checkbox" name="bkp_first" ${st.recovery.require_backup_first ? "checked" : ""} /> ${en ? "Require Backup Before Changes" : "الزام به بکاپ‌گیری قبل از هر تغییر"}</label>
      <label class="checkbox-row"><input type="checkbox" name="to_standby" ${st.recovery.auto_return_to_standby ? "checked" : ""} /> ${en ? "Return Recovered Server to Standby First" : "بازگشت سرور ترمیم‌شده به Standby قبل از ترافیک"}</label>
    </div>
    <button class="btn btn-primary" type="submit" style="width:fit-content">${en ? "Save Settings" : "ذخیره تنظیمات حرفه‌ای"}</button>`;
}

function openServerForm(id) {
  const form = document.getElementById("add-server-form");
  form.classList.remove("hidden");
  document.getElementById("srv-edit-id").value = id || "";
  if (!id) {
    form.reset();
    document.getElementById("srv-port").value = "22";
    const uEl = document.getElementById("srv-user");
    if (uEl) uEl.value = "root";
    document.getElementById("srv-submit-btn").textContent = currentLang === "en" ? "Add Server" : "ثبت سرور";
    return;
  }
  const s = lastServersCache.find((x) => x.id === id);
  if (!s) return;
  document.getElementById("srv-name").value = s.name || "";
  document.getElementById("srv-ip").value = s.ip || "";
  document.getElementById("srv-port").value = s.ssh_port || 22;
  const uEl = document.getElementById("srv-user");
  if (uEl) uEl.value = s.ssh_user || "root";
  document.getElementById("srv-location").value = s.location || (String(s.region || "").toLowerCase().includes("iran") ? "iran" : "foreign");
  document.getElementById("srv-role").value = s.role || "standby";
  document.getElementById("srv-tunnel-type").value = s.tunnel_type || "auto";
  const ahEl = document.getElementById("srv-auto-heal");
  if (ahEl) ahEl.checked = !s.auto_heal_disabled;
  document.getElementById("srv-secret").value = "";
  document.getElementById("srv-submit-btn").textContent = currentLang === "en" ? "Save Changes" : "ذخیره تغییرات";
}
function closeServerForm() {
  document.getElementById("add-server-form").classList.add("hidden");
  document.getElementById("add-server-form").reset();
  document.getElementById("srv-edit-id").value = "";
}
let _savingServer = false;
async function saveServer(ev) {
  ev.preventDefault();
  if (_savingServer) return;
  _savingServer = true;
  const subBtn = document.getElementById("srv-submit-btn");
  const prevText = subBtn ? subBtn.textContent : "";
  if (subBtn) { subBtn.disabled = true; subBtn.textContent = currentLang === "en" ? "Saving..." : "در حال ثبت..."; }
  try {
    const f = new FormData(ev.target);
    const editId = String(f.get("edit_id") || "").trim();
    const payload = {
      name: String(f.get("name") || "").trim(),
      ip: String(f.get("ip") || "").trim(),
      ssh_port: Number(f.get("ssh_port")) || 22,
      ssh_user: String(f.get("ssh_user") || "root").trim() || "root",
      location: String(f.get("location") || "foreign"),
      role: String(f.get("role") || "standby"),
      tunnel_type: String(f.get("tunnel_type") || "auto"),
      auto_heal_disabled: f.get("auto_heal") !== "on",
      auth_secret: String(f.get("auth_secret") || ""),
    };
    let res;
    if (editId) {
      res = await api(`/api/v1/servers/${encodeURIComponent(editId)}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      res = await api("/api/v1/servers", { method: "POST", body: JSON.stringify(payload) });
    }
    if (res && typeof res.ssh_reachable === "boolean") {
      const msg = res.ssh_reachable
        ? (currentLang === "en" ? `Server saved. SSH port reachable (${Number(res.latency_ms || 0).toFixed(1)} ms).` : `سرور ثبت شد. پورت SSH در دسترس است (${Number(res.latency_ms || 0).toFixed(1)} ms).`)
        : (currentLang === "en" ? "Server saved, but SSH port is currently unreachable." : "سرور ثبت شد، اما پورت SSH فعلاً در دسترس نیست.");
      await rbAlert(msg);
    }
    closeServerForm();
    refreshAll();
  } catch (e) {
    await rbAlert(e.message || (currentLang === "en" ? "Failed to save server." : "خطا در ثبت سرور."));
  } finally {
    _savingServer = false;
    if (subBtn) { subBtn.disabled = false; subBtn.textContent = prevText; }
  }
}
async function toggleServerAutoHeal(id, enabled) {
  await api(`/api/v1/servers/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify({ auto_heal_disabled: !enabled }),
  });
  refreshAll();
}
async function syncServer(id) {
  await api(`/api/v1/servers/${encodeURIComponent(id)}/sync`, { method: "POST" });
  await rbAlert(currentLang === "en" ? "Sync & health verification queued." : "دستور سینک و بررسی سلامت سرور ثبت شد.");
  refreshAll();
}
async function upgradeAgent(id) {
  if (!await rbConfirm(currentLang === "en"
    ? "Upgrade sentinel-agent on this server via stored SSH credentials?"
    : "آیا می‌خواهید ایجنت (sentinel-agent) روی این سرور با اطلاعات SSH ذخیره‌شده ارتقا یابد؟ (پس از این، آپدیت‌های بعدی به‌صورت خودکار روی mTLS انجام می‌شوند)")) return;
  try {
    const res = await api(`/api/v1/servers/${encodeURIComponent(id)}/upgrade-agent`, { method: "POST" });
    await rbAlert((currentLang === "en" ? "Agent upgrade result: " : "نتیجه ارتقای ایجنت: ") + (res.message || res.status || "ok"));
  } catch (e) {
    await rbAlert((currentLang === "en" ? "Agent upgrade failed: " : "خطا در ارتقای ایجنت: ") + e.message);
  }
  refreshAll();
}
async function deleteServer(id) {
  if (!await rbConfirm(currentLang === "en" ? "Delete this server? (An encrypted backup will be saved first)" : "آیا از حذف این سرور مطمئن هستید؟ (ابتدا بکاپ رمزنگاری‌شده ذخیره می‌شود)")) return;
  await api(`/api/v1/servers/${encodeURIComponent(id)}`, { method: "DELETE" });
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
async function openEditTunnel(id) {
  const t = (lastTunnelsCache || []).find((x) => x.id === id);
  if (!t) return;
  if (t.discovered && !await rbConfirm(currentLang === "en"
    ? `This tunnel (${t.name}) was pre-existing on the server. Allow Rahban to edit it?`
    : `این تانل (${t.name}) از قبل روی سرور وجود داشته است. آیا اجازه می‌دهید راهبان آن را ویرایش کند؟`)) return;
  const modal = document.getElementById("tunnel-edit-modal");
  if (!modal) return;
  const fam = findFamilyForTransport(t.type || "backhaul_tcpmux");
  populateFamilySelectFor("te-family", "te-type", fam);
  const famSel = document.getElementById("te-family");
  if (famSel) famSel.value = fam;
  populateTransportSelectFor("te-type", fam, t.type || "");
  document.getElementById("te-id").value = t.id || "";
  document.getElementById("te-name").value = t.name || "";
  document.getElementById("te-iface").value = t.interface_name || "";
  const srvs = lastServersCache || [];
  const srvOpts = srvs.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.ip)})</option>`).join("");
  const teSrc = document.getElementById("te-src-server");
  const teDst = document.getElementById("te-dst-server");
  if (teSrc) { teSrc.innerHTML = srvOpts; teSrc.value = t.source_server_id || ""; }
  if (teDst) { teDst.innerHTML = srvOpts; teDst.value = t.target_server_id || ""; }
  document.getElementById("te-tun-port").value = t.tunnel_port || "";
  document.getElementById("te-ports").value = t.ports || "";
  document.getElementById("te-group").value = t.failover_group || "";
  document.getElementById("te-local-ep").value = t.local_endpoint || "";
  document.getElementById("te-remote-ep").value = t.remote_endpoint || "";
  document.getElementById("te-priority").value = t.priority || 10;
  document.getElementById("te-auto-heal").checked = !!t.auto_heal_enabled;
  document.getElementById("te-apply").checked = true;
  document.getElementById("te-msg").textContent = "";
  modal.dataset.origType = t.type || "";
  modal.dataset.lastType = t.type || "";
  modal.classList.remove("hidden");
  document.body.style.overflow = "hidden";
}

function renderCommands(cmds) {
  const tbody = document.getElementById("commands-tbody");
  const pill = document.getElementById("commands-count-pill");
  if (pill) pill.textContent = String(cmds.length || 0);
  if (!tbody) return;
  if (!cmds || cmds.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">${currentLang === "en" ? "No agent commands queued yet." : "هنوز دستوری در صف ایجنت ثبت نشده است."}</td></tr>`;
    return;
  }
  const badge = (st) => {
    const cls = st === "succeeded" ? "pill-ok" : st === "failed" ? "pill-err" : st === "dispatched" ? "pill-info" : "pill-warn";
    return `<span class="pill ${cls}">${esc(st || "unknown")}</span>`;
  };
  tbody.innerHTML = cmds.slice(0, 20).map((c) => `
    <tr>
      <td><strong class="ltr-num">${esc(c.action)}</strong></td>
      <td class="ltr-num">${esc(c.server_id)}</td>
      <td>${badge(c.status)}</td>
      <td class="ltr-num" style="max-width:340px;white-space:normal;word-break:break-word;">${esc(c.result || (currentLang === "en" ? "waiting for agent heartbeat..." : "در انتظار دریافت توسط ایجنت..."))}</td>
      <td class="ltr-num">${esc(c.updated_at ? new Date(c.updated_at).toLocaleString() : "")}</td>
    </tr>`).join("");
}

function closeTunnelEditModal() {
  document.getElementById("tunnel-edit-modal")?.classList.add("hidden");
  document.body.style.overflow = "";
}
document.addEventListener("click", (ev) => {
  if (ev.target && (ev.target.id === "btn-cancel-tun-edit" || ev.target.id === "tunnel-edit-modal")) {
    closeTunnelEditModal();
  }
});

async function submitTunnelEditForm(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const id = document.getElementById("te-id").value;
  const msg = document.getElementById("te-msg");
  const modal = document.getElementById("tunnel-edit-modal");
  const origType = modal?.dataset?.origType || "";
  const newType = document.getElementById("te-type").value.trim();
  if (origType && newType && origType !== newType) {
    const ok = await rbConfirm(currentLang === "en"
      ? `Switch tunnel protocol from ${origType} to ${newType}?\n\nThe old tunnel/service will be safely deleted on both servers, the new one will be deployed, and port forwarding will be re-applied.`
      : `آیا از تغییر پروتکل تانل از «${origType}» به «${newType}» مطمئن هستید؟\n\nتانل قبلی به‌صورت امن از روی دو سرور حذف می‌شود، تانل جدید ساخته خواهد شد و پورت‌فورواردها مجدداً اعمال می‌شوند.`);
    if (!ok) return;
  }
  const payload = {
    name: document.getElementById("te-name").value.trim(),
    type: newType,
    source_server_id: document.getElementById("te-src-server")?.value || undefined,
    target_server_id: document.getElementById("te-dst-server")?.value || undefined,
    interface_name: document.getElementById("te-iface").value.trim(),
    tunnel_port: Number(document.getElementById("te-tun-port").value || 0),
    ports: document.getElementById("te-ports").value.trim(),
    failover_group: document.getElementById("te-group").value.trim(),
    local_endpoint: document.getElementById("te-local-ep").value.trim(),
    remote_endpoint: document.getElementById("te-remote-ep").value.trim(),
    priority: Number(document.getElementById("te-priority").value || 0),
    auto_heal_enabled: document.getElementById("te-auto-heal").checked,
    apply: document.getElementById("te-apply").checked,
  };
  try {
    const res = await api(`/api/v1/tunnels/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    const n = (res.command_ids || []).length;
    const cn = (res.cleanup_cmd_ids || []).length;
    let doneMsg = "";
    if (res.switched_from) {
      doneMsg = currentLang === "en"
        ? `Switched ${res.switched_from} → ${newType} (backup: ${res.backup_id}). Cleanup: ${cn}, Deploy: ${n}.`
        : `تغییر پروتکل ${res.switched_from} به ${newType} انجام شد (بکاپ: ${res.backup_id}). حذف قبلی: ${cn} | ساخت جدید: ${n}.`;
    } else {
      doneMsg = currentLang === "en"
        ? `Saved (backup: ${res.backup_id}). Dispatched ${n} agent command(s).`
        : `ذخیره شد (بکاپ: ${res.backup_id}). ${n} دستور واقعی برای ایجنت ارسال شد.`;
    }
    msg.textContent = doneMsg;
    if (modal) modal.dataset.origType = newType;
    closeTunnelEditModal();
    refreshAll();
    rbAlert(doneMsg);
  } catch (e) {
    msg.textContent = (currentLang === "en" ? "Error: " : "خطا: ") + e.message;
  }
}
document.addEventListener("click", (ev) => {
  if (ev.target && ev.target.id === "btn-save-tun-edit") submitTunnelEditForm(ev);
});
document.addEventListener("submit", (ev) => {
  if (ev.target && ev.target.id === "tunnel-edit-form") submitTunnelEditForm(ev);
});

async function healTunnel(id) {
  const t = (lastTunnelsCache || []).find((x) => x.id === id);
  if (t && t.discovered && !await rbConfirm(currentLang === "en"
    ? `This tunnel (${t.name}) was pre-existing on the server. Allow Rahban to restart/heal it?`
    : `این تانل (${t.name}) از قبل روی سرور وجود داشته است. آیا اجازهٔ خودترمیمی/ری‌استارت آن را می‌دهید؟`)) return;
  await api(`/api/v1/tunnels/${encodeURIComponent(id)}/heal`, { method: "POST" });
  refreshAll();
}
async function activateTunnel(id) {
  await api(`/api/v1/tunnels/${encodeURIComponent(id)}/activate`, { method: "POST" });
  await rbAlert(currentLang === "en" ? "Primary path switched (after backup)." : "مسیر اصلی با موفقیت (پس از بکاپ‌گیری) به این تانل منتقل شد.");
  refreshAll();
}
async function toggleTunnel(id, disable) {
  const t = (lastTunnelsCache || []).find((x) => x.id === id);
  if (t && t.discovered && !await rbConfirm(currentLang === "en"
    ? `This tunnel (${t.name}) was pre-existing on the server. Allow Rahban to ${disable ? "pause" : "restore"} it?`
    : `این تانل (${t.name}) از قبل روی سرور وجود داشته است. آیا اجازه می‌دهید وضعیت آن تغییر کند؟`)) return;
  await api(`/api/v1/tunnels/${encodeURIComponent(id)}/toggle`, {
    method: "POST",
    body: JSON.stringify({ disabled: disable }),
  });
  refreshAll();
}
async function deleteTunnel(id) {
  const t = (lastTunnelsCache || []).find((x) => x.id === id);
  if (t && t.discovered) {
    if (!await rbConfirm(currentLang === "en"
      ? `Remove pre-existing tunnel (${t.name}) from Rahban list? (It will NOT be deleted from the server OS.)`
      : `آیا تانل شناسایی‌شده (${t.name}) از لیست راهبان حذف شود؟ (برای امنیت، سرویس اصلی روی سیستم‌عامل سرور دست‌نخورده باقی می‌ماند.)`)) return;
    await api(`/api/v1/tunnels/${encodeURIComponent(id)}`, { method: "DELETE" });
    refreshAll();
    return;
  }
  if (!await rbConfirm(currentLang === "en" ? "Delete this tunnel? (An encrypted backup will be saved first)" : "آیا از حذف این تانل مطمئن هستید؟ (ابتدا بکاپ رمزنگاری‌شده ذخیره می‌شود)")) return;
  await api(`/api/v1/tunnels/${encodeURIComponent(id)}`, { method: "DELETE" });
  refreshAll();
}
function fmtGB(bytes) {
  return (Number(bytes || 0) / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}
async function detectXUI() {
  const res = await api("/api/v1/integrations/xui/detect", { method: "POST" });
  const el = document.getElementById("xui-detect-msg");
  if (el) el.textContent = res.message;
}
let lastXUIInbounds = [];
let lastXUIEnabled = false;
let lastXUISelected = new Set();
let xuiSaving = false;

function xuiInboundKey(it) {
  return `${it.server_id || "core"}|${it.panel_path || ""}|${it.id}`;
}

function renderXUIInbounds(list, enabled) {
  lastXUIInbounds = Array.isArray(list) ? list : [];
  lastXUIEnabled = Boolean(enabled);
  const pill = document.getElementById("xui-status-pill");
  const btn = document.getElementById("btn-xui-toggle");
  const taBtn = document.getElementById("btn-ta-xui-toggle");
  const chk = document.getElementById("xui-enabled-toggle");
  const filter = document.getElementById("xui-server-filter");
  if (pill) {
    pill.textContent = enabled ? (currentLang === "en" ? "ON (Multi-Panel)" : "روشن — پایش چندپنل") : (currentLang === "en" ? "OFF" : "خاموش");
    pill.className = "pill " + (enabled ? "pill-ok" : "pill-warn");
  }
  const toggleLabel = enabled ? (currentLang === "en" ? "Turn OFF" : "خاموش کردن") : (currentLang === "en" ? "Turn ON" : "روشن کردن");
  if (btn) {
    btn.textContent = toggleLabel;
    btn.className = "btn btn-sm " + (enabled ? "" : "btn-primary");
  }
  if (taBtn) {
    taBtn.textContent = toggleLabel;
  }
  if (chk && !xuiSaving && document.activeElement !== chk) {
    chk.checked = Boolean(enabled);
  }
  if (filter) {
    filter.style.display = enabled ? "" : "none";
    const prev = filter.value || "all";
    const servers = new Map();
    for (const it of lastXUIInbounds) {
      const sid = it.server_id || "core";
      if (!servers.has(sid)) servers.set(sid, `${it.server_name || "Core"}${it.server_ip ? " (" + it.server_ip + ")" : ""}`);
    }
    filter.innerHTML = `<option value="all">${currentLang === "en" ? "All servers" : "همه سرورها"}</option>` +
      [...servers.entries()].map(([id, lbl]) => `<option value="${esc(id)}">${esc(lbl)}</option>`).join("");
    if ([...filter.options].some((o) => o.value === prev)) filter.value = prev;
  }
  const tb = document.getElementById("xui-tbody");
  if (!tb) return;
  if (!enabled) {
    tb.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;">${currentLang === "en" ? "3X-UI monitoring is OFF by default. Click Turn ON to scan all servers." : "پایش 3X-UI به‌صورت پیش‌فرض خاموش است. برای خواندن خودکار همه پنل‌ها روی «روشن کردن» کلیک کنید."}</td></tr>`;
    return;
  }
  const selectedSrv = filter?.value || "all";
  const rows = lastXUIInbounds.filter((it) => selectedSrv === "all" || (it.server_id || "core") === selectedSrv);
  if (rows.length === 0) {
    tb.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;">${currentLang === "en" ? "Waiting for agent heartbeat (~10s) to read local x-ui.db..." : "در حال دریافت آمار از ایجنت‌ها (حدود ۱۰ ثانیه بعد از روشن‌کردن بروزرسانی می‌شود)..."}</td></tr>`;
    return;
  }
  const allByDefault = lastXUISelected.size === 0;
  tb.innerHTML = rows.map((it) => {
    const key = xuiInboundKey(it);
    const checked = allByDefault || lastXUISelected.has(key);
    const panelTag = it.panel_path ? `<div class="muted" dir="ltr" style="font-size:10px;">${esc(it.panel_path)}</div>` : "";
    return `
    <tr>
      <td style="text-align:center;"><input type="checkbox" class="xui-inbound-chk" data-key="${esc(key)}" ${checked ? "checked" : ""} /></td>
      <td style="text-align:right;"><strong>${esc(it.server_name || "Core")}</strong>${it.server_ip ? ` <span class="muted" dir="ltr" style="font-size:11px;">${esc(it.server_ip)}</span>` : ""}${panelTag}</td>
      <td style="text-align:right;">${esc(it.remark)} ${it.simulated ? '<span class="pill pill-warn">Sim</span>' : ''}</td>
      <td style="text-align:center;" dir="ltr">${esc(it.protocol)}</td>
      <td style="text-align:center;" dir="ltr">${esc(it.port)}</td>
      <td style="text-align:center;" dir="ltr">${fmtGB(it.up_bytes)}</td>
      <td style="text-align:center;" dir="ltr">${fmtGB(it.down_bytes)}</td>
      <td style="text-align:center;"><span class="pill ${it.enable === false ? "pill-err" : "pill-ok"}">${it.enable === false ? (currentLang === "en" ? "Disabled" : "غیرفعال") : (currentLang === "en" ? "Active" : "فعال")}</span></td>
    </tr>`;
  }).join("");
}

async function toggleXUIInboundSelection(key, checked) {
  if (lastXUISelected.size === 0) {
    for (const it of lastXUIInbounds) lastXUISelected.add(xuiInboundKey(it));
  }
  if (checked) lastXUISelected.add(key);
  else lastXUISelected.delete(key);
  try {
    const cur = await api("/api/v1/settings");
    cur.selected_xui_inbounds = [...lastXUISelected];
    await api("/api/v1/settings", { method: "PUT", body: JSON.stringify(cur) });
  } catch (e) {
    await rbAlert("خطا در ذخیره انتخاب اینباند: " + e.message);
  }
}

async function toggleXUIMonitor(forceState) {
  const next = typeof forceState === "boolean" ? forceState : !lastXUIEnabled;
  xuiSaving = true;
  try {
    await api("/api/v1/integrations/xui", {
      method: "PUT",
      body: JSON.stringify({
        enabled: next,
        dry_run: false,
        base_url: "",
        username: "",
        password: "",
      }),
    });
    lastXUIEnabled = next;
    const chk = document.getElementById("xui-enabled-toggle");
    if (chk) chk.checked = next;
    const msg = document.getElementById("xui-detect-msg");
    if (msg) {
      msg.textContent = next
        ? "پایش خودکار 3X-UI روشن شد! در حال خواندن تمام فایل‌های x-ui.db روی سرورها (حدود ۱۰ ثانیه)..."
        : "پایش 3X-UI خاموش شد.";
    }
    if (next) {
      renderXUIInbounds([], true);
      setTimeout(() => { refreshXUIInbounds(); loadTrafficAudit(); }, 3500);
      setTimeout(() => { refreshXUIInbounds(); loadTrafficAudit(); }, 11000);
    } else {
      renderXUIInbounds([], false);
      loadTrafficAudit();
    }
  } catch (e) {
    await rbAlert("خطا در تغییر وضعیت پایش 3X-UI: " + e.message);
  } finally {
    xuiSaving = false;
  }
}

async function toggleDCBillingAlert(enabled) {
  try {
    const cur = await api("/api/v1/settings");
    cur.dc_billing_alert_enabled = Boolean(enabled);
    await api("/api/v1/settings", { method: "PUT", body: JSON.stringify(cur) });
  } catch (e) {
    await rbAlert("خطا در ذخیره تنظیم هشدار ضریب دیتاسنتر: " + e.message);
  }
}

async function loadXUIState() {
  if (xuiSaving) return;
  try {
    const cfg = await api("/api/v1/integrations/xui");
    const enabled = Boolean(cfg && cfg.enabled);
    const list = enabled ? await api("/api/v1/integrations/xui/inbounds") : [];
    renderXUIInbounds(list, enabled);
  } catch { /* ignore when not authed */ }
}
async function refreshXUIInbounds() {
  try {
    const enabled = Boolean(lastXUIEnabled || document.getElementById("xui-enabled-toggle")?.checked);
    const list = await api("/api/v1/integrations/xui/inbounds");
    renderXUIInbounds(list, enabled);
  } catch (e) {
    const el = document.getElementById("xui-detect-msg");
    if (el) el.textContent = e.message;
  }
}
async function saveXUI(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const enabled = f.get("enabled") === "on";
  await api("/api/v1/integrations/xui", {
    method: "PUT",
    body: JSON.stringify({
      enabled,
      dry_run: false,
      base_url: f.get("base_url") || "",
      username: f.get("username") || "",
      password: f.get("password") || "",
    }),
  });
  const msg = document.getElementById("xui-detect-msg");
  if (msg) {
    msg.textContent = enabled
      ? "پایش خودکار و بدون رمز 3X-UI فعال شد. ایجنت‌ها در هر هارت‌بیت آمار x-ui.db را فقط‌خواندنی ارسال می‌کنند."
      : "پایش 3X-UI خاموش شد.";
  }
  await refreshXUIInbounds();
}
function resetCFAccountForm() {
  const form = document.getElementById("cf-account-form");
  if (form) form.reset();
  const idEl = document.getElementById("cf-acc-edit-id");
  if (idEl) idEl.value = "";
  const tokEl = document.getElementById("cf-token-input");
  if (tokEl) tokEl.required = true;
  const subBtn = document.getElementById("btn-cf-acc-submit");
  if (subBtn) subBtn.textContent = "اتصال و ذخیره حساب DNS";
  const cancelBtn = document.getElementById("btn-cf-acc-cancel");
  if (cancelBtn) cancelBtn.style.display = "none";
  syncDNSProviderUI();
}

function startEditDNSAccount(id) {
  const a = (lastCFAccountsCache || []).find((x) => x.id === id);
  if (!a) return;
  const form = document.getElementById("cf-account-form");
  if (!form) return;
  document.getElementById("cf-acc-edit-id").value = a.id;
  form.elements["provider"].value = a.provider || "cloudflare";
  form.elements["name"].value = a.name || "";
  form.elements["domain"].value = a.domain || "";
  form.elements["zone_id"].value = a.zone_id || "";
  form.elements["dry_run"].checked = Boolean(a.dry_run);
  const tokEl = document.getElementById("cf-token-input");
  if (tokEl) { tokEl.value = ""; tokEl.required = false; tokEl.placeholder = "خالی بگذارید تا توکن قبلی حفظ شود"; }
  const subBtn = document.getElementById("btn-cf-acc-submit");
  if (subBtn) subBtn.textContent = "ذخیره تغییرات حساب";
  const cancelBtn = document.getElementById("btn-cf-acc-cancel");
  if (cancelBtn) cancelBtn.style.display = "";
  syncDNSProviderUI();
  form.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function toggleDNSAccountEnabled(id) {
  const a = (lastCFAccountsCache || []).find((x) => x.id === id);
  if (!a) return;
  const next = a.enabled === false;
  try {
    await api(`/api/v1/cloudflare/accounts/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify({ enabled: next }),
    });
    refreshAll();
  } catch (e) {
    await rbAlert("خطا: " + e.message);
  }
}

function resetCFRecordForm() {
  const form = document.getElementById("cf-record-form");
  if (form) form.reset();
  const idEl = document.getElementById("cf-rec-edit-id");
  if (idEl) idEl.value = "";
  const cfid = document.getElementById("cf-rec-cfid");
  if (cfid) cfid.value = "";
  const fbBox = document.getElementById("cf-fallback-ips-list");
  if (fbBox) fbBox.innerHTML = "";
  const subBtn = document.getElementById("btn-cf-rec-submit");
  if (subBtn) subBtn.textContent = "ثبت تنظیمات Failover رکورد";
  const cancelBtn = document.getElementById("btn-cf-rec-cancel");
  if (cancelBtn) cancelBtn.style.display = "none";
}

function startEditDNSRecord(id) {
  const r = (lastCFRecordsCache || []).find((x) => x.id === id);
  if (!r) return;
  const form = document.getElementById("cf-record-form");
  if (!form) return;
  document.getElementById("cf-rec-edit-id").value = r.id;
  document.getElementById("cf-rec-cfid").value = r.cloudflare_record_id || "";
  document.getElementById("cf-rec-account").value = r.account_id || "";
  document.getElementById("cf-rec-type").value = r.type || "A";
  document.getElementById("cf-rec-name").value = r.name || "";
  document.getElementById("cf-rec-content").value = r.primary_ip || r.content || "";
  document.getElementById("cf-rec-primary").value = r.primary_server_id || "";
  syncCFTunnelOptions().then(() => {
    const tSel = document.getElementById("cf-rec-tunnel");
    if (tSel && r.preferred_tunnel) tSel.value = r.preferred_tunnel;
  });
  form.elements["weight"].value = r.weight || 100;
  document.getElementById("cf-rec-proxied").checked = Boolean(r.proxied);
  form.elements["auto_failover"].checked = Boolean(r.auto_failover);
  form.elements["auto_failback"].checked = Boolean(r.auto_failback);
  const fbBox = document.getElementById("cf-fallback-ips-list");
  if (fbBox) {
    fbBox.innerHTML = "";
    const ips = Array.isArray(r.fallback_ips) ? r.fallback_ips : [];
    if (ips.length === 0) addCFFallbackIPRow("");
    else ips.slice(0, 5).forEach((ip) => addCFFallbackIPRow(ip));
  }
  const subBtn = document.getElementById("btn-cf-rec-submit");
  if (subBtn) subBtn.textContent = "ذخیره تغییرات رکورد";
  const cancelBtn = document.getElementById("btn-cf-rec-cancel");
  if (cancelBtn) cancelBtn.style.display = "";
  form.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function addCFAccount(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const editID = String(document.getElementById("cf-acc-edit-id")?.value || "").trim();
  try {
    if (editID) {
      await api(`/api/v1/cloudflare/accounts/${encodeURIComponent(editID)}`, {
        method: "PUT",
        body: JSON.stringify({
          provider: f.get("provider") || "cloudflare",
          name: f.get("name"), domain: f.get("domain"), zone_id: f.get("zone_id") || "",
          api_token: f.get("api_token") || "", dry_run: f.get("dry_run") === "on",
        }),
      });
    } else {
      await api("/api/v1/cloudflare/accounts", {
        method: "POST",
        body: JSON.stringify({
          provider: f.get("provider") || "cloudflare",
          name: f.get("name"), domain: f.get("domain"), zone_id: f.get("zone_id") || "",
          api_token: f.get("api_token"), dry_run: f.get("dry_run") === "on",
        }),
      });
    }
    autoFetchedCFAccountID = "";
    resetCFAccountForm();
    refreshAll();
  } catch (e) {
    await rbAlert("خطا: " + e.message);
  }
}
async function deleteDNSAccount(id) {
  if (!await rbConfirm(currentLang === "en" ? "Delete this DNS account?" : "آیا از حذف این حساب DNS مطمئن هستید؟")) return;
  await api(`/api/v1/cloudflare/accounts/${encodeURIComponent(id)}`, { method: "DELETE" });
  refreshAll();
}
async function deleteDNSRecord(id) {
  if (!await rbConfirm(currentLang === "en" ? "Delete this DNS record?" : "آیا از حذف این رکورد DNS مطمئن هستید؟")) return;
  await api(`/api/v1/cloudflare/records/${encodeURIComponent(id)}`, { method: "DELETE" });
  refreshAll();
}
async function clusterSyncAll() {
  if (!await rbConfirm(currentLang === "en" ? "Sync all Rahban-managed tunnels across servers? (Pre-existing tunnels will NOT be touched.)" : "همگام‌سازی یک‌کلیک فقط برای تانل‌های مدیریت‌شده راهبان انجام شود؟ (تانل‌های قبلی/خارجی دست‌نخورده می‌مانند)")) return;
  const res = await api("/api/v1/cluster/sync-all", { method: "POST" });
  await rbAlert(currentLang === "en"
    ? `Synced ${res.managed_tunnels} managed tunnel(s), queued ${res.commands_queued} command(s).`
    : `${res.managed_tunnels} تانل مدیریت‌شده همگام‌سازی و ${res.commands_queued} دستور در صف قرار گرفت.`);
  refreshAll();
}
async function addCFRecord(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const w = Number(f.get("weight") || 100);
  const content = String(f.get("content") || "").trim();
  const fallbackIPs = getCFFallbackIPs();
  const editID = String(document.getElementById("cf-rec-edit-id")?.value || "").trim();
  try {
    if (editID) {
      await api(`/api/v1/cloudflare/records/${encodeURIComponent(editID)}`, {
        method: "PUT",
        body: JSON.stringify({
          primary_ip: content,
          fallback_ips: fallbackIPs,
          weight: w > 0 ? w : 100,
          primary_server_id: String(f.get("primary_server_id") || "").trim(),
          preferred_tunnel: String(f.get("preferred_tunnel") || "").trim(),
          proxied: f.get("proxied") === "on",
          auto_failover: f.get("auto_failover") === "on",
          auto_failback: f.get("auto_failback") === "on",
        }),
      });
    } else {
      await api("/api/v1/cloudflare/records", {
        method: "POST",
        body: JSON.stringify({
          account_id: f.get("account_id"),
          cloudflare_record_id: String(f.get("cloudflare_record_id") || "").trim(),
          type: f.get("type"),
          name: f.get("name"),
          content,
          primary_ip: content,
          fallback_ips: fallbackIPs,
          weight: w > 0 ? w : 100,
          primary_server_id: String(f.get("primary_server_id") || "").trim(),
          preferred_tunnel: String(f.get("preferred_tunnel") || "").trim(),
          preserve_ports: true,
          proxied: f.get("proxied") === "on",
          auto_failover: f.get("auto_failover") === "on",
          auto_failback: f.get("auto_failback") === "on",
        }),
      });
    }
    resetCFRecordForm();
    refreshAll();
  } catch (e) {
    await rbAlert("خطا: " + e.message);
  }
}
async function switchDNS(id) {
  const ip = await rbPrompt("آدرس IP جدید برای ساب‌دامنه را وارد کنید:", "", "تعویض IP رکورد DNS", "مثلاً 212.80.10.232");
  if (!ip) return;
  try {
    const res = await api(`/api/v1/cloudflare/records/${encodeURIComponent(id)}/switch`, {
      method: "POST",
      body: JSON.stringify({ new_content: ip, reason: "manual dashboard switch" }),
    });
    await rbAlert(res.message);
    refreshAll();
  } catch (e) {
    await rbAlert("خطا: " + e.message);
  }
}
async function rollbackDNS(id) {
  const res = await api(`/api/v1/cloudflare/records/${encodeURIComponent(id)}/rollback`, { method: "POST" });
  await rbAlert(res.message);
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
  await rbAlert("وضعیت تأیید یکپارچگی: " + rec.status);
  refreshAll();
}
async function restoreBkp(id) {
  if (!await rbConfirm("آیا از بازیابی این نسخه پشتیبان مطمئن هستید؟")) return;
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
  st.failover.mesh_rotation_enabled = f.get("mesh_rotation") === "on";
  st.recovery.max_attempts_per_window = Number(f.get("max_attempts"));
  st.recovery.window_sec = Number(f.get("window_sec"));
  st.recovery.require_backup_first = f.get("bkp_first") === "on";
  st.recovery.auto_return_to_standby = f.get("to_standby") === "on";
  await api("/api/v1/settings", { method: "PUT", body: JSON.stringify(st) });
  await rbAlert("تنظیمات حرفه‌ای با موفقیت ذخیره شد.");
  refreshAll();
}

async function submitChangeToken(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const out = document.getElementById("change-token-result");
  const newTok = String(f.get("new_token") || "").trim();
  try {
    await api("/api/v1/auth/change-token", {
      method: "POST",
      body: JSON.stringify({
        current_token: f.get("current_token"),
        new_token: newTok,
      }),
    });
    sessionStorage.setItem("sentinel_token", newTok);
    ev.target.reset();
    out.textContent = currentLang === "en" ? "Panel token updated successfully." : "رمز/توکن پنل با موفقیت تغییر یافت.";
    connectWS();
  } catch (e) {
    out.textContent = (currentLang === "en" ? "Error: " : "خطا: ") + e.message;
  }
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
    await rbAlert("SSL با موفقیت روی پنل فعال شد.");
  } catch (e) {
    await rbAlert("خطا در صدور SSL: " + e.message);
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
      min_severity: f.get("alert_on_recovery") === "on" ? "info" : "warning",
      alert_on_outage: f.get("alert_on_outage") === "on",
      alert_on_recovery: f.get("alert_on_recovery") === "on",
      alert_on_switch: f.get("alert_on_switch") === "on",
      send_backup_report: f.get("send_backup_report") === "on",
      backup_report_hours: Number(f.get("backup_report_hours") || 12),
    }),
  });
  await rbAlert("تنظیمات اعلان ذخیره شد.");
}

async function saveProvider(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const res = await api("/api/v1/provider", {
    method: "PUT",
    body: JSON.stringify({
      enabled: f.get("enabled") === "on",
      provider: f.get("provider"),
      server_ref: f.get("server_ref"),
      api_token: f.get("api_token"),
      endpoint: f.get("endpoint"),
    }),
  });
  const hint = document.getElementById("provider-token-hint");
  if (hint) hint.textContent = res && res.masked_token ? `توکن ذخیره‌شده: ${res.masked_token}` : "";
  await rbAlert("تنظیمات Provider OOB ذخیره شد.");
}

async function loadProviderForm() {
  const form = document.getElementById("provider-form");
  if (!form) return;
  try {
    const cfg = await api("/api/v1/provider");
    if (form.elements.enabled) form.elements.enabled.checked = !!cfg.enabled;
    if (form.elements.provider && cfg.provider) form.elements.provider.value = cfg.provider;
    if (form.elements.server_ref && document.activeElement !== form.elements.server_ref) {
      form.elements.server_ref.value = cfg.server_ref || "";
    }
    if (form.elements.endpoint && document.activeElement !== form.elements.endpoint) {
      form.elements.endpoint.value = cfg.endpoint || "";
    }
    const hint = document.getElementById("provider-token-hint");
    if (hint) hint.textContent = cfg.masked_token ? `توکن ذخیره‌شده: ${cfg.masked_token}` : "توکن هنوز ثبت نشده است.";
  } catch { /* ignore when not authed */ }
}

async function loadSSLStatus() {
  const el = document.getElementById("ssl-status-text");
  if (!el) return;
  try {
    const st = await api("/api/v1/ssl/status");
    if (st && (st.domain || st.message)) {
      el.textContent = `${st.domain || "—"} (${st.mode || "tls"}) — ${st.message || (st.active ? "فعال" : "غیرفعال")}`;
    } else {
      el.textContent = "گواهی فعال بارگذاری نشد.";
    }
  } catch {
    el.textContent = "خطا در خواندن وضعیت SSL";
  }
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
        core_url: String(f.get("core_url") || "").trim(),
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

let _wsConnecting = false;
async function connectWS() {
  const tok = getToken();
  if (!tok || _wsConnecting) return;
  _wsConnecting = true;
  const dot = document.getElementById("ws-status");
  const mDot = document.getElementById("mobile-live-dot");
  const setLiveDot = (ok) => {
    if (!mDot) return;
    mDot.style.background = ok ? "#10b981" : "#f59e0b";
    mDot.style.boxShadow = ok ? "0 0 0 4px rgba(16, 185, 129, 0.2)" : "0 0 0 4px rgba(245, 158, 11, 0.22)";
    mDot.title = ok ? "Live" : "Disconnected";
  };
  try {
    const tRes = await api("/api/v1/ws-ticket", { method: "POST" });
    const ticket = tRes && tRes.ticket ? String(tRes.ticket) : "";
    if (!ticket) throw new Error("missing websocket ticket");
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    const ws = new WebSocket(proto + location.host + "/ws?ticket=" + encodeURIComponent(ticket));
    ws.onopen = () => {
      _wsConnecting = false;
      const dict = i18n[currentLang] || i18n.fa;
      if (dot) {
        dot.textContent = dict.wsConnected;
        dot.style.color = "#22c55e";
      }
      setLiveDot(true);
    };
    ws.onmessage = () => refreshAll();
    ws.onclose = () => {
      _wsConnecting = false;
      const dict = i18n[currentLang] || i18n.fa;
      if (dot) {
        dot.textContent = dict.wsDisconnected;
        dot.style.color = "#f59e0b";
      }
      setLiveDot(false);
      setTimeout(connectWS, 3000);
    };
    ws.onerror = () => {
      _wsConnecting = false;
      setLiveDot(false);
    };
  } catch {
    _wsConnecting = false;
    const dict = i18n[currentLang] || i18n.fa;
    if (dot) {
      dot.textContent = dict.wsDisconnected;
      dot.style.color = "#f59e0b";
    }
    setLiveDot(false);
    setTimeout(connectWS, 4000);
  }
}

async function discoverExistingTunnels() {
  const msg = document.getElementById("discover-tunnels-msg");
  try {
    const res = await api("/api/v1/tunnels/discover", { method: "POST" });
    if (msg) {
      msg.textContent = currentLang === "en"
        ? `Read-only scan complete: ${res.discovered} found, ${res.added} newly added.`
        : `اسکن فقط‌خواندنی انجام شد: ${res.discovered} مورد شناسایی و ${res.added} تانل جدید به پنل اضافه شد.`;
    }
    refreshAll();
  } catch (e) {
    if (msg) msg.textContent = "خطا: " + e.message;
  }
}

function syncOptServerSelect() {
  const sel = document.getElementById("opt-server-select");
  if (!sel) return;
  const prev = sel.value || "all";
  const allLbl = currentLang === "en" ? "All online servers" : "همه سرورهای آنلاین";
  sel.innerHTML = `<option value="all">${allLbl}</option>` +
    (lastServersCache || []).map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.ip)})</option>`).join("");
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

async function inspectOptimize() {
  syncOptServerSelect();
  const prof = document.getElementById("opt-profile")?.value || "balanced";
  const pill = document.getElementById("opt-cc-pill");
  const strip = document.getElementById("opt-kpi-strip");
  const txt = document.getElementById("opt-status-text");
  const pre = document.getElementById("opt-output");
  try {
    const st = await api(`/api/v1/optimize/status?profile=${encodeURIComponent(prof)}`);
    if (pill) {
      pill.textContent = st.current_cc ? `CC: ${st.current_cc}` : "N/A";
      pill.className = "pill " + (st.current_cc === "bbr" ? "pill-ok" : "pill-info");
    }
    if (strip && st.supported) {
      const rmb = st.current_rmem_max ? `${(Number(st.current_rmem_max) / 1048576).toFixed(0)}MB` : "-";
      const wmb = st.current_wmem_max ? `${(Number(st.current_wmem_max) / 1048576).toFixed(0)}MB` : "-";
      strip.innerHTML = `
        <span class="pill ${st.current_cc === "bbr" ? "pill-ok" : "pill-warn"}" dir="ltr">CC: ${esc(st.current_cc || "-")}</span>
        <span class="pill pill-info" dir="ltr">qdisc: ${esc(st.current_qdisc || "-")}</span>
        <span class="pill ${st.bbr_available ? "pill-ok" : "pill-err"}" dir="ltr">BBR: ${st.bbr_available ? "Ready" : "No"}</span>
        <span class="pill pill-info" dir="ltr">FastOpen: ${esc(st.current_fast_open || "-")}</span>
        <span class="pill pill-info" dir="ltr">IP Forward: ${esc(st.current_ip_forward || "-")}</span>
        <span class="pill pill-info" dir="ltr">Buffer: ${rmb} / ${wmb}</span>
      `;
    }
    if (txt) {
      txt.textContent = st.supported
        ? `وضعیت هسته سرور مستر خوانده شد (${st.drop_in_exists ? "فایل بهینه‌سازی فعال است" : "تنظیمات پیش‌فرض سیستم"}).`
        : "بهینه‌سازی sysctl/BBR فقط روی لینوکس پشتیبانی می‌شود.";
    }
    if (pre) {
      pre.style.display = "block";
      pre.textContent = st.recommended_config || "";
    }
  } catch (e) {
    if (txt) txt.textContent = "خطا: " + e.message;
  }
}

async function applyOptimize() {
  const prof = document.getElementById("opt-profile")?.value || "balanced";
  const serverId = document.getElementById("opt-server-select")?.value || "all";
  const txt = document.getElementById("opt-status-text");
  const pre = document.getElementById("opt-output");
  try {
    const res = await api("/api/v1/optimize/apply", {
      method: "POST",
      body: JSON.stringify({ profile: prof, server_id: serverId }),
    });
    if (txt) txt.textContent = res.message || "";
    if (pre) {
      pre.style.display = "block";
      pre.textContent = res.manual_command || res.config_content || "";
    }
    refreshAll();
  } catch (e) {
    if (txt) txt.textContent = "خطا: " + e.message;
  }
}

async function rollbackOptimize() {
  const serverId = document.getElementById("opt-server-select")?.value || "all";
  const txt = document.getElementById("opt-status-text");
  const pre = document.getElementById("opt-output");
  try {
    const res = await api("/api/v1/optimize/rollback", {
      method: "POST",
      body: JSON.stringify({ server_id: serverId }),
    });
    if (txt) txt.textContent = res.message || "";
    if (pre) {
      if (res.manual_command) {
        pre.style.display = "block";
        pre.textContent = res.manual_command;
      } else {
        pre.textContent = "";
        pre.style.display = "none";
      }
    }
    refreshAll();
  } catch (e) {
    if (txt) txt.textContent = "خطا: " + e.message;
  }
}

let lastSplitCache = { enabled: false, affinity_mode: "flow_hash", auto_exclude_down: true, rules: [], active_shares: {} };

function syncConcurrentTunnelDropdowns() {
  const srcSel = document.getElementById("ct-src-server");
  const dstSel = document.getElementById("ct-dst-server");
  const opts = lastServersCache.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.ip)})</option>`).join("");
  if (srcSel) {
    const prev = srcSel.value;
    srcSel.innerHTML = opts;
    if (prev) srcSel.value = prev;
  }
  if (dstSel) {
    const prev = dstSel.value;
    dstSel.innerHTML = opts;
    if (prev) dstSel.value = prev;
    else if (lastServersCache.length > 1) dstSel.value = lastServersCache[1].id;
  }
  const tunSel = document.getElementById("split-rule-tunnel");
  if (tunSel) {
    const prev = tunSel.value;
    tunSel.innerHTML = (lastTunnelsCache || []).map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.type)})</option>`).join("");
    if (prev) tunSel.value = prev;
  }
  const btPrimSel = document.getElementById("bt-primary-select");
  if (btPrimSel) {
    const prev = btPrimSel.value;
    const managed = (lastTunnelsCache || []).filter((t) => !t.discovered);
    const list = managed.length ? managed : (lastTunnelsCache || []);
    btPrimSel.innerHTML = list.map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.type)}${t.ports ? " | FWD " + esc(t.ports) : ""})</option>`).join("");
    if (prev && list.some((t) => t.id === prev)) btPrimSel.value = prev;
    syncBackupFormFromPrimary();
  }
  const taTunSel = document.getElementById("ta-tunnel-select");
  if (taTunSel) {
    const prev = taTunSel.value;
    taTunSel.innerHTML = `<option value="">${currentLang === "en" ? "All / Server level" : "همه / سطح سرور"}</option>` +
      (lastTunnelsCache || []).map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.type)})</option>`).join("");
    if (prev) taTunSel.value = prev;
  }
}

function syncBackupFormFromPrimary() {
  const primId = document.getElementById("bt-primary-select")?.value;
  const prim = (lastTunnelsCache || []).find((t) => t.id === primId);
  if (!prim) return;
  const portsEl = document.getElementById("bt-ports");
  const grpEl = document.getElementById("bt-group");
  const nameEl = document.getElementById("bt-name");
  const portEl = document.getElementById("bt-tun-port");
  if (portsEl && !portsEl.value) portsEl.value = prim.ports || "";
  if (grpEl && !grpEl.value) grpEl.value = prim.failover_group || ("grp-" + (prim.interface_name || prim.id.slice(-6)));
  if (nameEl && !nameEl.value) nameEl.value = `${prim.name}-Backup`;
  if (portEl && !portEl.value) portEl.value = prim.tunnel_port ? String(Math.min(65534, Number(prim.tunnel_port) + 10)) : "3091";
}
document.getElementById("bt-primary-select")?.addEventListener("change", () => {
  ["bt-ports", "bt-group", "bt-name", "bt-tun-port"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
  syncBackupFormFromPrimary();
});

async function loadTrafficSplit() {
  try {
    const cfg = await api("/api/v1/traffic-split");
    lastSplitCache = cfg || lastSplitCache;
    renderTrafficSplit(lastSplitCache);
  } catch { /* ignore when not authed */ }
}

function renderTrafficSplit(cfg) {
  syncConcurrentTunnelDropdowns();
  const en = document.getElementById("split-enabled");
  const ex = document.getElementById("split-auto-exclude");
  const af = document.getElementById("split-affinity");
  const pill = document.getElementById("split-status-pill");
  const tb = document.getElementById("split-rules-tbody");
  if (en) en.checked = !!cfg.enabled;
  if (ex) ex.checked = cfg.auto_exclude_down !== false;
  if (af && cfg.affinity_mode) af.value = cfg.affinity_mode;
  if (pill) {
    const dp = cfg.data_plane_status || "";
    if (!cfg.enabled) {
      pill.textContent = "OFF";
      pill.className = "pill pill-info";
    } else if (dp === "applied") {
      pill.textContent = currentLang === "en" ? "ON (nftables active)" : "ON (اعمال‌شده)";
      pill.className = "pill pill-ok";
    } else if (dp === "failed") {
      pill.textContent = currentLang === "en" ? "ON (apply failed)" : "ON (خطا)";
      pill.className = "pill pill-err";
    } else {
      pill.textContent = currentLang === "en" ? "ON (pending)" : "ON (در انتظار)";
      pill.className = "pill pill-warn";
    }
  }
  if (!tb) return;
  const rules = cfg.rules || [];
  const shares = cfg.active_shares || {};
  const tunById = Object.fromEntries((lastTunnelsCache || []).map((t) => [t.id, t]));
  tb.innerHTML = rules.map((r, idx) => {
    const tName = tunById[r.tunnel_id]?.name || r.tunnel_id;
    const pct = cfg.enabled && shares[r.tunnel_id] != null ? `${shares[r.tunnel_id]}%` : "0%";
    return `<tr>
      <td>${esc(r.name)}</td>
      <td class="ltr-num">${esc(r.match || "all")}</td>
      <td>${esc(tName)}</td>
      <td class="ltr-num">${esc(r.weight)}</td>
      <td class="ltr-num">${esc(pct)}</td>
      <td><button class="btn btn-sm" type="button" data-split-del="${idx}">${currentLang === "en" ? "Delete" : "حذف"}</button></td>
    </tr>`;
  }).join("") || `<tr><td colspan="6" class="muted">${currentLang === "en" ? "No rules configured (Default: OFF)" : "قانونی ثبت نشده است (پیش‌فرض: خاموش)"}</td></tr>`;
  tb.querySelectorAll("[data-split-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const i = Number(btn.getAttribute("data-split-del"));
      lastSplitCache.rules.splice(i, 1);
      saveTrafficSplit();
    });
  });
}

async function saveTrafficSplit() {
  const payload = {
    enabled: !!document.getElementById("split-enabled")?.checked,
    auto_exclude_down: document.getElementById("split-auto-exclude")?.checked !== false,
    affinity_mode: document.getElementById("split-affinity")?.value || "flow_hash",
    rules: lastSplitCache.rules || [],
  };
  try {
    const res = await api("/api/v1/traffic-split", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    lastSplitCache = res;
    renderTrafficSplit(res);
  } catch (e) {
    await rbAlert("خطا: " + e.message);
  }
}

document.getElementById("btn-split-save")?.addEventListener("click", saveTrafficSplit);
document.getElementById("split-rule-form")?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  lastSplitCache.rules = lastSplitCache.rules || [];
  lastSplitCache.rules.push({
    name: String(f.get("name") || "").trim(),
    match: String(f.get("match") || "all").trim(),
    tunnel_id: String(f.get("tunnel_id") || "").trim(),
    weight: Number(f.get("weight") || 50),
    enabled: true,
  });
  ev.target.reset();
  saveTrafficSplit();
});

document.getElementById("concurrent-tunnel-form")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const msg = document.getElementById("ct-msg");
  try {
    const res = await api("/api/v1/tunnels", {
      method: "POST",
      body: JSON.stringify({
        name: String(f.get("name") || "").trim(),
        source_server_id: String(f.get("source_server_id") || ""),
        target_server_id: String(f.get("target_server_id") || ""),
        type: String(f.get("type") || "backhaul_tcpmux").trim(),
        tunnel_port: Number(f.get("tunnel_port") || 0),
        ports: String(f.get("ports") || "").trim(),
        failover_group: String(f.get("failover_group") || "").trim(),
        priority: Number(f.get("priority") || 10),
        interface_name: String(f.get("interface_name") || "").trim(),
        is_backup: f.get("is_backup") === "on",
        is_primary: false,
      }),
    });
    const created = res.tunnel || res;
    if (msg) msg.textContent = `تانل همزمان ${created.name} با پورت تانل ${created.tunnel_port} و پورت کانفیگ ${created.ports || "-"} ثبت شد.`;
    ev.target.reset();
    refreshAll();
    loadTrafficSplit();
  } catch (e) {
    if (msg) msg.textContent = "خطا: " + e.message;
  }
});

function openTunnelWizardModal() {
  setWizardTunnelMode("primary");
  const fgEl = document.getElementById("gt-failover-group");
  if (fgEl) fgEl.value = "";
  document.getElementById("tunnel-wizard-modal")?.classList.remove("hidden");
  document.body.style.overflow = "hidden";
}
function closeTunnelWizardModal() {
  document.getElementById("tunnel-wizard-modal")?.classList.add("hidden");
  document.body.style.overflow = "";
}
document.getElementById("btn-open-tunnel-wizard")?.addEventListener("click", () => {
  syncConcurrentTunnelDropdowns();
  openTunnelWizardModal();
});
document.getElementById("btn-close-tunnel-wizard")?.addEventListener("click", closeTunnelWizardModal);
document.getElementById("tunnel-wizard-modal")?.addEventListener("click", (ev) => {
  if (ev.target && ev.target.id === "tunnel-wizard-modal") closeTunnelWizardModal();
});
document.querySelectorAll("#tw-modal-tabs [data-tw-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-tw-tab");
    document.querySelectorAll("#tw-modal-tabs .modal-tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll("#tunnel-wizard-modal .modal-tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tw-panel-" + key);
    });
    if (key === "concurrent" || key === "backup") {
      syncConcurrentTunnelDropdowns();
    }
  });
});
document.getElementById("backup-tunnel-form")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const msg = document.getElementById("bt-msg");
  const primId = document.getElementById("bt-primary-select")?.value || "";
  const prim = (lastTunnelsCache || []).find((t) => t.id === primId);
  if (!prim) {
    if (msg) msg.textContent = currentLang === "en" ? "Please select a primary tunnel." : "لطفاً ابتدا تانل اصلی مرجع را انتخاب کنید.";
    return;
  }
  try {
    const res = await api("/api/v1/tunnels", {
      method: "POST",
      body: JSON.stringify({
        name: String(f.get("name") || "").trim(),
        source_server_id: prim.source_server_id,
        target_server_id: prim.target_server_id,
        type: String(f.get("type") || "backhaul_tcpmux").trim(),
        tunnel_port: Number(f.get("tunnel_port") || 0),
        ports: String(f.get("ports") || prim.ports || "").trim(),
        failover_group: String(f.get("failover_group") || prim.failover_group || "").trim(),
        priority: Number(f.get("priority") || 20),
        interface_name: String(f.get("interface_name") || "").trim(),
        is_backup: true,
        is_primary: false,
      }),
    });
    const created = res.tunnel || res;
    const cmds = (res.command_ids || []).length;
    if (msg) msg.textContent = currentLang === "en"
      ? `Backup tunnel ${created.name} created (port ${created.tunnel_port}, ${cmds} agent cmd(s) queued).`
      : `تانل پشتیبان ${created.name} با پورت ${created.tunnel_port} ثبت شد (${cmds} دستور واقعی صف‌بندی شد).`;
    ev.target.reset();
    refreshAll();
    loadTrafficSplit();
  } catch (e) {
    if (msg) msg.textContent = (currentLang === "en" ? "Error: " : "خطا: ") + e.message;
  }
});
function openCommandsModal() {
  document.getElementById("agent-commands-modal")?.classList.remove("hidden");
  document.body.style.overflow = "hidden";
}
function closeCommandsModal() {
  document.getElementById("agent-commands-modal")?.classList.add("hidden");
  document.body.style.overflow = "";
}
document.getElementById("btn-open-commands-modal")?.addEventListener("click", openCommandsModal);
document.getElementById("btn-close-commands-modal")?.addEventListener("click", closeCommandsModal);
document.getElementById("agent-commands-modal")?.addEventListener("click", (ev) => {
  if (ev.target && ev.target.id === "agent-commands-modal") closeCommandsModal();
});
// === Mobile Slide-Out Drawer (<=900px only; desktop untouched) ===
const _mobileMQ = window.matchMedia("(max-width: 900px)");
function closeMobileDrawer() {
  document.body.classList.remove("mobile-drawer-open");
}
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  const selSheet = document.getElementById("rb-select-sheet");
  if (selSheet && !selSheet.classList.contains("hidden")) {
    ev.stopImmediatePropagation();
    closeSelectSheet();
    return;
  }
  const dlgModal = document.getElementById("rb-dialog-modal");
  if (dlgModal && !dlgModal.classList.contains("hidden")) {
    return;
  }
  if (document.body.classList.contains("mobile-drawer-open")) {
    ev.stopImmediatePropagation();
    closeMobileDrawer();
    return;
  }
  closeTunnelWizardModal(); closeCommandsModal(); closeTunnelEditModal(); closeRecordsModal();
});
document.getElementById("btn-mobile-menu")?.addEventListener("click", () => {
  document.body.classList.toggle("mobile-drawer-open");
});
document.getElementById("btn-mobile-close")?.addEventListener("click", closeMobileDrawer);
document.getElementById("mobile-nav-backdrop")?.addEventListener("click", closeMobileDrawer);
document.getElementById("nav")?.addEventListener("click", (ev) => {
  if (ev.target && ev.target.closest("button") && _mobileMQ.matches) {
    closeMobileDrawer();
  }
});

// === Custom Glassmorphic Mobile Select Bottom Sheet (replaces native OS picker on <=900px) ===
let _activeSelectEl = null;
function getSelectSheetLabel(sel) {
  if (sel.id) {
    const lbl = document.querySelector(`label[for="${CSS.escape(sel.id)}"]`);
    if (lbl && lbl.textContent.trim()) return lbl.textContent.trim();
  }
  const grpLbl = sel.closest(".field-group")?.querySelector("label");
  if (grpLbl && grpLbl.textContent.trim()) return grpLbl.textContent.trim();
  const prev = sel.previousElementSibling;
  if (prev && prev.tagName === "LABEL" && prev.textContent.trim()) return prev.textContent.trim();
  const aria = sel.getAttribute("aria-label") || sel.getAttribute("title");
  if (aria && aria.trim()) return aria.trim();
  return (typeof currentLang !== "undefined" && currentLang === "en") ? "Select option" : "انتخاب گزینه";
}
function closeSelectSheet() {
  const sheet = document.getElementById("rb-select-sheet");
  if (sheet) sheet.classList.add("hidden");
  _activeSelectEl = null;
}
function openSelectSheet(sel) {
  if (!sel || sel.disabled || sel.multiple || sel.size > 1) return;
  const opts = Array.from(sel.options || []).filter((o) => !o.hidden);
  if (!opts.length) return;
  const sheet = document.getElementById("rb-select-sheet");
  const titleEl = document.getElementById("rb-select-sheet-title");
  const listEl = document.getElementById("rb-select-sheet-list");
  if (!sheet || !listEl) return;
  _activeSelectEl = sel;
  if (titleEl) titleEl.textContent = getSelectSheetLabel(sel);
  listEl.innerHTML = "";
  let activeBtn = null;
  for (const opt of opts) {
    const btn = document.createElement("button");
    btn.type = "button";
    const isActive = opt.selected;
    const isDisabled = opt.matches ? opt.matches(":disabled") : !!opt.disabled;
    btn.className = "rb-select-option" + (isActive ? " active" : "");
    btn.disabled = isDisabled;
    const labelSpan = document.createElement("span");
    labelSpan.textContent = opt.textContent || opt.label || opt.value;
    labelSpan.style.minWidth = "0";
    labelSpan.style.overflowWrap = "anywhere";
    btn.appendChild(labelSpan);
    if (isActive) {
      const check = document.createElement("span");
      check.className = "rb-sel-check";
      check.textContent = "✓";
      btn.appendChild(check);
      activeBtn = btn;
    }
    btn.addEventListener("click", () => {
      if (isDisabled) return;
      const target = _activeSelectEl;
      closeSelectSheet();
      if (target && target.value !== opt.value) {
        target.value = opt.value;
        target.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });
    listEl.appendChild(btn);
  }
  sheet.classList.remove("hidden");
  if (activeBtn) {
    requestAnimationFrame(() => {
      try { activeBtn.scrollIntoView({ block: "nearest" }); } catch {}
    });
  }
}
document.getElementById("rb-select-sheet-close")?.addEventListener("click", closeSelectSheet);
document.getElementById("rb-select-sheet")?.addEventListener("click", (ev) => {
  if (ev.target && ev.target.id === "rb-select-sheet") closeSelectSheet();
});
document.addEventListener("mousedown", (ev) => {
  if (!_mobileMQ.matches) return;
  const sel = ev.target && ev.target.closest ? ev.target.closest("select") : null;
  if (!sel || sel.disabled || sel.multiple || sel.size > 1) return;
  ev.preventDefault();
}, true);
document.addEventListener("click", (ev) => {
  if (!_mobileMQ.matches) return;
  const sel = ev.target && ev.target.closest ? ev.target.closest("select") : null;
  if (!sel || sel.disabled || sel.multiple || sel.size > 1) return;
  ev.preventDefault();
  ev.stopPropagation();
  sel.blur();
  openSelectSheet(sel);
}, true);
document.addEventListener("keydown", (ev) => {
  if (!_mobileMQ.matches) return;
  if (ev.key !== "Enter" && ev.key !== " " && ev.key !== "ArrowDown" && ev.key !== "ArrowUp") return;
  const sel = ev.target && ev.target.closest ? ev.target.closest("select") : null;
  if (!sel || sel.disabled || sel.multiple || sel.size > 1) return;
  ev.preventDefault();
  ev.stopPropagation();
  openSelectSheet(sel);
}, true);
document.getElementById("btn-probe-matrix")?.addEventListener("click", runProbeMatrix);
document.getElementById("btn-discover-tunnels")?.addEventListener("click", discoverExistingTunnels);
document.getElementById("btn-cluster-sync-all")?.addEventListener("click", clusterSyncAll);
document.getElementById("login-eye-btn")?.addEventListener("click", () => {
  const inp = document.getElementById("login-token");
  if (!inp) return;
  inp.type = inp.type === "password" ? "text" : "password";
});
function syncDNSProviderUI() {
  const sel = document.getElementById("cf-acc-provider");
  const zoneGrp = document.getElementById("cf-zone-group");
  const zoneInp = document.getElementById("cf-zone-input");
  const tokLbl = document.getElementById("cf-token-label");
  const tokInp = document.getElementById("cf-token-input");
  const tokLink = document.getElementById("cf-create-token-link");
  const hint = document.getElementById("cf-provider-hint");
  if (!sel) return;
  const isArvan = sel.value === "arvancloud";
  if (zoneGrp) zoneGrp.classList.toggle("hidden", isArvan);
  if (zoneInp) zoneInp.required = !isArvan;
  if (tokLbl) tokLbl.textContent = isArvan ? "ArvanCloud API Key" : "API Token (محدود به Zone:DNS:Edit)";
  if (tokInp) tokInp.placeholder = isArvan ? "کلید API آروان را اینجا Paste کنید (ذخیره رمزنگاری‌شده)" : "توکن کلودفلر را اینجا Paste کنید (ذخیره رمزنگاری‌شده)";
  if (tokLink) {
    if (isArvan) {
      tokLink.href = "https://panel.arvancloud.ir/profile/iam/machine-users";
      tokLink.innerHTML = "<span>ورود به ArvanCloud و ساخت خودکار API Key ↗</span>";
    } else {
      tokLink.href = "https://dash.cloudflare.com/profile/api-tokens";
      tokLink.innerHTML = "<span>ورود به Cloudflare و ساخت خودکار Token ↗</span>";
    }
  }
  if (hint) {
    hint.innerHTML = isArvan
      ? "در آروان کلود از بخش <code>Machine Users</code> یک <code>API Key</code> با دسترسی DNS بسازید، کپی کنید و در کادر زیر Paste نمایید (حتی در قطعی اینترنت بین‌الملل فعال می‌ماند)."
      : "در Cloudflare قالب <code>Edit zone DNS</code> را انتخاب کنید، دامنه را مشخص کنید، توکن را بسازید و در کادر زیر کپی کنید (پشتیبانی از رله رمزنگاری‌شده mTLS).";
  }
}
document.getElementById("cf-acc-provider")?.addEventListener("change", syncDNSProviderUI);
document.getElementById("cf-rec-primary")?.addEventListener("change", syncCFTunnelOptions);
document.getElementById("btn-cf-acc-cancel")?.addEventListener("click", resetCFAccountForm);
document.getElementById("btn-cf-rec-cancel")?.addEventListener("click", resetCFRecordForm);
document.getElementById("btn-cf-add-fb-ip")?.addEventListener("click", () => addCFFallbackIPRow(""));
document.getElementById("btn-cf-fetch-remote")?.addEventListener("click", () => { autoFetchedCFAccountID = ""; fetchRemoteDNSRecords(); });
document.getElementById("cf-rec-account-picker")?.addEventListener("change", (ev) => {
  autoFetchedCFAccountID = ev.target.value || "";
  fetchRemoteDNSRecords();
});
document.getElementById("cf-remote-records")?.addEventListener("change", (ev) => {
  const chk = ev.target.closest(".cf-pick-remote");
  if (!chk) return;
  const r = lastCFRemoteRecords[Number(chk.dataset.idx)];
  if (!r) return;
  // Single active selection for the Failover form
  for (const el of document.querySelectorAll(".cf-pick-remote")) {
    if (el !== chk) el.checked = false;
  }
  selectedCFRemoteID = chk.checked ? (r.id || "") : "";
  const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
  if (chk.checked) {
    setVal("cf-rec-cfid", r.id || "");
    setVal("cf-rec-name", r.name || "");
    setVal("cf-rec-type", r.type || "A");
    setVal("cf-rec-content", r.content || "");
    const prox = document.getElementById("cf-rec-proxied");
    if (prox) prox.checked = Boolean(r.proxied);
    const picker = document.getElementById("cf-rec-account-picker");
    if (picker && picker.value) setVal("cf-rec-account", picker.value);
    // Auto-match enrolled primary server when IP matches
    const matchSrv = (lastServersCache || []).find((s) => s.ip === r.content);
    if (matchSrv) setVal("cf-rec-primary", matchSrv.id);
    document.getElementById("cf-record-form")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
});
syncDNSProviderUI();
(async () => {
  const el = document.getElementById("toggle-discover-ext");
  if (!el) return;
  el.addEventListener("change", async () => {
    try {
      const cur = await api("/api/v1/settings");
      cur.discover_external_tunnels = !!el.checked;
      await api("/api/v1/settings", { method: "PUT", body: JSON.stringify(cur) });
      refreshAll();
    } catch (e) {
      el.checked = !el.checked;
      await rbAlert(e.message);
    }
  });
})();
async function syncDiscoverExtToggle() {
  const el = document.getElementById("toggle-discover-ext");
  if (!el) return;
  try {
    const cur = await api("/api/v1/settings");
    el.checked = !!cur.discover_external_tunnels;
  } catch {}
}
document.querySelector('[data-tab="tunnels"]')?.addEventListener("click", syncDiscoverExtToggle);
setTimeout(syncDiscoverExtToggle, 400);
document.getElementById("btn-opt-inspect")?.addEventListener("click", inspectOptimize);
document.getElementById("btn-ta-xui-toggle")?.addEventListener("click", () => toggleXUIMonitor());
document.getElementById("btn-xui-toggle")?.addEventListener("click", () => toggleXUIMonitor());
document.getElementById("btn-xui-refresh")?.addEventListener("click", refreshXUIInbounds);
document.getElementById("btn-ta-live-refresh")?.addEventListener("click", loadTrafficAudit);
document.getElementById("xui-enabled-toggle")?.addEventListener("change", (ev) => toggleXUIMonitor(Boolean(ev.target.checked)));
document.getElementById("xui-server-filter")?.addEventListener("change", () => renderXUIInbounds(lastXUIInbounds, lastXUIEnabled));
document.getElementById("dc-billing-alert-label")?.addEventListener("click", (ev) => ev.stopPropagation());
document.getElementById("dc-billing-alert-toggle")?.addEventListener("change", (ev) => toggleDCBillingAlert(Boolean(ev.target.checked)));
document.getElementById("xui-tbody")?.addEventListener("change", (ev) => {
  const target = ev.target;
  if (target && target.classList && target.classList.contains("xui-inbound-chk")) {
    toggleXUIInboundSelection(target.dataset.key || "", Boolean(target.checked));
  }
});
document.getElementById("btn-opt-apply")?.addEventListener("click", applyOptimize);
document.getElementById("btn-opt-rollback")?.addEventListener("click", rollbackOptimize);

// Clean sub-tab switching for Tunnels & Settings (CSP-safe event delegation)
document.querySelectorAll("[data-subtab-group]").forEach((bar) => {
  const section = bar.closest("section");
  bar.querySelectorAll("[data-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = "sub-" + btn.getAttribute("data-subtab");
      bar.querySelectorAll(".subtab").forEach((b) => b.classList.toggle("active", b === btn));
      section?.querySelectorAll(".subpanel").forEach((p) => p.classList.toggle("active", p.id === targetId));
    });
  });
});

document.getElementById("btn-send-tg-report")?.addEventListener("click", async () => {
  const out = document.getElementById("tg-report-msg");
  try {
    const res = await api("/api/v1/notifications/test-report", { method: "POST" });
    if (out) out.textContent = res.message || "گزارش و بکاپ ارسال شد.";
  } catch (e) {
    if (out) out.textContent = "خطا: " + e.message;
  }
});

async function loadNotificationsForm() {
  const form = document.getElementById("notify-form");
  if (!form) return;
  try {
    const cfg = await api("/api/v1/notifications");
    form.elements.enabled.checked = !!cfg.enabled;
    form.elements.tg_enabled.checked = !!cfg.telegram_enabled;
    if (form.elements.tg_chat_id && document.activeElement !== form.elements.tg_chat_id) {
      form.elements.tg_chat_id.value = cfg.telegram_chat_id || "";
    }
    form.elements.wh_enabled.checked = !!cfg.webhook_enabled;
    form.elements.alert_on_outage.checked = cfg.alert_on_outage !== false;
    form.elements.alert_on_recovery.checked = cfg.alert_on_recovery !== false;
    form.elements.alert_on_switch.checked = cfg.alert_on_switch !== false;
    form.elements.send_backup_report.checked = !!cfg.send_backup_report;
    if (form.elements.backup_report_hours && document.activeElement !== form.elements.backup_report_hours) {
      form.elements.backup_report_hours.value = cfg.backup_report_hours || 12;
    }
  } catch { /* ignore when not authed */ }
}

document.getElementById("btn-tz-toggle")?.addEventListener("click", () => {
  currentTZ = currentTZ === "Asia/Tehran" ? "UTC" : "Asia/Tehran";
  localStorage.setItem("rahban_tz", currentTZ);
  applyThemeAndLang();
  refreshAll();
});
document.getElementById("btn-cal-toggle")?.addEventListener("click", () => {
  currentCal = currentCal === "persian" ? "gregory" : "persian";
  localStorage.setItem("rahban_cal", currentCal);
  applyThemeAndLang();
  refreshAll();
});

async function loadTrafficAudit() {
  const srvSel = document.getElementById("ta-server-select");
  if (srvSel) {
    const prev = srvSel.value;
    srvSel.innerHTML = (lastServersCache || []).map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.ip)})</option>`).join("");
    if (prev) srvSel.value = prev;
  }
  try {
    const sum = await api("/api/v1/traffic/audit");
    renderTrafficAudit(sum);
  } catch { /* ignore when not authed */ }
}

function renderTrafficAudit(sum) {
  if (!sum) return;
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  const en = currentLang === "en";
  set("ta-total-rx", `${Number(sum.live_total_rx_mbps || 0).toFixed(2)} Mbps`);
  set("ta-total-tx", `${Number(sum.live_total_tx_mbps || 0).toFixed(2)} Mbps`);
  set("ta-total-tun", `${Number(sum.live_total_tunnel_mbps || 0).toFixed(2)} Mbps`);
  const dcChk = document.getElementById("dc-billing-alert-toggle");
  if (dcChk && document.activeElement !== dcChk) dcChk.checked = Boolean(sum.dc_billing_alert_enabled);
  const taXuiBtn = document.getElementById("btn-ta-xui-toggle");
  if (taXuiBtn) taXuiBtn.textContent = sum.xui_enabled ? (en ? "Turn OFF" : "خاموش کردن") : (en ? "Turn ON" : "روشن کردن");
  if (sum.xui_enabled) {
    const totGB = (Number(sum.xui_total_up_bytes || 0) + Number(sum.xui_total_down_bytes || 0)) / (1024 * 1024 * 1024);
    set("ta-total-xui", `${totGB.toFixed(2)} GB`);
  } else {
    set("ta-total-xui", en ? "OFF" : "خاموش");
  }
  const liveTb = document.getElementById("ta-live-tbody");
  if (liveTb) {
    const rows = sum.live_overview || [];
    liveTb.innerHTML = rows.map((r) => {
      const xuiTxt = sum.xui_enabled
        ? `${fmtGB(r.xui_up_bytes)} / ${fmtGB(r.xui_down_bytes)} (${r.xui_inbound_count || 0})`
        : (en ? "OFF" : "خاموش");
      return `<tr>
        <td style="text-align:right;"><strong>${esc(r.server_name)}</strong> <span class="muted" dir="ltr" style="font-size:11px;">${esc(r.ip)}</span></td>
        <td style="text-align:center;"><span class="pill ${r.online ? "pill-ok" : "pill-err"}">${r.online ? (en ? "Online" : "آنلاین") : (en ? "Offline" : "آفلاین")}</span></td>
        <td style="text-align:center;" dir="ltr">${Number(r.rx_mbps || 0).toFixed(2)}</td>
        <td style="text-align:center;" dir="ltr">${Number(r.tx_mbps || 0).toFixed(2)}</td>
        <td style="text-align:center;" dir="ltr">${Number(r.tunnel_count || 0)}</td>
        <td style="text-align:center;" dir="ltr">${Number(r.tunnel_mbps || 0).toFixed(2)}</td>
        <td style="text-align:center;" dir="ltr">${xuiTxt}</td>
      </tr>`;
    }).join("") || `<tr><td colspan="7" class="muted" style="text-align:center;">${en ? "No servers found" : "سروری ثبت نشده"}</td></tr>`;
  }
  const tb = document.getElementById("ta-tbody");
  if (!tb) return;
  tb.innerHTML = (sum.items || []).map((it) => {
    let badge;
    if (it.multiplier_verdict === "high_multiplier" || it.ratio_anomaly) {
      badge = `<span class="pill pill-err">${en ? "High Multiplier" : "دارای ضریب بالا"}</span>`;
    } else if (it.multiplier_verdict === "no_multiplier") {
      badge = `<span class="pill pill-ok">${en ? "No Multiplier" : "بدون ضریب"}</span>`;
    } else if (it.multiplier_verdict === "normal_overhead") {
      badge = `<span class="pill pill-info">${en ? "Normal Overhead" : "سربار طبیعی"}</span>`;
    } else {
      badge = `<span class="pill pill-warn">${en ? "Pending Data" : "در انتظار داده"}</span>`;
    }
    const tunLabel = it.tunnel_name ? `<div class="muted" style="font-size:11px;">${esc(it.tunnel_name)}</div>` : "";
    const multTxt = it.billing_multiplier ? `${Number(it.billing_multiplier).toFixed(2)}x` : "—";
    const multPctTxt = it.billing_multiplier
      ? `${Number(it.billing_multiplier_pct || 0) >= 0 ? "+" : ""}${Number(it.billing_multiplier_pct || 0).toFixed(1)}%`
      : "—";
    return `<tr>
      <td style="text-align:right;"><strong>${esc(it.server_name)}</strong> <span class="muted" dir="ltr" style="font-size:11px;">${esc(it.ip)}</span>${tunLabel}</td>
      <td style="text-align:center;" dir="ltr">${Number(it.real_payload_gb || 0).toFixed(2)}</td>
      <td style="text-align:center;" dir="ltr">${Number(it.tunnel_raw_gb || 0).toFixed(2)}</td>
      <td style="text-align:center;" dir="ltr">${Number(it.overhead_gb || 0).toFixed(2)} GB (${Number(it.overhead_pct || 0).toFixed(1)}%)</td>
      <td style="text-align:center;" dir="ltr">${Number(it.datacenter_billed_gb || 0).toFixed(2)}</td>
      <td style="text-align:center;" dir="ltr">${multTxt}</td>
      <td style="text-align:center;" dir="ltr">${multPctTxt}</td>
      <td style="text-align:center;">${badge}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="8" class="muted" style="text-align:center;">${en ? "No traffic records yet" : "هنوز رکورد دستی ثبت نشده"}</td></tr>`;
}

document.getElementById("traffic-audit-form")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    const sum = await api("/api/v1/traffic/audit", {
      method: "POST",
      body: JSON.stringify({
        server_id: String(f.get("server_id") || ""),
        tunnel_id: String(f.get("tunnel_id") || ""),
        real_payload_gb: Number(f.get("real_payload_gb") || 0),
        tunnel_raw_gb: Number(f.get("tunnel_raw_gb") || 0),
        datacenter_billed_gb: Number(f.get("datacenter_billed_gb") || 0),
        notes: String(f.get("notes") || "").trim(),
      }),
    });
    renderTrafficAudit(sum);
    ev.target.reset();
    loadTrafficAudit();
  } catch (e) {
    await rbAlert((currentLang === "en" ? "Error: " : "خطا: ") + e.message);
  }
});

document.getElementById("btn-bh-plan")?.addEventListener("click", async () => {
  const form = document.getElementById("concurrent-tunnel-form");
  const out = document.getElementById("bh-plan-output");
  const msg = document.getElementById("ct-msg");
  if (!form || !out) return;
  const f = new FormData(form);
  const srcSrv = lastServersCache.find((s) => s.id === String(f.get("source_server_id") || ""));
  const dstSrv = lastServersCache.find((s) => s.id === String(f.get("target_server_id") || ""));
  const tr = String(f.get("type") || "backhaul_tcpmux");
  const isIPX = tr.startsWith("backhaul_ipx_");
  const portsRaw = String(f.get("ports") || "443").split(",").map((x) => x.trim()).filter(Boolean);
  try {
    const body = {
      id: String(f.get("interface_name") || f.get("name") || "bh1").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24) || "bh1",
      transport: tr,
      server_ip: isIPX && dstSrv ? dstSrv.ip : (srcSrv ? srcSrv.ip : "198.51.100.10"),
      local_ip: srcSrv ? srcSrv.ip : "",
      tunnel_port: Number(f.get("tunnel_port") || 3080),
      ports: portsRaw,
      accept_udp: true,
    };
    const plan = await api("/api/v1/backhaul/plan", {
      method: "POST",
      body: JSON.stringify(body),
    });
    out.style.display = "block";
    out.textContent = `# === SERVER (${plan.config_path}) ===\n${plan.server_config}\n# === CLIENT (${plan.config_path}) ===\n${plan.client_config}\n# === SERVER INSTALL CMD ===\n${plan.server_command}\n\n# === CLIENT INSTALL CMD ===\n${plan.client_command}`;
    if (msg) msg.textContent = currentLang === "en" ? `Real Backhaul TOML generated (${plan.transport}, token: ${plan.masked_token}).` : `کانفیگ واقعی Backhaul تولید شد (${plan.transport}، توکن: ${plan.masked_token}).`;
  } catch (e) {
    if (msg) msg.textContent = (currentLang === "en" ? "Error: " : "خطا: ") + e.message;
  }
});

document.getElementById("btn-bh-deploy")?.addEventListener("click", async () => {
  const form = document.getElementById("concurrent-tunnel-form");
  const out = document.getElementById("bh-plan-output");
  const msg = document.getElementById("ct-msg");
  if (!form || !out) return;
  const f = new FormData(form);
  const srcId = String(f.get("source_server_id") || "");
  const dstId = String(f.get("target_server_id") || "");
  const srcSrv = lastServersCache.find((s) => s.id === srcId);
  const dstSrv = lastServersCache.find((s) => s.id === dstId);
  const tr = String(f.get("type") || "backhaul_tcpmux");
  const isIPX = tr.startsWith("backhaul_ipx_");
  const portsRaw = String(f.get("ports") || "443").split(",").map((x) => x.trim()).filter(Boolean);
  try {
    const res = await api("/api/v1/backhaul/deploy", {
      method: "POST",
      body: JSON.stringify({
        id: String(f.get("interface_name") || f.get("name") || "bh1").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24) || "bh1",
        transport: tr,
        server_ip: isIPX && dstSrv ? dstSrv.ip : (srcSrv ? srcSrv.ip : "198.51.100.10"),
        local_ip: srcSrv ? srcSrv.ip : "",
        tunnel_port: Number(f.get("tunnel_port") || 3080),
        ports: portsRaw,
        accept_udp: true,
        role: "server",
        server_id: srcId,
      }),
    });
    const d = res.deploy || {};
    if (msg) msg.textContent = d.message || "";
    out.style.display = "block";
    out.textContent = d.manual_command || (res.plan && res.plan.server_command) || "";
    refreshAll();
  } catch (e) {
    if (msg) msg.textContent = (currentLang === "en" ? "Error: " : "خطا: ") + e.message;
  }
});

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("sw.js").catch(() => {});
  });
}

document.getElementById("btn-provider-reboot")?.addEventListener("click", async () => {
  const ok = await rbConfirm("آیا مطمئن هستید که می‌خواهید سرور متصل به Provider OOB را به‌صورت اضطراری ریستارت کنید؟", "ریستارت اضطراری OOB");
  if (!ok) return;
  const msg = document.getElementById("provider-msg");
  try {
    const res = await api("/api/v1/provider/reboot", { method: "POST" });
    if (msg) msg.textContent = res.message || "درخواست Reboot ارسال شد.";
  } catch (e) {
    if (msg) msg.textContent = "خطا: " + e.message;
  }
});
document.querySelector('[data-tab="settings"]')?.addEventListener("click", () => {
  loadSSLStatus();
  loadProviderForm();
  loadNotificationsForm();
});

refreshAll();
loadNotificationsForm();
loadSSLStatus();
loadProviderForm();
connectWS();
