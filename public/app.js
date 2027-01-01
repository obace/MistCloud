const REGION_NAMES = {
  "us-east-1": "弗吉尼亚",
  "us-east-2": "俄亥俄",
  "us-west-1": "北加州",
  "us-west-2": "俄勒冈",
  "af-south-1": "开普敦",
  "ap-east-1": "香港",
  "ap-east-2": "台北",
  "ap-south-1": "孟买",
  "ap-south-2": "海得拉巴",
  "ap-southeast-1": "新加坡",
  "ap-southeast-2": "悉尼",
  "ap-southeast-3": "雅加达",
  "ap-southeast-4": "墨尔本",
  "ap-southeast-5": "马来西亚",
  "ap-southeast-6": "新西兰",
  "ap-southeast-7": "泰国",
  "ap-northeast-1": "东京",
  "ap-northeast-2": "首尔",
  "ap-northeast-3": "大阪",
  "ca-central-1": "加拿大中部",
  "ca-west-1": "卡尔加里",
  "eu-central-1": "法兰克福",
  "eu-central-2": "苏黎世",
  "eu-west-1": "爱尔兰",
  "eu-west-2": "伦敦",
  "eu-west-3": "巴黎",
  "eu-south-1": "米兰",
  "eu-south-2": "西班牙",
  "eu-north-1": "斯德哥尔摩",
  "il-central-1": "特拉维夫",
  "mx-central-1": "墨西哥",
  "me-south-1": "巴林",
  "me-central-1": "阿联酋",
  "sa-east-1": "圣保罗",
  "cn-north-1": "北京",
  "cn-northwest-1": "宁夏",
  "us-gov-east-1": "GovCloud 东",
  "us-gov-west-1": "GovCloud 西",
};

function shortZone(region, zone) {
  if (!zone) return region || "";
  if (zone.startsWith(`${region}-`)) return zone.slice(region.length + 1);
  if (zone.startsWith(region)) return zone.slice(region.length);
  return zone;
}

const COMMON_REGIONS = ["us-east-1", "us-west-2", "ap-northeast-1", "ap-southeast-1", "eu-west-1"];

const state = {
  view: "accounts",
  accounts: [],
  accountId: "",
  regions: [],
  lightsailRegions: [],
  selectedRegions: [],
  instances: [],
  scannedRegions: { ec2: [], lightsail: [] },
  selectedKeys: new Set(),
  busyKeys: new Set(),
  stateFilter: { ec2: "all", lightsail: "all" },
};

function loadAccountSelectedRegions(accountId) {
  if (!accountId) return [];
  try {
    const saved = JSON.parse(localStorage.getItem(`aws-panel-regions:${accountId}`) || localStorage.getItem("aws-panel-regions") || "[]");
    return Array.isArray(saved) ? saved : [];
  } catch {
    return [];
  }
}

function saveAccountSelectedRegions(accountId, regions) {
  if (!accountId) return;
  try {
    localStorage.setItem(`aws-panel-regions:${accountId}`, JSON.stringify(regions || []));
  } catch {}
}

function isTransitionalState(value) {
  return ["pending", "stopping", "shutting-down", "shutting_down", "rebooting"].includes(String(value || "").toLowerCase());
}

const TRANSITION_POLL_MS = 4000;
const TRANSITION_POLL_MAX = 25;
let pollTimer = null;
let pollAttempts = 0;
let pollRunning = false;

function stopTransitionPoll() {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  pollAttempts = 0;
}

function applyRefreshedInstances(refreshed, removed) {
  if (Array.isArray(removed) && removed.length) {
    const removedSet = new Set(removed.map((r) => instanceKey(r)));
    state.instances = state.instances.filter((item) => !removedSet.has(instanceKey(item)));
    removedSet.forEach((k) => state.selectedKeys.delete(k));
  }
  if (Array.isArray(refreshed) && refreshed.length) {
    const map = new Map(state.instances.map((item) => [instanceKey(item), item]));
    for (const inst of refreshed) {
      map.set(instanceKey(inst), inst);
    }
    state.instances = [...map.values()];
  }
}

function scheduleTransitionPoll(resetAttempts = false) {
  if (resetAttempts) pollAttempts = 0;
  if (pollTimer) clearTimeout(pollTimer);
  pollTimer = null;
  if (document.hidden) return;
  if (!state.accountId || (state.view !== "ec2" && state.view !== "lightsail")) return;
  const targets = state.instances.filter((inst) => {
    const matchKind = state.view === "lightsail" ? inst.kind === "lightsail" : inst.kind !== "lightsail";
    return matchKind && isTransitionalState(inst.state);
  });
  if (!targets.length || pollAttempts >= TRANSITION_POLL_MAX) return;
  pollTimer = setTimeout(async () => {
    pollTimer = null;
    if (pollRunning || document.hidden || !state.accountId) return;
    pollRunning = true;
    pollAttempts += 1;
    const reqAccountId = state.accountId;
    try {
      const data = await api("/api/instances/refresh", {
        method: "POST",
        body: JSON.stringify({
          accountId: reqAccountId,
          items: targets.slice(0, 15).map((t) => ({ kind: t.kind, region: t.region, id: t.id })),
        }),
      });
      if (state.accountId !== reqAccountId) return;
      applyRefreshedInstances(data.instances, data.removed);
      renderInstances();
    } catch {
      // ignore transient polling errors
    } finally {
      pollRunning = false;
      scheduleTransitionPoll(false);
    }
  }, TRANSITION_POLL_MS);
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) scheduleTransitionPoll(false);
  else if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
});

const $ = (id) => document.getElementById(id);
let toastTimer = null;

function applyTheme(theme) {
  const isDark = theme === "dark";
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  $("themeIconSun")?.classList.toggle("hidden", !isDark);
  $("themeIconMoon")?.classList.toggle("hidden", isDark);
  localStorage.setItem("aws-panel-theme", isDark ? "dark" : "light");
}

function initTheme() {
  const saved = localStorage.getItem("aws-panel-theme");
  applyTheme(saved || "light");
}

function showToast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2000);
}

async function copyText(text) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast(`已复制：${text}`);
  } catch {
    showToast("复制失败");
  }
}

const COPY_ICON = `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`;
const COPY_IP_ICON = `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`;

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { "content-type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "请求失败");
  return data;
}

function show(view) {
  $("loginView").classList.toggle("hidden", view !== "login");
  $("appView").classList.toggle("hidden", view !== "app");
}

function kindLabel(kind) {
  return { ec2: "EC2", lightsail: "Lightsail", wavelength: "Wavelength" }[kind] || kind;
}

function stateLabel(value) {
  return {
    running: "运行中",
    stopped: "已停止",
    pending: "启动中",
    stopping: "关机中",
    rebooting: "重启中",
    "shutting-down": "终止中",
    shutting_down: "终止中",
    terminated: "已终止",
  }[value] || value || "未知";
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function ipLabel(type) {
  return {
    elastic: "弹性 IP",
    public: "动态 IP",
    carrier: "Carrier IP",
    static: "静态 IP",
    none: "无公网 IP",
  }[type] || type;
}

const POWER_ICON = `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>`;
const SWAP_IP_ICON = `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>`;
const REFRESH_ICON = `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>`;
const REBOOT_ICON = `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/></svg>`;
const GLOBE_ICON = `<svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>`;

function regionLabel(region) {
  return REGION_NAMES[region] || region;
}

function scanKind() {
  return state.view === "lightsail" ? "lightsail" : "ec2";
}

function scanKindLabel(kind = scanKind()) {
  return kind === "lightsail" ? "Lightsail" : "EC2";
}

function availableRegions() {
  return scanKind() === "lightsail" ? state.lightsailRegions : state.regions;
}

function instanceKey(instance) {
  return `${instance.kind}:${instance.region}:${instance.id}`;
}

function currentAccount() {
  return state.accounts.find((account) => account.id === state.accountId) || null;
}

function updateActiveAccountPill() {
  const pill = $("activeAccountPill");
  const select = $("activeAccountSelect");
  const showOnView = state.view === "ec2" || state.view === "lightsail";
  if (!state.accounts.length || !showOnView) {
    pill.classList.add("hidden");
    return;
  }
  select.innerHTML = state.accounts
    .map((account) => `<option value="${escapeHtml(account.id)}" ${account.id === state.accountId ? "selected" : ""}>${escapeHtml(account.name)}</option>`)
    .join("");
  pill.classList.remove("hidden");
}

function noticeId() {
  if (state.view === "lightsail") return "lightsailNotice";
  if (state.view === "ec2") return "ec2Notice";
  return "accountNotice";
}

function setNotice(message) {
  for (const id of ["accountNotice", "ec2Notice", "lightsailNotice"]) {
    $(id).textContent = "";
    $(id).classList.add("hidden");
  }
  if (!message) return;
  const node = $(noticeId());
  node.textContent = message;
  node.classList.remove("hidden");
}

function setRegionStatus(message) {
  $("regionStatus").textContent = message;
}

const VALID_VIEWS = ["accounts", "ec2", "lightsail", "logs"];

function viewFromHash() {
  const name = location.hash.replace(/^#/, "");
  return VALID_VIEWS.includes(name) ? name : "accounts";
}

function showView(view, updateHash = true) {
  const next = VALID_VIEWS.includes(view) ? view : "accounts";
  state.view = next;
  state.selectedKeys.clear();
  for (const name of VALID_VIEWS) {
    $(`${name}View`).classList.toggle("hidden", name !== next);
  }
  document.querySelectorAll("[data-nav]").forEach((tab) => {
    tab.classList.toggle("active", tab.dataset.nav === next);
  });
  if (updateHash && location.hash !== `#${next}`) {
    history.replaceState(null, "", `#${next}`);
  }
  updateActiveAccountPill();
  if (next === "ec2" || next === "lightsail") {
    renderInstances();
    scheduleTransitionPoll(true);
  } else {
    stopTransitionPoll();
  }
  if (next === "accounts") renderAccounts();
}

const CLOCK_ICON = `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`;

function formatVcpuQuota(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return null;
  const num = Number(value);
  return `${Number.isInteger(num) ? num : Number(num.toFixed(1))}v`;
}

function renderQuotaRegionOptions(selectedRegion) {
  const target = selectedRegion || "us-east-1";
  const allKeys = Object.keys(REGION_NAMES).filter((code) => !code.startsWith("cn-") && !code.startsWith("us-gov-"));
  const ordered = [
    ...COMMON_REGIONS.filter((code) => allKeys.includes(code)),
    ...allKeys.filter((code) => !COMMON_REGIONS.includes(code)),
  ];
  if (!ordered.includes(target)) ordered.unshift(target);
  return ordered
    .map((code) => `<option value="${escapeHtml(code)}" ${code === target ? "selected" : ""}>${escapeHtml(regionLabel(code))} (${escapeHtml(code)})</option>`)
    .join("");
}

function renderEditQuotaMeta(account) {
  const el = $("editQuotaMeta");
  if (!el || !account) return;
  const qVal = formatVcpuQuota(account.vcpuQuota);
  const reg = account.vcpuRegion || "us-east-1";
  const checkedText = account.vcpuCheckedAt ? account.vcpuCheckedAt.slice(0, 16).replace("T", " ") + " UTC" : "尚未查询";
  if (account.vcpuError && !qVal) {
    el.textContent = `上次错误：${account.vcpuError} · ${checkedText}`;
  } else {
    el.textContent = `当前：${qVal || "--v"}（${regionLabel(reg)}）· 更新：${checkedText}${account.vcpuError ? ` · 错误：${account.vcpuError}` : ""}`;
  }
}

function syncEditQuotaInputsState() {
  const enabled = Boolean($("editQuotaAuto")?.checked);
  if ($("editQuotaInterval")) $("editQuotaInterval").disabled = !enabled;
}

function renderAccounts() {
  updateActiveAccountPill();
  const query = $("accountSearch").value.trim().toLowerCase();
  const accounts = state.accounts.filter((account) =>
    !query || `${account.name} ${account.accessKeyId}`.toLowerCase().includes(query),
  );
  $("accountList").innerHTML = accounts
    .map(
      (account, index) => {
        const isActive = account.id === state.accountId;
        const ec2Count = account.ec2Count || 0;
        const lsCount = account.lightsailCount || 0;
        const quotaVal = formatVcpuQuota(account.vcpuQuota);
        const quotaRegion = account.vcpuRegion || "us-east-1";
        const quotaRegionText = `${regionLabel(quotaRegion)} (${quotaRegion})`;
        const checkedAtText = account.vcpuCheckedAt ? account.vcpuCheckedAt.slice(0, 16).replace("T", " ") + " UTC" : "";
        const autoOn = account.vcpuAuto !== false;
        const intervalH = Number(account.vcpuIntervalHours || 6);
        let quotaClass = "";
        let quotaText = quotaVal || "--v";
        if (quotaVal) {
          const n = Number(account.vcpuQuota);
          quotaClass = n >= 32 ? "green" : n >= 8 ? "blue" : n > 0 ? "amber" : "red";
        } else if (account.vcpuError) {
          quotaClass = "red";
          quotaText = "异常";
        }
        const quotaTitleParts = [`${quotaRegionText} EC2 Standard vCPU 配额`];
        if (quotaVal) quotaTitleParts.push(quotaVal);
        if (checkedAtText) quotaTitleParts.push(`更新于 ${checkedAtText}`);
        if (account.vcpuError) quotaTitleParts.push(`错误：${account.vcpuError}`);
        quotaTitleParts.push("点击立即刷新");
        const schedText = autoOn
          ? `每 ${intervalH}h · ${regionLabel(quotaRegion)}`
          : `定时已关 · ${regionLabel(quotaRegion)}`;
        return `
      <article class="account-card ${isActive ? "active" : ""}">
        <div class="account-card-head">
          <div class="account-title-wrap">
            <span class="account-index mono">#${String(index + 1).padStart(2, "0")}</span>
            <strong class="account-name" title="${escapeHtml(account.name)}">${escapeHtml(account.name)}</strong>
            ${isActive ? `<span class="active-dot" title="当前选中账号"></span>` : ""}
          </div>
          <button class="quota-badge mono ${quotaClass}" type="button" data-refresh-quota="${escapeHtml(account.id)}" title="${escapeHtml(quotaTitleParts.join(" · "))}" aria-label="刷新 vCPU 配额">${escapeHtml(quotaText)}</button>
        </div>

        <div class="account-tiles">
          <button class="service-tile" type="button" data-open-account="${escapeHtml(account.id)}" data-open-view="ec2">
            <div class="tile-top">
              <span class="tile-label">EC2 实例</span>
              <svg class="tile-arrow" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
            </div>
            <div class="tile-val mono">${ec2Count}</div>
          </button>
          <button class="service-tile" type="button" data-open-account="${escapeHtml(account.id)}" data-open-view="lightsail">
            <div class="tile-top">
              <span class="tile-label">Lightsail</span>
              <svg class="tile-arrow" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
            </div>
            <div class="tile-val mono">${lsCount}</div>
          </button>
        </div>

        <div class="account-card-foot">
          <div class="account-sched-info ${autoOn ? "" : "is-off"}" title="定时配额查询状态">
            <span class="sched-dot"></span>
            <span>${escapeHtml(schedText)}</span>
          </div>
          <div class="account-foot-actions">
            <button class="account-edit-btn" type="button" data-edit-account="${escapeHtml(account.id)}" title="编辑账号与定时配额" aria-label="编辑账号">
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/><path d="m15 5 4 4"/></svg>
              <span>编辑</span>
            </button>
            <button class="copy-btn account-del-btn" type="button" data-delete-account="${escapeHtml(account.id)}" title="移除账号" aria-label="移除账号">
              <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>
            </button>
          </div>
        </div>
      </article>`;
      },
    )
    .join("") || `<div class="empty">还没有账号。点击右上角「添加账号」保存一组 AWS IAM 密钥。</div>`;
}

function renderRegions() {
  const regions = availableRegions();
  const query = ($("regionSearchInput")?.value || "").trim().toLowerCase();
  const filtered = regions.filter(
    (region) => !query || `${region} ${regionLabel(region)}`.toLowerCase().includes(query),
  );
  $("regionList").innerHTML = filtered
    .map((region) => {
      const checked = state.selectedRegions.includes(region) ? "checked" : "";
      return `<label><input type="checkbox" value="${escapeHtml(region)}" ${checked} /><span class="region-name"><strong>${escapeHtml(regionLabel(region))}</strong><small>${escapeHtml(region)}</small></span></label>`;
    })
    .join("") || `<p class="muted">${regions.length ? "没有匹配的区域。" : "选择账号后读取区域。"}</p>`;
}

function renderLoadAccounts() {
  $("loadAccountSelect").innerHTML = state.accounts
    .map((account) => `<option value="${escapeHtml(account.id)}" ${account.id === state.accountId ? "selected" : ""}>${escapeHtml(account.name)}</option>`)
    .join("");
}

function visibleInstances(kind) {
  const query = $(kind === "lightsail" ? "lightsailSearch" : "ec2Search").value.trim().toLowerCase();
  const filterState = state.stateFilter[kind] || "all";
  return state.instances.filter((instance) => {
    const matchKind = kind === "lightsail" ? instance.kind === "lightsail" : instance.kind !== "lightsail";
    if (!matchKind) return false;
    if (filterState !== "all" && instance.state !== filterState) return false;
    if (!query) return true;
    return [instance.name, instance.id, instance.publicIp, instance.privateIp, instance.region, regionLabel(instance.region), kindLabel(instance.kind)]
      .join(" ")
      .toLowerCase()
      .includes(query);
  });
}

function instanceCard(instance) {
  const key = instanceKey(instance);
  const isSelected = state.selectedKeys.has(key);
  const checked = isSelected ? "checked" : "";
  const statusClass = instance.state === "running" ? "green" : instance.state === "stopped" ? "orange" : "blue";
  const stateClass = instance.state === "running" ? "is-running" : instance.state === "stopped" ? "is-stopped" : "";
  const ipBadgeClass = ["elastic", "carrier", "static"].includes(instance.ipType) ? "is-fixed" : "";
  const hasPublicIp = Boolean(instance.publicIp);
  const fullZone = `${instance.region} / ${instance.zone || instance.region}`;
  const subText = instance.id !== instance.name
    ? `<span class="inst-id mono" title="实例 ID">${escapeHtml(instance.id)}</span>
       <button class="copy-btn mini" type="button" data-copy="${escapeHtml(instance.id)}" title="复制实例 ID" aria-label="复制实例 ID">${COPY_ICON}</button>`
    : `<span class="inst-id mono" title="可用区">${escapeHtml(instance.zone || instance.region)}</span>`;
  return `
    <article class="instance-card ${stateClass} ${instance.kind === "wavelength" ? "is-wavelength" : ""} ${isSelected ? "is-selected" : ""}" data-card-key="${escapeHtml(key)}">
      <div class="inst-head">
        <div class="inst-title-col">
          <label class="inst-select">
            <input class="check" type="checkbox" data-select-instance="${escapeHtml(key)}" ${checked} />
            <span class="inst-name" title="${escapeHtml(instance.name)}">${escapeHtml(instance.name)}</span>
          </label>
          <div class="inst-sub">${subText}</div>
        </div>
        <span class="status-badge ${statusClass}">
          <span class="s-dot"></span>
          <span>${escapeHtml(stateLabel(instance.state))}</span>
        </span>
      </div>

      <div class="tags">
        <span class="tag blue">${escapeHtml(kindLabel(instance.kind))}</span>
        <span class="tag mono">${escapeHtml(instance.instanceType || "未知规格")}</span>
        <span class="tag region-tag" title="${escapeHtml(fullZone)}">${GLOBE_ICON}<span>${escapeHtml(regionLabel(instance.region))} · <span class="mono">${escapeHtml(shortZone(instance.region, instance.zone))}</span></span></span>
      </div>

      <div class="net-panel">
        <div class="ip-hero ${hasPublicIp ? "is-clickable" : ""}" ${hasPublicIp ? `data-copy="${escapeHtml(instance.publicIp)}" title="点击复制公网 IP"` : ""}>
          <div class="ip-hero-top">
            <span class="ip-hero-label">公网 IP</span>
            <span class="ip-type-pill ${ipBadgeClass}">${escapeHtml(ipLabel(instance.ipType))}</span>
            ${hasPublicIp ? `<button class="copy-btn ip-copy-btn" type="button" data-copy="${escapeHtml(instance.publicIp)}" title="复制公网 IP" aria-label="复制公网 IP">${COPY_IP_ICON}</button>` : ""}
          </div>
          <div class="ip-hero-val mono ${hasPublicIp ? "" : "is-empty"}">${escapeHtml(instance.publicIp || "暂未分配")}</div>
        </div>
        <div class="ip-secondary">
          <span class="meta-label">内网 IP</span>
          <span class="meta-val mono">
            <span>${escapeHtml(instance.privateIp || "-")}</span>
            ${instance.privateIp ? `<button class="copy-btn ip-copy-btn-sm" type="button" data-copy="${escapeHtml(instance.privateIp)}" title="复制内网 IP" aria-label="复制内网 IP">${COPY_ICON}</button>` : ""}
          </span>
        </div>
      </div>

      <div class="card-actions">
        ${(() => {
          const busy = state.busyKeys.has(key);
          const trans = isTransitionalState(instance.state);
          const term = instance.state === "terminated";
          const dis = busy || trans || term ? "disabled" : "";
          const da = `data-id="${escapeHtml(instance.id)}" data-kind="${escapeHtml(instance.kind)}" data-region="${escapeHtml(instance.region)}"`;
          const refreshBtn = `<button class="card-btn icon-only" data-refresh-instance="1" ${da} ${busy ? "disabled" : ""} title="刷新状态与 IP" aria-label="刷新状态"><span class="${busy ? "spin" : ""}" style="display:inline-flex">${REFRESH_ICON}</span></button>`;
          if (term) {
            return `<div class="card-actions-main"><button class="card-btn" disabled><span>已终止</span></button></div><div class="card-actions-tools">${refreshBtn}</div>`;
          }
          if (trans) {
            return `<div class="card-actions-main"><button class="card-btn" disabled><span class="spin" style="display:inline-flex">${REFRESH_ICON}</span><span>${escapeHtml(stateLabel(instance.state))}…</span></button></div><div class="card-actions-tools">${refreshBtn}</div>`;
          }
          const powerBtn = instance.state === "running"
            ? `<button class="card-btn stop" data-action="stop" ${da} ${dis}>${POWER_ICON}<span>关机</span></button>`
            : `<button class="card-btn start" data-action="start" ${da} ${dis}>${POWER_ICON}<span>开机</span></button>`;
          const swapBtn = `<button class="card-btn swap" data-action="change-ip" ${da} ${dis} title="更换公网 IP">${SWAP_IP_ICON}<span>换 IP</span></button>`;
          const rebootBtn = instance.state === "running"
            ? `<button class="card-btn icon-only reboot" data-action="reboot" ${da} ${dis} title="重启实例" aria-label="重启实例">${REBOOT_ICON}</button>`
            : "";
          const delBtn = `<button class="card-btn icon-only danger-icon" data-action="delete" ${da} ${dis} title="删除实例" aria-label="删除实例">
            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>
          </button>`;
          return `<div class="card-actions-main">${powerBtn}${swapBtn}</div><div class="card-actions-tools">${rebootBtn}${refreshBtn}${delBtn}</div>`;
        })()}
      </div>
    </article>`;
}

function updateStatsAndSelectAll(kind, visibleRows) {
  const allOfKind = state.instances.filter((item) =>
    kind === "lightsail" ? item.kind === "lightsail" : item.kind !== "lightsail",
  );
  const running = allOfKind.filter((i) => i.state === "running").length;
  const stopped = allOfKind.filter((i) => i.state === "stopped").length;
  const selected = allOfKind.filter((i) => state.selectedKeys.has(instanceKey(i))).length;

  const latestSync = allOfKind
    .map((i) => i.updatedAt || "")
    .filter(Boolean)
    .sort()
    .pop();
  const syncText = latestSync ? latestSync.slice(0, 16).replace("T", " ") : "";

  const statsEl = $(kind === "lightsail" ? "lightsailStats" : "ec2Stats");
  if (statsEl) {
    statsEl.innerHTML = allOfKind.length
      ? `<span class="stat-pill" title="${syncText ? `上次同步 ${escapeHtml(syncText)} UTC` : ""}">共 ${allOfKind.length}</span>
         <span class="stat-pill green"><span class="s-dot"></span>运行 ${running}</span>
         <span class="stat-pill amber"><span class="s-dot"></span>停止 ${stopped}</span>`
      : "";
  }

  const bulkBar = $(kind === "lightsail" ? "lightsailBulkBar" : "ec2BulkBar");
  if (bulkBar) bulkBar.classList.toggle("hidden", selected === 0);
  const bulkCount = $(kind === "lightsail" ? "lightsailBulkCount" : "ec2BulkCount");
  if (bulkCount) bulkCount.textContent = `已选 ${selected} 台`;

  const selectAllEl = $(kind === "lightsail" ? "lightsailSelectAll" : "ec2SelectAll");
  if (selectAllEl) {
    selectAllEl.checked = visibleRows.length > 0 && visibleRows.every((i) => state.selectedKeys.has(instanceKey(i)));
    selectAllEl.indeterminate =
      visibleRows.some((i) => state.selectedKeys.has(instanceKey(i))) && !selectAllEl.checked;
  }
}

function renderInstances() {
  const ec2Rows = visibleInstances("ec2");
  const lightsailRows = visibleInstances("lightsail");
  $("ec2Grid").innerHTML = ec2Rows.length
    ? ec2Rows.map(instanceCard).join("")
    : `<div class="empty">暂无实例数据。点击右上角「加载实例」选择账号和区域开始扫描。</div>`;
  $("lightsailGrid").innerHTML = lightsailRows.length
    ? lightsailRows.map(instanceCard).join("")
    : `<div class="empty">暂无实例数据。点击右上角「加载实例」选择账号和区域开始扫描。</div>`;
  updateStatsAndSelectAll("ec2", ec2Rows);
  updateStatsAndSelectAll("lightsail", lightsailRows);
}

function renderAudit(logs) {
  $("auditList").innerHTML = (logs || [])
    .map(
      (log) => `
      <div class="audit-item">
        <span class="audit-badge ${log.ok ? "ok" : "fail"}">${log.ok ? "成功" : "失败"}</span>
        <div class="audit-main">
          <div class="audit-title">
            <strong>${escapeHtml(log.action)}</strong>
            ${log.target ? `<span class="audit-target">${escapeHtml(log.target)}</span>` : ""}
          </div>
          ${log.detail ? `<div class="audit-detail">${escapeHtml(log.detail)}</div>` : ""}
        </div>
        <div class="audit-time">${escapeHtml(log.created_at)}</div>
      </div>`,
    )
    .join("") || `<div class="empty">还没有操作记录。</div>`;
}

async function loadAccounts() {
  const data = await api("/api/accounts");
  state.accounts = data.accounts || [];
  const savedId = localStorage.getItem("aws-panel-account") || "";
  if (savedId && state.accounts.some((a) => a.id === savedId)) {
    state.accountId = savedId;
  } else if (!state.accounts.some((a) => a.id === state.accountId)) {
    state.accountId = state.accounts[0]?.id || "";
  }
  if (state.accountId) {
    localStorage.setItem("aws-panel-account", state.accountId);
    state.selectedRegions = loadAccountSelectedRegions(state.accountId);
  }
  renderAccounts();
  renderLoadAccounts();
}

async function loadCachedInstances() {
  const reqAccountId = state.accountId;
  if (!reqAccountId) {
    state.instances = [];
    renderInstances();
    return;
  }
  const data = await api(`/api/instances/cached?accountId=${encodeURIComponent(reqAccountId)}`);
  if (state.accountId !== reqAccountId) return;
  state.instances = data.instances || [];
  state.selectedKeys.clear();
  renderInstances();
  scheduleTransitionPoll(true);
}

async function loadRegions(forceRefresh = false) {
  const reqAccountId = state.accountId;
  if (!reqAccountId) {
    setRegionStatus("请先添加并选择一个 AWS 账号，再读取可用区。");
    return;
  }
  const button = $("loadRegionsBtn");
  button.disabled = true;
  button.textContent = "正在读取…";
  setRegionStatus(forceRefresh ? "正在向 AWS 读取可用区域…" : "正在加载可用区域…");
  try {
    const data = await api(
      `/api/regions?accountId=${encodeURIComponent(reqAccountId)}${forceRefresh ? "&refresh=1" : ""}`,
    );
    if (state.accountId !== reqAccountId) return;
    state.regions = [...new Set(data.ec2Regions || [])].sort();
    state.lightsailRegions = [...new Set(data.lightsailRegions || [])].sort();
    const regions = availableRegions();
    if (!Array.isArray(state.selectedRegions)) state.selectedRegions = [];
    state.selectedRegions = state.selectedRegions.filter((region) => regions.includes(region));
    if (!state.selectedRegions.length) {
      state.selectedRegions = regions.filter((region) => COMMON_REGIONS.includes(region));
    }
    renderRegions();
    const cacheTag = data.cached ? "（来自数据库缓存）" : "";
    setRegionStatus(regions.length ? `已读取 ${regions.length} 个 ${scanKindLabel()} 区域${cacheTag}` : `没有可用的 ${scanKindLabel()} 区域`);
  } catch (error) {
    if (state.accountId === reqAccountId) setRegionStatus(error.message || "读取可用区失败");
    throw error;
  } finally {
    button.disabled = false;
    button.textContent = "读取可用区";
  }
}

let inventoryRunning = false;

async function refreshInventory(regionsOverride) {
  if (inventoryRunning) {
    showToast("正在同步实例，请等待当前扫描完成");
    return;
  }
  const reqAccountId = state.accountId;
  if (!reqAccountId) {
    setNotice("请先添加并选择一个 AWS 账号。");
    return;
  }
  const kind = scanKind();
  const regions = Array.isArray(regionsOverride)
    ? regionsOverride
    : [...(state.scannedRegions[kind] || [])];
  if (!regions.length) {
    setNotice("请至少勾选一个区域。");
    return;
  }
  inventoryRunning = true;
  for (const id of ["loadEc2Btn", "loadLightsailBtn", "loadConfirmBtn"]) {
    const el = $(id);
    if (el) el.disabled = true;
  }
  try {
    state.scannedRegions[kind] = regions;
    state.selectedRegions = regions;
    saveAccountSelectedRegions(reqAccountId, regions);
    const instances = [];
    const errors = [];
    const queue = [...regions];
    let finished = 0;
    const workers = Array.from({ length: Math.min(3, queue.length) }, async () => {
      while (queue.length) {
        const region = queue.shift();
        setNotice(`正在扫描 ${scanKindLabel(kind)} ${regionLabel(region)}（${finished + 1}/${regions.length}）…`);
        try {
          const data = await api(
            `/api/inventory?accountId=${encodeURIComponent(reqAccountId)}&regions=${encodeURIComponent(region)}&kind=${encodeURIComponent(kind)}`,
          );
          instances.push(...(data.instances || []));
          errors.push(...(data.errors || []));
        } catch (error) {
          errors.push(`${regionLabel(region)}：${error.message}`);
        }
        finished += 1;
      }
    });
    await Promise.all(workers);
    if (state.accountId !== reqAccountId) return;
    const kept = state.instances.filter((item) =>
      kind === "lightsail" ? item.kind !== "lightsail" : item.kind === "lightsail",
    );
    state.instances = [...kept, ...instances];
    state.selectedKeys.clear();
    renderInstances();
    const count = instances.filter((item) => (kind === "lightsail" ? item.kind === "lightsail" : item.kind !== "lightsail")).length;
    setNotice(errors.length ? errors.join("； ") : `已扫描 ${regions.length} 个区域，共发现 ${count} 台 ${scanKindLabel(kind)} 实例。`);
    const audit = await api("/api/audit").catch(() => null);
    if (audit?.logs) renderAudit(audit.logs);
  } finally {
    inventoryRunning = false;
    for (const id of ["loadEc2Btn", "loadLightsailBtn", "loadConfirmBtn"]) {
      const el = $(id);
      if (el) el.disabled = false;
    }
  }
}

async function openLoader() {
  if (!state.accounts.length) {
    showView("accounts");
    setNotice("请先添加一个 AWS 账号。");
    return;
  }
  $("loadDialogTitle").textContent = `加载 ${scanKindLabel()} 实例`;
  $("regionSearchInput").value = "";
  renderLoadAccounts();
  $("loadDialog").showModal();
  if (!state.regions.length) {
    try {
      await loadRegions();
    } catch (error) {
      setRegionStatus(error.message);
    }
  } else {
    const regions = availableRegions();
    state.selectedRegions = state.selectedRegions.filter((region) => regions.includes(region));
    if (!state.selectedRegions.length) {
      state.selectedRegions = regions.filter((region) => COMMON_REGIONS.includes(region));
    }
    renderRegions();
    setRegionStatus(regions.length ? `已读取 ${regions.length} 个 ${scanKindLabel()} 区域` : `没有可用的 ${scanKindLabel()} 区域`);
  }
}

const DIALOG_WARN_ICON = `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`;
const DIALOG_INFO_ICON = `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>`;

function confirmAction({ title, text, needName = false, danger = false, confirmText = "确认执行" }) {
  const dialog = $("confirmDialog");
  const submitBtn = $("confirmSubmit");
  dialog.classList.toggle("is-danger", danger);
  $("confirmIcon").innerHTML = danger ? DIALOG_WARN_ICON : DIALOG_INFO_ICON;
  $("confirmTitle").textContent = title;
  $("confirmText").textContent = text;
  $("confirmField").classList.toggle("hidden", !needName);
  $("confirmInput").value = "";
  submitBtn.textContent = confirmText;
  submitBtn.className = danger ? "btn btn-danger" : "btn btn-primary";
  dialog.returnValue = "";
  dialog.showModal();
  if (needName) {
    setTimeout(() => $("confirmInput").focus(), 40);
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      dialog.removeEventListener("close", onClose);
      resolve(value === "ok" ? { ok: true, confirmName: $("confirmInput").value.trim() } : { ok: false });
    };
    const onClose = () => finish(dialog.returnValue || "cancel");
    dialog.addEventListener("close", onClose, { once: true });
    $("confirmForm").onsubmit = (event) => {
      finish(event.submitter?.value || "cancel");
    };
  });
}

async function refreshSingleInstance(target) {
  const key = instanceKey(target);
  if (state.busyKeys.has(key)) return;
  state.busyKeys.add(key);
  renderInstances();
  try {
    const data = await api("/api/instances/refresh", {
      method: "POST",
      body: JSON.stringify({ accountId: state.accountId, kind: target.kind, region: target.region, id: target.id }),
    });
    applyRefreshedInstances(data.instances, data.removed);
    if (data.removed?.length) {
      showToast("该实例已不存在，已从缓存移除");
    } else if (data.instances?.[0]) {
      const inst = data.instances[0];
      showToast(`${inst.name}：${stateLabel(inst.state)}${inst.publicIp ? ` · ${inst.publicIp}` : ""}`);
    } else if (data.errors?.length) {
      setNotice(data.errors.join("； "));
    }
  } catch (error) {
    setNotice(error.message || "刷新实例失败");
  } finally {
    state.busyKeys.delete(key);
    renderInstances();
    scheduleTransitionPoll(false);
  }
}

async function runAction(target) {
  if (bulkRunning) {
    showToast("正在执行批量操作，请等待当前任务完成");
    return;
  }
  const payload = {
    accountId: state.accountId,
    action: target.action,
    kind: target.kind,
    region: target.region,
    id: target.id,
  };
  const targetKey = instanceKey(payload);
  if (state.busyKeys.has(targetKey)) return;
  const instance = state.instances.find((item) => instanceKey(item) === targetKey);
  if (!instance) {
    setNotice("找不到这台机器，请先重新加载实例。");
    return;
  }
  if (payload.action === "delete") {
    const confirmed = await confirmAction({
      title: "删除机器",
      text: `这会永久删除 ${instance.name}。请输入实例名称或 ID 确认。`,
      needName: true,
      danger: true,
      confirmText: "确认删除",
    });
    if (!confirmed.ok) return;
    payload.confirmName = confirmed.confirmName;
  }
  if (payload.action === "change-ip") {
    const hint = await api("/api/instances/hint", { method: "POST", body: JSON.stringify(payload) });
    const confirmed = await confirmAction({
      title: "更换 IP",
      text: hint.hint,
      needName: false,
      confirmText: "开始更换",
    });
    if (!confirmed.ok) return;
  }
  state.busyKeys.add(targetKey);
  renderInstances();
  try {
    const result = await api("/api/instances/action", { method: "POST", body: JSON.stringify(payload) });
    setNotice(result.message || "操作已提交");
    if (payload.action === "delete") {
      applyRefreshedInstances([], [payload]);
    } else if (result.instance) {
      applyRefreshedInstances([result.instance], []);
    } else {
      await loadCachedInstances();
    }
    if (state.view === "logs") {
      const audit = await api("/api/audit").catch(() => null);
      if (audit?.logs) renderAudit(audit.logs);
    }
  } catch (error) {
    setNotice(error.message);
  } finally {
    state.busyKeys.delete(targetKey);
    renderInstances();
    scheduleTransitionPoll(true);
  }
}

function selectedInstances() {
  return state.instances.filter((instance) => state.selectedKeys.has(instanceKey(instance)));
}

let bulkRunning = false;

function setBulkButtonsDisabled(disabled) {
  document.querySelectorAll("button[data-bulk], button.card-btn").forEach((btn) => {
    btn.disabled = disabled;
  });
}

async function runBulkChangeIp(rows) {
  const preview = rows
    .map((inst, idx) => `${idx + 1}. ${inst.name}（${regionLabel(inst.region)} / ${inst.publicIp || "无公网 IP"}）`)
    .join("\n");
  const confirmed = await confirmAction({
    title: `批量更换 IP（${rows.length} 台）`,
    text: `将严格按顺序逐台更换以下机器的公网 IP（单线程串行执行，上一台完成后再处理下一台）：\n${preview}`,
    needName: false,
    confirmText: "开始逐台更换",
  });
  if (!confirmed.ok) return;

  bulkRunning = true;
  setBulkButtonsDisabled(true);
  const results = [];
  const errors = [];
  try {
    for (let i = 0; i < rows.length; i += 1) {
      const instance = rows[i];
      setNotice(`正在逐台更换 IP（${i + 1}/${rows.length}）：${instance.name}（${regionLabel(instance.region)}）…`);
      try {
        const res = await api("/api/instances/action", {
          method: "POST",
          body: JSON.stringify({
            accountId: state.accountId,
            action: "change-ip",
            kind: instance.kind,
            region: instance.region,
            id: instance.id,
          }),
        });
        const oldIp = res.oldIp || instance.publicIp || "无";
        const newIp = res.newIp || "待刷新";
        results.push(`${instance.name}：${oldIp} → ${newIp}`);
        const target = state.instances.find((item) => instanceKey(item) === instanceKey(instance));
        if (target && res.newIp) target.publicIp = res.newIp;
        renderInstances();
        setBulkButtonsDisabled(true);
      } catch (error) {
        errors.push(`${instance.name}：${error.message}`);
      }
    }
    await loadCachedInstances().catch(() => {});
    const summary = [`批量更换 IP 完成：成功 ${results.length}/${rows.length} 台`];
    if (results.length) summary.push(...results.map((line) => `✓ ${line}`));
    if (errors.length) summary.push(...errors.map((line) => `✗ ${line}`));
    setNotice(summary.join("\n"));
    const audit = await api("/api/audit").catch(() => null);
    if (audit?.logs) renderAudit(audit.logs);
  } finally {
    bulkRunning = false;
    setBulkButtonsDisabled(false);
  }
}

async function runBulk(action) {
  if (bulkRunning) {
    showToast("正在执行批量操作，请等待当前任务完成");
    return;
  }
  const rows = selectedInstances().filter((instance) =>
    state.view === "lightsail" ? instance.kind === "lightsail" : instance.kind !== "lightsail",
  );
  if (!rows.length) {
    setNotice("请先勾选要操作的实例。");
    return;
  }
  if (action === "delete" && rows.length !== 1) {
    setNotice("删除一次只处理一台机器。");
    return;
  }
  if (action === "delete") {
    await runAction({ action, ...rows[0] });
    return;
  }
  if (action === "change-ip") {
    if (rows.length === 1) {
      await runAction({ action, ...rows[0] });
    } else {
      await runBulkChangeIp(rows);
    }
    return;
  }
  const eligible = rows.filter((inst) => {
    if (isTransitionalState(inst.state) || inst.state === "terminated") return false;
    if (action === "start") return inst.state === "stopped";
    if (action === "stop") return inst.state === "running";
    if (action === "reboot") return inst.state === "running";
    return true;
  });
  const skipped = rows.length - eligible.length;
  if (!eligible.length) {
    setNotice(`所选 ${rows.length} 台实例当前状态均不适合执行该操作（已跳过 ${skipped} 台）。`);
    return;
  }
  const actionLabel = action === "start" ? "开机" : action === "stop" ? "关机" : "重启";
  bulkRunning = true;
  setBulkButtonsDisabled(true);
  try {
    setNotice(`正在${actionLabel} ${eligible.length} 台机器${skipped ? `（已跳过 ${skipped} 台）` : ""}…`);
    let okCount = 0;
    const errors = [];
    for (const instance of eligible) {
      try {
        const res = await api("/api/instances/action", {
          method: "POST",
          body: JSON.stringify({
            accountId: state.accountId,
            action,
            kind: instance.kind,
            region: instance.region,
            id: instance.id,
          }),
        });
        if (res.instance) applyRefreshedInstances([res.instance], []);
        okCount += 1;
      } catch (error) {
        errors.push(`${instance.name}：${error.message}`);
      }
    }
    renderInstances();
    const parts = [`批量${actionLabel}完成：成功 ${okCount}/${eligible.length} 台`];
    if (skipped) parts.push(`跳过 ${skipped} 台`);
    if (errors.length) parts.push(`失败 ${errors.length} 台（${errors.join("；")}）`);
    setNotice(parts.join("，"));
    scheduleTransitionPoll(true);
  } finally {
    bulkRunning = false;
    setBulkButtonsDisabled(false);
  }
}

async function boot() {
  try {
    await api("/api/session");
    show("app");
    const targetView = viewFromHash();
    await loadAccounts();
    if (state.accountId) {
      await Promise.all([
        loadRegions(false).catch(() => {}),
        loadCachedInstances().catch(() => {}),
      ]);
    }
    showView(targetView, true);
    const audit = await api("/api/audit");
    renderAudit(audit.logs);
  } catch {
    show("login");
  }
}

initTheme();

$("themeToggleBtn").addEventListener("click", () => {
  const isDark = document.documentElement.dataset.theme === "dark";
  applyTheme(isDark ? "light" : "dark");
});

$("togglePasswordBtn").addEventListener("click", () => {
  const input = $("passwordInput");
  input.type = input.type === "password" ? "text" : "password";
});

$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("loginError").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: JSON.stringify({ password: $("passwordInput").value }) });
    $("passwordInput").value = "";
    await boot();
  } catch (error) {
    $("loginError").textContent = error.message;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: "{}" });
  show("login");
});

$("homeBtn").addEventListener("click", (event) => {
  event.preventDefault();
  showView("accounts");
  window.scrollTo({ top: 0, behavior: "smooth" });
});

window.addEventListener("hashchange", async () => {
  const target = viewFromHash();
  showView(target, false);
  if ((target === "ec2" || target === "lightsail") && state.accountId) {
    await loadCachedInstances().catch(() => {});
  }
});

$("activeAccountSelect").addEventListener("change", async () => {
  state.accountId = $("activeAccountSelect").value;
  localStorage.setItem("aws-panel-account", state.accountId);
  state.selectedRegions = loadAccountSelectedRegions(state.accountId);
  state.regions = [];
  state.lightsailRegions = [];
  state.scannedRegions = { ec2: [], lightsail: [] };
  stopTransitionPoll();
  renderAccounts();
  renderLoadAccounts();
  await Promise.all([
    loadRegions(false).catch(() => {}),
    loadCachedInstances().catch(() => {}),
  ]);
  const acc = currentAccount();
  if (acc) showToast(`已切换账号：${acc.name}`);
});

document.querySelectorAll("[data-nav]").forEach((tab) => {
  tab.addEventListener("click", async () => {
    const target = tab.dataset.nav;
    showView(target);
    if ((target === "ec2" || target === "lightsail") && state.accountId) {
      await loadCachedInstances().catch(() => {});
    }
    if (target === "logs") {
      const audit = await api("/api/audit");
      renderAudit(audit.logs);
    }
  });
});

document.querySelectorAll("[data-back]").forEach((button) => {
  button.addEventListener("click", () => showView("accounts"));
});

$("toggleAccountForm").addEventListener("click", () => $("accountForm").classList.toggle("hidden"));
$("refreshQuotasBtn").addEventListener("click", async () => {
  if (!state.accounts.length) {
    setNotice("请先添加一个 AWS 账号。");
    return;
  }
  const btn = $("refreshQuotasBtn");
  btn.disabled = true;
  const label = btn.querySelector("span");
  const prevText = label ? label.textContent : "";
  if (label) label.textContent = "查询中…";
  try {
    setNotice("正在查询全部账号的 vCPU 配额…");
    const res = await api("/api/accounts/quota/refresh", { method: "POST", body: "{}" });
    await loadAccounts();
    setNotice(`已查询 ${res.total || 0} 个账号的 vCPU 配额：成功 ${res.okCount || 0}，失败 ${res.failCount || 0}。`);
    showToast(`配额已更新：成功 ${res.okCount || 0}/${res.total || 0}`);
    const audit = await api("/api/audit").catch(() => null);
    if (audit?.logs) renderAudit(audit.logs);
  } catch (error) {
    setNotice(error.message || "查询配额失败");
  } finally {
    btn.disabled = false;
    if (label) label.textContent = prevText || "查询配额";
  }
});
$("accountSearch").addEventListener("input", renderAccounts);
$("accountForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const created = await api("/api/accounts", {
      method: "POST",
      body: JSON.stringify({
        name: $("accountName").value,
        accessKeyId: $("accessKeyId").value,
        secretAccessKey: $("secretAccessKey").value,
      }),
    });
    $("accountForm").reset();
    $("accountForm").classList.add("hidden");
    await loadAccounts();
    await loadRegions().catch(() => {});
    if (created.vcpuQuota !== null && created.vcpuQuota !== undefined) {
      showToast(`账号已保存 · ${regionLabel(created.vcpuRegion || "us-east-1")}配额 ${formatVcpuQuota(created.vcpuQuota)}`);
    } else if (created.vcpuError) {
      setNotice(`账号已保存，但初始配额查询失败：${created.vcpuError}`);
      showToast("账号已保存（配额查询失败）");
    } else {
      showToast("账号已保存并校验成功");
    }
  } catch (error) {
    setNotice(error.message);
  }
});

$("accountList").addEventListener("click", async (event) => {
  const copyBtn = event.target.closest("[data-copy]");
  if (copyBtn) {
    copyText(copyBtn.dataset.copy);
    return;
  }
  const quotaBtn = event.target.closest("[data-refresh-quota]");
  if (quotaBtn) {
    const qid = quotaBtn.dataset.refreshQuota;
    quotaBtn.disabled = true;
    quotaBtn.classList.add("is-loading");
    quotaBtn.textContent = "…";
    try {
      const res = await api(`/api/accounts/${encodeURIComponent(qid)}/quota`, { method: "POST", body: "{}" });
      const acc = state.accounts.find((a) => a.id === qid);
      if (acc) {
        if (res.ok) acc.vcpuQuota = res.vcpuQuota;
        acc.vcpuRegion = res.vcpuRegion || "us-east-1";
        acc.vcpuCheckedAt = res.vcpuCheckedAt || new Date().toISOString();
        acc.vcpuError = res.ok ? null : (res.vcpuError || "查询失败");
      }
      renderAccounts();
      if (res.ok) {
        const regName = regionLabel(res.vcpuRegion || acc?.vcpuRegion || "us-east-1");
        showToast(`${res.name || "账号"} ${regName}配额：${formatVcpuQuota(res.vcpuQuota)}`);
      } else {
        setNotice(`${res.name || "账号"} 配额查询失败：${res.vcpuError || "未知错误"}`);
      }
      const audit = await api("/api/audit").catch(() => null);
      if (audit?.logs) renderAudit(audit.logs);
    } catch (error) {
      renderAccounts();
      setNotice(error.message || "配额查询失败");
    }
    return;
  }
  const editButton = event.target.closest("[data-edit-account]");
  const openButton = event.target.closest("[data-open-account]");
  const deleteButton = event.target.closest("[data-delete-account]");
  const editId = editButton?.dataset.editAccount;
  const openId = openButton?.dataset.openAccount;
  const deleteId = deleteButton?.dataset.deleteAccount;
  if (editId) {
    openEditAccount(editId);
    return;
  }
  if (openId) {
    state.accountId = openId;
    localStorage.setItem("aws-panel-account", state.accountId);
    state.scannedRegions = { ec2: [], lightsail: [] };
    renderAccounts();
    const targetView = openButton.dataset.openView;
    showView(targetView);
    await loadCachedInstances().catch(() => {});
    const hasRows = state.instances.some((item) =>
      targetView === "lightsail" ? item.kind === "lightsail" : item.kind !== "lightsail",
    );
    if (!hasRows) {
      await openLoader();
    }
  }
  if (deleteId) {
    const acc = state.accounts.find((a) => a.id === deleteId);
    const confirmed = await confirmAction({
      title: "移除 AWS 账号",
      text: `确定从面板移除账号「${acc?.name || deleteId}」及其缓存的实例与日志？\nAWS 上的机器不会被删除。`,
      danger: true,
      confirmText: "确认移除",
    });
    if (!confirmed.ok) return;
    await api(`/api/accounts/${deleteId}`, { method: "DELETE" });
    if (state.accountId === deleteId) {
      state.accountId = "";
      state.scannedRegions = { ec2: [], lightsail: [] };
    }
    state.instances = [];
    await loadAccounts();
    showToast("账号已移除");
  }
});

$("loadEc2Btn").addEventListener("click", () => openLoader());
$("loadLightsailBtn").addEventListener("click", () => openLoader());
$("loadAccountSelect").addEventListener("change", async () => {
  state.accountId = $("loadAccountSelect").value;
  localStorage.setItem("aws-panel-account", state.accountId);
  state.selectedRegions = loadAccountSelectedRegions(state.accountId);
  state.regions = [];
  state.lightsailRegions = [];
  state.instances = [];
  state.scannedRegions = { ec2: [], lightsail: [] };
  stopTransitionPoll();
  updateActiveAccountPill();
  await loadRegions().catch((error) => setRegionStatus(error.message));
});
$("loadRegionsBtn").addEventListener("click", () => loadRegions(true).catch((error) => setRegionStatus(error.message)));
$("regionSearchInput").addEventListener("input", renderRegions);

$("regionSelectCommonBtn").addEventListener("click", () => {
  const regions = availableRegions();
  state.selectedRegions = regions.filter((r) => COMMON_REGIONS.includes(r));
  renderRegions();
});
$("regionSelectAllBtn").addEventListener("click", () => {
  state.selectedRegions = [...availableRegions()];
  renderRegions();
});
$("regionClearBtn").addEventListener("click", () => {
  state.selectedRegions = [];
  renderRegions();
});
$("regionList").addEventListener("change", (event) => {
  const input = event.target;
  if (input.type !== "checkbox") return;
  if (input.checked) {
    if (!state.selectedRegions.includes(input.value)) state.selectedRegions.push(input.value);
  } else {
    state.selectedRegions = state.selectedRegions.filter((r) => r !== input.value);
  }
});

$("loadForm").addEventListener("submit", (event) => {
  if ((event.submitter?.value || "cancel") !== "ok") return;
  const regions = [...state.selectedRegions];
  refreshInventory(regions).catch((error) => setNotice(error.message));
});

$("ec2Search").addEventListener("input", renderInstances);
$("lightsailSearch").addEventListener("input", renderInstances);

document.querySelectorAll("[data-filter-group]").forEach((group) => {
  const kind = group.dataset.filterGroup;
  group.addEventListener("click", (event) => {
    const pill = event.target.closest("[data-state-filter]");
    if (!pill) return;
    state.stateFilter[kind] = pill.dataset.stateFilter;
    group.querySelectorAll("[data-state-filter]").forEach((b) => b.classList.toggle("active", b === pill));
    renderInstances();
  });
});

for (const [id, kind] of [["ec2SelectAll", "ec2"], ["lightsailSelectAll", "lightsail"]]) {
  $(id).addEventListener("change", (event) => {
    const rows = visibleInstances(kind);
    for (const item of rows) {
      const key = instanceKey(item);
      if (event.target.checked) state.selectedKeys.add(key);
      else state.selectedKeys.delete(key);
    }
    renderInstances();
  });
}

$("reloadLogsBtn").addEventListener("click", async () => {
  const audit = await api("/api/audit");
  renderAudit(audit.logs);
});

$("clearLogsBtn").addEventListener("click", async () => {
  const confirmed = await confirmAction({
    title: "清空操作日志",
    text: "确定清空所有历史操作日志？此操作无法撤销。",
    danger: true,
    confirmText: "确认清空",
  });
  if (!confirmed.ok) return;
  await api("/api/audit", { method: "DELETE" });
  renderAudit([]);
  showToast("操作日志已清空");
});

for (const gridId of ["ec2Grid", "lightsailGrid"]) {
  $(gridId).addEventListener("click", (event) => {
    const copyBtn = event.target.closest("[data-copy]");
    if (copyBtn) {
      copyText(copyBtn.dataset.copy);
      return;
    }
    const refreshBtn = event.target.closest("button[data-refresh-instance]");
    if (refreshBtn) {
      refreshSingleInstance({
        id: refreshBtn.dataset.id,
        kind: refreshBtn.dataset.kind,
        region: refreshBtn.dataset.region,
      });
      return;
    }
    const button = event.target.closest("button[data-action]");
    if (button) {
      runAction({
        action: button.dataset.action,
        id: button.dataset.id,
        kind: button.dataset.kind,
        region: button.dataset.region,
      });
    }
  });
  $(gridId).addEventListener("change", (event) => {
    const key = event.target.dataset.selectInstance;
    if (!key) return;
    if (event.target.checked) state.selectedKeys.add(key);
    else state.selectedKeys.delete(key);
    event.target.closest(".instance-card")?.classList.toggle("is-selected", event.target.checked);
    const kind = gridId === "lightsailGrid" ? "lightsail" : "ec2";
    updateStatsAndSelectAll(kind, visibleInstances(kind));
  });
}

document.querySelectorAll("[data-bulk]").forEach((button) => {
  button.addEventListener("click", () => runBulk(button.dataset.bulk).catch((error) => setNotice(error.message)));
});

let createKind = "ec2";

function generatePassword(length = 16) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => chars[b % chars.length]).join("");
}

async function loadCreateOptions(kind, region) {
  if (!state.accountId || !region) return;
  $("createStatus").textContent = `正在读取 ${regionLabel(region)} 的可用区与配置…`;
  $("createConfirmBtn").disabled = true;
  try {
    const data = await api(
      `/api/create/options?accountId=${encodeURIComponent(state.accountId)}&kind=${encodeURIComponent(kind)}&region=${encodeURIComponent(region)}`,
    );
    $("createZoneSelect").innerHTML = (data.zones || [])
      .map((z) => `<option value="${escapeHtml(z)}">${escapeHtml(z)}</option>`)
      .join("");
    if (kind === "lightsail") {
      $("createLsBlueprintSelect").innerHTML = (data.blueprints || [])
        .map((bp) => `<option value="${escapeHtml(bp.id)}" ${bp.id.includes("debian_12") ? "selected" : ""}>${escapeHtml(bp.name)}</option>`)
        .join("");
      $("createLsBundleSelect").innerHTML = (data.bundles || [])
        .map((b) => {
          const transfer = b.transfer >= 1024 ? `${(b.transfer / 1024).toFixed(b.transfer % 1024 === 0 ? 0 : 1)}TB` : `${b.transfer}GB`;
          const netTag = b.ipv6Only ? "仅IPv6" : "IPv4+IPv6";
          return `<option value="${escapeHtml(b.id)}" data-ipv6-only="${b.ipv6Only ? "1" : "0"}">$${b.price}/月 · ${b.cpu}C/${b.ram}G · ${b.disk}G · ${transfer} · ${netTag} (${escapeHtml(b.id)})</option>`;
        })
        .join("");
      updateLsBundleHint();
    } else {
      $("createEc2OsSelect").innerHTML = (data.osPresets || [])
        .map((os) => `<option value="${escapeHtml(os.id)}">${escapeHtml(os.label)}</option>`)
        .join("");
      $("createEc2TypeSelect").innerHTML = (data.instanceTypes || [])
        .map((t) => `<option value="${escapeHtml(t.id)}" ${t.id === "t3.micro" ? "selected" : ""}>${escapeHtml(t.label)}</option>`)
        .join("");
    }
    $("createStatus").textContent = `已就绪（${regionLabel(region)}）`;
  } catch (error) {
    $("createStatus").textContent = error.message || "读取配置失败";
  } finally {
    $("createConfirmBtn").disabled = false;
  }
}

async function openCreator(kind) {
  if (!state.accounts.length) {
    showView("accounts");
    setNotice("请先添加一个 AWS 账号。");
    return;
  }
  createKind = kind;
  $("createDialogTitle").textContent = kind === "lightsail" ? "创建 Lightsail 实例" : "创建 EC2 实例";
  $("createEc2Fields").classList.toggle("hidden", kind !== "ec2");
  $("createLightsailFields").classList.toggle("hidden", kind !== "lightsail");
  $("createAccountSelect").innerHTML = state.accounts
    .map((account) => `<option value="${escapeHtml(account.id)}" ${account.id === state.accountId ? "selected" : ""}>${escapeHtml(account.name)}</option>`)
    .join("");
  if (!$("createRootPwdInput").value) {
    $("createRootPwdInput").value = generatePassword();
  }
  $("createNameInput").value = `${kind === "lightsail" ? "ls" : "ec2"}-${Math.random().toString(36).slice(2, 6)}`;
  $("createDialog").showModal();

  if (!state.regions.length) {
    await loadRegions().catch(() => {});
  }
  const regions = kind === "lightsail" ? state.lightsailRegions : state.regions;
  const preferred = state.selectedRegions.find((r) => regions.includes(r)) || regions[0] || "";
  $("createRegionSelect").innerHTML = regions
    .map((r) => `<option value="${escapeHtml(r)}" ${r === preferred ? "selected" : ""}>${escapeHtml(regionLabel(r))} (${escapeHtml(r)})</option>`)
    .join("");
  if (preferred) await loadCreateOptions(kind, preferred);
}

$("createEc2Btn").addEventListener("click", () => openCreator("ec2"));
$("createLightsailBtn").addEventListener("click", () => openCreator("lightsail"));
$("genRootPwdBtn").addEventListener("click", () => {
  $("createRootPwdInput").value = generatePassword();
});

function updateLsBundleHint() {
  const sel = $("createLsBundleSelect");
  const hint = $("createLsBundleHint");
  if (!sel || !hint) return;
  const opt = sel.selectedOptions?.[0];
  const isV6Only = opt?.dataset?.ipv6Only === "1";
  hint.classList.toggle("hidden", !isV6Only);
  hint.textContent = isV6Only ? "提示：当前所选套餐仅含 IPv6 地址，无公网 IPv4，纯 IPv4 环境无法直接 SSH 连接。" : "";
}

$("createLsBundleSelect")?.addEventListener("change", updateLsBundleHint);

$("createAccountSelect").addEventListener("change", async () => {
  state.accountId = $("createAccountSelect").value;
  localStorage.setItem("aws-panel-account", state.accountId);
  state.selectedRegions = loadAccountSelectedRegions(state.accountId);
  state.regions = [];
  state.lightsailRegions = [];
  updateActiveAccountPill();
  await Promise.all([
    loadRegions().catch(() => {}),
    loadCachedInstances().catch(() => {}),
  ]);
  const regions = createKind === "lightsail" ? state.lightsailRegions : state.regions;
  $("createRegionSelect").innerHTML = regions
    .map((r) => `<option value="${escapeHtml(r)}">${escapeHtml(regionLabel(r))} (${escapeHtml(r)})</option>`)
    .join("");
  if (regions[0]) await loadCreateOptions(createKind, regions[0]);
});

$("createRegionSelect").addEventListener("change", () => {
  loadCreateOptions(createKind, $("createRegionSelect").value);
});

$("createForm").addEventListener("submit", async (event) => {
  if ((event.submitter?.value || "cancel") !== "ok") return;
  event.preventDefault();
  const region = $("createRegionSelect").value;
  const rootPassword = $("createRootPwdInput").value;
  if (!rootPassword || rootPassword.length < 6) {
    $("createStatus").textContent = "root 密码至少需要 6 位";
    return;
  }
  const payload = {
    accountId: state.accountId,
    kind: createKind,
    region,
    zone: $("createZoneSelect").value,
    name: $("createNameInput").value.trim(),
    rootPassword,
  };
  if (createKind === "lightsail") {
    payload.blueprintId = $("createLsBlueprintSelect").value;
    payload.bundleId = $("createLsBundleSelect").value;
  } else {
    payload.osId = $("createEc2OsSelect").value;
    payload.instanceType = $("createEc2TypeSelect").value || "t3.micro";
    payload.diskSizeGb = Number($("createEc2DiskInput").value || 10);
    payload.securityGroupMode = $("createEc2SgSelect")?.value || "open";
  }
  $("createConfirmBtn").disabled = true;
  $("createStatus").textContent = "正在提交创建请求…";
  try {
    const result = await api("/api/instances/create", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    $("createDialog").close();
    setNotice(result.message || "实例创建已提交");
    showToast("实例创建已提交");
    $("createResultMeta").textContent = `${result.name || result.id} · ${result.id} · ${regionLabel(region)} (${region})`;
    $("createResultPwd").value = rootPassword;
    $("createResultDialog")?.showModal();
    await loadCachedInstances();
    scheduleTransitionPoll(true);
  } catch (error) {
    $("createStatus").textContent = error.message || "创建失败";
  } finally {
    $("createConfirmBtn").disabled = false;
  }
});

$("copyCreateResultPwdBtn")?.addEventListener("click", () => copyText($("createResultPwd").value));

let addrKind = "ec2";

async function loadAddresses() {
  const region = $("addressesRegionSelect").value || "us-east-1";
  $("addressesStatus").textContent = `正在加载 ${regionLabel(region)} (${region}) 的公网 IP…`;
  $("addressesList").innerHTML = "";
  try {
    const data = await api(`/api/addresses?accountId=${encodeURIComponent(state.accountId)}&kind=${encodeURIComponent(addrKind)}&region=${encodeURIComponent(region)}`);
    const list = data.addresses || [];
    const orphanCount = list.filter((item) => !item.attached).length;
    $("addressesStatus").textContent = list.length
      ? `共 ${list.length} 个地址，其中 ${orphanCount} 个未绑定${orphanCount ? "（可能持续计费）" : ""}`
      : "当前区域没有已分配的弹性 IP / 静态 IP。";
    $("addressesList").innerHTML = list.map((item) => {
      const targetText = addrKind === "lightsail"
        ? (item.attached ? `绑定实例：${item.instanceName || "-"}` : `名称：${item.name}`)
        : (item.attached ? `绑定：${item.instanceId || item.eniId || "-"}` : `${item.allocationId || "-"} · ${item.networkBorderGroup || region}`);
      const badge = item.attached
        ? `<span class="addr-badge ok">使用中</span>`
        : `<span class="addr-badge orphan">未绑定</span>`;
      const typeTag = addrKind === "lightsail" ? "静态 IP" : (item.isCarrier ? "Carrier IP" : "弹性 IP");
      const releaseBtn = item.attached
        ? ""
        : `<button type="button" class="btn btn-danger-ghost btn-xs" data-release-addr="1" data-region="${escapeHtml(region)}" data-allocation-id="${escapeHtml(item.allocationId || "")}" data-name="${escapeHtml(item.name || "")}" data-ip="${escapeHtml(item.publicIp || "")}">释放</button>`;
      return `
        <div class="addr-item ${item.attached ? "" : "is-orphan"}">
          <div class="addr-main">
            <div class="addr-ip-row">
              <span class="addr-ip mono">${escapeHtml(item.publicIp || "-")}</span>
              <span class="tag">${escapeHtml(typeTag)}</span>
              ${badge}
            </div>
            <div class="addr-meta mono">${escapeHtml(targetText)}</div>
          </div>
          ${releaseBtn}
        </div>`;
    }).join("") || `<div class="empty" style="min-height: 110px;">无记录</div>`;
  } catch (error) {
    $("addressesStatus").textContent = error.message || "加载 IP 列表失败";
  }
}

async function openAddressesDialog(kind) {
  if (!state.accounts.length || !state.accountId) {
    showView("accounts");
    setNotice("请先添加一个 AWS 账号。");
    return;
  }
  addrKind = kind;
  $("addressesDialogTitle").textContent = kind === "lightsail" ? "Lightsail 静态 IP 管理" : "EC2 弹性 IP / Carrier IP 管理";
  if (!state.regions.length) await loadRegions().catch(() => {});
  const regions = kind === "lightsail" ? state.lightsailRegions : state.regions;
  const fallback = regions.length ? regions : ["us-east-1"];
  const preferred = state.selectedRegions.find((r) => fallback.includes(r)) || fallback[0] || "us-east-1";
  $("addressesRegionSelect").innerHTML = fallback
    .map((r) => `<option value="${escapeHtml(r)}" ${r === preferred ? "selected" : ""}>${escapeHtml(regionLabel(r))} (${escapeHtml(r)})</option>`)
    .join("");
  $("addressesDialog").showModal();
  await loadAddresses();
}

$("ec2AddressesBtn")?.addEventListener("click", () => openAddressesDialog("ec2"));
$("lightsailAddressesBtn")?.addEventListener("click", () => openAddressesDialog("lightsail"));
$("addressesRegionSelect")?.addEventListener("change", () => loadAddresses());
$("reloadAddressesBtn")?.addEventListener("click", () => loadAddresses());
$("addressesList")?.addEventListener("click", async (event) => {
  const btn = event.target.closest("button[data-release-addr]");
  if (!btn) return;
  const ip = btn.dataset.ip || btn.dataset.name || btn.dataset.allocationId;
  const confirmed = await confirmAction({
    title: "释放公网 IP",
    text: `确定永久释放未绑定的 IP「${ip}」？释放后不可恢复。`,
    danger: true,
    confirmText: "确认释放",
  });
  if (!confirmed.ok) return;
  btn.disabled = true;
  btn.textContent = "释放中…";
  try {
    const res = await api("/api/addresses/release", {
      method: "POST",
      body: JSON.stringify({
        accountId: state.accountId,
        kind: addrKind,
        region: btn.dataset.region,
        allocationId: btn.dataset.allocationId,
        name: btn.dataset.name,
      }),
    });
    showToast(res.message || "已释放");
    await loadAddresses();
  } catch (error) {
    $("addressesStatus").textContent = error.message || "释放失败";
    btn.disabled = false;
    btn.textContent = "释放";
  }
});

let editingAccountId = "";

async function openEditAccount(accountId) {
  const account = state.accounts.find((a) => a.id === accountId);
  if (!account) return;
  editingAccountId = accountId;
  $("editAccountName").value = account.name;
  $("editAccountAk").value = account.accessKeyId || "";
  $("editAccountCk").value = "";
  $("revealCredsBtn").disabled = false;
  $("revealCredsBtn").textContent = "显示密钥";
  $("editQuotaAuto").checked = account.vcpuAuto !== false;
  $("editQuotaInterval").value = String(account.vcpuIntervalHours || 6);
  $("editQuotaRegion").innerHTML = renderQuotaRegionOptions(account.vcpuRegion || "us-east-1");
  syncEditQuotaInputsState();
  renderEditQuotaMeta(account);
  $("editAccountStatus").textContent = "";
  $("editAccountDialog").showModal();
  try {
    const data = await api(`/api/accounts/${encodeURIComponent(accountId)}`);
    $("editAccountName").value = data.name || account.name;
    $("editAccountAk").value = data.accessKeyIdMasked || account.accessKeyId || "";
    $("editQuotaAuto").checked = data.vcpuAuto !== false;
    $("editQuotaInterval").value = String(data.vcpuIntervalHours || 6);
    $("editQuotaRegion").innerHTML = renderQuotaRegionOptions(data.vcpuRegion || "us-east-1");
    syncEditQuotaInputsState();
    renderEditQuotaMeta(data);
  } catch (error) {
    $("editAccountStatus").textContent = error.message || "读取账号信息失败";
  }
}

$("revealCredsBtn").addEventListener("click", async () => {
  if (!editingAccountId) return;
  const btn = $("revealCredsBtn");
  btn.disabled = true;
  btn.textContent = "读取中…";
  try {
    const data = await api(`/api/accounts/${encodeURIComponent(editingAccountId)}/credentials`);
    $("editAccountAk").value = data.accessKeyId || "";
    $("editAccountCk").value = data.secretAccessKey || "";
    btn.textContent = "已显示";
  } catch (error) {
    $("editAccountStatus").textContent = error.message || "读取密钥失败";
    btn.disabled = false;
    btn.textContent = "显示密钥";
  }
});

$("editQuotaAuto").addEventListener("change", syncEditQuotaInputsState);

$("editQuotaCheckBtn").addEventListener("click", async () => {
  if (!editingAccountId) return;
  const btn = $("editQuotaCheckBtn");
  const region = $("editQuotaRegion").value || "us-east-1";
  btn.disabled = true;
  btn.textContent = "查询中…";
  $("editAccountStatus").textContent = `正在查询 ${regionLabel(region)} (${region}) 配额…`;
  try {
    const res = await api(`/api/accounts/${encodeURIComponent(editingAccountId)}/quota`, {
      method: "POST",
      body: JSON.stringify({ region }),
    });
    const acc = state.accounts.find((a) => a.id === editingAccountId);
    if (acc) {
      if (res.ok) acc.vcpuQuota = res.vcpuQuota;
      acc.vcpuRegion = res.vcpuRegion || region;
      acc.vcpuCheckedAt = res.vcpuCheckedAt || new Date().toISOString();
      acc.vcpuError = res.ok ? null : (res.vcpuError || "查询失败");
      renderEditQuotaMeta(acc);
    } else {
      renderEditQuotaMeta(res);
    }
    renderAccounts();
    $("editAccountStatus").textContent = res.ok
      ? `查询成功：${regionLabel(region)} ${formatVcpuQuota(res.vcpuQuota)}`
      : `查询失败：${res.vcpuError || "未知错误"}`;
  } catch (error) {
    $("editAccountStatus").textContent = error.message || "查询失败";
  } finally {
    btn.disabled = false;
    btn.textContent = "立即查询";
  }
});

$("copyEditAkBtn").addEventListener("click", () => copyText($("editAccountAk").value));
$("copyEditCkBtn").addEventListener("click", () => copyText($("editAccountCk").value));

$("editAccountForm").addEventListener("submit", async (event) => {
  if ((event.submitter?.value || "cancel") !== "ok") return;
  event.preventDefault();
  const name = $("editAccountName").value.trim();
  if (!name) {
    $("editAccountStatus").textContent = "请填写备注名";
    return;
  }
  const vcpuAuto = $("editQuotaAuto").checked;
  const vcpuIntervalHours = Number($("editQuotaInterval").value || 6);
  const vcpuRegion = $("editQuotaRegion").value || "us-east-1";
  $("editAccountSaveBtn").disabled = true;
  $("editAccountStatus").textContent = "正在保存…";
  try {
    const saved = await api(`/api/accounts/${encodeURIComponent(editingAccountId)}`, {
      method: "PATCH",
      body: JSON.stringify({ name, vcpuAuto, vcpuIntervalHours, vcpuRegion }),
    });
    if (saved.regionChanged) {
      $("editAccountStatus").textContent = `区域已切换为 ${regionLabel(vcpuRegion)}，正在同步配额…`;
      await api(`/api/accounts/${encodeURIComponent(editingAccountId)}/quota`, {
        method: "POST",
        body: JSON.stringify({ region: vcpuRegion }),
      }).catch(() => {});
    }
    $("editAccountDialog").close();
    await loadAccounts();
    updateActiveAccountPill();
    showToast(vcpuAuto ? `已保存（每 ${vcpuIntervalHours}h · ${regionLabel(vcpuRegion)}）` : "已保存（已暂停定时查询）");
  } catch (error) {
    $("editAccountStatus").textContent = error.message || "保存失败";
  } finally {
    $("editAccountSaveBtn").disabled = false;
  }
});

boot();
