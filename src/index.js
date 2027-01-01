import {
  changeInstanceIp,
  changeIpHint,
  createEc2Instance,
  createLightsailInstance,
  deleteInstance,
  fetchEc2InstancesByIds,
  fetchSingleInstance,
  getCallerIdentity,
  getCreateOptions,
  getEc2VcpuQuota,
  listAccountAddresses,
  listEc2Instances,
  listEc2Regions,
  listLightsailInstances,
  listLightsailRegions,
  rebootInstance,
  releaseAccountAddress,
  startInstance,
  stopInstance,
} from "./aws.js";
import { decryptSecret, encryptSecret, randomId, readSession, signSession, timingSafeEqual } from "./crypto.js";

const SESSION_COOKIE = "aws_panel_session";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const SESSION_VERSION_KEY = "session_version";
const DEFAULT_VCPU_REGION = "us-east-1";
const DEFAULT_VCPU_INTERVAL_HOURS = 6;
const ALLOWED_VCPU_INTERVALS = new Set([1, 6, 12, 24]);
const CRON_GRACE_MS = 2 * 60 * 1000;
const VCPU_QUOTA_REGION_KEY = "vcpu_quota_region";
const VCPU_CRON_LIMIT = 40;
const AUDIT_MAX_ROWS = 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILS_PER_IP = 8;
const LOGIN_MAX_FAILS_GLOBAL = 30;
const ALLOWED_ACTIONS = new Set(["start", "stop", "reboot", "delete", "change-ip"]);
const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

function applySecurityHeaders(response, request) {
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  headers.set("permissions-policy", "camera=(), microphone=(), geolocation=()");
  headers.set("content-security-policy", CSP_POLICY);
  if (new URL(request.url).protocol === "https:") {
    headers.set("strict-transport-security", "max-age=31536000; includeSubDomains");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function clientIp(request) {
  return request.headers.get("cf-connecting-ip") || "unknown";
}

async function getSessionVersion(env) {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?").bind(SESSION_VERSION_KEY).first();
  const ver = Number(row?.value || 1);
  return Number.isInteger(ver) && ver >= 1 ? ver : 1;
}

async function bumpSessionVersion(env) {
  const next = (await getSessionVersion(env)) + 1;
  await env.DB.prepare(
    `INSERT INTO settings (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
  )
    .bind(SESSION_VERSION_KEY, String(next))
    .run();
  return next;
}

function scanError(service, region, reason) {
  const message = reason?.message || String(reason || "扫描失败");
  if (/AuthFailure|UnrecognizedClientException|OptInRequired|InvalidClientTokenId/i.test(message)) {
    return `${region} 还没在这个 AWS 账号里启用，已跳过`;
  }
  if (/Too many subrequests/i.test(message)) {
    return `${region} 这次扫描请求过多，请再点一次刷新列表`;
  }
  if (/error code:\s*1016|EndpointMissing|没有该服务的入口/i.test(message)) {
    return null;
  }
  return `${service} ${region}: ${message}`;
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
  });
}

function requireSecrets(env) {
  const missing = ["ADMIN_PASSWORD", "SESSION_SECRET", "ENCRYPTION_KEY"].filter((key) => !env[key]);
  if (missing.length) {
    const error = new Error(`缺少 Worker 密钥：${missing.join(", ")}`);
    error.status = 500;
    throw error;
  }
}

function cookieValue(request, name) {
  const raw = request.headers.get("cookie") || "";
  const parts = raw.split(";").map((part) => part.trim());
  const found = parts.find((part) => part.startsWith(`${name}=`));
  return found ? decodeURIComponent(found.slice(name.length + 1)) : "";
}

function sessionCookie(token, request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}${secure}`;
}

function clearCookie(request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`;
}

async function currentSession(request, env) {
  const payload = await readSession(env.SESSION_SECRET, cookieValue(request, SESSION_COOKIE));
  if (!payload) return null;
  const currentVer = await getSessionVersion(env);
  if (Number(payload.ver || 1) !== currentVer) return null;
  return payload;
}

function assertSameOrigin(request) {
  if (request.method === "GET" || request.method === "HEAD") return;
  const origin = request.headers.get("origin");
  if (!origin) return;
  const url = new URL(request.url);
  if (origin !== url.origin) {
    const error = new Error("跨站请求被拒绝");
    error.status = 403;
    throw error;
  }
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    const error = new Error("请求体必须是 JSON");
    error.status = 400;
    throw error;
  }
}

async function audit(env, entry) {
  await env.DB.prepare(
    "INSERT INTO audit_logs (created_at, account_id, action, target, detail, ok) VALUES (?, ?, ?, ?, ?, ?)",
  )
    .bind(new Date().toISOString(), entry.accountId || null, entry.action, entry.target || null, entry.detail || null, entry.ok ? 1 : 0)
    .run();
}

async function pruneAuditLogs(env) {
  await env.DB.prepare(
    "DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?)",
  )
    .bind(AUDIT_MAX_ROWS)
    .run()
    .catch(() => {});
}

async function upsertInstance(env, accountId, inst, now) {
  await env.DB.prepare(
    `INSERT OR REPLACE INTO instances (
      account_id, kind, region, id, name, zone, state, instance_type,
      private_ip, public_ip, ip_type, allocation_id, association_id,
      eni_id, network_border_group, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      accountId,
      inst.kind,
      inst.region,
      inst.id,
      inst.name || inst.id,
      inst.zone || "",
      inst.state || "",
      inst.instanceType || "",
      inst.privateIp || "",
      inst.publicIp || "",
      inst.ipType || "none",
      inst.allocationId || "",
      inst.associationId || "",
      inst.eniId || "",
      inst.networkBorderGroup || "",
      now,
    )
    .run();
}

function normalizeQuotaRegion(value) {
  const region = String(value || "").trim().toLowerCase();
  if (!region) return DEFAULT_VCPU_REGION;
  if (!/^[a-z]{2}(?:-[a-z]+)+-\d+$/.test(region)) {
    const error = new Error("无效的 AWS 区域代码");
    error.status = 400;
    throw error;
  }
  return region;
}

async function getDefaultVcpuRegion(env) {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?")
    .bind(VCPU_QUOTA_REGION_KEY)
    .first()
    .catch(() => null);
  try {
    return normalizeQuotaRegion(row?.value || DEFAULT_VCPU_REGION);
  } catch {
    return DEFAULT_VCPU_REGION;
  }
}

function formatQuotaError(err, region) {
  const msg = String(err?.message || err || "查询失败");
  if (/AccessDenied|not authorized/i.test(msg)) return "无配额查询权限";
  if (/UnrecognizedClientException|InvalidClientTokenId|SignatureDoesNotMatch/i.test(msg)) return "密钥无效";
  if (/OptInRequired/i.test(msg)) return `${region} 未启用`;
  if (/TooManyRequests|Throttling/i.test(msg)) return "请求限流";
  return msg.slice(0, 120);
}

function formatVcpuLabel(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return "--";
  const num = Number(value);
  return `${Number.isInteger(num) ? num : Number(num.toFixed(1))}v`;
}

async function refreshAccountVcpuQuota(env, account, region) {
  const checkedAt = new Date().toISOString();
  try {
    const quota = await getEc2VcpuQuota(account.credentials, region);
    await env.DB.prepare(
      `UPDATE accounts
       SET vcpu_quota = ?, vcpu_region = ?, vcpu_checked_at = ?, vcpu_error = NULL
       WHERE id = ?`,
    )
      .bind(quota.value, region, checkedAt, account.id)
      .run();
    return {
      ok: true,
      id: account.id,
      name: account.name,
      vcpuQuota: quota.value,
      vcpuRegion: region,
      vcpuCheckedAt: checkedAt,
      vcpuError: null,
    };
  } catch (err) {
    const errorText = formatQuotaError(err, region);
    await env.DB.prepare(
      `UPDATE accounts
       SET vcpu_region = ?, vcpu_checked_at = ?, vcpu_error = ?
       WHERE id = ?`,
    )
      .bind(region, checkedAt, errorText, account.id)
      .run();
    return {
      ok: false,
      id: account.id,
      name: account.name,
      vcpuRegion: region,
      vcpuCheckedAt: checkedAt,
      vcpuError: errorText,
    };
  }
}

async function refreshAllVcpuQuotas(env, regionOverride, options = {}) {
  const isCron = options.source === "cron";
  const fixedRegion = regionOverride ? normalizeQuotaRegion(regionOverride) : null;
  const fallbackRegion = await getDefaultVcpuRegion(env);
  const limit = Math.max(1, Math.min(VCPU_CRON_LIMIT, Number(options.limit || VCPU_CRON_LIMIT)));
  const sql = isCron
    ? "SELECT * FROM accounts WHERE COALESCE(vcpu_auto, 1) = 1 ORDER BY COALESCE(vcpu_checked_at, '') ASC, created_at ASC"
    : "SELECT * FROM accounts ORDER BY COALESCE(vcpu_checked_at, '') ASC, created_at ASC LIMIT ?";
  const stmt = isCron ? env.DB.prepare(sql) : env.DB.prepare(sql).bind(limit);
  const { results } = await stmt.all();
  const nowMs = Date.now();
  let rows = results || [];
  if (isCron) {
    rows = rows
      .filter((row) => {
        if (!row.vcpu_checked_at) return true;
        const checkedMs = Date.parse(row.vcpu_checked_at);
        if (!Number.isFinite(checkedMs)) return true;
        const intervalHours = ALLOWED_VCPU_INTERVALS.has(Number(row.vcpu_interval_hours))
          ? Number(row.vcpu_interval_hours)
          : DEFAULT_VCPU_INTERVAL_HOURS;
        return nowMs - checkedMs >= intervalHours * 3600 * 1000 - CRON_GRACE_MS;
      })
      .slice(0, limit);
  }
  const outcomes = [];
  for (const row of rows) {
    let region = fixedRegion || row.vcpu_region || fallbackRegion;
    try {
      region = normalizeQuotaRegion(region);
    } catch {
      region = DEFAULT_VCPU_REGION;
    }
    try {
      const credentials = {
        accessKeyId: row.access_key_id,
        secretAccessKey: await decryptSecret(row.secret_ciphertext, row.secret_iv, env.ENCRYPTION_KEY),
      };
      outcomes.push(await refreshAccountVcpuQuota(env, { id: row.id, name: row.name, credentials }, region));
    } catch (err) {
      const checkedAt = new Date().toISOString();
      const errorText = formatQuotaError(err, region);
      await env.DB.prepare(
        "UPDATE accounts SET vcpu_region = ?, vcpu_checked_at = ?, vcpu_error = ? WHERE id = ?",
      )
        .bind(region, checkedAt, errorText, row.id)
        .run();
      outcomes.push({
        ok: false,
        id: row.id,
        name: row.name,
        vcpuRegion: region,
        vcpuCheckedAt: checkedAt,
        vcpuError: errorText,
      });
    }
  }
  const okCount = outcomes.filter((item) => item.ok).length;
  const failCount = outcomes.length - okCount;
  if (outcomes.length) {
    const summary = outcomes
      .map((item) =>
        item.ok
          ? `${item.name}(${item.vcpuRegion}):${formatVcpuLabel(item.vcpuQuota)}`
          : `${item.name}(${item.vcpuRegion}):失败(${item.vcpuError})`,
      )
      .join(" | ");
    await audit(env, {
      action: isCron ? "quota.cron" : "quota.refresh",
      target: fixedRegion || "per-account",
      detail: `成功 ${okCount}/${outcomes.length}：${summary}`.slice(0, 500),
      ok: failCount === 0,
    }).catch(() => {});
  }
  return { region: fixedRegion || fallbackRegion, total: outcomes.length, okCount, failCount, results: outcomes };
}

async function loadAccount(env, accountId) {
  const row = await env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(accountId).first();
  if (!row) {
    const error = new Error("找不到这个 AWS 账号");
    error.status = 404;
    throw error;
  }
  return {
    id: row.id,
    name: row.name,
    vcpuRegion: row.vcpu_region || DEFAULT_VCPU_REGION,
    vcpuAuto: row.vcpu_auto === null || row.vcpu_auto === undefined ? true : Number(row.vcpu_auto) === 1,
    vcpuIntervalHours: ALLOWED_VCPU_INTERVALS.has(Number(row.vcpu_interval_hours))
      ? Number(row.vcpu_interval_hours)
      : DEFAULT_VCPU_INTERVAL_HOURS,
    vcpuQuota: row.vcpu_quota === null || row.vcpu_quota === undefined ? null : Number(row.vcpu_quota),
    vcpuCheckedAt: row.vcpu_checked_at || null,
    vcpuError: row.vcpu_error || null,
    credentials: {
      accessKeyId: row.access_key_id,
      secretAccessKey: await decryptSecret(row.secret_ciphertext, row.secret_iv, env.ENCRYPTION_KEY),
    },
  };
}

async function findInstance(credentials, kind, region, id) {
  const list =
    kind === "lightsail" ? await listLightsailInstances(credentials, region) : await listEc2Instances(credentials, region);
  const instance = list.find((item) => item.id === id && (kind === "lightsail" ? item.kind === "lightsail" : item.kind !== "lightsail"));
  if (!instance) {
    const error = new Error("找不到这台机器，请先刷新列表");
    error.status = 404;
    throw error;
  }
  if (kind === "wavelength" && instance.kind !== "wavelength") {
    const error = new Error("这台机器不是 Wavelength 实例");
    error.status = 400;
    throw error;
  }
  return instance;
}

async function handleApi(request, env) {
  requireSecrets(env);
  assertSameOrigin(request);
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/api/login" && request.method === "POST") {
    const ip = clientIp(request);
    const since = new Date(Date.now() - LOGIN_WINDOW_MS).toISOString();
    const [ipFailsRow, globalFailsRow] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS cnt FROM audit_logs WHERE action = 'login' AND ok = 0 AND target = ? AND created_at >= ?")
        .bind(ip, since)
        .first(),
      env.DB.prepare("SELECT COUNT(*) AS cnt FROM audit_logs WHERE action = 'login' AND ok = 0 AND created_at >= ?")
        .bind(since)
        .first(),
    ]);
    if (Number(ipFailsRow?.cnt || 0) >= LOGIN_MAX_FAILS_PER_IP || Number(globalFailsRow?.cnt || 0) >= LOGIN_MAX_FAILS_GLOBAL) {
      return json({ error: "登录失败次数过多，请 15 分钟后再试" }, 429);
    }
    const body = await readJson(request);
    if (!timingSafeEqual(body.password || "", env.ADMIN_PASSWORD)) {
      await audit(env, { action: "login", target: ip, detail: "密码错误", ok: false });
      return json({ error: "密码不正确" }, 401);
    }
    const ver = await getSessionVersion(env);
    const token = await signSession(env.SESSION_SECRET, { exp: Date.now() + SESSION_TTL_MS, role: "admin", ver });
    await audit(env, { action: "login", target: ip, detail: "登录成功", ok: true });
    return json({ ok: true }, 200, { "set-cookie": sessionCookie(token, request) });
  }

  if (path === "/api/logout" && request.method === "POST") {
    const session = await currentSession(request, env).catch(() => null);
    if (session) {
      await bumpSessionVersion(env);
      await audit(env, { action: "logout", target: clientIp(request), detail: "已退出并吊销当前会话", ok: true });
    }
    return json({ ok: true }, 200, { "set-cookie": clearCookie(request) });
  }

  const session = await currentSession(request, env);
  if (!session) return json({ error: "请先登录" }, 401);

  if (path === "/api/session" && request.method === "GET") {
    return json({ ok: true });
  }

  if (path === "/api/accounts" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT a.id, a.name, a.access_key_id, a.created_at,
              a.vcpu_quota, a.vcpu_region, a.vcpu_checked_at, a.vcpu_error,
              a.vcpu_auto, a.vcpu_interval_hours,
              COALESCE(SUM(CASE WHEN i.id IS NOT NULL AND i.kind != 'lightsail' THEN 1 ELSE 0 END), 0) AS ec2_count,
              COALESCE(SUM(CASE WHEN i.id IS NOT NULL AND i.kind = 'lightsail' THEN 1 ELSE 0 END), 0) AS lightsail_count
       FROM accounts a
       LEFT JOIN instances i ON i.account_id = a.id
       GROUP BY a.id
       ORDER BY a.created_at DESC`,
    ).all();
    return json({
      accounts: (results || []).map((row) => ({
        id: row.id,
        name: row.name,
        accessKeyId: `${row.access_key_id.slice(0, 4)}…${row.access_key_id.slice(-4)}`,
        createdAt: row.created_at,
        ec2Count: Number(row.ec2_count || 0),
        lightsailCount: Number(row.lightsail_count || 0),
        vcpuQuota: row.vcpu_quota === null || row.vcpu_quota === undefined ? null : Number(row.vcpu_quota),
        vcpuRegion: row.vcpu_region || DEFAULT_VCPU_REGION,
        vcpuCheckedAt: row.vcpu_checked_at || null,
        vcpuError: row.vcpu_error || null,
        vcpuAuto: row.vcpu_auto === null || row.vcpu_auto === undefined ? true : Number(row.vcpu_auto) === 1,
        vcpuIntervalHours: ALLOWED_VCPU_INTERVALS.has(Number(row.vcpu_interval_hours))
          ? Number(row.vcpu_interval_hours)
          : DEFAULT_VCPU_INTERVAL_HOURS,
      })),
    });
  }

  if (path === "/api/accounts" && request.method === "POST") {
    const body = await readJson(request);
    const name = String(body.name || "").trim();
    const accessKeyId = String(body.accessKeyId || "").trim();
    const secretAccessKey = String(body.secretAccessKey || "").trim();
    if (!name || !accessKeyId || !secretAccessKey) return json({ error: "请填写账号名称、Access Key 和 Secret Key" }, 400);
    if (name.length > 16) return json({ error: "账号显示名称最多 16 个字符" }, 400);
    const duplicate = await env.DB.prepare("SELECT id, name FROM accounts WHERE access_key_id = ?").bind(accessKeyId).first();
    if (duplicate) return json({ error: `该 Access Key 已存在（${duplicate.name}）` }, 409);
    const identity = await getCallerIdentity({ accessKeyId, secretAccessKey });
    const encrypted = await encryptSecret(secretAccessKey, env.ENCRYPTION_KEY);
    const id = randomId();
    await env.DB.prepare(
      "INSERT INTO accounts (id, name, access_key_id, secret_ciphertext, secret_iv, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(id, name, accessKeyId, encrypted.ciphertext, encrypted.iv, new Date().toISOString())
      .run();
    const defaultRegion = await getDefaultVcpuRegion(env);
    const quotaResult = await refreshAccountVcpuQuota(
      env,
      { id, name, credentials: { accessKeyId, secretAccessKey } },
      defaultRegion,
    ).catch(() => null);
    await audit(env, { accountId: id, action: "account.create", target: name, detail: identity.account, ok: true });
    return json({
      ok: true,
      id,
      awsAccount: identity.account,
      arn: identity.arn,
      vcpuQuota: quotaResult?.vcpuQuota ?? null,
      vcpuError: quotaResult && !quotaResult.ok ? quotaResult.vcpuError : null,
      vcpuRegion: defaultRegion,
    });
  }

  if (path === "/api/accounts/quota/refresh" && request.method === "POST") {
    const body = await request.text().then((raw) => (raw ? JSON.parse(raw) : {})).catch(() => ({}));
    const result = await refreshAllVcpuQuotas(env, body.region, { source: "manual", limit: VCPU_CRON_LIMIT });
    return json({ ok: true, ...result });
  }

  const accountQuotaMatch = path.match(/^\/api\/accounts\/([^/]+)\/quota$/);
  if (accountQuotaMatch && request.method === "POST") {
    const body = await request.text().then((raw) => (raw ? JSON.parse(raw) : {})).catch(() => ({}));
    const account = await loadAccount(env, accountQuotaMatch[1]);
    const region = body.region
      ? normalizeQuotaRegion(body.region)
      : normalizeQuotaRegion(account.vcpuRegion || DEFAULT_VCPU_REGION);
    const result = await refreshAccountVcpuQuota(env, account, region);
    await audit(env, {
      accountId: account.id,
      action: "quota.check",
      target: `${account.name} (${region})`,
      detail: result.ok ? `配额 ${formatVcpuLabel(result.vcpuQuota)}` : result.vcpuError,
      ok: result.ok,
    });
    return json(result);
  }

  const accountCredMatch = path.match(/^\/api\/accounts\/([^/]+)\/credentials$/);
  if (accountCredMatch && request.method === "GET") {
    const account = await loadAccount(env, accountCredMatch[1]);
    await audit(env, {
      accountId: account.id,
      action: "account.view_credentials",
      target: account.name,
      detail: `查看密钥（${clientIp(request)}）`,
      ok: true,
    });
    return json({
      id: account.id,
      name: account.name,
      accessKeyId: account.credentials.accessKeyId,
      secretAccessKey: account.credentials.secretAccessKey,
      vcpuAuto: account.vcpuAuto,
      vcpuIntervalHours: account.vcpuIntervalHours,
      vcpuRegion: account.vcpuRegion,
      vcpuQuota: account.vcpuQuota,
      vcpuCheckedAt: account.vcpuCheckedAt,
      vcpuError: account.vcpuError,
    });
  }

  const accountMatch = path.match(/^\/api\/accounts\/([^/]+)$/);
  if (accountMatch && request.method === "GET") {
    const account = await loadAccount(env, accountMatch[1]);
    return json({
      id: account.id,
      name: account.name,
      accessKeyIdMasked: `${account.credentials.accessKeyId.slice(0, 4)}…${account.credentials.accessKeyId.slice(-4)}`,
      vcpuAuto: account.vcpuAuto,
      vcpuIntervalHours: account.vcpuIntervalHours,
      vcpuRegion: account.vcpuRegion,
      vcpuQuota: account.vcpuQuota,
      vcpuCheckedAt: account.vcpuCheckedAt,
      vcpuError: account.vcpuError,
    });
  }
  if (accountMatch && request.method === "PATCH") {
    const id = accountMatch[1];
    const body = await readJson(request);
    const existing = await env.DB.prepare(
      "SELECT id, name, vcpu_auto, vcpu_interval_hours, vcpu_region FROM accounts WHERE id = ?",
    )
      .bind(id)
      .first();
    if (!existing) return json({ error: "找不到这个 AWS 账号" }, 404);
    const name = body.name !== undefined ? String(body.name || "").trim() : existing.name;
    if (!name) return json({ error: "请填写账号名称" }, 400);
    if (name.length > 16) return json({ error: "账号显示名称最多 16 个字符" }, 400);
    const vcpuAuto =
      body.vcpuAuto !== undefined
        ? Boolean(body.vcpuAuto)
        : existing.vcpu_auto === null || existing.vcpu_auto === undefined
          ? true
          : Number(existing.vcpu_auto) === 1;
    let vcpuIntervalHours = ALLOWED_VCPU_INTERVALS.has(Number(existing.vcpu_interval_hours))
      ? Number(existing.vcpu_interval_hours)
      : DEFAULT_VCPU_INTERVAL_HOURS;
    if (body.vcpuIntervalHours !== undefined) {
      const candidate = Number(body.vcpuIntervalHours);
      if (!ALLOWED_VCPU_INTERVALS.has(candidate)) {
        return json({ error: "定时间隔仅支持 1 / 6 / 12 / 24 小时" }, 400);
      }
      vcpuIntervalHours = candidate;
    }
    const vcpuRegion =
      body.vcpuRegion !== undefined ? normalizeQuotaRegion(body.vcpuRegion) : existing.vcpu_region || DEFAULT_VCPU_REGION;
    const regionChanged = vcpuRegion !== (existing.vcpu_region || DEFAULT_VCPU_REGION);
    await env.DB.prepare(
      regionChanged
        ? "UPDATE accounts SET name = ?, vcpu_auto = ?, vcpu_interval_hours = ?, vcpu_region = ?, vcpu_error = NULL WHERE id = ?"
        : "UPDATE accounts SET name = ?, vcpu_auto = ?, vcpu_interval_hours = ?, vcpu_region = ? WHERE id = ?",
    )
      .bind(name, vcpuAuto ? 1 : 0, vcpuIntervalHours, vcpuRegion, id)
      .run();
    const detail = vcpuAuto ? `定时 ${vcpuIntervalHours}h · ${vcpuRegion}` : "定时已关闭";
    await audit(env, { accountId: id, action: "account.update", target: name, detail, ok: true });
    return json({ ok: true, name, vcpuAuto, vcpuIntervalHours, vcpuRegion, regionChanged });
  }
  if (accountMatch && request.method === "DELETE") {
    const id = accountMatch[1];
    await env.DB.batch([
      env.DB.prepare("DELETE FROM instances WHERE account_id = ?").bind(id),
      env.DB.prepare("DELETE FROM account_regions WHERE account_id = ?").bind(id),
      env.DB.prepare("DELETE FROM audit_logs WHERE account_id = ?").bind(id),
      env.DB.prepare("DELETE FROM accounts WHERE id = ?").bind(id),
    ]);
    await audit(env, { action: "account.delete", target: id, detail: "已移除账号及相关缓存数据", ok: true });
    return json({ ok: true });
  }

  if (path === "/api/regions" && request.method === "GET") {
    const accountId = url.searchParams.get("accountId");
    const refresh = url.searchParams.get("refresh") === "1";
    const account = await loadAccount(env, accountId);
    if (!refresh) {
      const cached = await env.DB.prepare(
        "SELECT ec2_regions, lightsail_regions FROM account_regions WHERE account_id = ?",
      )
        .bind(account.id)
        .first();
      if (cached) {
        try {
          const ec2Regions = JSON.parse(cached.ec2_regions || "[]");
          const lightsailRegions = JSON.parse(cached.lightsail_regions || "[]");
          if (ec2Regions.length) {
            return json({ ec2Regions, lightsailRegions, cached: true });
          }
        } catch {
          // ignore malformed cache
        }
      }
    }
    const [ec2Regions, lightsailRegions] = await Promise.all([
      listEc2Regions(account.credentials),
      listLightsailRegions(account.credentials).catch(() => []),
    ]);
    const enabled = new Set(ec2Regions);
    const filteredLightsail = lightsailRegions.filter((region) => enabled.has(region));
    await env.DB.prepare(
      `INSERT INTO account_regions (account_id, ec2_regions, lightsail_regions, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(account_id) DO UPDATE SET
         ec2_regions = excluded.ec2_regions,
         lightsail_regions = excluded.lightsail_regions,
         updated_at = excluded.updated_at`,
    )
      .bind(account.id, JSON.stringify(ec2Regions), JSON.stringify(filteredLightsail), new Date().toISOString())
      .run();
    return json({
      ec2Regions,
      lightsailRegions: filteredLightsail,
      cached: false,
    });
  }

  if (path === "/api/instances/cached" && request.method === "GET") {
    const accountId = url.searchParams.get("accountId");
    if (!accountId) return json({ error: "请提供账号 ID" }, 400);
    const { results } = await env.DB.prepare(
      `SELECT kind, id, name, region, zone, state, instance_type AS instanceType,
              private_ip AS privateIp, public_ip AS publicIp, ip_type AS ipType,
              allocation_id AS allocationId, association_id AS associationId,
              eni_id AS eniId, network_border_group AS networkBorderGroup, updated_at AS updatedAt
       FROM instances
       WHERE account_id = ?
       ORDER BY kind, region, name`,
    )
      .bind(accountId)
      .all();
    return json({ instances: results || [] });
  }

  if (path === "/api/inventory" && request.method === "GET") {
    const accountId = url.searchParams.get("accountId");
    const regions = String(url.searchParams.get("regions") || "")
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
    if (!accountId || !regions.length) return json({ error: "请选择账号和至少一个区域" }, 400);
    if (regions.length > 3) return json({ error: "一次最多扫描 3 个区域，请刷新页面后重试" }, 400);
    const kind = String(url.searchParams.get("kind") || "").trim();
    if (kind !== "ec2" && kind !== "lightsail") return json({ error: "请指定扫描 EC2 或 Lightsail" }, 400);
    const account = await loadAccount(env, accountId);
    const settled = await Promise.allSettled(
      regions.map(async (region) => {
        try {
          const instances = kind === "lightsail"
            ? await listLightsailInstances(account.credentials, region)
            : await listEc2Instances(account.credentials, region);
          return { region, instances, errors: [], ok: true };
        } catch (reason) {
          const error = scanError(kind === "lightsail" ? "Lightsail" : "EC2", region, reason);
          return { region, instances: [], errors: error ? [error] : [], ok: false };
        }
      }),
    );
    const instances = [];
    const errors = [];
    const now = new Date().toISOString();
    const dbOps = [];
    for (const item of settled) {
      if (item.status === "fulfilled") {
        instances.push(...item.value.instances);
        errors.push(...item.value.errors);
        if (item.value.ok) {
          const delSql = kind === "lightsail"
            ? "DELETE FROM instances WHERE account_id = ? AND region = ? AND kind = 'lightsail'"
            : "DELETE FROM instances WHERE account_id = ? AND region = ? AND kind != 'lightsail'";
          dbOps.push(env.DB.prepare(delSql).bind(account.id, item.value.region));
          for (const inst of item.value.instances) {
            dbOps.push(
              env.DB.prepare(
                `INSERT INTO instances (
                  account_id, kind, region, id, name, zone, state, instance_type,
                  private_ip, public_ip, ip_type, allocation_id, association_id,
                  eni_id, network_border_group, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              ).bind(
                account.id,
                inst.kind,
                inst.region,
                inst.id,
                inst.name,
                inst.zone || "",
                inst.state || "",
                inst.instanceType || "",
                inst.privateIp || "",
                inst.publicIp || "",
                inst.ipType || "none",
                inst.allocationId || "",
                inst.associationId || "",
                inst.eniId || "",
                inst.networkBorderGroup || "",
                now,
              ),
            );
          }
        }
      } else {
        errors.push(item.reason.message);
      }
    }
    if (dbOps.length) await env.DB.batch(dbOps);
    instances.sort((a, b) => `${a.kind}${a.region}${a.name}`.localeCompare(`${b.kind}${b.region}${b.name}`));
    return json({ instances, errors });
  }

  if (path === "/api/create/options" && request.method === "GET") {
    const accountId = url.searchParams.get("accountId");
    const kind = String(url.searchParams.get("kind") || "").trim();
    const region = String(url.searchParams.get("region") || "").trim();
    if (!accountId || !region || (kind !== "ec2" && kind !== "lightsail")) {
      return json({ error: "请提供账号、类型和区域" }, 400);
    }
    const account = await loadAccount(env, accountId);
    const options = await getCreateOptions(account.credentials, kind, region);
    return json(options);
  }

  if (path === "/api/addresses" && request.method === "GET") {
    const accountId = url.searchParams.get("accountId");
    const region = normalizeQuotaRegion(url.searchParams.get("region") || DEFAULT_VCPU_REGION);
    const kind = String(url.searchParams.get("kind") || "ec2").trim();
    if (!accountId || (kind !== "ec2" && kind !== "lightsail")) {
      return json({ error: "请提供账号和类型" }, 400);
    }
    const account = await loadAccount(env, accountId);
    const addresses = await listAccountAddresses(account.credentials, region, kind);
    return json({ addresses, region, kind });
  }

  if (path === "/api/addresses/release" && request.method === "POST") {
    const body = await readJson(request);
    const kind = String(body.kind || "ec2").trim();
    const region = normalizeQuotaRegion(body.region || DEFAULT_VCPU_REGION);
    if (!body.accountId || (kind !== "ec2" && kind !== "lightsail")) {
      return json({ error: "参数不完整" }, 400);
    }
    const account = await loadAccount(env, body.accountId);
    try {
      const result = await releaseAccountAddress(account.credentials, { ...body, kind, region });
      await audit(env, {
        accountId: account.id,
        action: `address.release.${kind}`,
        target: `${region}:${body.allocationId || body.name || "-"}`,
        detail: result.message,
        ok: true,
      });
      return json({ ok: true, ...result });
    } catch (error) {
      await audit(env, {
        accountId: account.id,
        action: `address.release.${kind}`,
        target: `${region}:${body.allocationId || body.name || "-"}`,
        detail: error.message,
        ok: false,
      });
      throw error;
    }
  }

  if (path === "/api/instances/refresh" && request.method === "POST") {
    const body = await readJson(request);
    const account = await loadAccount(env, body.accountId);
    const rawItems =
      Array.isArray(body.items) && body.items.length
        ? body.items
        : body.id && body.region && body.kind
          ? [{ kind: body.kind, region: body.region, id: body.id }]
          : [];
    if (!rawItems.length) return json({ error: "请提供要刷新的实例" }, 400);
    const itemsToRefresh = rawItems.slice(0, 15);
    const now = new Date().toISOString();
    const refreshed = [];
    const removed = [];
    const errors = [];
    const ec2Groups = new Map();
    const lsItems = [];
    for (const item of itemsToRefresh) {
      if (item.kind === "lightsail") lsItems.push(item);
      else {
        const key = String(item.region || "");
        if (!ec2Groups.has(key)) ec2Groups.set(key, []);
        ec2Groups.get(key).push(item);
      }
    }
    for (const [region, group] of ec2Groups.entries()) {
      const ids = group.map((g) => g.id).filter(Boolean);
      try {
        const foundList = await fetchEc2InstancesByIds(account.credentials, region, ids);
        const foundIds = new Set(foundList.map((f) => f.id));
        for (const inst of foundList) {
          await upsertInstance(env, account.id, inst, now);
          refreshed.push({ ...inst, updatedAt: now });
        }
        for (const g of group) {
          if (!foundIds.has(g.id)) {
            await env.DB.prepare(
              "DELETE FROM instances WHERE account_id = ? AND region = ? AND id = ? AND kind != 'lightsail'",
            )
              .bind(account.id, region, g.id)
              .run();
            removed.push({ kind: g.kind, region, id: g.id });
          }
        }
      } catch (error) {
        if (/InvalidInstanceID\.NotFound/i.test(String(error.code || error.message || ""))) {
          for (const g of group) {
            const single = await fetchSingleInstance(account.credentials, g.kind, region, g.id).catch(() => null);
            if (single) {
              await upsertInstance(env, account.id, single, now);
              refreshed.push({ ...single, updatedAt: now });
            } else {
              await env.DB.prepare(
                "DELETE FROM instances WHERE account_id = ? AND region = ? AND id = ? AND kind != 'lightsail'",
              )
                .bind(account.id, region, g.id)
                .run();
              removed.push({ kind: g.kind, region, id: g.id });
            }
          }
        } else {
          errors.push(`EC2 ${region}: ${error.message}`);
        }
      }
    }
    for (const item of lsItems) {
      try {
        const single = await fetchSingleInstance(account.credentials, "lightsail", item.region, item.id);
        if (single) {
          await upsertInstance(env, account.id, single, now);
          refreshed.push({ ...single, updatedAt: now });
        } else {
          await env.DB.prepare(
            "DELETE FROM instances WHERE account_id = ? AND kind = 'lightsail' AND region = ? AND id = ?",
          )
            .bind(account.id, item.region, item.id)
            .run();
          removed.push({ kind: "lightsail", region: item.region, id: item.id });
        }
      } catch (error) {
        errors.push(`Lightsail ${item.region}/${item.id}: ${error.message}`);
      }
    }
    return json({ ok: true, instances: refreshed, removed, errors });
  }

  if (path === "/api/instances/create" && request.method === "POST") {
    const body = await readJson(request);
    const kind = String(body.kind || "").trim();
    const region = String(body.region || "").trim();
    const rootPassword = String(body.rootPassword || "");
    if (kind !== "ec2" && kind !== "lightsail") return json({ error: "不支持的实例类型" }, 400);
    if (!region) return json({ error: "请选择创建区域" }, 400);
    if (!rootPassword || rootPassword.length < 6) {
      return json({ error: "请设置至少 6 位的 root 密码" }, 400);
    }
    if (/[\r\n\0]/.test(rootPassword)) {
      return json({ error: "root 密码不能包含换行或空字符" }, 400);
    }
    const account = await loadAccount(env, body.accountId);
    const name = String(body.name || "").trim();
    try {
      const result = kind === "lightsail"
        ? await createLightsailInstance(account.credentials, {
            region,
            zone: String(body.zone || "").trim(),
            name,
            bundleId: String(body.bundleId || "").trim(),
            blueprintId: String(body.blueprintId || "").trim(),
            rootPassword,
          })
        : await createEc2Instance(account.credentials, {
            region,
            zone: String(body.zone || "").trim(),
            name,
            osId: String(body.osId || "debian-12").trim(),
            instanceType: String(body.instanceType || "t3.micro").trim(),
            diskSizeGb: body.diskSizeGb,
            securityGroupMode: body.securityGroupMode === "ssh" ? "ssh" : "open",
            rootPassword,
          });
      await env.DB.prepare(
        `INSERT OR REPLACE INTO instances (
          account_id, kind, region, id, name, zone, state, instance_type,
          private_ip, public_ip, ip_type, allocation_id, association_id,
          eni_id, network_border_group, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, '', '', 'none', '', '', '', ?, ?)`,
      )
        .bind(
          account.id,
          kind,
          region,
          result.id,
          result.name,
          String(body.zone || "").trim(),
          kind === "lightsail" ? String(body.bundleId || "") : String(body.instanceType || "t3.micro"),
          region,
          new Date().toISOString(),
        )
        .run();
      await audit(env, {
        accountId: account.id,
        action: `instance.create.${kind}`,
        target: `${kind}:${region}:${result.id}`,
        detail: result.message,
        ok: true,
      });
      return json({ ok: true, ...result });
    } catch (error) {
      await audit(env, {
        accountId: account.id,
        action: `instance.create.${kind}`,
        target: `${kind}:${region}:${name || "-"}`,
        detail: error.message,
        ok: false,
      });
      throw error;
    }
  }

  if (path === "/api/instances/hint" && request.method === "POST") {
    const body = await readJson(request);
    const account = await loadAccount(env, body.accountId);
    const instance = await findInstance(account.credentials, body.kind, body.region, body.id);
    return json({ hint: changeIpHint(instance), instance });
  }

  if (path === "/api/instances/action" && request.method === "POST") {
    const body = await readJson(request);
    const action = String(body.action || "");
    if (!ALLOWED_ACTIONS.has(action)) {
      return json({ error: "不支持的操作" }, 400);
    }
    const account = await loadAccount(env, body.accountId);
    const instance = await findInstance(account.credentials, body.kind, body.region, body.id);
    try {
      let result;
      if (action === "start") result = await startInstance(account.credentials, instance);
      else if (action === "stop") result = await stopInstance(account.credentials, instance);
      else if (action === "reboot") result = await rebootInstance(account.credentials, instance);
      else if (action === "delete") {
        if (String(body.confirmName || "") !== instance.name && String(body.confirmName || "") !== instance.id) {
          return json({ error: "删除前请输入实例名称或 ID 进行确认" }, 400);
        }
        result = await deleteInstance(account.credentials, instance);
      } else {
        result = await changeInstanceIp(account.credentials, instance);
      }

      const now = new Date().toISOString();
      let latestInstance = null;
      if (action === "delete") {
        await env.DB.prepare(
          "DELETE FROM instances WHERE account_id = ? AND kind = ? AND region = ? AND id = ?",
        )
          .bind(account.id, instance.kind, instance.region, instance.id)
          .run();
      } else if (action === "start" || action === "stop" || action === "reboot") {
        const fetched = await fetchSingleInstance(account.credentials, instance.kind, instance.region, instance.id).catch(() => null);
        if (fetched) {
          await upsertInstance(env, account.id, fetched, now);
          latestInstance = { ...fetched, updatedAt: now };
        } else {
          const fallbackState = action === "start" ? "pending" : action === "stop" ? "stopping" : instance.state;
          await env.DB.prepare(
            "UPDATE instances SET state = ?, updated_at = ? WHERE account_id = ? AND kind = ? AND region = ? AND id = ?",
          )
            .bind(fallbackState, now, account.id, instance.kind, instance.region, instance.id)
            .run();
          latestInstance = { ...instance, state: fallbackState, updatedAt: now };
        }
      } else if (action === "change-ip") {
        const nextIpType =
          result.method === "carrier-assign" || result.method === "carrier-rotate"
            ? "carrier"
            : result.method === "elastic-rotate"
              ? "elastic"
              : result.method === "lightsail-static-rotate"
                ? "static"
                : instance.ipType;
        if (result.newIp) {
          await env.DB.prepare(
            `UPDATE instances
             SET public_ip = ?,
                 ip_type = ?,
                 allocation_id = COALESCE(?, allocation_id),
                 association_id = COALESCE(?, association_id),
                 updated_at = ?
             WHERE account_id = ? AND kind = ? AND region = ? AND id = ?`,
          )
            .bind(
              result.newIp,
              nextIpType,
              result.allocationId ?? null,
              result.associationId ?? null,
              now,
              account.id,
              instance.kind,
              instance.region,
              instance.id,
            )
            .run();
          latestInstance = {
            ...instance,
            publicIp: result.newIp,
            ipType: nextIpType,
            allocationId: result.allocationId ?? instance.allocationId,
            associationId: result.associationId ?? instance.associationId,
            updatedAt: now,
          };
        } else if (result.method === "public-restart") {
          await env.DB.prepare(
            "UPDATE instances SET state = 'pending', updated_at = ? WHERE account_id = ? AND kind = ? AND region = ? AND id = ?",
          )
            .bind(now, account.id, instance.kind, instance.region, instance.id)
            .run();
          latestInstance = { ...instance, state: "pending", updatedAt: now };
        } else {
          const fetched = await fetchSingleInstance(account.credentials, instance.kind, instance.region, instance.id).catch(() => null);
          if (fetched) {
            await upsertInstance(env, account.id, fetched, now);
            latestInstance = { ...fetched, updatedAt: now };
          }
        }
      }

      await audit(env, {
        accountId: account.id,
        action: `instance.${action}`,
        target: `${instance.kind}:${instance.region}:${instance.id}`,
        detail: result.message,
        ok: true,
      });
      return json({
        ok: true,
        ...result,
        instance: latestInstance,
        hint: action === "change-ip" ? changeIpHint(instance) : undefined,
      });
    } catch (error) {
      await audit(env, {
        accountId: account.id,
        action: `instance.${action}`,
        target: `${instance.kind}:${instance.region}:${instance.id}`,
        detail: error.message,
        ok: false,
      });
      throw error;
    }
  }

  if (path === "/api/audit" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, created_at, account_id, action, target, detail, ok FROM audit_logs ORDER BY id DESC LIMIT 100",
    ).all();
    return json({ logs: results || [] });
  }

  if (path === "/api/audit" && request.method === "DELETE") {
    await env.DB.prepare("DELETE FROM audit_logs").run();
    return json({ ok: true });
  }

  return json({ error: "接口不存在" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      const response = await env.ASSETS.fetch(request);
      return applySecurityHeaders(response, request);
    }
    try {
      const response = await handleApi(request, env);
      return applySecurityHeaders(response, request);
    } catch (error) {
      return applySecurityHeaders(json({ error: error.message || "服务器错误" }, error.status || 500), request);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      Promise.all([
        refreshAllVcpuQuotas(env, null, { source: "cron", limit: VCPU_CRON_LIMIT }),
        pruneAuditLogs(env),
      ]).catch((err) => {
        console.error("scheduled task failed:", err);
      }),
    );
  },
};
