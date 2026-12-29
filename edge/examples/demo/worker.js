/**
 * ScanLatch 单文件示例站（Cloudflare Workers 网页控制台粘贴测试用）。
 *
 * 这是 `scripts/build-demo-worker.mjs` 的打包入口：构建产物
 * `edge/dist/demo-worker.js` 已经把 edge/src/* 与本文件合并成**一个**
 * 可以直接整文件粘贴到 Cloudflare 控制台的 Worker。
 *
 * 必填（Settings → Variables and Secrets）：
 *   SCANLATCH_ORIGIN          https://你的自定义域名        （必须与访问域名一致）
 *   SCANLATCH_ADMIN_KEYS      kid1:spki_b64url[,kid2:...]    （Secret）
 *   SCANLATCH_SESSION_SECRET  ≥ 32 字节随机串                （Secret）
 *   SCANLATCH_DB              D1 数据库绑定，变量名固定 SCANLATCH_DB
 *   SCANLATCH_MODE            single（默认）| multi
 *   SCANLATCH_PUBLIC_PATHS    GET:/health（可选，验证白名单放行）
 *
 * 首次请求时 ensureSchema() 会在 D1 上幂等建表（每个 isolate 仅执行一次），
 * 因此不需要提前跑 wrangler d1 migrations apply。
 */

import { withScanLatch } from "../../src/index.js";
import { ensureSchema } from "../../src/db.js";

const DEMO_NAME = "ScanLatch Demo Site";
const DEMO_VERSION = "1.0.0";

function jsonResponse(data, status = 200, extraHeaders = null) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "private, no-store",
    "x-content-type-options": "nosniff",
  });
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) headers.set(key, String(value));
  }
  return new Response(JSON.stringify(data, null, 2), { status, headers });
}

const PAGE_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
  "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function htmlResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "private, no-store",
      "content-security-policy": PAGE_CSP,
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}

function escapeHtml(value) {
  return String(value == null ? "" : value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatClock(ms) {
  try {
    return new Date(ms).toISOString().replace("T", " ").replace("Z", " UTC");
  } catch {
    return String(ms);
  }
}

/** Best-effort D1 connectivity probe for the status card. Never throws. */
async function d1Status(env) {
  const db = env && env.SCANLATCH_DB;
  if (!db || typeof db.prepare !== "function") {
    return { ok: false, label: "未绑定 SCANLATCH_DB" };
  }
  try {
    const row = await db.prepare(
      `SELECT
         (SELECT COUNT(*) FROM __scanlatch_sessions) AS sessions,
         (SELECT COUNT(*) FROM __scanlatch_grants) AS grants,
         (SELECT COUNT(*) FROM __scanlatch_requests) AS requests,
         (SELECT COUNT(*) FROM __scanlatch_audit) AS audits`,
    ).first();
    return {
      ok: true,
      label: "已连接（D1 查询正常）",
      sessions: Number(row?.sessions ?? 0),
      grants: Number(row?.grants ?? 0),
      requests: Number(row?.requests ?? 0),
      audits: Number(row?.audits ?? 0),
    };
  } catch {
    return { ok: false, label: "D1 查询失败：请确认已绑定 SCANLATCH_DB 并允许建表" };
  }
}

function readIdentity(request) {
  const role = request.headers.get("X-ScanLatch-Role") || "";
  const actorId = request.headers.get("X-ScanLatch-Actor-Id") || "";
  const grantExpRaw = request.headers.get("X-ScanLatch-Grant-Exp");
  const grantExp = grantExpRaw === null || grantExpRaw === "" ? null : Number(grantExpRaw);
  return {
    role,
    actorId,
    grantExpRaw: grantExpRaw === null ? "" : grantExpRaw,
    grantExp: Number.isFinite(grantExp) ? grantExp : null,
  };
}

async function handleHealth(env) {
  const d1 = await d1Status(env);
  return jsonResponse({
    ok: true,
    service: DEMO_NAME,
    version: DEMO_VERSION,
    public: true,
    note: "该路径由 SCANLATCH_PUBLIC_PATHS=GET:/health 放行，身份头已被中间件剥离。",
    time: Date.now(),
    time_iso: new Date().toISOString(),
    d1,
  });
}

async function handleMe(request, env) {
  const identity = readIdentity(request);
  const d1 = await d1Status(env);
  const now = Date.now();
  return jsonResponse({
    ok: true,
    authenticated: true,
    message: "受保护 API 放行：以下身份字段由 ScanLatch 中间件写入并已剥离伪造值。",
    role: identity.role,
    actor_id: identity.actorId,
    grant_exp: identity.grantExp,
    grant_exp_raw: identity.grantExpRaw,
    grant_exp_iso: identity.grantExp === null ? null : new Date(identity.grantExp).toISOString(),
    grant_expired: identity.grantExp !== null && identity.grantExp <= now,
    now,
    now_iso: new Date(now).toISOString(),
    d1,
  });
}

function renderHomePage(request, d1) {
  const identity = readIdentity(request);
  const now = Date.now();
  const role = identity.role || "—";
  const actor = identity.actorId || "—";
  const grantExpText = identity.grantExpRaw === "" ? "（空：管理员会话无授权到期）" : identity.grantExpRaw;
  const grantExpDate = identity.grantExp === null ? "—" : formatClock(identity.grantExp);
  const d1Label = d1.ok
    ? `${d1.label} · sessions ${d1.sessions} / grants ${d1.grants} / requests ${d1.requests} / audit ${d1.audits}`
    : d1.label;
  const d1Color = d1.ok ? "#0f766e" : "#b91c1c";
  const roleLabel = role === "admin" ? "管理员" : role === "member" ? "已授权成员" : role;

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex,nofollow" />
<title>ScanLatch 示例站 · 门禁已放行</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 28px 16px 48px; font-family: system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         background: #f2f7f5; color: #0b1f1b; }
  main { max-width: 720px; margin: 0 auto; }
  .badge { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 700; color: #0f766e;
           background: #e6f4f0; border: 1px solid #b8e0d7; border-radius: 999px; padding: 4px 12px; }
  h1 { font-size: 28px; margin: 14px 0 6px; }
  p.lead { margin: 0 0 18px; color: #475b56; line-height: 1.6; }
  .card { background: #fff; border: 1px solid #d9e7e2; border-radius: 18px; padding: 18px; margin-bottom: 14px;
          box-shadow: 0 1px 2px rgba(15, 118, 110, .06); }
  .card h2 { font-size: 15px; margin: 0 0 10px; color: #475b56; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  td { padding: 9px 0; border-bottom: 1px solid #edf4f2; vertical-align: top; word-break: break-all; }
  tr:last-child td { border-bottom: 0; }
  td.k { width: 42%; color: #475b56; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
  .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 700;
          background: #e6f4f0; color: #0f766e; }
  .ok { color: ${d1Color}; font-weight: 700; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 4px; }
  button { appearance: none; border: 0; border-radius: 12px; padding: 12px 16px; font-size: 15px; font-weight: 700;
           cursor: pointer; background: #0f766e; color: #fff; }
  button.secondary { background: #fff; color: #b91c1c; border: 1px solid #f0c7c7; }
  button:disabled { opacity: .55; cursor: progress; }
  pre { margin: 12px 0 0; padding: 12px; border-radius: 12px; background: #06110f; color: #b9f3e6; font-size: 12px;
        line-height: 1.55; overflow: auto; max-height: 300px; white-space: pre-wrap; word-break: break-all; }
  .hint { font-size: 12px; color: #5c726c; line-height: 1.6; margin-top: 10px; }
</style>
</head>
<body>
<main>
  <span class="badge">门禁已放行 · ScanLatch v1.0</span>
  <h1>你已经通过扫码验证进入示例受保护站点</h1>
  <p class="lead">下面每一行都来自请求被中间件重写后的真实请求头。可以继续点按钮验证受保护 API、白名单公开接口与退出后是否立刻重新拦回扫码页。</p>

  <section class="card">
    <h2>中间件透传的身份（X-ScanLatch-*）</h2>
    <table>
      <tr><td class="k">X-ScanLatch-Role</td><td><span class="pill">${escapeHtml(roleLabel)}</span> <code>${escapeHtml(role)}</code></td></tr>
      <tr><td class="k">X-ScanLatch-Actor-Id</td><td><code>${escapeHtml(actor)}</code></td></tr>
      <tr><td class="k">X-ScanLatch-Grant-Exp</td><td><code>${escapeHtml(grantExpText)}</code><br /><span class="hint">${escapeHtml(grantExpDate)}</span></td></tr>
      <tr><td class="k">页面渲染时服务器时间</td><td><code>${escapeHtml(formatClock(now))}</code><br /><span class="hint">毫秒时间戳 <code>${now}</code></span></td></tr>
      <tr><td class="k">浏览器当前时间</td><td><code id="client-clock">—</code></td></tr>
      <tr><td class="k">D1 连通状态</td><td class="ok">${escapeHtml(d1Label)}</td></tr>
    </table>
  </section>

  <section class="card">
    <h2>真机实测按钮</h2>
    <div class="actions">
      <button id="btn-api" type="button">测试受保护 API (/api/me)</button>
      <button id="btn-logout" type="button" class="secondary">退出门禁</button>
    </div>
    <pre id="out">点击「测试受保护 API」查看未登录 401 / 登录后 200 的差异；点击「退出门禁」会 POST /__scanlatch/logout 并立刻被拦回扫码页。</pre>
    <p class="hint">公开接口：在浏览器新标签打开 <code>/health</code>（需 <code>SCANLATCH_PUBLIC_PATHS=GET:/health</code>），应直接返回 JSON 而不出现扫码页。</p>
  </section>
</main>
<script>
(function () {
  var out = document.getElementById("out");
  var apiBtn = document.getElementById("btn-api");
  var logoutBtn = document.getElementById("btn-logout");
  var clock = document.getElementById("client-clock");
  function tick() {
    if (clock) clock.textContent = new Date().toISOString().replace("T", " ").replace("Z", " UTC");
  }
  tick();
  window.setInterval(tick, 1000);
  if (apiBtn) apiBtn.addEventListener("click", function () {
    out.textContent = "GET /api/me …";
    fetch("/api/me", { headers: { "Accept": "application/json" }, cache: "no-store", credentials: "same-origin" })
      .then(function (res) { return res.text().then(function (text) { return { status: res.status, text: text }; }); })
      .then(function (r) { out.textContent = "HTTP " + r.status + "\\n" + r.text; })
      .catch(function (e) { out.textContent = "请求失败：" + e; });
  });
  if (logoutBtn) logoutBtn.addEventListener("click", function () {
    logoutBtn.disabled = true;
    out.textContent = "POST /__scanlatch/logout …";
    fetch("/__scanlatch/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      credentials: "same-origin",
      body: "{}"
    })
      .then(function (res) { return res.text().then(function (text) { return { status: res.status, text: text }; }); })
      .then(function (r) {
        out.textContent = "HTTP " + r.status + "\\n" + r.text + "\\n会话已吊销，正在返回扫码页…";
        window.setTimeout(function () { window.location.replace("/"); }, 700);
      })
      .catch(function (e) {
        logoutBtn.disabled = false;
        out.textContent = "退出失败：" + e;
      });
  });
})();
</script>
</body>
</html>`;
}

async function siteHandler(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "GET" && path === "/health") {
    return await handleHealth(env);
  }
  if (request.method === "GET" && path === "/api/me") {
    return await handleMe(request, env);
  }
  if (request.method === "GET" && (path === "/" || path === "/index.html")) {
    const d1 = await d1Status(env);
    return htmlResponse(renderHomePage(request, d1));
  }
  return jsonResponse({ ok: false, error: "not_found", method: request.method, path }, 404);
}

const gatedFetch = withScanLatch(siteHandler);

export default {
  async fetch(request, env, ctx) {
    if (env && env.SCANLATCH_DB) {
      try {
        await ensureSchema(env.SCANLATCH_DB);
      } catch (error) {
        // Fail-Closed: a schema that could not be migrated to v2 must never
        // serve requests with a missing policy_id / last_seen_at column.
        const code = error && error.code ? String(error.code) : "schema_migration_failed";
        return new Response(JSON.stringify({ error: code }), {
          status: 503,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "x-scanlatch-config-error": code,
          },
        });
      }
    }
    return gatedFetch(request, env, ctx);
  },
};
