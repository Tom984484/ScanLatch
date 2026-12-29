/**
 * Minimal Chinese 403 page for a member whose policy template denies the
 * requested path. Shows only the current template name and the restricted
 * path, plus two actions that reuse the existing POST /__scanlatch/logout
 * channel and the scanner page (/__scanlatch/login). No other policy detail
 * (other paths, methods, grants) is ever rendered.
 */

import { FAVICON_DATA_URI, MARK_SVG } from "./brand.js";

function escapeHtml(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function hostOf(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return String(origin || "");
  }
}

export function renderPolicyForbiddenPage({ origin = "", siteName = "", policyName = "", path = "/" } = {}) {
  const label = typeof siteName === "string" && siteName.trim() ? siteName.trim() : hostOf(origin);
  const template = String(policyName || "默认模板");
  const restricted = typeof path === "string" && path.startsWith("/") ? path : "/";
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<meta name="robots" content="noindex,nofollow">
<title>无权访问 · 扫闩 ScanLatch</title>
<link rel="icon" type="image/svg+xml" href="${FAVICON_DATA_URI}">
<style>
:root{--bg:#050b18;--bg2:#081226;--card:#0b1730;--border:#1e3760;--text:#eaf3ff;--muted:#9fb6d6;
  --accent:#5a9bff;--accent-strong:#9cc4ff;--accent-ink:#03112b;--danger:#ff8fa3;--danger-soft:rgba(255,143,163,.12);}
@media (prefers-color-scheme: light){:root{--bg:#f3f8ff;--bg2:#e6f0ff;--card:#ffffff;--border:#d3e1f7;
  --text:#021737;--muted:#4a5f80;--accent:#0157f7;--accent-strong:#0b3fc4;--accent-ink:#ffffff;
  --danger:#be123c;--danger-soft:rgba(190,18,60,.08);}}
*{box-sizing:border-box}
body{margin:0;padding:28px 16px 40px;font-family:"Segoe UI",system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
  color:var(--text);background:linear-gradient(160deg,var(--bg),var(--bg2));display:flex;justify-content:center}
.shell{width:100%;max-width:432px}
.brandline{display:flex;align-items:center;justify-content:center;gap:9px;margin-bottom:14px;font-size:13px;font-weight:700;letter-spacing:.04em}
.brandlogo{display:block;width:28px;height:28px}
.sl-c1{fill:var(--accent)}.sl-c2{fill:var(--accent)}.sl-s1{fill:var(--accent-strong)}.sl-s2{fill:var(--accent)}.sl-lock{fill:var(--accent-ink)}
.card{background:var(--card);border:1px solid var(--border);border-radius:22px;padding:26px 22px 22px;text-align:center}
.bigicon{width:56px;height:56px;border-radius:18px;display:inline-flex;align-items:center;justify-content:center;margin-bottom:12px;
  font-size:28px;font-weight:800;background:var(--danger-soft);color:var(--danger)}
h1{font-size:19px;margin:0 0 10px}
p{margin:0 0 6px;color:var(--muted);font-size:13.5px;line-height:1.7;word-break:break-all}
code{font-family:"Cascadia Mono",Consolas,monospace;color:var(--text);font-size:12.5px}
.actions{display:flex;flex-direction:column;gap:10px;margin-top:18px}
button,.btn{font:inherit;font-weight:700;border-radius:14px;padding:12px 16px;cursor:pointer;text-decoration:none;display:block;width:100%}
.btn-primary{background:linear-gradient(145deg,var(--accent-strong),var(--accent));color:var(--accent-ink);border:0}
.btn-ghost{background:transparent;color:var(--muted);border:1px solid var(--border)}
.sitename{font-size:12px;color:var(--muted);margin-bottom:10px;text-align:center}
</style>
</head>
<body>
<div class="shell">
  <div class="brandline">${MARK_SVG}扫闩 ScanLatch</div>
  <div class="sitename">${escapeHtml(label)}</div>
  <main class="card">
    <div class="bigicon" aria-hidden="true">!</div>
    <h1>当前模板无权访问此路径</h1>
    <p>受限路径：<code>${escapeHtml(restricted)}</code></p>
    <p>当前模板：<code>${escapeHtml(template)}</code></p>
    <div class="actions">
      <form method="post" action="/__scanlatch/logout"><button class="btn-primary" type="submit">退出登录</button></form>
      <a class="btn btn-ghost" href="/__scanlatch/login">重新扫码切换账号</a>
    </div>
  </main>
</div>
</body>
</html>`;
}
