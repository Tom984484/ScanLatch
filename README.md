<p align="center">
  <img src="assets/logo.svg" width="88" alt="ScanLatch 扫闩 Logo">
</p>

# 扫闩 ScanLatch v1.0

> 面向 Cloudflare Workers / Pages 的零第三方运行时依赖、纯二维码边缘门禁，以及配套的 Android 原生审批客户端。

ScanLatch 把 Android Keystore 的硬件密钥能力变成 Cloudflare 边缘的统一身份门禁：将中间件接入任意 Workers 或 Pages 项目后，未授权访问会被拦截在内置扫码页；只有管理员或已获批成员的 Android 客户端扫码、核对并签名放行后，浏览器才能获得短时会话。没有密码入口，没有静态 Bypass Token。

完整协议、安全边界与验收项见 [SPEC.md](SPEC.md)。

## 核心功能

- **纯二维码、无密码**：内置零外链扫码页，ECDSA P-256 / SHA-256，签名固定为 86 字符 Base64URL(`r||s`)。
- **Fail-Closed**：Origin、管理员公钥、会话密钥或 D1 缺失/非法时一律 `503`，并只在响应头回显错误码；Host/Origin 不等于 `SCANLATCH_ORIGIN` 返回 `403`。
- **四层实体分离**：Admin Key（环境变量）、Device（Keystore 硬件密钥）、Grant（D1 授权版本）、Session（浏览器会话）。
- **浏览器绑定 + 一次性消费**：`__Host-scanlatch_bind` 防跨浏览器抢领；`challenge` 原子消费；会话每次请求回查 D1，吊销/换钥即时生效。
- **single / multi 双模式**：`single` 仅管理员；`multi` 支持新成员 TOFU 首次信任申请、待审队列、管理员批准/拒绝/拉黑、续期与即时吊销。
- **完整审计与 SSRF 防护**：审批、吊销、Nonce 消费、审计写入落在单个 D1 `batch()`；可选 Webhook 仅允许公网 HTTPS、禁重定向并带超时。
- **Android 原生客户端**：Kotlin + Jetpack Compose + Material 3，StrongBox 优先/TEE 回退，生物识别确认高危操作，密钥失效明确恢复引导。

## 架构概览

```text
ScanLatch/
├── SPEC.md                       # 技术与安全规范（唯一事实来源）
├── assets/logo.svg               # 正方形矫正后的品牌 Logo（2048² 源 → 1800² 居中）
├── edge/                         # Cloudflare Workers / Pages 服务端插件
│   ├── src/{index,config,crypto,origin,db,routes,webhook,ui,brand}.js
│   ├── migrations/0001_init.sql  # D1 全表 __scanlatch_* 前缀 + origin 隔离
│   ├── examples/                 # Workers / Pages 接入示例 + demo 单文件示例站源码
│   ├── dist/demo-worker.js       # 可直接粘贴 Cloudflare 控制台的打包产物
│   ├── dist/scanlatch-snippet.js # 可粘贴到任意 Worker 顶部/尾部的零污染 IIFE 片段
│   └── tests/                    # Node 原生 node:test + SQLite-backed Mock D1
├── tools/scanlatch-worker-merger.html # 单文件离线 Worker.js 拼接器（GitHub Pages 同步发布）
├── tools/vendor/acorn.cjs        # 内联进拼接页面的 acorn 8.15.0（MIT）
├── android/                      # com.scanlatch.app（minSdk 26 / targetSdk 35）
│   ├── src/main/java/com/scanlatch/app/{crypto,data,ui}
│   └── src/test/                 # JVM 单测：直接读取共享向量
├── vectors/SCANLATCH_TEST_VECTORS.json
├── .github/workflows/{ci-and-build.yml,pages.yml}
└── scripts/{generate-vectors.mjs,build-demo-worker.mjs,build-brand-assets.mjs,build-worker-merger.mjs,worker-merger-core.mjs}
```

浏览器流程：`GET` 受保护页 → 内置扫码页（GET 不写 D1）→ `POST /__scanlatch/challenge` 创建 120 秒挑战与绑定 Cookie → Android 扫码 `/probe` → 批准 `/approve` 写入 `approved` → 浏览器 `/poll` 原子消费并换取会话 Cookie。

Android 签名请求：请求体为紧凑 JSON，`X-ScanLatch-Signature` 头携带 `Base64URL(r||s)`；`body_sha256_b64url` 是**实际发送字节**的 SHA-256。`ACTION` 为 `login_approve`、`access_apply`、`admin_list`、`admin_decide`、`admin_revoke`。`/__scanlatch/admin/revoke` 通过 `decision=revoke|renew`（可选 `grant_exp_ms`）同时承担续期。具体字段见 `edge/src/routes.js` 顶部注释与 `vectors/`。

> 说明：SPEC §3.3 的签名载荷为 `scanlatch-v1` 版本行 + 14 个字段行，按 `\n` 拼接共 **15 行**（与规范代码块逐行一致，空字段保留占位）。

## Cloudflare 快速部署

### 0. 控制台粘贴单文件示例（最快真机测试）

1. Workers 控制台新建 Worker → Edit code，整文件粘贴 [`edge/dist/demo-worker.js`](edge/dist/demo-worker.js) 后 Deploy（本地重打包：`node scripts/build-demo-worker.mjs`）。
2. Settings → Bindings 添加 D1 数据库绑定，变量名固定为 `SCANLATCH_DB`；首请求会自动 `ensureSchema()` 建表，无需跑迁移 CLI。
3. Settings → Variables and Secrets 填 `SCANLATCH_ORIGIN`、`SCANLATCH_ADMIN_KEYS`、`SCANLATCH_SESSION_SECRET`、`SCANLATCH_MODE=multi`、`SCANLATCH_PUBLIC_PATHS=GET:/health`。
4. 绑定与 `SCANLATCH_ORIGIN` 一致的自定义域名后打开：扫码放行页会显示透传身份头、D1 状态，并可点「测试受保护 API (/api/me)」与「退出门禁」验证 401/200 与登出即拦截。

### 0.1 已有 Worker 接入：粘贴 `edge/dist/scanlatch-snippet.js`

```js
// 粘贴在现有 worker.js 尾部：withScanLatch 包住你原来的默认导出的 fetch（对象/函数导出都支持）
export default withScanLatch(originalWorker);        // originalWorker = { fetch, scheduled, queue, ... } 或 async (req, env, ctx) => Response
// 或粘贴在顶部，然后 `export default withScanLatch({ fetch: handler })`
```

片段是单个 `const withScanLatch = (() => { ... })();` IIFE，零全局命名污染；对象导出仅包裹 `fetch`，其余属性（`scheduled` / `queue` / `tail` 等）原样保留。

### 0.2 可视化拼接：Worker.js 纯前端拼接工具

- 在线（GitHub Pages）：<https://tom984484.github.io/ScanLatch/>（由 [.github/workflows/pages.yml](.github/workflows/pages.yml) 发布，首次需在仓库 Settings → Pages 将 Source 设为 GitHub Actions）。
- 本地离线：直接双击 [`tools/scanlatch-worker-merger.html`](tools/scanlatch-worker-merger.html)（单文件、零外链；内联 acorn 8.15.0 与最新 `edge/dist/scanlatch-snippet.js`，代码只在本机浏览器内处理，不发出任何请求）。

粘贴或拖入 `worker.js` → AST 识别 `export default`（表达式 / 函数声明 / `export { x as default }`，兼容压缩与 `javascript-obfuscator` 混淆产物）→ 预览改动并一键复制或下载；再次粘贴已拼接文件会自动移除旧注入、升级到最新 snippet（绝不嵌套 `withScanLatch`），也可一键「纯还原」。`node scripts/build-demo-worker.mjs` 会同时重建 `edge/dist/demo-worker.js`、`edge/dist/scanlatch-snippet.js` 与本页面。

### 1. 创建 D1 并执行迁移

```bash
wrangler d1 create scanlatch
wrangler d1 migrations apply scanlatch --remote --migrations-dir edge/migrations
```

门禁库禁止开启 D1 读副本；多站点共享同一 D1 时由 `origin` 字段隔离。

### 2. Workers 接入（含 Static Assets）

参照 [edge/examples/worker](edge/examples/worker)：

```js
import { withScanLatch } from "./edge/src/index.js";
export default { fetch: withScanLatch(async (request, env, ctx) => {
  // 仅信任 ScanLatch 重写后的 X-ScanLatch-Role / Actor-Id / Grant-Exp
  return new Response("protected");
}) };
```

`wrangler.toml` 必须设置 `[assets] run_worker_first = true`，否则静态资源可绕过门禁；并绑定自定义域名为 `SCANLATCH_ORIGIN`。默认 `*.workers.dev` 与预览域会被 `403 origin_mismatch` 拒绝。

### 3. Pages Middleware 接入

参照 [edge/examples/pages](edge/examples/pages)：将 `edge/src/` 放进 Pages 项目，`functions/_middleware.js` 导出 `onRequest`（由 `edge/src/index.js` 提供），项目根目录提供：

```json
{ "version": 1, "include": ["/*"], "exclude": [] }
```

严禁在 `exclude` 放行业务 HTML、API 或私有静态资源；Preview 环境缺少配置时同样 `503`。

### 4. 环境变量与绑定

| 名称 | 必填 | 说明 |
| :--- | :---: | :--- |
| `SCANLATCH_ORIGIN` | 是 | 规范化主 Origin，如 `https://panel.example.com`；拒绝其他 Host/Origin |
| `SCANLATCH_ADMIN_KEYS` | 是 | Secret；`kid1:spki_b64url,kid2:spki_b64url`，最多 5 把；`kid` 匹配 `^[a-zA-Z0-9_-]{4,24}$` |
| `SCANLATCH_SESSION_SECRET` | 是 | Secret；≥ 32 字节随机串，用于 Cookie HMAC；轮换会作废旧会话 |
| `SCANLATCH_DB` | 是 | D1 Binding；强一致、禁读副本 |
| `SCANLATCH_MODE` | 否 | `single`（默认，仅管理员）或 `multi`（成员申请审批） |
| `SCANLATCH_PUBLIC_PATHS` | 否 | `METHOD:/exact/path` 逗号分隔白名单；放行后主站仍须自行验签 |
| `SCANLATCH_PROTECT_PATHS` | 否 | 仅保护指定路径前缀，逗号分隔（如 `/admin,/api/admin`，`/` 表示全部）；未设置 = 全站拦截（默认）；非法条目 Fail-Closed `503 invalid_protect_paths` |
| `SCANLATCH_SESSION_TTL` | 否 | 浏览器会话秒数，默认 `86400`，上限 `604800` |
| `SCANLATCH_SITE_NAME` | 否 | 可选站点显示名（去控制字符、≤ 40 字符）；用于门禁页与 App 站点名，留空回退为主机名 |
| `SCANLATCH_AUDIT_RETENTION_DAYS` | 否 | 审计日志保留天数，默认 `7`，合法范围 `1`–`365`（非正整数/超范围 Fail-Closed）；随 `waitUntil` 节流清理自动删除超期记录 |
| `SCANLATCH_NOTIFY_WEBHOOK` | 否 | Secret；新申请纯文本通知，仅公网 HTTPS、禁重定向 |

用 `wrangler secret put` 配置上述 Secret；`SCANLATCH_ORIGIN`、`SCANLATCH_MODE`、`SCANLATCH_PUBLIC_PATHS`、`SCANLATCH_PROTECT_PATHS`、`SCANLATCH_SESSION_TTL`、`SCANLATCH_SITE_NAME`、`SCANLATCH_AUDIT_RETENTION_DAYS` 可作为普通 vars。管理员首次配置：在 App「添加站点」生成，复制 `SCANLATCH_ORIGIN`、`SCANLATCH_ADMIN_KEYS` 与一次性 `SCANLATCH_SESSION_SECRET`。管理员丢手机处置 Runbook 见 SPEC §6.3。

## Android 构建与测试

- 包名 `com.scanlatch.app`，`versionCode = 1` / `versionName = "1.0.0"`，`allowBackup="false"`。
- 本地仅需运行轻量 Node 单测：`node --test edge/tests/*.test.mjs`（Node ≥ 22，使用内置 `node:sqlite` 驱动 Mock D1）。
- Android JVM 单测、Lint、Debug/Release APK 全部由 [.github/workflows/ci-and-build.yml](.github/workflows/ci-and-build.yml) 在 GitHub Actions 云端执行：`main` 推送产出 `ScanLatch-debug-APK` Artifact；`v*` Tag 强制校验 `ANDROID_KEYSTORE_BASE64`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD` 四个签名 Secrets 后发布 Release APK。
- 向量可重新生成：`node scripts/generate-vectors.mjs`（使用一次性测试密钥，结果写入 `vectors/SCANLATCH_TEST_VECTORS.json`；Android 与 Edge 共用）。
- 品牌资源可重新生成：`node scripts/build-brand-assets.mjs`（读取 `assets/logo.svg`，写出 `edge/src/brand.js` 与 Android 矢量图标）；`node scripts/build-demo-worker.mjs` 会同步重建两个 `edge/dist/*` 粘贴产物。配色对比度：正文/背景与按钮文字/主色 ≥ 4.5:1，Logo 图形/底色 ≥ 3:1（Light 主色 `#0157F7`，Dark 主色 `#5A9BFF`）。

- 拼接器可重新生成：`node scripts/build-demo-worker.mjs` 末尾会调用 `scripts/build-worker-merger.mjs`，用 `scripts/worker-merger-core.mjs`（AST 拼接/还原核心，`edge/tests/worker-merger.test.mjs` 直接单测）+ `scripts/worker-merger.template.html` + `tools/vendor/acorn.cjs` 重新生成 `tools/scanlatch-worker-merger.html`。

## 文档导航

- [SPEC.md](SPEC.md)：密码学、Origin 规范化、D1 Schema、API 契约、Android 交互与 V2 边界。
- [edge/examples/worker](edge/examples/worker)：Workers + Static Assets 接入示例。
- [edge/examples/pages](edge/examples/pages)：Pages `functions/_middleware.js` + `_routes.json` 示例。
- [edge/examples/demo/worker.js](edge/examples/demo/worker.js)：单文件示例站源码（`edge/dist/demo-worker.js` 的打包入口，含 `/health`、`/api/me`、退出按钮）。
- [edge/dist/scanlatch-snippet.js](edge/dist/scanlatch-snippet.js)：可粘贴到任意 Worker 顶部/尾部的零污染 `withScanLatch(target)` 片段（对象/函数导出均兼容）。
- [assets/logo.svg](assets/logo.svg)：正方形矫正后的品牌 Logo（1800² viewBox，含暗色主题字标变体）。
- [edge/src/routes.js](edge/src/routes.js)：Android 签名请求体字段与全部端点实现。
- [vectors/SCANLATCH_TEST_VECTORS.json](vectors/SCANLATCH_TEST_VECTORS.json)：双端共享 ECDSA / DER→r||s / 指纹 / 载荷 / Origin 向量。
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)：内置扫码页内嵌 QR 编码器（Project Nayuki，MIT）与拼接器内联 acorn（MIT）声明。
- [tools/scanlatch-worker-merger.html](tools/scanlatch-worker-merger.html)：纯前端离线 Worker.js 拼接器（在线：<https://tom984484.github.io/ScanLatch/>）。
