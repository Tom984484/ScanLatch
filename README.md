<p align="center">
  <img src="assets/logo.svg" width="88" alt="ScanLatch 扫闩 Logo">
</p>

# 扫闩 ScanLatch

**零密码、纯二维码的 Cloudflare 边缘门禁，配一把装在手机里的硬件密钥。**

ScanLatch 为 Cloudflare Workers / Pages 站点提供统一的访问门禁：未授权的访问会被拦在内置扫码页，只有管理员或已获批成员用 Android App 扫码、核对并签名批准后，浏览器才能获得一段短时会话。没有密码表单，也没有静态绕过 Token。

## 核心特性

- **零密码、纯二维码**：访问被拦后只看到一个内置扫码页，手机扫一扫、点确认即可放行。
- **手机硬件签名**：批准由 Android Keystore 中不可导出的 ECDSA P-256 私钥签名（支持时优先使用 StrongBox），服务器只保存公钥。
- **应用锁**：进入 App 与每次写操作都需要生物识别或锁屏凭据确认，切到后台自动重新上锁。
- **单人 / 多人两种模式**：`single` 仅管理员可通行；`multi` 开放成员申请，管理员可批准、拒绝、拉黑、续期或立即吊销。
- **全站或指定路径拦截**：默认全站拦截，也可以只保护 `/admin`、`/api/admin` 等路径前缀，其余页面照常访问。
- **权限模板（v2.0）**：管理员可为成员绑定「允许 / 拒绝路径 + HTTP 方法」模板，按 `deny_paths` > `methods` > `allow_paths` 裁决；`SCANLATCH_ADMIN_ONLY_PATHS` 里的路径永远只允许管理员。
- **在线会话（v2.0）**：管理后台可查看当前在线浏览器会话的不可逆句柄，按设备或按成员一键踢下线，下一次请求立即失效。
- **深链与快捷入口（v2.0）**：扫码页的「在本机 App 中确认」（`scanlatch://approve`）仅在 Android 移动端浏览器展示，桌面端与非 Android 设备保持隐藏；另支持桌面快捷方式与下拉磁贴。深链只传递载荷，仍需本机核验确认。
- **备用管理员配对助手（v2.0）**：两台手机互相扫描公钥二维码，自动合并成可直接粘贴的 `SCANLATCH_ADMIN_KEYS`，私钥永不出本机。
- **成员状态与一键删站（v2.0）**：成员站点卡片显示授权状态（已授权 / 待审批 / 已拒绝 / 已撤销 / 已拉黑 / 状态未知）。成员在 App 删站同样会通知服务端撤销授权或撤回待审批申请并吊销在线会话；无论待审批、已授权还是管理员删站（含远端不可达/拒签时的本机兜底删除），均须先通过本机生物识别或锁屏凭据验证。管理员删站会立即撤销该站点的全部授权与在线会话。
- **无需命令行即可部署**：在 Cloudflare 控制台粘贴一个文件、绑定 D1、填写几个变量就能上线；已有 Worker 还能用在线拼接页在浏览器里一键加门禁。
- **原生 Cloudflare 运行时**：直接运行在 Workers / Pages，零第三方运行时依赖，并提供 Pages Functions 与 Wrangler 工程化接入示例。

## 快速部署

### 方式一：给已有 Worker 加门禁（零命令行，推荐）

适合已经运行在 Cloudflare Workers 上的站点，不需要改动原有业务代码。

1. 打开在线拼接页 <https://tom984484.github.io/ScanLatch/>，或下载 [tools/scanlatch-worker-merger.html](tools/scanlatch-worker-merger.html) 后双击离线打开。
2. 把现有 Worker 的 `worker.js` 全文粘贴进去，点击「拼接 Worker」，复制生成后的完整代码（也可以下载 `worker.js`）。
3. 回到 Cloudflare 控制台 → Workers & Pages → 你的 Worker → Edit code，用合并后的代码替换并 Deploy。
4. 在 Worker 的 Settings → Bindings 添加 D1 数据库，变量名填 `SCANLATCH_DB`。合并后的代码会在首次请求时自动在 D1 中建表，无需手动执行 SQL。
5. 在 Settings → Variables and Secrets 按下方[环境变量](#环境变量)填写必填项。

> 拼接页全程在浏览器本地解析与合并，代码不会上传到任何服务器，也不会发出外部请求。再次粘贴已合并的文件，可以升级到新版片段或一键还原。

### 方式二：直接体验演示站（新建一个 Worker）

1. Cloudflare 控制台 → Workers & Pages → Create → Create Worker。
2. 打开 Edit code，把 [edge/dist/demo-worker.js](edge/dist/demo-worker.js) 的全文粘贴进去并 Deploy。
3. 在 Settings → Bindings 添加 D1 数据库绑定，变量名 `SCANLATCH_DB`（演示站首次请求会自动建表，无需手动迁移）。
4. 在 Settings → Variables and Secrets 填写 `SCANLATCH_ORIGIN`、`SCANLATCH_ADMIN_KEYS`、`SCANLATCH_SESSION_SECRET` 等必填项。
5. 用与 `SCANLATCH_ORIGIN` 一致的域名访问，即可看到演示首页与内置门禁。

### 方式三：Pages / Wrangler 工程化集成

- **Workers（Wrangler）**：参考 [edge/examples/worker](edge/examples/worker)。在 `index.js` 中 `import { withScanLatch } from "./edge/src/index.js"` 并包住你的 `fetch` 处理器；在 `wrangler.toml` 里绑定 D1、填写变量，并务必设置 `[assets] run_worker_first = true`（否则静态资源可能绕过门禁）。
- **Cloudflare Pages**：参考 [edge/examples/pages](edge/examples/pages)。把 `edge/src/` 放进 Pages 项目，在 `functions/_middleware.js` 导出 `onRequest`，并在项目根目录提供 `_routes.json`（`include` 必须包含 `/*`，`exclude` 不要放行任何业务页面、API 或私有静态资源）。

直接 import `edge/src/index.js` 时，首次请求也会由 `dispatch()` 自动调用 `ensureSchema()` 幂等建表并升级；也可以在 D1 数据库的 Console 中按顺序预先执行 [edge/migrations/0001_init.sql](edge/migrations/0001_init.sql) 与 [edge/migrations/0002_v2_policies.sql](edge/migrations/0002_v2_policies.sql)（`0002` 只建策略表，`idx_sl_grants_policy` 由运行时补列后创建）。

访问域名必须与 `SCANLATCH_ORIGIN` 完全一致，只有不一致时才会返回 `403 origin_mismatch`。没有绑定自定义域名时，把 `SCANLATCH_ORIGIN` 设成自己的 `https://xxx.workers.dev`（Pages 为 `https://xxx.pages.dev`）同样可以正常使用。

## 3 步完成配对

1. **安装 App**：到 [Releases](https://github.com/Tom984484/ScanLatch/releases) 页面下载 `ScanLatch-v2.0.0-release.apk`，安装到 Android 8.0 及以上版本的手机。
2. **在 App 里「添加站点」**：输入站点地址（例如 `https://panel.example.com`），App 会在这台手机上生成管理员密钥，并给出三行配置：`SCANLATCH_ORIGIN`、`SCANLATCH_ADMIN_KEYS`、`SCANLATCH_SESSION_SECRET`。
3. **在 Cloudflare 绑定并填入配置**：Settings → Bindings 添加 D1 数据库，变量名 `SCANLATCH_DB`（三种部署方式首次请求都会自动建表；如手动预建，请按顺序执行 `edge/migrations/0001_init.sql` 与 `edge/migrations/0002_v2_policies.sql`）；再到 Settings → Variables and Secrets 填入第 2 步的三行配置（两把密钥都选 Secret 类型）。然后用浏览器打开站点，用 App 扫码并在手机上核对确认，即可放行。

## 环境变量

在 Cloudflare 控制台 → 你的 Worker → Settings → Variables and Secrets 中配置。标为 **Secret** 的请选择 Secret（加密）类型，其余填普通变量（Text）。示例仅展示格式。

### 必填

| 名称 | 类型 | 说明与示例 |
| :--- | :--- | :--- |
| `SCANLATCH_ORIGIN` | 普通变量 | 站点的正式访问地址（含 `https://`），必须与浏览器访问的域名完全一致。示例：`https://panel.example.com` |
| `SCANLATCH_ADMIN_KEYS` | **Secret** | 管理员公钥，由 App「添加站点」生成；多个管理员用逗号分隔。示例：`k7m2:MCowBQYDK2Vw...`（App 会直接给出整行，照抄即可） |
| `SCANLATCH_SESSION_SECRET` | **Secret** | 至少 32 字节的随机串，用于浏览器会话签名，由 App 一次性生成。轮换后所有会话立即失效 |
| `SCANLATCH_DB` | D1 绑定 | 在 Settings → Bindings 添加 D1 数据库绑定，变量名固定写 `SCANLATCH_DB` |

### 常用可选

| 名称 | 类型与默认 | 说明与示例 |
| :--- | :--- | :--- |
| `SCANLATCH_MODE` | 普通变量，默认 `single` | `single` 仅管理员可通行；`multi` 开放成员申请、需管理员审批。示例：`multi` |
| `SCANLATCH_PROTECT_PATHS` | 普通变量，留空 = 全站拦截 | 只拦截这些路径前缀，逗号分隔。示例：`/admin,/api/admin`；`/` 表示全部。未命中前缀的请求直接放行给原业务 |
| `SCANLATCH_ADMIN_ONLY_PATHS` | 普通变量，默认空 | v2.0：仅管理员可访问的纯路径前缀（逗号分隔，不支持 `METHOD:` 与 `?query`）。命中的路径**自动纳入保护**，成员即使有模板也会被 403 拒绝；若与 `SCANLATCH_PUBLIC_PATHS` 冲突，启动直接返回 `503 conflicting_path_config`。示例：`/admin,/ops` |
| `SCANLATCH_PUBLIC_PATHS` | 普通变量，默认空 | 精确放行的公开路径，`方法:路径` 逗号分隔。示例：`GET:/sub,GET:/health`。只写路径，**不要带 `?` 查询参数**（`GET:/health?x=1` 不会生效） |
| `SCANLATCH_SITE_NAME` | 普通变量，默认空 | 自定义站点名称，显示在扫码页和 App 中；留空回退为主机名。示例：`生产后台` |
| `SCANLATCH_SESSION_TTL` | 普通变量，默认 `86400` | 浏览器会话有效期（秒），最大 `604800`（7 天）。示例：`43200` |
| `SCANLATCH_AUDIT_RETENTION_DAYS` | 普通变量，默认 `7` | 审计日志保留天数，范围 1–365。示例：`30` |
| `SCANLATCH_NOTIFY_WEBHOOK` | **Secret**，默认空 | 新成员申请、成员主动退出/撤回申请（`/__scanlatch/member/leave`）及成员网页主动登出（`/__scanlatch/logout`）时异步发送一条纯文本通知，仅支持公网 HTTPS；也接受 `SCANLATCH_WEBHOOK_URL` 作为别名。示例：`https://hooks.example.com/scanlatch` |

补充：`SCANLATCH_PROTECT_PATHS` 只保护命中前缀的路径，其他路径会先剥离客户端伪造的 `X-ScanLatch-*` 请求头再原样交给业务；在受保护路径内，`SCANLATCH_PUBLIC_PATHS` 中精确列出的接口仍然公开。

拼接页（`tools/scanlatch-worker-merger.html`）内置可折叠的「路径规则校验与转换」面板，可在部署前校验 `SCANLATCH_PROTECT_PATHS`、`SCANLATCH_PUBLIC_PATHS`、`SCANLATCH_ADMIN_ONLY_PATHS`，并拦截 `?query`、非法方法、缺失 `/`、编码陷阱与 `PUBLIC`×`ADMIN_ONLY` 冲突。

## 从 v1.0.0 升级到 v2.0.0

v2.0 只新增表与可空列，**不会改动 v1 的任何数据**；按你的部署方式选一种即可：

1. **方式一（拼接工具 / snippet）**：打开拼接页重新粘贴你的 `worker.js` → 拼接 → 部署。首次请求 `ensureSchema()` 会自动建 `__scanlatch_policies`、索引，并补齐 `__scanlatch_grants.policy_id` 与 `__scanlatch_sessions.last_seen_at` 两列，无需手写 SQL。
2. **方式二（demo-worker.js）**：把新的 `edge/dist/demo-worker.js` 整文件重新粘贴并部署，同样由 `ensureSchema()` 自动升级。升级失败会 Fail-Closed 返回 `503 schema_migration_failed`。
3. **方式三（源码引入 `edge/src/index.js`）**：直接部署新 Worker 即可；首次请求由 `dispatch()` 自动调用 `ensureSchema()` 完成建表、补列与索引（失败 Fail-Closed 返回 `503 schema_migration_failed`）。如需在 D1 Console 手动预建，请按顺序执行 [edge/migrations/0001_init.sql](edge/migrations/0001_init.sql) 与 [edge/migrations/0002_v2_policies.sql](edge/migrations/0002_v2_policies.sql)：`0002` 故意不含 `ALTER TABLE`（SQLite 无 `ADD COLUMN IF NOT EXISTS`）也不含 `idx_sl_grants_policy`，该索引由 `ensureSchema()` 在补列后创建，因此顺序不能颠倒。

升级后 `single` 模式下成员申请 / 批准 / 轮询接口（`/__scanlatch/apply`、成员 `login_approve`、成员 `/__scanlatch/poll`）与模板写操作统一返回 `403 single_mode_only`，`/__scanlatch/member/status` 也不返回 `active` / `pending`（与 `/probe` 一致）；`multi` 模式可在 App 的站点详情中使用「权限模板」「在线会话」页。v1.0.0 客户端仍可正常扫码登录与审批（`admin_decide` 未传 `policy_id` 时不会改动已有模板绑定）。

## 安全机制与运维

- **硬件密钥**：管理员与成员的私钥都在 Android Keystore 内生成且不可导出，批准动作必须由硬件密钥签名；服务器只保存公钥。
- **强一致、实时吊销**：每次请求都会回查 D1 中的会话与授权状态，吊销、删站或轮换 `SCANLATCH_SESSION_SECRET` 立即生效，没有缓存窗口。门禁数据库请勿开启 D1 读副本。
- **防重放**：每个签名请求都带一次性 nonce 和短有效期，浏览器 challenge 一次性消费并与发起它的浏览器绑定。
- **丢手机应急**：建议一开始就绑定两把管理员密钥（主力机 + 备用机）。手机丢失时，用备用机在 App 中删除站点，或在 Cloudflare 控制台更换 `SCANLATCH_ADMIN_KEYS` 并同时轮换 `SCANLATCH_SESSION_SECRET`，旧会话立即作废；再用新手机「添加站点」并核查已授权成员。
- **已授权列表管理（v2.0）**：管理员可在「已授权」成员卡片的备注文字旁编辑成员备注，也可在状态为「已吊销」的卡片底部「删除记录」；仅 `status='revoked'` 的授权记录可删，`active` / `blocked` 会被服务端拒绝。
- **完整审计**：登录批准、成员申请、审批、吊销、删站、成员主动退出 / 撤回申请、修改成员备注、删除已吊销授权记录等都会写入审计日志，可在 App 的管理后台查看和清理。

更完整的协议、数据表与安全边界请见 [SPEC.md](SPEC.md)。v2 权限模板、在线会话与新增端点的规范见 [ENGINEERING_GUIDELINES.md](ENGINEERING_GUIDELINES.md)。

## 许可与致谢

本项目以 [MIT License](LICENSE) 开源。

内置扫码页使用的 QR 码生成库（Project Nayuki，MIT）与离线拼接页内联的 acorn 解析器（MIT）的版权与许可声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
