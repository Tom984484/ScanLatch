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
- **一键删站**：在 App 中删除站点，会立刻撤销该站点的全部授权与在线会话。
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

直接 import `edge/src/index.js` 不会自动建表，首次使用请在 D1 数据库的 Console 中执行一次 [edge/migrations/0001_init.sql](edge/migrations/0001_init.sql)。

访问域名必须与 `SCANLATCH_ORIGIN` 完全一致，只有不一致时才会返回 `403 origin_mismatch`。没有绑定自定义域名时，把 `SCANLATCH_ORIGIN` 设成自己的 `https://xxx.workers.dev`（Pages 为 `https://xxx.pages.dev`）同样可以正常使用。

## 3 步完成配对

1. **安装 App**：到 [Releases](https://github.com/Tom984484/ScanLatch/releases) 页面下载 `ScanLatch-v1.0.0-release.apk`，安装到 Android 8.0 及以上版本的手机。
2. **在 App 里「添加站点」**：输入站点地址（例如 `https://panel.example.com`），App 会在这台手机上生成管理员密钥，并给出三行配置：`SCANLATCH_ORIGIN`、`SCANLATCH_ADMIN_KEYS`、`SCANLATCH_SESSION_SECRET`。
3. **在 Cloudflare 绑定并填入配置**：Settings → Bindings 添加 D1 数据库，变量名 `SCANLATCH_DB`（方式一、方式二首次请求会自动建表；只有 Wrangler / Pages 直接 import `edge/src/index.js` 时，才需要在 D1 Console 执行一次 `edge/migrations/0001_init.sql`）；再到 Settings → Variables and Secrets 填入第 2 步的三行配置（两把密钥都选 Secret 类型）。然后用浏览器打开站点，用 App 扫码并在手机上核对确认，即可放行。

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
| `SCANLATCH_PUBLIC_PATHS` | 普通变量，默认空 | 精确放行的公开路径，`方法:路径` 逗号分隔。示例：`GET:/sub,GET:/health`。只写路径，**不要带 `?` 查询参数**（`GET:/health?x=1` 不会生效） |
| `SCANLATCH_SITE_NAME` | 普通变量，默认空 | 自定义站点名称，显示在扫码页和 App 中；留空回退为主机名。示例：`生产后台` |
| `SCANLATCH_SESSION_TTL` | 普通变量，默认 `86400` | 浏览器会话有效期（秒），最大 `604800`（7 天）。示例：`43200` |
| `SCANLATCH_AUDIT_RETENTION_DAYS` | 普通变量，默认 `7` | 审计日志保留天数，范围 1–365。示例：`30` |
| `SCANLATCH_NOTIFY_WEBHOOK` | **Secret**，默认空 | 新成员申请时发送一条纯文本通知，仅支持公网 HTTPS。示例：`https://hooks.example.com/scanlatch` |

补充：`SCANLATCH_PROTECT_PATHS` 只保护命中前缀的路径，其他路径会先剥离客户端伪造的 `X-ScanLatch-*` 请求头再原样交给业务；在受保护路径内，`SCANLATCH_PUBLIC_PATHS` 中精确列出的接口仍然公开。

## 安全机制与运维

- **硬件密钥**：管理员与成员的私钥都在 Android Keystore 内生成且不可导出，批准动作必须由硬件密钥签名；服务器只保存公钥。
- **强一致、实时吊销**：每次请求都会回查 D1 中的会话与授权状态，吊销、删站或轮换 `SCANLATCH_SESSION_SECRET` 立即生效，没有缓存窗口。门禁数据库请勿开启 D1 读副本。
- **防重放**：每个签名请求都带一次性 nonce 和短有效期，浏览器 challenge 一次性消费并与发起它的浏览器绑定。
- **丢手机应急**：建议一开始就绑定两把管理员密钥（主力机 + 备用机）。手机丢失时，用备用机在 App 中删除站点，或在 Cloudflare 控制台更换 `SCANLATCH_ADMIN_KEYS` 并同时轮换 `SCANLATCH_SESSION_SECRET`，旧会话立即作废；再用新手机「添加站点」并核查已授权成员。
- **完整审计**：登录批准、成员申请、审批、吊销与删站都会写入审计日志，可在 App 的管理后台查看和清理。

更完整的协议、数据表与安全边界请见 [SPEC.md](SPEC.md)。

## 许可与致谢

本项目以 [MIT License](LICENSE) 开源。

内置扫码页使用的 QR 码生成库（Project Nayuki，MIT）与离线拼接页内联的 acorn 解析器（MIT）的版权与许可声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
