# ScanLatch（「扫闩」）工程红线与开发指导规范

本文档为 ScanLatch 仓库的长期工程治理基线（适用于 `v2.0.0` 及后续所有版本与 AI 编码代理）。任何新功能设计、重构或缺陷修复，均须以本文档中的安全不变量与架构契约为最高优先级；若仓库实际代码与任务指令存在安全不变量冲突，必须先停止并报告差异，严禁自行妥协或绕过。

---

## 1. 核心安全不变量（不可逾越的红线）

1. **纯扫码无密码模型**：严禁引入静态密码登录、万能旁路 Token、后门 Header 或硬编码 Cloudflare 证书钉扎。
2. **密码学与签名载荷锁定**：
   - 算法固定为 `ECDSA P-256` + `SHA-256`（Android ASN.1 DER 转为 64 字节 IEEE P1363 Base64URL）。
   - 保持 `edge/src/crypto.js` 中 15 行 `scanlatch-v1` 规范载荷与字段顺序不变。**第 15 行即为 `bodySha256`**（请求体原始字节的 SHA-256），因此所有放在 JSON 请求体中的新增业务字段（如 `policy_id`、`allow_paths`、`session_handle` 等）天然受硬件签名保护，无需新增协议版本或破坏向后兼容。
   - 每个管理操作必须绑定独立 `action` 字符串实现严格域隔离，并沿用 `nonce`（`__scanlatch_nonces`）与 `expMs` 新鲜度校验；未知 `action` 一律拒绝。
3. **管理 API 鉴权边界**：
   - `/__scanlatch/admin/*` 接口由 Android 客户端直接调用，**完全依赖硬件私钥签名 + `config.adminKeysMap`（`SCANLATCH_ADMIN_KEYS`）验签 + `nonce` 防重放**，不依赖浏览器 Cookie 会话，天然免疫 CSRF。
   - 严禁依赖客户端请求头或请求体中的 `role` 字段授权；普通成员（`member`）即使拥有全站访问模板，也绝无权调用任何 `admin_*` 接口。
   - 所有管理接口必须严格校验 HTTP 方法、`Content-Type`、请求体大小与字段类型。
4. **Fail-Closed 与强一致会话**：
   - 配置缺失/非法或 D1 不可用时，一律返回 `503` + 固定错误码 Header `X-ScanLatch-Config-Error`（绝不回显密钥或环境变量原文，绝不降级放行或返回空数组掩盖异常）。
   - 浏览器 Cookie 保持 `__Host-scanlatch_session` 与 `__Host-scanlatch_bind`（`HttpOnly; Secure; SameSite=Lax; Path=/`）。
   - 每次受保护请求均强一致直查 D1（不使用只读副本，不做长时内存授权缓存），保证权限变更与会话吊销立即生效。
5. **模式语义锁定**：`SCANLATCH_MODE`（`single` / `multi`）语义不可更改；`single` 模式下仅管理员可登录，所有成员申请/批准/轮询路径保持严格拦截。

---

## 2. 路径规范化与授权裁决契约

### 2.1 单一真源路径引擎
所有路径解析、校验与前缀匹配统一收敛到 `edge/src/origin.js` 与 `edge/src/path-policy.js`（及供离线拼接页共享的校验模块），禁止在业务路由中重复实现解码或前缀比较：
- **先抽原始路径，再单次解码**：沿用 `rawPathOf(request.url)` 在 `new URL()` 折叠点段之前提取原始路径，再由 `validatePath()` 做**至多一次** `decodeURIComponent()`（严禁二次解码）。
- **硬拦截清单**：长度超过 `2048`、不以 `/` 开头、双斜杠 `//`、反斜杠 `\`、控制字符与 NUL（`\u0000-\u001f`, `\u007f`）、点段 `.` / `..`，以及编码形式的 `%2e`、`%2f`、`%5c`、`%00`、`%3f`、`%23`、`%25`（大小写不敏感）一律返回 `400 invalid_path`。合法 UTF-8 多字节百分号编码（如中文路径）正常放行。
- **匹配与转发分离**：所有路径匹配均基于同一份安全校验结果（对原始路径与单次解码路径同时做大小写不敏感、段边界精确前缀匹配：`/admin` 仅匹配 `/admin` 与 `/admin/...`，绝不匹配 `/admin2`）；转发上游时保留已校验通过的原始路径。

### 2.2 环境变量与裁决优先级
- **`SCANLATCH_ADMIN_ONLY_PATHS`**（可选，逗号分隔纯路径前缀，不支持 `METHOD:`、不支持 `?query`）：
  - 格式校验沿用 `parseProtectPaths` 同款 Fail-Closed 规则；任一项非法即启动返回 `503 invalid_admin_only_paths`。
  - **隐式受保护**：命中 `SCANLATCH_ADMIN_ONLY_PATHS` 的路径自动纳入保护范围，无需用户重复写入 `SCANLATCH_PROTECT_PATHS`。
  - **配置冲突即停**：若 `SCANLATCH_PUBLIC_PATHS` 中任一路径命中 `SCANLATCH_ADMIN_ONLY_PATHS`，配置加载期即返回 `503 conflicting_path_config`，绝不允许带病上线。
- **确定性请求裁决流水线**：
  1. 校验 `origin`、`Host`、`Origin` 与路径合法性。
  2. 路由内部命名空间 `/__scanlatch/*`（永不转发上游）。
  3. **全路径剥离伪造头**：在转发上游前，对**所有路径**（含未保护路径与公开路径）大小写不敏感地剥离客户端传入的 `X-ScanLatch-*` 请求头。
  4. 判断是否受保护：未命中 `SCANLATCH_ADMIN_ONLY_PATHS` 且未命中 `SCANLATCH_PROTECT_PATHS` → 剥离伪造头后直接转发（保留静态资源原有缓存头）。
  5. 判断公开白名单：命中 `SCANLATCH_PUBLIC_PATHS`（精确 `METHOD:/exact/path`，不含 `?query`）→ 剥离伪造头后转发。
  6. 执行 D1 强一致会话鉴权（`authenticateSession`）；未登录按 `Accept` 规则返回扫码门禁页或 `401`。
  7. 执行角色与模板裁决：
     - `role === "admin"` → 直接放行。
     - `role === "member"`：
       - 命中 `SCANLATCH_ADMIN_ONLY_PATHS` → 强制 `403`（任何数据库模板不可覆盖）。
       - 读取成员最新 `grant.policy_id`：
         - `NULL` → v1 兼容放行（受 `ADMIN_ONLY` 约束，不受模板限制）。
         - 非空但模板不存在 → Fail-Closed `403`。
         - 模板内严格按 **`deny_paths` > `methods` > `allow_paths`** 裁决；`allow_paths` 为空数组时默认全拒。
  8. 仅在鉴权与授权全部通过后，通过 `headers.set()` 注入可信只读头：`X-ScanLatch-Role`、`X-ScanLatch-Actor-Id`、`X-ScanLatch-Grant-Exp`、`X-ScanLatch-Policy`（管理员固定 `"admin"`，无模板成员固定 `"default"`），并在响应方向剥离上游可能回显的 `X-ScanLatch-*`。

### 2.3 403 权限不足响应规范
- 内容协商：`Accept` 显式包含 `text/html` 返回极简中文 403 HTML 页面（设置 `Cache-Control: no-store`，仅展示当前模板名、受限路径、以及复用现有 POST 登出通道的「退出登录」「重新扫码切换账号」按钮，严禁泄露站点其他路径或策略明细）；其余请求返回 JSON `403`（`{ "error": "policy_forbidden" }`）。

---

## 3. D1 数据模型、并发迁移与向后兼容规范

1. **多站点共享 D1 隔离**：所有表必须包含 `origin` 列并将其作为联合主键前缀；所有读写 SQL 必须带 `origin = ?` 条件。
2. **策略模板完整性约束（`__scanlatch_policies`）**：
   - 联合主键 `PRIMARY KEY (origin, policy_id)`。
   - `policy_id` 格式限定 `^[a-z0-9_-]{1,48}$`，创建后不可改名；**保留字 `admin`、`default` 禁止作为 `policy_id`**。
   - **不引入 `is_default` 死字段**，彻底消除与 `grants.policy_id = NULL`（v1 兼容放行）的语义冲突。
   - `allow_paths_json` / `deny_paths_json` 写入前逐条校验，非法输入直接返回 `400 invalid_path`，合法输入规范化后存储；`methods_json` 仅允许合法大写 HTTP 方法数组或 `["*"]`。
   - **删除保护**：存在任何 `status = 'active'` 的 grant 引用该模板时，一律返回 `409` + `{ "error": "policy_in_use", "active_grants": N }`，不提供强制删除暗门。
   - 索引：`idx_sl_grants_policy ON __scanlatch_grants (origin, policy_id)`。
3. **双轨幂等迁移与性能**：
   - `edge/migrations/0002_v2_policies.sql` **仅包含幂等 DDL**（`CREATE TABLE IF NOT EXISTS`），严禁写入无法条件执行的 `ALTER TABLE`；`idx_sl_grants_policy` 由 `ensureSchema()` 在补列后创建，并在成功后把 `__scanlatch_meta.schema_version` 更新为 `'2'`。
   - 存量表列扩展（`__scanlatch_grants.policy_id TEXT`、`__scanlatch_sessions.last_seen_at INTEGER`）由运行时 `ensureSchema(db)` 检查 `PRAGMA table_info(...)` 后按需执行 `ALTER TABLE`。
   - `ensureSchema(db)` 必须在模块级使用 `Promise` 缓存并发初始化（单 Isolate 冷启动仅执行一次，避免每请求重复跑 `PRAGMA`）；若初始化失败必须清除缓存并抛出 `ConfigError("schema_migration_failed")` 保持 Fail-Closed。
4. **原子性与向后兼容**：
   - 跨表关键写入优先使用 D1 `batch()` 保证原子性；禁止先返回成功再异步执行核心授权写入。
   - **`admin_decide` 兼容性铁律**：请求体未包含 `policy_id` 字段（`undefined`，即 v1.0.0 旧版客户端）时**必须保持原值不变**；仅当显式传入 `null` 或 `""` 时归一化为 SQL `NULL`（解除模板绑定）；传入非空字符串时须先校验模板存在。
   - 新版 Worker 上线后，v1.0.0 Android 客户端必须能继续完成基础扫码登录与审批；老库原有管理员公钥、grants、sessions 与审计记录无缝保留。

---

## 4. 在线会话与审计追溯规范

1. **会话脱敏句柄**：
   - `admin_session_list` 仅返回未撤销且未过期会话，**严禁暴露原始 `session_id`、Cookie 或任何可复用凭据**。
   - 服务端返回不可逆句柄 `session_handle = sha256(origin + ":" + session_id)` 前 16 位十六进制；`admin_session_revoke` 仅接收 `session_handle`（单设备踢出）或 `actor_id`（踢出该成员/管理员全部在线会话）。
   - 踢出后立即写入 `revoked_at`，下一次请求立判失效。
2. **`last_seen_at` 与 `client_ua` 约束**：
   - 复用现有 `__scanlatch_sessions.client_ua` 列，仅展示精简可读的设备摘要（如 `Chrome · macOS`，长度 ≤ 48，白名单字符集）。
   - `last_seen_at` 仅在距上次更新 ≥ 5 分钟时通过 `ctx.waitUntil()` 异步节流更新；写入失败绝不影响请求放行，且**永不作为鉴权依据**；老记录为 `NULL` 时前端回退显示 `created_at`。
3. **审计日志复用**：
   - 直接复用现有 `__scanlatch_audit` 表与 `edge/src/protocol.js` 分类机制。完整事件清单（13 类）：login = `challenge_issued` / `approval_submitted` / `session_issued`；access = `access_applied` / `grant_decided` / `member_left` / `member_apply_withdrawn`；admin = `site_purged` / `policy_upserted` / `policy_deleted` / `grant_remark_updated` / `grant_deleted`；security = `session_revoked`（未登记事件也归 security）。
   - 严禁记录私钥、Session Token、Cookie 或完整签名载荷；审计写入失败不得回滚或阻塞已完成的核心安全吊销操作，但须明确记录错误。

---

## 5. Android 客户端安全与生命周期规范

1. **硬件密钥零导出**：私钥始终保留在 Android Keystore，静态检查确保没有任何私钥 `getEncoded()`、剪贴板、文件、二维码、日志或 Intent 泄露路径。
2. **备用管理员配对助手**：严格对应真实环境变量 `SCANLATCH_ADMIN_KEYS`（格式 `kid1:spki_b64url,kid2:spki_b64url`，最多 5 把，`kid` 匹配 `^[a-zA-Z0-9_-]{4,24}$`）。支持粘贴现有旧值后与新设备公钥合并，自动校验 SPKI 合法性、`kid` 冲突、公钥去重与 5 把上限，并提示修改环境变量后需重新部署生效。
3. **Deep Link 防钓鱼与生命周期**：
   - 仅声明自定义 Scheme `scanlatch://approve`（严禁拦截 `http/https`）；它仅作载荷传输通道，不具独立信任。
   - **仅允许已添加站点**直接进入确认页（未添加站点拒绝直接批准，仅提示用户核验后先手动添加）；确认页必须展示醒目防钓鱼警示（“若非本机刚刚发起，请拒绝”）；严禁用于配对或任何管理操作。
   - `MainActivity` 显式声明 `android:launchMode="singleTask"`，在 `onNewIntent` 中调用 `setIntent(intent)`；同一 `sid` 做幂等防重放，严禁在 Activity 重建或 Compose 重组时重复签名或重复触发生物识别。
4. **快捷入口与混淆保留**：
   - `TileService` 声明 `android:permission="android.permission.BIND_QUICK_SETTINGS_TILE"` 与 `android:exported="true"`，API 34+ 使用 `startActivityAndCollapse(PendingIntent)`，不持有长期 Activity/View 引用。
   - `shortcuts.xml` 静态 `shortcutId` 一经发布不可变更。
   - `proguard-rules.pro` 显式保留 `MainActivity`、`ScanLatchTileService` 等系统入口类。
5. **生物识别与弹窗释放**：所有管理写操作（模板 CRUD、成员审批 / 切模板 / 修改备注 / 删除已吊销记录、会话踢出）均须硬件签名 + 生物识别确认；删除任意站点（待审批 / 已授权 / 管理员删站，以及远端不可达或拒签时的「仅删除本机记录」兜底）均须强制系统身份验证，硬件绑定密钥不重复弹双窗；`BiometricGate` 构造 `PromptInfo` 必须在申请 `ActiveSystemPrompt` 锁之前完成，异常与生命周期销毁时确保幂等释放。

---

## 6. 构建同步、测试分层与交付纪律

1. **禁止项**：严禁修改 `参考项目/`；严禁在本地运行 `./gradlew`、Android 编译、Docker 或无头浏览器 E2E；严禁引入外部 CDN 或未经审查的第三方依赖。
2. **源码驱动构建**：所有 dist 与拼接工具均通过纯 Node 脚本生成（`scripts/build-demo-worker.mjs`、`scripts/build-worker-merger.mjs`、`scripts/build-brand-assets.mjs`）。严禁直接手改生成产物；每次改完源码必须重新构建并校验 `edge/dist/*` 与 `tools/scanlatch-worker-merger.html` 字节同步，且对产物执行外部 URL 扫描（排除 `xmlns` 与项目自述链接，确保零外部脚本/样式/字体/图片加载）。
3. **测试分层与时间注入**：
   - 复用现有 `edge/tests/helpers/`（基于 Node 22+ 内置 `node:sqlite` 的内存 D1 替身），不引入 `miniflare`。
   - 所有涉及过期、节流、时间戳的逻辑支持可注入时钟 `now()`，确保测试稳定可复现。
   - 拼接工具页的规则校验逻辑抽离到可单测的 JS 模块，构建时内联进 `worker-merger.template.html`。
   - 严禁通过删除旧测试、弱化断言或大范围 `try/catch` 吞错来凑通过。
4. **交付状态透明化**：每次交付汇报必须明确区分四类状态——**已完成代码**、**已本地运行验证**、**仅静态自查**、**待 GitHub Actions CI 验证**；Android `versionCode` 必须基于 `android/build.gradle.kts` 当前值 `+1`，不得硬编码覆盖。

---

## 7. 运行模式边界（`single` / `multi`）

- `single`（默认，仅管理员）：
  - 所有成员相关接口（`/__scanlatch/apply`、成员 `login_approve`、成员会话签发）一律返回 `403` + `{"error":"single_mode_only"}`；
  - 所有策略模板写操作（`admin_policy_upsert` / `admin_policy_delete` / `admin_grant_policy`，以及带显式 `policy_id` 的 `admin_decide`）同样返回 `403 single_mode_only`；
  - 管理员始终全站放行；在线会话管理与只读列表仍可用（管理员自己也有会话）。
  - Android 站点详情只展示「在线会话」与基础操作，隐藏「权限模板」「成员管理」入口。
- `multi`：完整展示 待审批 / 已授权 / 权限模板 / 在线会话 / 审计，成员接口与模板写操作正常。
- `/__scanlatch/probe` 与 `admin_list` 始终返回当前 `mode`，客户端据此控制显隐，不得自行猜测。

## 8. v2 管理 Action 清单（全部独立签名域）

| action | path | 签名绑定字段（`targetDeviceId` / `decision`） |
| --- | --- | --- |
| `admin_policy_list` | `/__scanlatch/admin/policy/list` | `""` / `""` |
| `admin_policy_upsert` | `/__scanlatch/admin/policy/upsert` | `policy_id` / `""` |
| `admin_policy_delete` | `/__scanlatch/admin/policy/delete` | `policy_id` / `""` |
| `admin_grant_policy` | `/__scanlatch/admin/grant/policy` | `target_device_id` / `"policy"` |
| `admin_grant_remark` | `/__scanlatch/admin/grant/remark` | `target_device_id` / `"remark"` |
| `admin_grant_delete` | `/__scanlatch/admin/grant/delete` | `target_device_id` / `"delete"` |
| `admin_session_list` | `/__scanlatch/admin/session/list` | `""` / `""` |
| `admin_session_revoke` | `/__scanlatch/admin/session/revoke` | `session_handle` XOR `target_actor_id`（必须且只能提供一个）/ `"session"` 或 `"actor"` |
| `member_status` | `/__scanlatch/member/status` | `""` / `""`（成员设备密钥签名） |
| `member_leave` | `/__scanlatch/member/leave` | `""` / `""`（成员设备密钥签名） |

- 签名信封的 `actor_id` 恒为签名者（管理员 kid）。「按成员踢出全部会话」在请求体额外携带 `target_actor_id`；`session_handle` 与 `target_actor_id` 必须严格二选一，两者都带或都不带一律返回 `400 invalid_request`，绝不隐式踢出签名者自己的会话。
- `member_status` / `member_leave` 为成员自助端点：请求体携带 `device_pubkey`，按成员设备密钥验签（`actor_id` 必须等于由公钥派生的 `device_id`），同样复用 15 行 `scanlatch-v1` 载荷与 `bodySha256`。
- 所有 action 仍受 `__scanlatch_nonces` 防重放 + `exp_ms` 新鲜度 + `bodySha256`（第 15 行）保护；未知 action 一律 `401 invalid_signature`。

## 9. 三种部署方式的 2.0 升级路径

1. **模式 1：拼接工具（`edge/dist/scanlatch-snippet.js` / `tools/scanlatch-worker-merger.html`）** — 重新拼接并重新粘贴部署即可；首次请求自动执行 `ensureSchema()`：建 `__scanlatch_policies`、索引，并用 `PRAGMA table_info` 条件补列 `__scanlatch_grants.policy_id`、`__scanlatch_sessions.last_seen_at`。无需手写 SQL。
2. **模式 2：`edge/dist/demo-worker.js`** — 整文件重新粘贴部署，同样由 `ensureSchema()` 自动完成 v1 → v2 迁移；失败时 Fail-Closed `503 schema_migration_failed`。
3. **模式 3：源码引入（`edge/src/index.js` + `wrangler d1 migrations`）** — 直接部署新 Worker，首次请求由 `dispatch()` 自动调用 `ensureSchema()` 完成建表、补列与索引；如手动预建，按顺序执行 `0001_init.sql` 与 `0002_v2_policies.sql`（`0002` 仅建策略表且可重复执行，不含 `ALTER TABLE` 与 `idx_sl_grants_policy`，该索引依赖 `ensureSchema()` 先补列，故顺序不可颠倒）。

## 10. 本地验证提示

- 仓库测试只依赖 Node 22+ 内置 `node:sqlite`：`node --test "edge/tests/*.test.mjs"`。
- 修改 `edge/src/**` 或 `scripts/**` 后必须执行 `node scripts/build-demo-worker.mjs` 同步 `edge/dist/demo-worker.js`、`edge/dist/scanlatch-snippet.js`、`tools/scanlatch-worker-merger.html`。
- 本地禁止 `./gradlew`、Android 编译、Docker、无头浏览器 E2E；Android 编译 / Lint / 单测统一由 GitHub Actions `android-build` 验证。
