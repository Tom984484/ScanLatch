# 「扫闩」ScanLatch v2.0 技术规范（SPEC）

> 面向 Cloudflare Workers / Cloudflare Pages 的零第三方依赖、纯二维码边缘门禁与多站点 Android 审批客户端规范（v2.0：权限模板、在线会话、成员自助与完整审计）。

## 1. 项目定位与核心原则

**扫闩（ScanLatch）** 将 Android 设备的硬件密钥能力（Android Keystore）转化为 Cloudflare 边缘侧的统一身份门禁。将中间件植入任意 Cloudflare Workers 或 Pages 项目后，所有未授权访问均被拦截在内置扫码页；只有经管理员或已获批成员的 Android 客户端扫码签名放行后，浏览器方可访问主站。

### 1.1 核心安全原则

1. **纯二维码、无密码入口**：不提供静态密码登录，也不设静态 Bypass Token 后门，彻底消除密码爆破、撞库与静态凭据泄露短板。
2. **默认 Fail-Closed**：未配置必填环境变量、公钥格式非法、或 D1 不可用时，所有受保护路由一律返回 `503 Service Unavailable`，绝不降级放行。
3. **核心实体彻底分离（v2.0 增补权限模板）**：
   - **管理员（Admin Key）**：由环境变量 `SCANLATCH_ADMIN_KEYS` 定义，决定“谁有权管理该站点”。
   - **设备（Device）**：每台安装 App 的手机在本地 Keystore 持有唯一非对称密钥对，私钥永不出设备。
   - **授权（Grant）**：D1 中记录某台非管理员设备在某站点的访问许可、有效期与 `grant_version`。
   - **会话（Session）**：D1 中记录浏览器登录态，严格绑定设备、授权版本与过期时间。
   - **权限模板（Policy，v2.0）**：D1 中定义「允许 / 拒绝路径 + HTTP 方法」的模板；`grants.policy_id = NULL` 表示 v1 兼容放行，非空则按模板裁决。
4. **已知风险透明声明**：纯扫码机制对实时中继钓鱼（QRLJacking，即攻击者将真站二维码实时截图转发诱骗受害者扫码）无法在密码学上 100% 根治；系统通过 **浏览器绑定 Cookie + 120 秒短时效 + 4 位视觉核对码签入载荷 + 醒目展示 IP 归属地与浏览器 UA** 将风险压至最低，高危操作须结合视觉核对。

---

## 2. 环境变量、绑定与故障矩阵

### 2.1 环境变量与 D1 绑定

| 变量 / 绑定名 | 类型 | 必填 | 格式与说明 |
| :--- | :--- | :--- | :--- |
| `SCANLATCH_ORIGIN` | Env | 是 | 受保护站点的规范化主 Origin（如 `https://panel.example.com`）。中间件拒绝 `Host` 与此不匹配的访问，封死 `*.workers.dev`、`*.pages.dev` 与预览域名旁路 |
| `SCANLATCH_ADMIN_KEYS` | Secret | 是 | 逗号分隔的管理员公钥列表，格式 `kid1:spki_b64url,kid2:spki_b64url`（最多 5 把，建议首日绑定主力机 + 备用机）。`kid` 匹配 `^[a-zA-Z0-9_-]{4,24}$` |
| `SCANLATCH_SESSION_SECRET` | Secret | 是 | 至少 32 字节的高强度随机字符串，用于对浏览器会话 Cookie 与绑定 Cookie 做 HMAC-SHA256 完整性保护 |
| `SCANLATCH_DB` | D1 Binding | 是 | 强一致 D1 数据库（**门禁库禁止开启 D1 读副本**）。可独立绑定避免干扰主库 `env.DB`，也可指向主库并用 `__scanlatch_*` 前缀隔离；多站点共享同一 D1 时通过 `origin` 字段隔离 |
| `SCANLATCH_MODE` | Env | 否 | `single`（默认，单管理员唯一用户，无权限直接拒绝）或 `multi`（多用户申请审批模式） |
| `SCANLATCH_PUBLIC_PATHS` | Env | 否 | 逗号分隔的公开白名单，格式 `METHOD:/exact/path`（如 `GET:/health,POST:/webhook/stripe`），默认空。放行后主站仍须自行验签 |
| `SCANLATCH_PROTECT_PATHS` | Env | 否 | 逗号分隔的路径前缀（如 `/admin,/api/admin`；`/` 表示全部），默认空 = 全站门禁。按路径段精确前缀匹配（`/admin` 不匹配 `/administrator`）；未命中前缀的请求剥离伪造 `X-ScanLatch-*` 头后直通上游（不弹二维码、不改写 `Cache-Control`）；任意非法条目 Fail-Closed `503 invalid_protect_paths` |
| `SCANLATCH_ADMIN_ONLY_PATHS` | Env | 否 | v2.0 新增。逗号分隔的纯路径前缀（不支持 `METHOD:` 与 `?query`），默认空。命中的路径**自动纳入保护**且仅管理员可访问：成员即使拥有模板也被 `403` 拒绝；格式非法 Fail-Closed `503 invalid_admin_only_paths`；与 `SCANLATCH_PUBLIC_PATHS` 冲突则启动返回 `503 conflicting_path_config` |
| `SCANLATCH_SESSION_TTL` | Env | 否 | 默认浏览器会话有效期（秒），默认 `86400`（24 小时），上限 `604800`（7 天）；非正整数的非法值 Fail-Closed `503 invalid_session_ttl` |
| `SCANLATCH_NOTIFY_WEBHOOK` | Secret | 否 | 可选通知 Webhook（仅允许 `https://`，禁内网/环回/重定向）。新成员申请、成员主动退出 / 撤回申请（`/__scanlatch/member/leave`）及成员网页主动登出（`/__scanlatch/logout`）时异步推送纯文本提醒，不含敏感数据或一键审批链接；同时接受 `SCANLATCH_WEBHOOK_URL` 作为别名 |
| `SCANLATCH_SITE_NAME` | Env | 否 | 可选站点显示名（去控制字符、≤ 40 字符），由 `/probe`、`/admin/list` 返回并展示在门禁页与 App；留空回退为主机名 |
| `SCANLATCH_AUDIT_RETENTION_DAYS` | Env | 否 | 审计日志保留天数，默认 `7`，仅允许 `1`–`365` 的正整数（非法值 Fail-Closed `invalid_audit_retention_days`）；`cleanupExpired` 按 `created_at < now - retention` 清理当前 `origin` |

### 2.2 Fail-Closed 故障响应矩阵

配置错误导致的 `503` 响应必须附带诊断头 `X-ScanLatch-Config-Error: <code_only>`（严禁在响应体或头中回显密钥内容），便于在 Cloudflare 日志排查：

| 异常场景 | HTTP 状态码 | `X-ScanLatch-Config-Error` / 错误码 | 行为 |
| :--- | :--- | :--- | :--- |
| `SCANLATCH_ORIGIN` 缺失或非法 | `503` | `invalid_origin_config` | 拒绝所有请求（含 `PUBLIC_PATHS`） |
| `SCANLATCH_ADMIN_KEYS` 缺失或格式非法 | `503` | `invalid_admin_keys` | 拒绝所有请求 |
| `SCANLATCH_SESSION_SECRET` 缺失或 `< 32` 字节 | `503` | `invalid_session_secret` | 拒绝所有请求 |
| `SCANLATCH_MODE` 不是 `single` / `multi` | `503` | `invalid_mode_config` | 拒绝所有请求 |
| `SCANLATCH_PROTECT_PATHS` 含非法条目 | `503` | `invalid_protect_paths` | 拒绝所有请求 |
| `SCANLATCH_ADMIN_ONLY_PATHS` 含非法条目 | `503` | `invalid_admin_only_paths` | 拒绝所有请求 |
| `SCANLATCH_PUBLIC_PATHS` 命中 `SCANLATCH_ADMIN_ONLY_PATHS` | `503` | `conflicting_path_config` | 拒绝所有请求 |
| `SCANLATCH_SESSION_TTL` 非法 | `503` | `invalid_session_ttl` | 拒绝所有请求 |
| `SCANLATCH_AUDIT_RETENTION_DAYS` 非法 | `503` | `invalid_audit_retention_days` | 拒绝所有请求 |
| `SCANLATCH_DB` 未绑定或查询异常 | `503` | `db_unavailable` | 拒绝所有请求 |
| `ensureSchema()` 建表 / 补列失败 | `503` | `schema_migration_failed` | 拒绝所有请求（清空初始化缓存，Fail-Closed） |
| 请求 `Origin/Host` 不等于 `SCANLATCH_ORIGIN` | `403` | `origin_mismatch` | 拒绝访问，阻断预览域/默认域旁路 |
| 签名无效、过期或 `nonce` 重复 | `401` | `invalid_signature` / `replay_detected` | 拒绝认证 |
| 设备无权访问或已吊销 | `403` | `access_denied` / `device_revoked` | 拒绝访问 |
| Challenge 已过期或已消费 | `410` | `challenge_expired` | 提示刷新二维码 |
| 触发频率限制或待审队列已满 | `429` | `rate_limited` / `queue_full` | 返回 `Retry-After` |

---

## 3. 密码学与签名规范（v1 载荷，v2.0 沿用）

### 3.1 算法与跨端编码约定

- **固定算法**：`ECDSA P-256`（`secp256r1`）+ `SHA-256`，禁止客户端协商降级。
- **公钥格式**：SubjectPublicKeyInfo（SPKI）DER 经无填充 Base64URL 编码（`spki_b64url`）。
- **设备 ID 与视觉指纹**：
  - `device_id` = `Base64URL(SHA-256(spki_bytes))` 的前 16 字节（22 位 Base64URL 字符）。
  - 视觉短指纹（用于申请端与审批端核对，防备注冒名）= `SHA-256(spki_bytes)` 前 4 字节转大写十六进制分两组，如 `A3F9-8C21`。
- **签名格式转换（关键兼容点）**：
  - Android `Signature.getInstance("SHA256withECDSA")` 输出 ASN.1 DER 编码。
  - Cloudflare Workers WebCrypto `crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, ...)` 要求 **64 字节固定长度 IEEE P1363 格式（`r || s`，各 32 字节大端零填充）**。
  - 传输层统一规定使用 **`Base64URL(r || s)`（86 字符）**；Android 端签完后负责完成 `DER → r || s` 转换，并配套跨端固定测试向量验证。

### 3.2 Origin 规范化规则（双端一致）

1. 仅允许 `https://`（本地开发仅 `http://127.0.0.1` 与 `http://localhost` 例外）。
2. 拒绝带 `userinfo`（如 `https://a@b.com`）、拒绝尾点域名（`example.com.`）、国际化域名统一转为 Punycode（ASCII），主机名全小写。
3. 移除默认端口（`:443` / `:80`）与任何路径、查询串、末尾斜杠。

### 3.3 规范化签名载荷（动作域分离）

所有手机端发起的签名请求，服务端按 `kid`（管理员）或 `device_pubkey`（成员/申请人）验签，被签名明文为严格以 `\n` 拼接的 15 行（版本行 `scanlatch-v1` + 14 个字段）UTF-8 字符串（空字段保留空串占位，绝不省略行）：

```text
scanlatch-v1
<algorithm: ES256>
<kid_or_device_id>
<action>
<canonical_origin>
<http_method_upper>
<api_path>
<sid_or_empty>
<verify_code_or_empty>
<target_device_id_or_empty>
<decision_or_empty>
<grant_exp_ms_or_empty>
<nonce_b64url>
<exp_ms>
<body_sha256_b64url>
```

- `action` 枚举值严格隔离（全部复用同一 15 行 `scanlatch-v1` 载荷与第 15 行 `body_sha256_b64url`，不引入新协议版本）：
  - `login_approve`（扫码批准登录）
  - `access_apply`（`multi` 模式提交权限申请）
  - `admin_list`（管理员拉取待审/已授权/审计列表）
  - `admin_decide`（管理员批准/拒绝/拉黑待审申请）
  - `admin_revoke`（管理员吊销/续期已授权设备）
  - `admin_purge`（管理员删除站点：全站授权、申请与在线会话一次性撤销）
  - `admin_audit_list`（管理员游标分页 + 分类筛选读取审计日志）
  - `admin_audit_delete`（管理员按 ids / category / clear_all 删除当前 `origin` 审计日志）
  - `admin_policy_list`（v2.0：读取权限模板列表与 `active_grants` 计数）
  - `admin_policy_upsert`（v2.0：新建或更新权限模板）
  - `admin_policy_delete`（v2.0：删除权限模板；被有效授权引用时 `409 policy_in_use`）
  - `admin_grant_policy`（v2.0：切换既有有效授权的 `policy_id`）
  - `admin_grant_remark`（v2.0：修改成员备注，`""` 允许清空）
  - `admin_grant_delete`（v2.0：删除单条 `status='revoked'` 的授权记录）
  - `admin_session_list`（v2.0：在线会话列表，仅返回 16 位 hex `session_handle`）
  - `admin_session_revoke`（v2.0：按 `session_handle` 或 `target_actor_id` 踢下线）
  - `member_status`（v2.0：成员查询自身授权 / 申请状态）
  - `member_leave`（v2.0：成员主动退出站点或撤回待审批申请）
- **字段绑定**：`target_device_id`、`decision`、`grant_exp_ms` 按各 action 的签名域绑定（v2 管理 action 的 `targetDeviceId` / `decision` 取值见 [ENGINEERING_GUIDELINES.md](ENGINEERING_GUIDELINES.md) §8）；`member_status` / `member_leave` 以 `device_pubkey` 验签，`actor_id === device_id`。
- **时效与重放**：`exp_ms` 距服务器当前时间不得超过 `60,000 ms`（允许 ±15s 时钟偏移，App 以接口响应的 `serverNow` 校准）。
  - `login_approve` 依赖 `sid` 在 D1 中原子一次性消费 + `nonce` 唯一性；
  - `access_apply` / `admin_*` / `member_status` / `member_leave` 必须将 `(origin, nonce)` 写入 `__scanlatch_nonces` 原子防重放。

### 3.4 二维码载荷格式

网页端二维码编码为紧凑 JSON（不使用裸 HTTP URL，防止系统相机误跳钓鱼页）：

```json
{
  "v": 1,
  "origin": "https://panel.example.com",
  "sid": "<128-bit b64url>",
  "code": "48-92",
  "exp": 1766930400000
}
```

- `sid` 熵值 `>= 128 bit`（16 字节以上密码学随机数）。
- `code` 为 4 位视觉核对码（格式化为 `XX-XX`），同时展示在网页二维码下方与手机确认屏，并作为 `verify_code` 签入 `login_approve` 载荷。

---

## 4. D1 数据库 Schema（全表强制 `origin` 隔离）

所有表统一使用 `__scanlatch_` 前缀，数据访问层必须通过封装方法强制附加 `WHERE origin = ?`，禁止裸写无 `origin` 条件的查询。所有跨表状态迁移必须落在单个 `env.SCANLATCH_DB.batch([...])` 事务中。

```sql
-- 1. Schema 元数据与版本校验
CREATE TABLE IF NOT EXISTS __scanlatch_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- 2. 扫码登录挑战（120 秒短生命周期，浏览器绑定）
CREATE TABLE IF NOT EXISTS __scanlatch_challenges (
  origin TEXT NOT NULL,
  sid TEXT NOT NULL,
  bind_hash TEXT NOT NULL,           -- SHA-256(浏览器绑定 Cookie 原始值)
  verify_code TEXT NOT NULL,         -- 4 位视觉核对码 XX-XX
  status TEXT NOT NULL,              -- pending | approved | consumed | denied
  client_ip TEXT NOT NULL,           -- 仅来自 CF-Connecting-IP
  client_geo TEXT NOT NULL DEFAULT '',
  client_ua TEXT NOT NULL DEFAULT '',
  approved_role TEXT,                -- admin | member
  approved_device_id TEXT,
  approved_grant_version INTEGER,
  approved_grant_exp INTEGER,        -- NULL 表示永久/管理员
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (origin, sid)
);
CREATE INDEX IF NOT EXISTS idx_sl_ch_exp ON __scanlatch_challenges (origin, expires_at);
CREATE INDEX IF NOT EXISTS idx_sl_ch_ip ON __scanlatch_challenges (origin, client_ip, expires_at);

-- 3. 多用户权限申请队列（单设备幂等，条件更新防并发覆盖）
CREATE TABLE IF NOT EXISTS __scanlatch_requests (
  origin TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_pubkey TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  remark TEXT NOT NULL DEFAULT '',   -- 限长 <= 100 字符，已去控制字符
  status TEXT NOT NULL,              -- pending | approved | rejected | blocked
  client_ip TEXT NOT NULL,
  decided_by_kid TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (origin, device_id)
);
CREATE INDEX IF NOT EXISTS idx_sl_req_status ON __scanlatch_requests (origin, status, updated_at);

-- 4. 已授权成员白名单（grant_version 驱动即时吊销）
CREATE TABLE IF NOT EXISTS __scanlatch_grants (
  origin TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_pubkey TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  remark TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,              -- active | revoked | blocked
  grant_version INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER,                -- NULL 表示永久；否则为毫秒时间戳
  granted_by_kid TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  policy_id TEXT,                    -- v2.0：权限模板 ID；NULL = v1 兼容放行
  PRIMARY KEY (origin, device_id)
);

-- 5. 浏览器会话表（支持即时吊销与授权封顶）
CREATE TABLE IF NOT EXISTS __scanlatch_sessions (
  origin TEXT NOT NULL,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,                -- admin | member
  actor_id TEXT NOT NULL,            -- admin: kid；member: device_id
  grant_version INTEGER NOT NULL DEFAULT 0,
  admin_keys_hash TEXT NOT NULL,     -- 签发时 SCANLATCH_ADMIN_KEYS 摘要，轮换即失效
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  client_ip TEXT NOT NULL,
  client_ua TEXT NOT NULL DEFAULT '',
  last_seen_at INTEGER,             -- v2.0：最近活跃时间（≥ 5 分钟节流更新）
  PRIMARY KEY (origin, session_id)
);
CREATE INDEX IF NOT EXISTS idx_sl_sess_actor ON __scanlatch_sessions (origin, actor_id);
CREATE INDEX IF NOT EXISTS idx_sl_sess_exp ON __scanlatch_sessions (origin, expires_at);

-- 6. 管理与申请接口一次性 Nonce 防重放表
CREATE TABLE IF NOT EXISTS __scanlatch_nonces (
  origin TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (origin, nonce)
);
CREATE INDEX IF NOT EXISTS idx_sl_nonce_exp ON __scanlatch_nonces (origin, expires_at);

-- 7. 只追加审计日志表
CREATE TABLE IF NOT EXISTS __scanlatch_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  origin TEXT NOT NULL,
  event_type TEXT NOT NULL,          -- 13 类：challenge_issued | approval_submitted | session_issued | access_applied | grant_decided | member_left | member_apply_withdrawn | site_purged | policy_upserted | policy_deleted | grant_remark_updated | grant_deleted | session_revoked
  actor_id TEXT NOT NULL,
  target_id TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  client_ip TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sl_audit_ts ON __scanlatch_audit (origin, created_at);

-- 8. /__scanlatch/apply 每 IP 10 分钟限流账本（与审计日志解耦：清空审计不会重置限流）
CREATE TABLE IF NOT EXISTS __scanlatch_apply_rate (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  origin TEXT NOT NULL,
  client_ip TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sl_apply_rate ON __scanlatch_apply_rate (origin, client_ip, created_at);

-- 9. v2.0 权限模板（deny_paths > methods > allow_paths）
CREATE TABLE IF NOT EXISTS __scanlatch_policies (
  origin TEXT NOT NULL,
  policy_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  allow_paths_json TEXT NOT NULL,
  deny_paths_json TEXT NOT NULL,
  methods_json TEXT NOT NULL DEFAULT '["*"]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (origin, policy_id)
);
CREATE INDEX IF NOT EXISTS idx_sl_grants_policy ON __scanlatch_grants (origin, policy_id);
```

### 4.1 v2.0 schema 迁移与 ensureSchema() 冷启动快路径

- `edge/migrations/0002_v2_policies.sql` 仅包含幂等 DDL（`CREATE TABLE IF NOT EXISTS __scanlatch_policies`）：不含 `ALTER TABLE`（SQLite 无 `ADD COLUMN IF NOT EXISTS`），也不含 `idx_sl_grants_policy`（该索引依赖 `ensureSchema()` 先补列）。
- `ensureSchema(db)` 读取 `__scanlatch_meta.schema_version`：若为 `'2'` 直接返回（**冷启动快路径，不再执行任何 DDL 写入**）；否则在一个 `batch()` 中执行全部 `CREATE TABLE/INDEX IF NOT EXISTS`，用 `PRAGMA table_info(...)` 逐列判断后按需 `ALTER TABLE` 补 `__scanlatch_grants.policy_id TEXT` 与 `__scanlatch_sessions.last_seen_at INTEGER`，最后创建 `idx_sl_grants_policy` 并把 `schema_version` 置为 `'2'`。
- 初始化 Promise 按 D1 绑定对象（`WeakMap`）缓存，单个 Isolate 冷启动仅执行一次；失败时清除缓存并抛出 `ConfigError("schema_migration_failed")` → `503 schema_migration_failed` Fail-Closed。

### 4.2 权限模板约束（v2.0）

- `policy_id` 格式 `^[a-z0-9_-]{1,48}$`，创建后不可改名；保留字 `admin`、`default` 禁止作为 `policy_id`。
- `allow_paths_json` / `deny_paths_json` 写入前逐条校验（非法 `400 invalid_path`）；`methods_json` 仅允许合法大写 HTTP 方法数组或 `["*"]`（非法 `400 invalid_method`）。
- 存在任何 `status = 'active'` 的 grant 引用模板时禁止删除：`409` + `{ "error": "policy_in_use", "active_grants": N }`。
- `grants.policy_id = NULL` 表示 v1 兼容放行；非空但模板不存在时成员请求 Fail-Closed `403`。

### 4.3 事务与清理约定

- **免 Cron 异步清理**：在 `POST /__scanlatch/challenge`、`POST /__scanlatch/member/status`、`POST /__scanlatch/admin/list`、`POST /__scanlatch/admin/audit`、`POST /__scanlatch/admin/policy/list`、`POST /__scanlatch/admin/session/list` 中，通过 `ctx.waitUntil()` 按节流间隔（每 5 分钟）异步删除已过期的 `challenges`、`nonces` 与过期 `sessions`，并按 `SCANLATCH_AUDIT_RETENTION_DAYS` 清理超期 `__scanlatch_audit`、按 1 小时清掉 `__scanlatch_apply_rate` 过期记录。
- **限流账本与审计解耦**：`/__scanlatch/apply` 的每 IP 10 分钟限流只读 `__scanlatch_apply_rate`（原子条件 `INSERT` 同批写入），`__scanlatch_audit` 仍记 `access_applied` 但不再参与限流；`admin_audit_delete`（含 `clear_all`）只删审计行，永不触碰 `__scanlatch_apply_rate`。
- **并发审批安全**：管理员审批/拒绝必须使用 `UPDATE __scanlatch_requests SET status = ?, decided_by_kid = ?, updated_at = ? WHERE origin = ? AND device_id = ? AND status = 'pending'`；若 `changes === 0` 则返回 `409 already_decided`，不覆盖先到管理员的决策。
- **吊销即时生效**：管理员吊销某成员时，在单个 `batch()` 内同时执行：更新 `__scanlatch_grants`（`status = 'revoked'`, `grant_version = grant_version + 1`）、更新 `__scanlatch_sessions`（`revoked_at = now`）并写入 `__scanlatch_audit`。

---

## 5. 边缘中间件、旁路防护与 API 契约

### 5.1 平台旁路防护（强制接入要求）

- **Cloudflare Pages**：必须在项目根目录提供 `_routes.json`，配置 `"include": ["/*"]`，严禁在 `exclude` 中放行业务 HTML、API 或敏感静态资源；`Preview` 环境的未配置状态同样 Fail-Closed 返回 `503`。
- **Cloudflare Workers（含 Static Assets）**：在 `wrangler.toml` / `wrangler.jsonc` 中必须设置 `run_worker_first = true`（确保静态资源请求先经过门禁中间件）。
- **Client IP 信任边界**：服务端读取客户端 IP **仅允许使用 `request.headers.get('CF-Connecting-IP')`**，严禁回退 `X-Forwarded-For`。
- **缓存隔离与安全响应头**：
  - 门禁放行后的受保护响应默认附加 `Cache-Control: private, no-store`（避免跨用户共享边缘缓存）。
  - 扫码登录页固定返回：`Cache-Control: no-store`、`X-Frame-Options: DENY`、`Content-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'`。
- **仅管理员路径（v2.0）**：`SCANLATCH_ADMIN_ONLY_PATHS` 为逗号分隔的纯路径前缀（不支持 `METHOD:` 与 `?query`），格式与 `SCANLATCH_PROTECT_PATHS` 同款 Fail-Closed（非法 `503 invalid_admin_only_paths`）。命中路径自动纳入保护，成员即使拥有模板也被 `403` 拒绝；若与 `SCANLATCH_PUBLIC_PATHS` 冲突，配置加载期即返回 `503 conflicting_path_config`。
- **白名单与回跳校验**：
  - `SCANLATCH_PUBLIC_PATHS` 先做 URL 规范化（拒绝 `%2e`、`..`、双斜杠歧义路径），按 `HTTP 方法 + 精确路径段` 匹配。
  - `SCANLATCH_PROTECT_PATHS`（可选，默认空 = 全站门禁）：逗号分隔路径前缀，按路径段精确前缀匹配（`/` 匹配全部，`/admin` 仅匹配 `/admin` 与 `/admin/...`，不匹配 `/administrator`）；`/__scanlatch` 与 `/__scanlatch/*` 始终由门禁接管；未命中前缀的请求剥离全部 `X-ScanLatch-*` 伪造头后直通上游（不返回扫码页、不改写 `Cache-Control`）；任意非法条目（非 `/` 开头、含 `?`/`#`/`\`/`..`/控制字符或未通过 `validatePath`）Fail-Closed `503 invalid_protect_paths`。
  - 登录后回跳 `next` 参数必须经 `new URL(next, SCANLATCH_ORIGIN)` 解析且满足 `parsed.origin === SCANLATCH_ORIGIN`，否则丢弃并回跳 `/`。

### 5.2 Cookie 与会话校验

- **浏览器绑定 Cookie**：`__Host-scanlatch_bind=<random>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=120`。
- **正式会话 Cookie**：`__Host-scanlatch_session=<session_id>.<hmac>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=<ttl>`。
  - `expires_at = min(now + SCANLATCH_SESSION_TTL, grant.expires_at ?? Infinity)`。
  - 每次受保护请求校验：HMAC 有效 → 查主库 `__scanlatch_sessions` 未过期未吊销 → 若为 `admin` 校验 `admin_keys_hash` 仍匹配当前环境变量（换钥即全员失效）→ 若为 `member` 校验 `__scanlatch_grants` 仍 `active`、未过期且 `grant_version` 一致。
- **未登录分流**：
  - `GET` 且 `Accept` 含 `text/html`（非 WebSocket Upgrade）：返回内置单文件扫码页（**GET 不写 D1**，由前端 JS 主动 POST 创建 `challenge`）。
  - 其余请求（API / `POST` / `fetch` / WebSocket Upgrade）：直接返回 `401 JSON { error: "auth_required", login_url: "/__scanlatch/login" }`。
- **`SCANLATCH_MODE=single` 仅管理员**：成员会话鉴权一律返回未登录；`/probe` 不把历史授权报成 `member`/`pending`；`/approve` 拒绝成员签名、`/poll` 拒绝为成员签发会话（即使 challenge 早已 `approved`）；`/__scanlatch/apply`、模板写操作（`admin_policy_upsert` / `admin_policy_delete` / `admin_grant_policy` 及带显式 `policy_id` 的 `admin_decide`）返回 `403 single_mode_only`；`/__scanlatch/member/status` 不返回 `active`/`pending`（与 `/probe` 一致）。
- **续申不死锁**：所有「授权是否仍有效」判定都带 `expires_at IS NULL OR expires_at > now`；临时授权过期后 `/probe` 回落 `none`，成员可再次 `/apply`（`approved` 请求重置为 `pending` 并刷新 `client_ip`）。`/__scanlatch/member/status` 对过期 active 报 `revoked`、过期后重申的 pending 报 `pending`，single 模式不返回 `pending`。
- **授权裁决（v2.0）**：`admin` 直接放行；`member` 按 **`ADMIN_ONLY` > `deny_paths` > `methods` > `allow_paths`** 的优先级裁决：命中 `SCANLATCH_ADMIN_ONLY_PATHS` 直接 `403`（模板不可覆盖）→ `grant.policy_id = NULL` 为 v1 兼容放行 → 非空但模板不存在 Fail-Closed `403` → 模板内 `deny_paths` 命中即拒绝、`methods` 必须命中、`allow_paths` 为空数组默认全拒。
- **403 权限不足页（v2.0）**：`Accept` 含 `text/html` 时返回极简中文 403 页面（`Cache-Control: no-store`，仅展示当前模板名与受限路径，以及 `POST /__scanlatch/logout` 的「退出登录」按钮和 `/__scanlatch/login` 的「重新扫码切换账号」链接）；其余请求返回 JSON `403 { "error": "policy_forbidden" }`。
- **保留命名空间**：`/__scanlatch` 与 `/__scanlatch/*` 在大小写与单次 `decodeURIComponent` 之后匹配；命中保留前缀但非规范小写路径直接 `400 invalid_path`，永不转发给上游。

### 5.3 下游透传可信身份头

放行给主站前，中间件**先删除**客户端可能伪造的所有 `X-ScanLatch-*` 请求头，再写入可信头：
- `X-ScanLatch-Role`: `admin` | `member`
- `X-ScanLatch-Actor-Id`: 管理员 `kid` 或成员 `device_id`
- `X-ScanLatch-Grant-Exp`: 成员授权过期时间戳（毫秒）或空串
- `X-ScanLatch-Policy`: `admin`（管理员）| `default`（`policy_id = NULL` 的 v1 兼容成员）| `policy_id`（命中权限模板的成员）

以上 4 个头仅在鉴权与授权全部通过后通过 `headers.set()` 注入，响应方向同样剥离上游回显的 `X-ScanLatch-*`。

### 5.4 内置 API 端点清单（`/__scanlatch/*`）

| 端点 | 方法 | 调用方 | 核心行为与防护 |
| :--- | :--- | :--- | :--- |
| `/__scanlatch/login` | `GET` | 浏览器 | 返回内置扫码页 HTML（零外链、不写 D1） |
| `/__scanlatch/challenge` | `POST` | 浏览器 | 校验同源 + 单 IP 未过期 challenge 硬上限（如 5 条）+ Rate Limit → 写 D1 并种 `__Host-scanlatch_bind` Cookie，返回二维码 JSON 与 `serverNow` |
| `/__scanlatch/poll` | `POST` | 浏览器 | 必须携带有效 `__Host-scanlatch_bind` → 查询 `sid` 状态；若为 `approved`，在单个 `batch()` 内原子消费为 `consumed`、创建全新 `session_id`、种 `__Host-scanlatch_session` 并清除绑定 Cookie |
| `/__scanlatch/logout` | `POST` | 浏览器 | 校验同源 Origin → 在 D1 标记当前 `session_id` 为 `revoked_at = now` 并清除 Cookie（禁止 GET 登出） |
| `/__scanlatch/probe` | `POST` | Android App | 扫码后查询该 `sid` 的展示上下文（`verify_code`、IP 归属地、UA、`mode`、`serverNow`）与当前设备在该站的权限状态（`admin` / `member` / `none` / `pending` / `blocked`） |
| `/__scanlatch/approve` | `POST` | Android App | 验证 `action=login_approve` 签名（含 `sid` + `verify_code`）与权限 → 原子更新 `challenge` 为 `approved` 并写审计 |
| `/__scanlatch/apply` | `POST` | Android App | 仅 `SCANLATCH_MODE=multi` 开放；验证 `action=access_apply` 签名与 `nonce` → 单 IP 限流（独立账本 `__scanlatch_apply_rate`，10 分钟窗口）+ 待审队列上限（如单站 50 条）→ `ON CONFLICT` 幂等写入待审记录 → 异步触发可选 Webhook |
| `/__scanlatch/admin/list` | `POST` | Android App | 验证管理员 `kid` + `action=admin_list` + `nonce` → 返回待审列表、已授权列表与近期审计摘要 |
| `/__scanlatch/admin/decide` | `POST` | Android App | 验证管理员 `kid` + `action=admin_decide`（绑定 `target_device_id`、`decision`、`grant_exp`）+ `nonce` → 单 `batch()` 条件更新待审状态、写/更新 `grants` 并记审计 |
| `/__scanlatch/admin/revoke` | `POST` | Android App | 验证管理员 `kid` + `action=admin_revoke`（绑定 `target_device_id`）+ `nonce` → 单 `batch()` 吊销 `grant`、递增 `grant_version`、立刻吊销关联 `sessions` 并记审计 |
| `/__scanlatch/admin/purge` | `POST` | Android App | 验证管理员 `kid` + `action=admin_purge` + `nonce` → 单 `batch()` 将该 `origin` 下所有 `grants` 置 `revoked` 并 `grant_version+1`、`pending`/`approved` 的 `requests` 置 `revoked`、`pending`/`approved` 的 `challenges` 置 `denied`（清站后不能借未消费挑战换会话）、全部未吊销 `sessions` 写 `revoked_at = now`，并记 `site_purged` 审计 |
| `/__scanlatch/admin/audit` | `POST` | Android App | 验证 `action=admin_audit_list` + `nonce`；参数 `before_id`、`limit`（默认 30，最大 100）、`category`（`all`/`login`/`access`/`admin`/`security`）→ 返回 `items`、`has_more`、`next_before_id`（按 `id DESC` 游标，无 `COUNT(*)`） |
| `/__scanlatch/admin/audit/delete` | `POST` | Android App | 验证 `action=admin_audit_delete` + `nonce`；支持 `ids`（1–100 条）或 `clear_all` 或 `category` → 同 `batch()` 内删除当前 `origin` 对应审计行并消费 nonce，返回 `deleted_count` |
| `/__scanlatch/admin/policy/list` | `POST` | Android App | 验证 `action=admin_policy_list` + `nonce` → 返回 `policies`（含 `active_grants` 计数）与 `mode`；只读，single 模式也可用 |
| `/__scanlatch/admin/policy/upsert` | `POST` | Android App | 验证 `action=admin_policy_upsert`（`targetDeviceId=policy_id`）+ `nonce`；仅 `multi`（否则 `403 single_mode_only`）；校验 `policy_id` / 路径 / 方法 → 新建或更新模板并记 `policy_upserted` 审计 |
| `/__scanlatch/admin/policy/delete` | `POST` | Android App | 验证 `action=admin_policy_delete`（`targetDeviceId=policy_id`）+ `nonce`；仅 `multi`；被 active grant 引用时 `409 policy_in_use`（带 `active_grants`），成功后记 `policy_deleted` 审计 |
| `/__scanlatch/admin/grant/policy` | `POST` | Android App | 验证 `action=admin_grant_policy`（`target_device_id` / `decision="policy"`）+ `nonce`；仅 `multi`；`policy_id: null` 解除绑定，非空须为现有模板；写入 `grant_decided` 审计 |
| `/__scanlatch/admin/grant/remark` | `POST` | Android App | 验证 `action=admin_grant_remark`（`target_device_id` / `decision="remark"`）+ `nonce`；body `target_device_id` + `remark`（`""` 清空；控制字符或 >100 字 → `400 invalid_remark`）→ 单 batch 更新 `grants.remark` 并镜像 `requests.remark`，记 `grant_remark_updated`；目标不存在 `404 grant_not_found` |
| `/__scanlatch/admin/grant/delete` | `POST` | Android App | 验证 `action=admin_grant_delete`（`target_device_id` / `decision="delete"`）+ `nonce`；仅删 `status='revoked'` 的 grant 并清理同状态 request，记 `grant_deleted`；`active` → `409 grant_not_active`，`blocked` → `409 grant_blocked`，不存在 `404 grant_not_found` |
| `/__scanlatch/admin/session/list` | `POST` | Android App | 验证 `action=admin_session_list` + `nonce` → 未撤销未过期会话列表：`session_handle`（sha256 前 16 位 hex，绝不暴露 `session_id`）、`role`、`actor_id`、`policy_id`、`ua_hint`、`created_at`、`last_seen_at`、`expires_at` |
| `/__scanlatch/admin/session/revoke` | `POST` | Android App | 验证 `action=admin_session_revoke` + `nonce`；`session_handle` 与 `target_actor_id` 必须严格 XOR → 单 batch 写 `revoked_at` 并记 `session_revoked` 审计 |
| `/__scanlatch/member/status` | `POST` | Android App（成员设备密钥） | 验证 `action=member_status`（`device_pubkey`，`actor_id === device_id`）+ `nonce` → 返回 `status`（`active` / `pending` / `rejected` / `revoked` / `blocked` / `unknown`）、`site_name`、`mode`、`policy_id`、`policy_name`、`expires_at`、`serverNow`；只读，single 模式不返回 `active` / `pending` |
| `/__scanlatch/member/leave` | `POST` | Android App（成员设备密钥） | 验证 `action=member_leave`（`device_pubkey`）+ `nonce`；单 batch：有效未过期 grant → `revoked` + `grant_version+1`、吊销该成员全部在线会话、记 `member_left`；待审批 request → `revoked`、记 `member_apply_withdrawn`；返回 `prior_status` / `changed`；触发异步 webhook |

### 5.5 在线会话与审计（v2.0）

- **会话脱敏句柄**：`session_handle = sha256(origin + ":" + session_id)` 的前 16 位十六进制。`admin_session_list` 仅返回未撤销且未过期会话，绝不暴露原始 `session_id` / Cookie；`admin_session_revoke` 仅接受 `session_handle`（单会话）或 `target_actor_id`（该成员 / 管理员全部在线会话），两者严格二选一。
- **`last_seen_at` 节流**：仅在距上次更新 ≥ 5 分钟时通过 `ctx.waitUntil()` 异步更新一次（失败不影响放行，且永不作为鉴权依据）；`client_ua` 只展示精简 `ua_hint`，`last_seen_at` 为 `NULL` 时回退显示 `created_at`。
- **审计分类**：`all` / `login` / `access` / `admin` / `security`。全部 13 类事件：login = `challenge_issued`、`approval_submitted`、`session_issued`；access = `access_applied`、`grant_decided`、`member_left`、`member_apply_withdrawn`；admin = `site_purged`、`policy_upserted`、`policy_deleted`、`grant_remark_updated`、`grant_deleted`；security = `session_revoked`（未登记事件也归 security）。
- **审计读取与清理**：`admin_audit_list` 支持 `before_id` 游标、`limit`（默认 30，最大 100）与 `category`；`admin_audit_delete` 支持 `ids`（1–100）、`clear_all` 或 `category`，只删当前 `origin` 审计行并消费 nonce，永不触碰 `__scanlatch_apply_rate`。

---

## 6. Android 客户端规范（`com.scanlatch.app`）

### 6.1 核心架构与安全要求

- **密钥存储**：所有私钥生成并锁死在 Android Keystore（`ECDSA P-256`、`setIsStrongBoxBacked` 优先回退 TEE、`allowBackup="false"` 禁止云备份）。
- **Keystore 异常恢复分支**：所有签名操作强制捕获 `KeyPermanentlyInvalidatedException`（如系统新增/删除生物识别导致密钥失效）及密钥丢失异常，进入明确的 UI 恢复引导（重新生成密钥并提示管理员更新 `SCANLATCH_ADMIN_KEYS` 或成员重新申请），严禁静默崩溃或自动降级。
- **App 级解锁锁屏 + 写操作强认证**：冷启动或 `onStop` 后回前台需 `BiometricPrompt` 解锁一次；站点密钥保留 StrongBox/TEE 硬件保护但不再启用 per-use `setUserAuthenticationRequired(true)`，解锁后的只读拉取（`/admin/list`、待审红点、Tab 切换、`member/status`）不弹窗；所有写操作（`/approve`、`/admin/decide`、`/admin/revoke`、`/admin/purge`、生成/重置管理员密钥、TOFU `/apply`，以及 v2 的模板 CRUD、切换模板、修改成员备注、删除已吊销授权记录、会话踢出、成员主动退出 / 撤回）仍强制 `BiometricPrompt`；硬件绑定的签名 CryptoObject 只弹一次，不重复叠弹。
- **删站强认证（v2.0）**：无论成员删站（待审批撤回申请 / 已授权退出）还是管理员删站，无论远端可达还是不可达 / 被拒签后的「仅删除本机记录」兜底，均须先通过本机生物识别或锁屏凭据验证；硬件绑定密钥不重复弹双窗，弹窗同时明确告知远端未同步撤销。
- **防备注注入**：申请人备注长度限制 `<= 100` 字符、剥离换行与控制字符，App 内一律纯文本渲染，并在显著位置并列展示 **设备短指纹**（如 `A3F9-8C21`）。

### 6.2 页面与交互闭环

1. **首页（站点卡片墙）**：
   - 列出已管理的站点（管理员角色）与已绑定站点（成员角色），显示站点名（用户自定义名 > `SCANLATCH_SITE_NAME` > 主机名）与完整 `origin`（`maxLines = 1` + `basicMarquee`）、角色标签、待审红点角标（进入页面或下拉刷新时拉取各管理站点 `/admin/list` 计数，零 FCM 依赖）；搜索框占位符强制单行（`maxLines = 1` + `basicMarquee`）。
   - **成员状态同步（v2.0）**：成员角色站点显示状态徽章（已授权 / 待审批 / 已拒绝 / 已撤销 / 已拉黑 / 状态未知）。进入成员详情可查看短指纹、权限模板、有效期并「刷新状态」（`/__scanlatch/member/status`）；App 解锁后静默同步一次（跳过硬件绑定密钥），下拉刷新与进入详情时显式刷新。
   - 成员角色站点支持「移除站点」：先通过本机身份验证，再调用 `/__scanlatch/member/leave` 撤销授权或撤回待审批申请并吊销在线会话，成功后才删除本机记录与该站密钥；远端不可达或被拒签（`invalid_signature` / `origin_mismatch` / `access_denied`）时进入「仅删除本机记录」兜底（同样强制验证，并提示远端未同步撤销）。
   - 顶部常驻 **「扫一扫」** 主按钮与 **「＋ 添加站点」** 入口。
2. **添加站点（管理员设防流）**：
   - 输入站点地址 + 可选站点名称 → 自动规范化 `origin` → 生成该站专属 P-256 密钥对 + `kid` → 展示一键复制面板：`SCANLATCH_ORIGIN`、`SCANLATCH_ADMIN_KEYS`、以及一次性生成的 `SCANLATCH_SESSION_SECRET`（复制后 App 本地不留存）。
3. **扫码智能分流**：
   - 解析二维码 JSON 并规范化 `origin`，调用 `/__scanlatch/probe` 获取上下文。
   - **已绑定管理员 / 已获批成员**：弹出审批确认页，大字显示 **完整域名（含 Punycode）、4 位核对码、请求方 IP 归属地与浏览器 UA**，确认后签名提交 `/approve`。
   - **未绑定站点（首次扫码 TOFU）**：
     - 若站点为 `single` 模式 → 直接提示“该站点仅限管理员访问，已拒绝”。
     - 若站点为 `multi` 模式 → 进入 **首次信任（TOFU）确认页**，醒目展示完整域名与形近字风险提示、展示本机短指纹，用户填写备注并确认后签名提交 `/apply`。
4. **站点管理后台（管理员视图）**：
   - 顶部显示站点名与完整 `origin`（横向跑马灯），支持「重命名站点」与危险红字「删除站点」：第一次确认弹窗 → 第二次生物识别 → `POST /__scanlatch/admin/purge` 成功后删除本机 Keystore 私钥与 `SiteStore` 记录；站点不可达、密钥已轮换或被拒签（`invalid_signature` / `origin_mismatch` 等终态错误）时可选择「仅删除本机记录」兜底（同样强制身份验证）。
   - **待审批 Tab**：查看申请人备注、短指纹、IP、申请时间 → 批准（先选权限模板，可选「不绑定模板（v1 兼容放行）」→ 选择 `1 小时` / `24 小时` / `7 天` / `30 天` / `永久`）、拒绝或拉黑。
   - **已授权 Tab**：查看成员列表、剩余有效期 → 支持续期、一键即时吊销、切换权限模板；备注文字旁的编辑图标可修改成员备注（留空即清空）；「已吊销」卡片底部有危险色「删除记录」按钮（二次确认后仅删除 `status='revoked'` 的记录）。
   - **权限模板 Tab**：新建 / 编辑 / 删除模板（`allow_paths` / `deny_paths` / `methods`），被有效授权引用时显示 `active_grants` 数并拒绝删除。
   - **在线会话 Tab**：查看脱敏 `session_handle`、角色 / 成员、UA 摘要、最近活跃与到期时间 → 单会话下线或按成员全部下线。
   - **审计 Tab**：按分类（全部 / 登录 / 申请与审批 / 管理操作 / 异常拦截）游标分页加载，可单条删除、按当前筛选清理或清空全部（删除需二次确认）。

### 6.3 管理员丢手机处置 Runbook

1. 在新手机 App 中为该站点生成新管理员密钥对（新 `kid`）。
2. 在 Cloudflare 控制台将 `SCANLATCH_ADMIN_KEYS` 中的旧公钥替换为新公钥，并**同时轮换 `SCANLATCH_SESSION_SECRET`**（立即作废旧手机签发的所有浏览器会话）。
3. 登录新手机管理后台，核查已授权成员列表，吊销可疑条目。

---

## 7. 推荐仓库结构与版本验收边界

### 7.1 Monorepo 目录骨架

```text
ScanLatch/
├── SPEC.md
├── README.md
├── ENGINEERING_GUIDELINES.md
├── edge/                          # Cloudflare Workers / Pages 服务端插件
│   ├── src/
│   │   ├── index.js               # 导出 withScanLatch(handler) 与 onRequest 中间件
│   │   ├── config.js              # 环境变量校验与 Fail-Closed
│   │   ├── crypto.js              # ECDSA P-256 验签、HMAC、规范化载荷
│   │   ├── origin.js              # Origin 规范化
│   │   ├── path-policy.js         # v2.0 路径 / 方法规则校验与匹配
│   │   ├── protocol.js            # v2.0 action 名、审计事件与分类
│   │   ├── db.js                  # D1 Schema、ensureSchema()、强制 origin 隔离封装
│   │   ├── routes.js              # /__scanlatch/* 全套端点实现
│   │   ├── webhook.js             # SSRF 防护与异步通知
│   │   ├── ui.js                  # 内置单文件扫码页 HTML（零外链）
│   │   └── ui-policy.js           # v2.0 403 权限不足页
│   ├── migrations/0001_init.sql
│   ├── migrations/0002_v2_policies.sql
│   └── tests/                     # 协议、签名向量、并发与旁路单测
├── android/                       # Kotlin + Jetpack Compose 原生客户端
│   └── src/main/java/com/scanlatch/app/
│       ├── crypto/                # Keystore P-256、DER→r||s、短指纹
│       ├── data/                  # 站点存储、API 客户端、时钟校准、模板规则
│       └── ui/                    # 站点卡片墙、扫码器、TOFU、审批台、模板 / 会话 / 审计
├── scripts/                       # 构建与向量脚本（build-demo-worker 等）
├── tools/                         # 离线拼接页与内联 acorn
└── vectors/
    └── SCANLATCH_TEST_VECTORS.json  # 双端共享 ECDSA / 载荷 / 指纹测试向量
```

### 7.2 v2.0 验收边界

- **v1 必过验收（持续保持）**：
  - 双端通过 `SCANLATCH_TEST_VECTORS.json`（含 `DER → r || s` 与规范化签名载荷逐字节一致）。
  - Fail-Closed 全覆盖（缺变量、公钥非法、D1 异常、预览域名旁路均拒绝）。
  - 浏览器绑定 Cookie 阻断跨浏览器抢领；`challenge` 原子一次性消费。
  - 吊销成员后，其已登录浏览器下一次请求立即返回 `401` / 重定向扫码页。
  - 多管理员并发审批同一申请，仅首个事务生效，后者返回 `409`。
  - `single` / `multi` 模式切换、新成员 TOFU 首次扫码申请与短指纹核对跑通。
- **v2.0 已交付**：
  - 权限模板（`__scanlatch_policies`、`admin_policy_*`、`admin_grant_policy`、`SCANLATCH_ADMIN_ONLY_PATHS`、403 权限不足页）。
  - 在线会话（16 位 hex `session_handle`、`admin_session_list` / `admin_session_revoke`、`last_seen_at` 5 分钟节流）。
  - 成员自助：`member_status` 状态同步、`member_leave` 主动退出 / 撤回申请；管理员修改备注（`admin_grant_remark`）与删除已吊销记录（`admin_grant_delete`）。
  - 手机本机浏览器 Deep Link 唤起 App（仅 Android 移动端浏览器展示按钮，仍须本机确认）、桌面快捷方式与下拉磁贴、备用管理员配对助手。
- **仍未实现 / 未纳入 v2.0**：机器 / CI 限路径服务令牌（Service Token）、站点分组与可选 Cloudflare Turnstile 集成。
