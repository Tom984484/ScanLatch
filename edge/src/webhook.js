/**
 * Optional notification webhook with SSRF guardrails.
 * Only public HTTPS endpoints are accepted; redirects are never followed and
 * the caller runs this asynchronously so notification failure cannot block
 * authentication or approval.
 */

function parseIPv4(host) {
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return null;
  const parts = host.split(".").map(Number);
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts;
}

function isPrivateIPv4(parts) {
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function expandIPv6(raw) {
  let host = raw.toLowerCase();
  const zone = host.indexOf("%");
  if (zone !== -1) host = host.slice(0, zone);
  // Convert an embedded dotted-quad tail into two hextets.
  const lastColon = host.lastIndexOf(":");
  if (lastColon !== -1 && host.slice(lastColon + 1).includes(".")) {
    const v4 = parseIPv4(host.slice(lastColon + 1));
    if (!v4) return null;
    host = `${host.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = host.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 2 && missing < 1)) return null;
  const groups = [...left, ...Array(missing).fill("0"), ...right].map((g) => Number.parseInt(g || "0", 16));
  if (groups.length !== 8 || groups.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function isPrivateIPv6(groups) {
  if (groups.every((g) => g === 0)) return true; // ::
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true; // ::1
  if ((groups[0] & 0xfe00) === 0xfc00) return true; // unique local
  if ((groups[0] & 0xffc0) === 0xfe80) return true; // link-local
  if ((groups[0] & 0xff00) === 0xff00) return true; // multicast
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true; // documentation
  if (groups[0] === 0x2001 && groups[1] === 0x0000) return true; // Teredo / special
  if (groups[0] === 0x2002) return true; // 6to4
  if (groups[0] === 0x0064 && groups[1] === 0xff9b) return true; // NAT64
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
  const firstFiveZero = groups.slice(0, 5).every((g) => g === 0);
  if (firstFiveZero && (groups[5] === 0xffff || groups[5] === 0)) {
    const mapped = [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff];
    // :: and ::1 were handled above, so a zero-compatible address maps into IPv4.
    return isPrivateIPv4(mapped);
  }
  return false;
}

function isPrivateHostname(host) {
  const lower = host.toLowerCase().replace(/\.$/, "");
  if (!lower) return true;
  if (lower === "localhost" || lower.endsWith(".localhost")) return true;
  if (lower.endsWith(".local") || lower.endsWith(".internal") || lower.endsWith(".lan")) return true;
  if (lower.endsWith(".home.arpa") || lower.endsWith(".localdomain")) return true;
  if (lower.endsWith(".test") || lower.endsWith(".invalid") || lower.endsWith(".example")) return true;
  if (lower.endsWith(".onion")) return true;
  if (lower === "metadata" || lower === "metadata.google.internal") return true;
  if (!lower.includes(".")) return true; // single-label internal names
  return false;
}

/** Returns true only for an HTTPS URL pointing to an obviously public endpoint. */
export function isSafeWebhookUrl(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) return false;
  if (/[\u0000-\u0020\u007f]/.test(raw)) return false;
  let url;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  if (url.username !== "" || url.password !== "") return false;
  if (url.port !== "" && url.port !== "443") return false;

  let host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (!host) return false;

  if (host.includes(":")) {
    const groups = expandIPv6(host);
    return groups !== null && !isPrivateIPv6(groups);
  }
  const v4 = parseIPv4(host);
  if (v4) return !isPrivateIPv4(v4);
  return !isPrivateHostname(host);
}

export async function sendWebhook(rawUrl, text, options = {}) {
  if (!isSafeWebhookUrl(rawUrl)) return false;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") return false;
  const timeoutMs = Math.max(500, Math.min(Number(options.timeoutMs) || 4000, 5000));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(rawUrl, {
      method: "POST",
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "user-agent": "ScanLatch-Webhook/1.0",
      },
      body: String(text ?? "").slice(0, 2000),
      redirect: "manual",
      signal: controller.signal,
    });
    try {
      await response.body?.cancel?.();
    } catch {
      // Body cancellation is best-effort only.
    }
    return Boolean(response.status >= 200 && response.status < 300);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export function buildApplyNotification({ origin, fingerprint, remark, createdAt }) {
  const safeRemark = String(remark ?? "").replace(/[\r\n\t\u0000-\u001f\u007f]/g, " ").slice(0, 100);
  return [
    "ScanLatch: 有新的站点访问申请等待审批",
    `站点: ${origin}`,
    `设备短指纹: ${fingerprint}`,
    `备注: ${safeRemark || "(无)"}`,
    `时间(UTC): ${new Date(createdAt).toISOString()}`,
  ].join("\n");
}

function safeNoticeRemark(remark) {
  return String(remark ?? "").replace(/[\r\n\t\u0000-\u001f\u007f]/g, " ").slice(0, 100);
}

/**
 * Member-initiated leave / application withdrawal notification.
 * `priorStatus` is "active" (leaving an authorized site) or "pending"
 * (withdrawing a request that is still in the admin queue).
 */
export function buildMemberLeaveNotification({ origin, priorStatus, fingerprint, remark, at }) {
  const safeRemark = safeNoticeRemark(remark);
  const kind = priorStatus === "pending" ? "撤回待审批申请" : "主动退出站点";
  const priorLabel = priorStatus === "pending" ? "pending（待审批）" : "active（已授权）";
  return [
    "ScanLatch: 成员主动退出站点 / 撤回申请通知",
    `类型: ${kind}`,
    `站点: ${origin}`,
    `退前状态: ${priorLabel}`,
    `设备短指纹: ${fingerprint}`,
    `备注: ${safeRemark || "(无)"}`,
    `时间(UTC): ${new Date(at).toISOString()}`,
  ].join("\n");
}

/** Member-initiated browser logout notification (never includes raw session_id). */
export function buildMemberLogoutNotification({ origin, memberId, sessionHandle, ip, at }) {
  return [
    "ScanLatch: 成员主动退出登录",
    `站点: ${origin}`,
    `成员 ID: ${memberId}`,
    `会话句柄: ${sessionHandle}`,
    `IP: ${ip || "(未知)"}`,
    `时间(UTC): ${new Date(at).toISOString()}`,
  ].join("\n");
}
