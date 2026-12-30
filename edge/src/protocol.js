/**
 * Shared audit-log protocol constants: signed action names, filter categories
 * and paging limits. Dependency-free so db.js, routes.js and tests agree on
 * one definition (bundled into the paste-ready artifacts automatically).
 */

export const AUDIT_LIST_ACTION = "admin_audit_list";
export const AUDIT_DELETE_ACTION = "admin_audit_delete";

export const AUDIT_LIST_PATH = "/__scanlatch/admin/audit";
export const AUDIT_DELETE_PATH = "/__scanlatch/admin/audit/delete";

/* ---------------------- v2: policy templates & sessions ------------------- */

export const POLICY_LIST_ACTION = "admin_policy_list";
export const POLICY_UPSERT_ACTION = "admin_policy_upsert";
export const POLICY_DELETE_ACTION = "admin_policy_delete";
export const SESSION_LIST_ACTION = "admin_session_list";
export const SESSION_REVOKE_ACTION = "admin_session_revoke";
export const GRANT_POLICY_ACTION = "admin_grant_policy";

export const POLICY_LIST_PATH = "/__scanlatch/admin/policy/list";
export const POLICY_UPSERT_PATH = "/__scanlatch/admin/policy/upsert";
export const POLICY_DELETE_PATH = "/__scanlatch/admin/policy/delete";
export const SESSION_LIST_PATH = "/__scanlatch/admin/session/list";
export const SESSION_REVOKE_PATH = "/__scanlatch/admin/session/revoke";
export const GRANT_POLICY_PATH = "/__scanlatch/admin/grant/policy";

/* ---------------------- v2: granted-member list maintenance ---------------- */

/** Admin edits the remark of a grant (mirrored to its request row). */
export const GRANT_REMARK_ACTION = "admin_grant_remark";
/** Admin deletes one REVOKED grant row (active -> 409, blocked -> 409). */
export const GRANT_DELETE_ACTION = "admin_grant_delete";

export const GRANT_REMARK_PATH = "/__scanlatch/admin/grant/remark";
export const GRANT_DELETE_PATH = "/__scanlatch/admin/grant/delete";

/* ------------------------- v2: member self-service ------------------------ */

/**
 * Hardware-signed member endpoints. They reuse the 15-line scanlatch-v1
 * envelope (same buildPayload fields) with their own action + apiPath domain.
 */
export const MEMBER_STATUS_ACTION = "member_status";
export const MEMBER_LEAVE_ACTION = "member_leave";

export const MEMBER_STATUS_PATH = "/__scanlatch/member/status";
export const MEMBER_LEAVE_PATH = "/__scanlatch/member/leave";

/** New v2 audit event types written into the existing __scanlatch_audit table. */
export const POLICY_UPSERTED_EVENT = "policy_upserted";
export const POLICY_DELETED_EVENT = "policy_deleted";
export const SESSION_REVOKED_EVENT = "session_revoked";
export const MEMBER_LEFT_EVENT = "member_left";
export const MEMBER_APPLY_WITHDRAWN_EVENT = "member_apply_withdrawn";
export const GRANT_REMARK_UPDATED_EVENT = "grant_remark_updated";
export const GRANT_DELETED_EVENT = "grant_deleted";

export const AUDIT_CATEGORIES = Object.freeze(["all", "login", "access", "admin", "security"]);

export const AUDIT_PAGE_DEFAULT_LIMIT = 30;
export const AUDIT_PAGE_MAX_LIMIT = 100;
export const AUDIT_DELETE_MAX_IDS = 100;

/**
 * Event types owned by an explicit category. `security` is the complement:
 * every event type not listed here (revocations, denials, unknown events).
 */
const CATEGORY_EVENT_TYPES = Object.freeze({
  login: Object.freeze(["challenge_issued", "approval_submitted", "session_issued"]),
  access: Object.freeze(["access_applied", "grant_decided", MEMBER_LEFT_EVENT, MEMBER_APPLY_WITHDRAWN_EVENT]),
  admin: Object.freeze([
    "site_purged",
    "policy_upserted",
    "policy_deleted",
    GRANT_REMARK_UPDATED_EVENT,
    GRANT_DELETED_EVENT,
  ]),
  // session_revoked is an explicit security event (admin single-session kick,
  // member revoke, logout). Unknown event types also fall into `security`.
  security: Object.freeze(["session_revoked"]),
});

export function isAuditCategory(value) {
  return typeof value === "string" && AUDIT_CATEGORIES.includes(value);
}

/**
 * SQL predicate fragment (without "AND") for a category, with bound params.
 * Category strings are validated against the fixed catalogue before use.
 */
export function auditCategoryPredicate(category) {
  if (category === undefined || category === null || category === "all") {
    return { sql: "1 = 1", params: [] };
  }
  if (category === "security") {
    const known = [
      ...CATEGORY_EVENT_TYPES.login,
      ...CATEGORY_EVENT_TYPES.access,
      ...CATEGORY_EVENT_TYPES.admin,
      ...CATEGORY_EVENT_TYPES.security,
    ];
    const explicit = CATEGORY_EVENT_TYPES.security;
    return {
      sql: `(event_type IN (${explicit.map(() => "?").join(", ")}) OR event_type NOT IN (${known.map(() => "?").join(", ")}))`,
      params: [...explicit, ...known],
    };
  }
  const list = CATEGORY_EVENT_TYPES[category];
  if (!list) return { sql: "1 = 0", params: [] };
  return { sql: `event_type IN (${list.map(() => "?").join(", ")})`, params: [...list] };
}
