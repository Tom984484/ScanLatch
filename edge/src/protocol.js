/**
 * Shared audit-log protocol constants: signed action names, filter categories
 * and paging limits. Dependency-free so db.js, routes.js and tests agree on
 * one definition (bundled into the paste-ready artifacts automatically).
 */

export const AUDIT_LIST_ACTION = "admin_audit_list";
export const AUDIT_DELETE_ACTION = "admin_audit_delete";

export const AUDIT_LIST_PATH = "/__scanlatch/admin/audit";
export const AUDIT_DELETE_PATH = "/__scanlatch/admin/audit/delete";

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
  access: Object.freeze(["access_applied", "grant_decided"]),
  admin: Object.freeze(["site_purged"]),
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
    ];
    return {
      sql: `event_type NOT IN (${known.map(() => "?").join(", ")})`,
      params: known,
    };
  }
  const list = CATEGORY_EVENT_TYPES[category];
  if (!list) return { sql: "1 = 0", params: [] };
  return { sql: `event_type IN (${list.map(() => "?").join(", ")})`, params: [...list] };
}
