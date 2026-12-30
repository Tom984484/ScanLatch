import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { __dirname, ROOT } from "./helpers/test-helpers.mjs";
import {
  rulePathHitsPrefix,
  urlToPath,
  validatePathRules,
  validateRulePath,
  validateRulePathList,
  validateRulePublicList,
} from "../../scripts/worker-merger-core.mjs";
import {
  matchesPathPrefix,
  parseCommaPaths,
  parseMethodPathList,
  validatePath,
  validatePolicyPaths,
} from "../src/path-policy.js";
import { parsePublicPaths } from "../src/origin.js";

test("merger path helper: urlToPath extracts the raw path and flags query/fragment", () => {
  assert.equal(urlToPath("https://panel.example.com/admin/users?tab=1#top").path, "/admin/users");
  assert.equal(urlToPath("https://panel.example.com/admin/users?tab=1#top").hadQuery, true);
  assert.equal(urlToPath("https://panel.example.com/admin/users?tab=1#top").hadFragment, true);
  assert.equal(urlToPath("https://panel.example.com").path, "/");
  assert.equal(urlToPath("https://panel.example.com?x=1").path, "/");
  assert.equal(urlToPath("GET https://panel.example.com/a/b?c=1").path, "/a/b");
  assert.equal(urlToPath("/admin/%2e%2e/x").path, "/admin/%2e%2e/x", "never decodes");
  assert.equal(urlToPath("admin/users").path, "/admin/users");
  assert.equal(urlToPath("   ").ok, false);
  assert.equal(urlToPath("").ok, false);
});

test("merger path helper: per-list validation mirrors the Worker fail-closed rules", () => {
  const protect = validateRulePathList("/admin/ , /api/admin,");
  assert.equal(protect.ok, false);
  assert.deepEqual(protect.paths, ["/admin", "/api/admin"]);
  assert.equal(protect.errors[0].reason, "empty_entry");

  // The pitfalls the page must catch.
  assert.equal(validateRulePathList("admin").errors[0].reason, "missing_slash");
  assert.equal(validateRulePathList("GET:/admin").errors[0].reason, "method_prefix_not_allowed");
  assert.equal(validateRulePathList("/admin?x=1").errors[0].reason, "query_or_fragment");
  assert.equal(validateRulePathList("/admin#frag").errors[0].reason, "query_or_fragment");
  assert.equal(validateRulePathList("/a//b").errors[0].reason, "invalid_path");
  assert.equal(validateRulePathList("/a/../b").errors[0].reason, "dotdot");
  assert.equal(validateRulePathList("/%2e%2e/x").errors[0].reason, "invalid_path");
  assert.equal(validateRulePathList("/%2fadmin").errors[0].reason, "invalid_path");
  assert.equal(validateRulePathList("/a%25b").errors[0].reason, "invalid_path");
  assert.equal(validateRulePathList("/a\\b").errors[0].reason, "invalid_path");
  assert.equal(validateRulePathList("/a\u0000b").errors[0].reason, "control_char");
  assert.equal(validateRulePathList("  ").empty, true);
  assert.equal(validateRulePathList(null).empty, true);
  assert.equal(validateRulePathList(undefined).empty, true);
  assert.equal(validateRulePathList(42).errors[0].reason, "not_text");
  assert.equal(validateRulePublicList(null).empty, true);
  assert.equal(validateRulePublicList(42).errors[0].reason, "not_text");

  const pub = validateRulePublicList("GET:/health, post:/x, FETCH:/x, GET:/a?b=1, /x, GET:relative, GET:/%2f");
  assert.equal(pub.ok, false);
  assert.deepEqual(pub.entries, [{ method: "GET", path: "/health" }, { method: "POST", path: "/x" }]);
  const reasons = pub.errors.map((e) => e.reason);
  for (const reason of ["invalid_method", "query_or_fragment", "missing_method", "missing_slash", "invalid_path"]) {
    assert.ok(reasons.includes(reason), `missing reason ${reason}`);
  }
});

test("merger path helper: combined validation reports PUBLIC x ADMIN_ONLY conflicts and passes clean input", () => {
  const clean = validatePathRules({
    protectPaths: "/admin,/api/admin",
    publicPaths: "GET:/health, GET:/assets/logo.png",
    adminOnlyPaths: "/admin",
  });
  assert.equal(clean.ok, true, JSON.stringify(clean.messages));
  assert.deepEqual(clean.protect.paths, ["/admin", "/api/admin"]);
  assert.deepEqual(clean.adminOnly.paths, ["/admin"]);
  assert.equal(clean.conflicts.length, 0);

  const conflict = validatePathRules({
    protectPaths: "",
    publicPaths: "GET:/admin/open, GET:/health",
    adminOnlyPaths: "/admin",
  });
  assert.equal(conflict.ok, false);
  assert.equal(conflict.conflicts.length, 1);
  assert.equal(conflict.conflicts[0].publicEntry, "GET:/admin/open");
  assert.ok(conflict.messages.some((m) => m.includes("conflicting_path_config")));

  const encodedConflict = validatePathRules({
    publicPaths: "GET:/%61dmin/open",
    adminOnlyPaths: "/admin",
  });
  assert.equal(encodedConflict.ok, false, "percent-encoded public entry still conflicts");

  const invalidBoth = validatePathRules({
    protectPaths: "admin",
    publicPaths: "GET:/x?y=1",
    adminOnlyPaths: "/admin?x=1",
  });
  assert.equal(invalidBoth.ok, false);
  assert.equal(invalidBoth.messages.length, 3);
});

test("merger path helper stays in lock-step with edge/src/path-policy.js", () => {
  const corpus = [
    "/admin", "/admin/users", "/administrator", "/ADMIN/x", "/api/admin", "/",
    "/%61dmin", "/%61dmin/users", "/%61dministrator", "/a%20b", "/docs/%E4%B8%AD%E6%96%87",
    "/a//b", "/a/../b", "/%2e%2e/x", "/%2fadmin", "/%5c", "/a%00b", "/a?b", "/a#b", "/a%25b",
    "admin", "/a\\b", "/a/./b",
  ];
  for (const value of corpus) {
    assert.equal(validateRulePath(value) !== null, validatePath(value) !== null, `validatePath parity: ${value}`);
  }
  const prefixes = ["/admin", "/%61dmin", "/api/admin", "/"];
  for (const value of corpus) {
    for (const prefix of prefixes) {
      assert.equal(
        rulePathHitsPrefix(value, [prefix]),
        matchesPathPrefix(value, [prefix]),
        `prefix parity: ${value} vs ${prefix}`,
      );
    }
  }
});

test("runtime and offline path-rule validators agree on method case and pure-path colons", () => {
  const publicInputs = [
    "GET:/health",
    "post:/webhook",
    "Post:/x, get:/y",
    "FETCH:/bad",
    "/no-method",
    "GET:relative",
    "GET:/a?b=1",
    "GET:/%2f",
    "GET:/a:b",
    "",
  ];
  for (const input of publicInputs) {
    const runtime = parseMethodPathList(input);
    const offline = validateRulePublicList(input);
    assert.equal(offline.ok, runtime.errors.length === 0, `public validity parity: ${input}`);
    assert.deepEqual(offline.entries, runtime.entries, `public normalization parity: ${input}`);
  }
  assert.deepEqual(validateRulePublicList("post:/webhook").entries, [{ method: "POST", path: "/webhook" }]);
  assert.equal(parseMethodPathList("get:/x").entries[0].method, "GET");
  assert.equal(parsePublicPaths("post:/x").has("POST:/x"), true, "runtime PUBLIC_PATHS normalizes method case");

  const pureInputs = [
    "/admin, /api/admin/",
    "/a:b",
    "GET:/admin",
    "admin",
    "/a?b=1",
    "/a#f",
    "/a/../b",
    "/a//b",
    "/%2fadmin",
    "/a\\b",
    "",
  ];
  for (const input of pureInputs) {
    let runtimeOk = true;
    let runtimePaths = [];
    try {
      runtimePaths = [...(parseCommaPaths(input) ?? [])];
    } catch {
      runtimeOk = false;
    }
    const offline = validateRulePathList(input);
    assert.equal(offline.ok, runtimeOk, `pure-path validity parity: ${input}`);
    if (runtimeOk) assert.deepEqual(offline.paths, runtimePaths, `pure-path normalization parity: ${input}`);
  }
  // Colon is forbidden in pure path prefixes on BOTH sides (policy templates too).
  assert.equal(validateRulePathList("/a:b").errors[0].reason, "colon_not_allowed");
  assert.throws(() => parseCommaPaths("/a:b", { code: "invalid_admin_only_paths" }));
  assert.equal(validatePolicyPaths(["/a:b"]).ok, false);
});

test("merger page inlines the path-rule panel and exposes it without any external asset", () => {
  const html = readFileSync(resolve(ROOT, "tools/scanlatch-worker-merger.html"), "utf8");
  assert.ok(html.includes("路径规则校验与转换"), "collapsible panel present in the generated page");
  assert.ok(html.includes('id="rulesProtect"') && html.includes('id="rulesPublic"') && html.includes('id="rulesAdminOnly"'));
  assert.ok(html.includes("SCANLATCH_ADMIN_ONLY_PATHS"));
  assert.ok(html.includes("validatePathRules"), "the shared module is inlined");
  assert.ok(html.includes("<details class=\"panel rules\""));
  const template = readFileSync(resolve(ROOT, "scripts/worker-merger.template.html"), "utf8");
  assert.ok(template.includes("路径规则校验与转换"));
  assert.ok(!/<script\b[^>]*\bsrc\s*=/i.test(html), "no external scripts");
  for (const tag of html.match(/<link\b[^>]*>/gi) ?? []) {
    assert.match(tag, /href="data:image\/svg\+xml,/i, "only the inline favicon link");
  }
  void __dirname;
});
