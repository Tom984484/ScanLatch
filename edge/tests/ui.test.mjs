import test from "node:test";
import assert from "node:assert/strict";
import { renderScannerPage, shouldOfferAppDeepLink } from "../src/ui.js";
import { FAVICON_DATA_URI, FAVICON_SVG, MARK_VIEWBOX } from "../src/brand.js";
import { onRequest } from "../src/index.js";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  createKeyIdentity,
  loadSchema,
  makeCtx,
  makeEnv,
  requestHeaders,
} from "./helpers/test-helpers.mjs";

const admin = await createKeyIdentity("admin-ui");

test("scanner page is self-contained and the embedded QR encoder produces a real symbol", () => {
  const html = renderScannerPage({ origin: ORIGIN, next: "/dashboard?tab=2" });
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  assert.equal(linkTags.length, 1, "the inline brand favicon is the only <link>");
  assert.ok(linkTags[0].startsWith('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,'));
  // Only resource-loading attributes count as external dependencies; the footer's static <a href> links are navigation, not loads.
  assert.ok(!/<(?:script|link|img|iframe|source|video|audio|embed|object|track)\b[^>]*\b(?:src|href)\s*=\s*["']https?:\/\//i.test(html));
  assert.ok(!/@import\b/i.test(html));
  assert.ok(!/url\(\s*["']?https?:/i.test(html));
  assert.ok(html.includes('var ORIGIN = "https://panel.example.com";'));
  assert.ok(html.includes('var NEXT = "/dashboard?tab=2";'));
  assert.ok(html.includes('var SITE_NAME = "";'));
  assert.ok(!html.includes("__ORIGIN_JSON__") && !html.includes("__NEXT_JSON__"));
  // Minimal page: brand logo, site name placeholder, QR, 4-digit code and one short status line.
  assert.ok(html.includes('id="site-name"'), "site name slot is rendered");
  assert.ok(!html.includes("__SITE_NAME_JSON__"));
  assert.ok(html.includes("请使用扫闩 App 扫码"));
  assert.ok(!html.includes("一次性浏览器访问请求") && !html.includes("One scan, one latch"));
  const named = renderScannerPage({ origin: ORIGIN, siteName: 'Ops "A" </script><img src=x>' });
  assert.ok(named.includes('var SITE_NAME = "Ops \\"A\\" \\u003c/script\\u003e\\u003cimg src=x\\u003e";'), "site name is JSON-escaped for the inline script");
  assert.ok(!named.includes("</script><img"));
  // Brand: inline (no external asset) mark + brand palette for both colour schemes.
  assert.ok(html.includes('class="brandlogo"'), "header carries the inline brand logo");
  assert.ok(html.includes('class="sl-c1"') && html.includes('class="sl-lock"'), "inline mark uses themeable classes");
  assert.ok(!/src\s*=\s*["'][^"']*logo/i.test(html), "logo must be inline, not an external image");
  assert.ok(html.includes("--accent:#5a9bff"), "dark-scheme brand accent");
  assert.ok(html.includes("--accent:#0157f7"), "light-scheme brand accent");
  assert.ok(html.includes("@media (prefers-color-scheme: light)"));

  const scripts = html.split("<script>").slice(1).map((part) => part.split("</script>")[0]);
  assert.equal(scripts.length, 2);
  // QR hardening: error correction forced to H, centre logo footprint kept at 18%-22%.
  assert.match(scripts[1], /var QR_ECC = qrcodegen\.QrCode\.Ecc\.HIGH;/);
  assert.ok(scripts[1].includes('code === "invalid_admin_only_paths"'));
  assert.ok(scripts[1].includes('code === "conflicting_path_config"'));
  assert.ok(scripts[1].includes('code === "schema_migration_failed"'));
  assert.match(scripts[1], /encodeText\(text, QR_ECC\)/);
  const ratioMatch = /var QR_LOGO_RATIO = ([0-9.]+);/.exec(scripts[1]);
  assert.ok(ratioMatch, "QR_LOGO_RATIO must be a literal in the page script");
  const ratio = Number(ratioMatch[1]);
  assert.ok(ratio >= 0.18 && ratio <= 0.22, `QR centre logo ratio ${ratio} must stay within 18%-22%`);
  assert.ok(scripts[1].includes("drawCenterMark("), "centre brand mark is drawn on the QR canvas");
  assert.ok(scripts[1].includes('ctx.fillStyle = "#ffffff"'), "QR keeps a pure white plate in both themes");
  assert.ok(scripts[1].includes('ctx.fillStyle = "#021737"'), "QR modules stay dark navy on white");
  // First script is the vendored QR encoder; evaluate it only to obtain a QR.
  const qr = new Function(
    `${scripts[0]}\nreturn qrcodegen.QrCode.encodeText(arguments[0], qrcodegen.QrCode.Ecc.MEDIUM);`,
  )(JSON.stringify({ v: 1, origin: ORIGIN, sid: "A".repeat(22), code: "48-92", exp: 1766930400000 }));
  assert.ok(qr.size >= 21);
  const qrHigh = new Function(
    `${scripts[0]}\nreturn qrcodegen.QrCode.encodeText(arguments[0], qrcodegen.QrCode.Ecc.HIGH);`,
  )(JSON.stringify({ v: 1, origin: ORIGIN, sid: "A".repeat(22), code: "48-92", exp: 1766930400000 }));
  assert.ok(qrHigh.size >= qr.size, "ECC H symbol is at least as large as the MEDIUM one");
  assert.equal(qrHigh.errorCorrectionLevel.ordinal, 3, "level H ordinal");
  let dark = 0;
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) if (qr.getModule(x, y)) dark += 1;
  }
  assert.ok(dark > qr.size, "QR must contain dark modules");

  // The page script itself parses and references only same-origin endpoints.
  new Function(scripts[1]);
  assert.ok(scripts[1].includes('"/__scanlatch/challenge"'));
  assert.ok(scripts[1].includes('"/__scanlatch/poll"'));
  const withoutConfiguredOrigin = scripts[1].replace('var ORIGIN = "https://panel.example.com";', "");
  assert.ok(!/https?:\/\//.test(withoutConfiguredOrigin), "page JS contains no external URLs");
});

test("renderScannerPage: $-sequences in the payload are inserted literally (no String.replace patterns)", () => {
  // "$'" inserts the template tail, "$`" the head and "$$" a single "$" when a
  // string replacement is used; a callback keeps every payload byte intact.
  const trickyNext = "/dash?q=$'$$$`$&$1";
  const trickyName = "Ops $$ $' $` $&";
  const lit = (v) => JSON.stringify(v)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");
  const html = renderScannerPage({ origin: ORIGIN, next: trickyNext, siteName: trickyName });
  assert.ok(html.startsWith("<!doctype html>"), "page head intact");
  assert.ok(html.endsWith("</html>"), "page tail intact");
  assert.ok(html.includes(`var NEXT = ${lit(trickyNext)};`), "next payload is byte-exact");
  assert.ok(
    html.includes(`var SITE_NAME = ${lit(trickyName)};`),
    "site name payload is byte-exact",
  );
  assert.equal(html.split("<script>").length - 1, 2, "no duplicated template blocks from $' / $`");
  // The inline page script still parses after the payload is spliced in.
  const scripts = html.split("<script>").slice(1).map((part) => part.split("</script>")[0]);
  new Function(scripts[1]);
});

test("renderScannerPage: a payload that contains another placeholder token is not re-substituted", () => {
  const next = "/docs?q=__SITE_NAME_JSON__";
  const html = renderScannerPage({ origin: ORIGIN, next, siteName: "Ops" });
  assert.ok(html.includes(`var NEXT = ${JSON.stringify(next)};`), "next keeps the literal placeholder text");
  assert.ok(html.includes('var SITE_NAME = "Ops";'), "site name placeholder is still filled from its own value");
  assert.equal(html.split("__SITE_NAME_JSON__").length - 1, 1, "the token survives only inside NEXT");
  // The inline page script must still be valid JavaScript after substitution.
  const scripts = html.split("<script>").slice(1).map((part) => part.split("</script>")[0]);
  assert.equal(scripts.length, 2);
  new Function(scripts[1]);
  assert.ok(scripts[1].includes(JSON.stringify(next)), "script carries the exact next literal");
});

test("scanner page countdown is calibrated against serverNow (clockOffset)", () => {
  const html = renderScannerPage({ origin: ORIGIN });
  const scripts = html.split("<script>").slice(1).map((part) => part.split("</script>")[0]);
  const page = scripts[1];
  assert.match(page, /var clockOffset = 0;/);
  assert.match(page, /var left = Math\.max\(0, expiresAt - \(Date\.now\(\) \+ clockOffset\)\);/);
  assert.ok(
    page.includes("clockOffset = typeof data.serverNow === \"number\" ? data.serverNow - Date.now() : 0;"),
    "refreshQr calibrates the local clock against the challenge serverNow",
  );
  // serverNow is part of the challenge response contract.
  assert.ok(page.includes("clockOffset"));
});

test("scanner page embeds a self-contained inline SVG brand favicon (data URI, no external request)", () => {
  const html = renderScannerPage({ origin: ORIGIN, next: "/dashboard" });
  const match = /<link rel="icon" type="image\/svg\+xml" href="(data:image\/svg\+xml,[^"]+)">/.exec(html);
  assert.ok(match, "inline favicon link is present in <head>");
  assert.equal(match[1], FAVICON_DATA_URI, "the favicon is the exported FAVICON_DATA_URI");
  assert.ok(match[1].startsWith("data:image/svg+xml,%3Csvg"), "favicon is an encoded inline SVG");
  const svg = decodeURIComponent(match[1].slice("data:image/svg+xml,".length));
  assert.equal(svg, FAVICON_SVG, "the favicon is exactly the exported FAVICON_SVG");
  assert.ok(svg.includes('xmlns="http://www.w3.org/2000/svg"'), "favicon declares its own SVG namespace");
  assert.ok(
    svg.includes(`viewBox="${MARK_VIEWBOX.x} ${MARK_VIEWBOX.y} ${MARK_VIEWBOX.size} ${MARK_VIEWBOX.size}"`),
    "favicon keeps the square brand viewBox",
  );
  // Self-contained colours: literal hex fills on every path; no page CSS classes / vars.
  const fills = [...svg.matchAll(/fill="(#[0-9a-fA-F]{3,8})"/g)].map((m) => m[1].toUpperCase());
  assert.ok(fills.length >= 9, "every favicon path carries a literal hex fill");
  for (const hex of ["#0198FC", "#0157F7", "#0B3FC4", "#FFFFFF"]) {
    assert.ok(fills.includes(hex), `favicon bakes in the brand fill ${hex}`);
  }
  assert.ok(!/class="sl-/.test(svg), "favicon does not depend on page-level .sl-* classes");
  assert.ok(!/var\(--/.test(svg), "favicon does not depend on CSS custom properties");
  assert.ok(html.indexOf(match[0]) < html.indexOf("</head>"), "link lives inside <head>");
  assert.ok(!html.includes("favicon.ico"), "the page does not touch the site's /favicon.ico route");
});

test("scanner page offers the scanlatch:// deep-link button only to Android mobile browsers", () => {
  const html = renderScannerPage({ origin: ORIGIN });
  const scripts = html.split("<script>").slice(1).map((part) => part.split("</script>")[0]);
  assert.match(html, /<a id="btn-open-app" class="btn-ghost hidden"/, "the button starts hidden in the markup");
  assert.ok(
    scripts[1].includes('var isAndroid = /Android/i.test(navigator.userAgent || "");'),
    "setDeepLink checks the UA for Android",
  );
  assert.ok(
    scripts[1].includes('if(!isAndroid){ link.classList.add("hidden"); return; }'),
    "non-Android browsers keep the button hidden and never receive the deep link",
  );
  assert.ok(
    scripts[1].indexOf('link.classList.remove("hidden")') > scripts[1].indexOf('var isAndroid'),
    "the button is shown only after the Android guard",
  );
  assert.equal(
    shouldOfferAppDeepLink("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"),
    true,
  );
  assert.equal(
    shouldOfferAppDeepLink("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"),
    false,
    "desktop Chrome stays hidden",
  );
  assert.equal(
    shouldOfferAppDeepLink("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"),
    false,
    "desktop Safari stays hidden",
  );
  assert.equal(
    shouldOfferAppDeepLink("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"),
    false,
    "non-Android mobile browsers stay hidden",
  );
  assert.equal(shouldOfferAppDeepLink(undefined), false);
  assert.equal(shouldOfferAppDeepLink(""), false);
});

test("scanner page footer links to the client download and the GitHub repository", () => {
  const html = renderScannerPage({ origin: ORIGIN });
  const footer = /<footer class="gfoot">([\s\S]*?)<\/footer>/.exec(html);
  assert.ok(footer, "footer exists under the gate card");
  assert.ok(html.indexOf("</main>") < html.indexOf('<footer class="gfoot">'), "footer sits below the card");
  assert.equal(footer[1].match(/<a\b/g)?.length, 2, "exactly two links");
  assert.ok(
    footer[1].includes(
      '<a href="https://github.com/Tom984484/ScanLatch/releases" target="_blank" rel="noopener noreferrer">下载客户端</a>',
    ),
  );
  assert.ok(
    footer[1].includes(
      '<a href="https://github.com/Tom984484/ScanLatch" target="_blank" rel="noopener noreferrer">GitHub</a>',
    ),
  );
  assert.ok(footer[1].includes("</a> · <a"), "the two links are separated by ·");
  assert.equal(footer[1].replace(/<[^>]+>/g, "").trim(), "下载客户端 · GitHub", "no extra footer text");
});

test("Pages onRequest(context): forwards authenticated context.next(request), serves scanner page when unauthenticated", async () => {
  const db = new MockD1();
  db.exec(loadSchema());
  const env = makeEnv(db, { SCANLATCH_ADMIN_KEYS: admin.spki, SCANLATCH_MODE: "single" });
  const { ctx } = makeCtx();
  let forwardedRequest = null;
  const pagesContext = {
    request: new Request(`${ORIGIN}/dashboard`, {
      headers: requestHeaders({ Accept: "text/html" }),
    }),
    env,
    waitUntil: ctx.waitUntil.bind(ctx),
    next: async (request) => {
      forwardedRequest = request;
      return new Response("PAGES_PROTECTED", { status: 200, headers: { "cache-control": "public" } });
    },
  };
  const unauth = await onRequest(pagesContext);
  assert.equal(unauth.status, 200);
  assert.match(unauth.headers.get("content-type"), /^text\/html/);
  assert.equal(unauth.headers.get("x-frame-options"), "DENY");

  // Make the forwarded request authenticated by using a valid admin session cookie from the API flow.
  const challengeRes = await onRequest({
    request: new Request(`${ORIGIN}/__scanlatch/challenge`, {
      method: "POST",
      headers: requestHeaders({
        Origin: ORIGIN,
        "Content-Type": "application/json",
        Accept: "application/json",
      }),
      body: JSON.stringify({ next: "/dashboard" }),
    }),
    env,
    waitUntil: ctx.waitUntil.bind(ctx),
    next: async () => new Response("SHOULD_NOT_REACH", { status: 500 }),
  });
  assert.equal(challengeRes.status, 200);
  const challenge = await challengeRes.json();
  const cookies = challengeRes.headers.getSetCookie();
  const bind = cookies.find((c) => c.startsWith("__Host-scanlatch_bind=")).split(";")[0];

  const { buildSignedRequest } = await import("./helpers/test-helpers.mjs");
  const approve = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid: challenge.sid, verify_code: challenge.verify_code },
    payloadFields: { sid: challenge.sid, verifyCode: challenge.verify_code },
  });
  const approveRes = await onRequest({
    request: approve.request,
    env,
    waitUntil: ctx.waitUntil.bind(ctx),
    next: async () => new Response("SHOULD_NOT_REACH", { status: 500 }),
  });
  assert.equal(approveRes.status, 200);

  const pollRes = await onRequest({
    request: new Request(`${ORIGIN}/__scanlatch/poll`, {
      method: "POST",
      headers: requestHeaders({
        Origin: ORIGIN,
        "Content-Type": "application/json",
        Accept: "application/json",
        Cookie: bind,
      }),
      body: JSON.stringify({ sid: challenge.sid, next: "/dashboard" }),
    }),
    env,
    waitUntil: ctx.waitUntil.bind(ctx),
    next: async () => new Response("SHOULD_NOT_REACH", { status: 500 }),
  });
  assert.equal(pollRes.status, 200);
  const sessionCookie = pollRes.headers.getSetCookie()
    .find((c) => c.startsWith("__Host-scanlatch_session="))
    .split(";")[0];

  const authRes = await onRequest({
    request: new Request(`${ORIGIN}/dashboard`, {
      headers: requestHeaders({
        Accept: "text/html",
        Cookie: sessionCookie,
        "X-ScanLatch-Role": "member",
        "X-ScanLatch-Actor-Id": "forged",
      }),
    }),
    env,
    waitUntil: ctx.waitUntil.bind(ctx),
    next: async (request) => {
      forwardedRequest = request;
      return new Response("PAGES_PROTECTED", { status: 200, headers: { "cache-control": "public" } });
    },
  });
  assert.equal(authRes.status, 200);
  assert.equal(await authRes.text(), "PAGES_PROTECTED");
  assert.equal(authRes.headers.get("cache-control"), "private, no-store");
  assert.ok(forwardedRequest);
  assert.equal(forwardedRequest.headers.get("x-scanlatch-role"), "admin");
  assert.equal(forwardedRequest.headers.get("x-scanlatch-actor-id"), admin.kid);
  assert.equal(forwardedRequest.headers.get("x-scanlatch-grant-exp"), "");
});

test("scanner page: poll 403 codes get plain Chinese messages and every expired transition hides btn-open-app", () => {
  const html = renderScannerPage({ origin: ORIGIN });
  const scripts = html.split("<script>").slice(1).map((part) => part.split("</script>")[0]);
  const page = scripts[1];
  assert.equal(scripts.length, 2);

  // Pull apiMessage out of the inline page script and exercise the three new codes.
  const start = page.indexOf("function apiMessage(");
  const end = page.indexOf("function showError(");
  assert.ok(start > 0 && end > start, "apiMessage is defined before showError");
  const apiMessage = new Function(`${page.slice(start, end)}\nreturn apiMessage;`)();
  assert.deepEqual(apiMessage(403, { error: "device_revoked" }), ["设备授权已吊销", "请联系管理员重新授予访问权限。"]);
  assert.deepEqual(apiMessage(403, { error: "access_denied" }), ["没有访问权限", "当前设备无权访问该站点。"]);
  assert.deepEqual(apiMessage(403, { error: "single_mode_only" }), ["站点未开放成员访问", "该站点仅允许管理员访问。"]);
  // Existing fall-through stays intact for an unknown code.
  assert.deepEqual(apiMessage(400, { error: "weird_code" }), ["无法继续", "请求失败（weird_code）"]);

  // Both places that flip state to "expired" (countdown timer + poll 403/410)
  // must also hide the Android deep-link button.
  const expiries = [...page.matchAll(/state = "expired";/g)];
  assert.equal(expiries.length, 2, "countdown + poll are the two expired transitions");
  for (const match of expiries) {
    const block = page.slice(match.index, match.index + 500);
    assert.ok(
      block.includes('el("btn-open-app").classList.add("hidden")'),
      "expired state hides btn-open-app",
    );
  }
  // The deep-link button still starts hidden in the markup.
  assert.match(html, /<a id="btn-open-app" class="btn-ghost hidden"/);
});
