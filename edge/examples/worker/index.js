// Cloudflare Workers example with Static Assets.
// IMPORTANT: wrangler.toml MUST set `assets.run_worker_first = true` so static
// files cannot bypass this gate. Deploy a custom domain matching SCANLATCH_ORIGIN.
import { withScanLatch } from "../../src/index.js";

async function app(request, env, ctx) {
  // Trusted identity headers are written by ScanLatch only after it strips all
  // client-supplied X-ScanLatch-* headers.
  const role = request.headers.get("X-ScanLatch-Role") || "anonymous";
  const actor = request.headers.get("X-ScanLatch-Actor-Id") || "";
  return new Response(`Protected ScanLatch demo\nrole=${role}\nactor=${actor}\n`, {
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

export default { fetch: withScanLatch(app) };
