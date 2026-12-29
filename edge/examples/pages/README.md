# Cloudflare Pages example

1. Copy `edge/src/` into your Pages project as `scanlatch/` and place
   `functions/_middleware.js` at the project root (adjust the import path if
   you copy rather than reference it).
2. Copy `_routes.json` to the Pages project root / build output directory.
   It **must** include `/*` and must not exclude business HTML, APIs or private
   static assets. Pages Preview deployments without env/secrets will return
   `503` (fail-closed).
3. Configure the Pages project's custom domain to match `SCANLATCH_ORIGIN`.
   Default `*.pages.dev` and preview hosts fail with `403 origin_mismatch`.
4. Bind D1 as `SCANLATCH_DB`, apply `edge/migrations/0001_init.sql`, and add
   `SCANLATCH_ADMIN_KEYS`, `SCANLATCH_SESSION_SECRET` as encrypted secrets.
   v2 policy/session tables and the legacy-column migration are applied
   automatically by `ensureSchema()` on the first request (idempotent per
   isolate, `schema_version=2` fast path), so `0002_v2_policies.sql` does not
   need to be applied by hand.

For Workers with Static Assets, see `../worker/wrangler.toml`:
`[assets] run_worker_first = true` is mandatory.
