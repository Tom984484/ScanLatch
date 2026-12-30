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
4. Bind D1 as `SCANLATCH_DB` and add `SCANLATCH_ADMIN_KEYS` and
   `SCANLATCH_SESSION_SECRET` as encrypted secrets. The first request runs
   `dispatch() -> ensureSchema()` and idempotently creates all tables and
   upgrades an existing v1 database (per-isolate Promise cache,
   `schema_version=2` fast path): manually applying
   `edge/migrations/0001_init.sql` is optional rather than a prerequisite, and
   `0002_v2_policies.sql` does not need to be applied by hand either.

For Workers with Static Assets, see `../worker/wrangler.toml`:
`[assets] run_worker_first = true` is mandatory.
