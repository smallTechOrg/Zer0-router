# Deploying router0 to Cloud Run

Two Cloud Run services, deployed by GitHub Actions on every push to `main`
(after CI passes), authenticating to GCP with Workload Identity Federation
(no stored keys):

| Service | Image | What it is |
|---|---|---|
| `router0-gateway` | `Dockerfile` | the Go gateway: OpenAI-compatible `/v1/*`, `/api/*`, `/auth/*`, `/admin/*`. Point your agents at `<gateway-url>/v1`. |
| `router0-dashboard` | `dashboard/Dockerfile` | the Next.js dashboard, proxying API calls to the gateway |

The only stateful dependency is **Postgres** (no Redis).

## One-time setup

```bash
gcloud auth login          # as a project owner
gh auth status             # needs admin on the repo (sets repository variables)

# External/any reachable Postgres:
PROJECT_ID=<project> ADMIN_EMAIL=<you@example.com> \
DATABASE_URL='postgres://user:pass@host:5432/router0?sslmode=require' \
./deploy/gcp-bootstrap.sh

# ...or an existing Cloud SQL (Postgres) instance in the project:
PROJECT_ID=<project> ADMIN_EMAIL=<you@example.com> \
CLOUDSQL_INSTANCE=<project>:us-central1:<instance> ./deploy/gcp-bootstrap.sh
```

The script is idempotent. It enables APIs, creates the Artifact Registry repo,
the deploy/runtime service accounts, the Secret Manager secrets (`router0-aes-key`,
`router0-jwt-secret`, `router0-nextauth-secret`, `router0-admin-password`,
`router0-database-url`, `router0-mcp-token`, and `router0-zer0-client-secret` when `ZER0_CLIENT_SECRET` is given), the GitHub OIDC trust, and sets the repository variables
the workflow reads. Existing secrets are never overwritten: **do not rotate
`router0-aes-key`** unless you are happy to lose every stored provider key
(they are AES-GCM encrypted with it).

## Deploy

Merge to `main` (or run **Actions → Deploy → Run workflow**). The workflow builds
both images, deploys the gateway (migrations run on startup), smoke-tests
`/health`, then builds the dashboard with the gateway URL baked in (Next bakes
proxy rewrites at build time), deploys it, smoke-tests `/auth/login`, and prints
both URLs in the run summary.

## Runtime choices (and why)

- `--max-instances 1` on the gateway: key cooldown state and Gemini 3 thought
  signatures are cached in-process. Postgres stays the source of truth, but
  several instances would briefly disagree and lose signatures across turns.
- Request-based billing (CPU only while a request is in flight): this GCP project's
  org policy (`custom.denyInstanceBilling`) forbids always-allocated CPU. So the
  request log is written synchronously before each request returns
  (`ROUTER0_RECORDER_SYNC=true`), and the 6-hourly catalog refresh may be delayed
  while the service is idle (it also refreshes at start-up, on a model miss, and
  from the Catalog page's Refresh button).
- `--timeout 900`: long streaming completions.
- Provider keys are entered in the dashboard by each org (BYOK); none are deployed.
- `DB_MAX_CONNS` (optional env var) caps the gateway's connection pool.
- Read-only MCP endpoint `POST /mcp` (for the Zer0 master agent) is served by the **gateway** (`router0-gateway`),
  not the dashboard. Secret `router0-mcp-token` (create it before the first deploy that includes it; the bootstrap
  script does) is the bearer token; repo variable `ROUTER0_MCP_ORG` is the org id it is bound to. Without
  `ROUTER0_MCP_ORG` the endpoint stays disabled (401). Read the token with
  `gcloud secrets versions access latest --secret router0-mcp-token` and give it to Zer0.
  MCP results link to the dashboard: the gateway gets `ROUTER0_DASHBOARD_URL` from the optional repo variable
  of the same name (the dashboard's domain, also used for `NEXTAUTH_URL`); unset = `https://router0.smalltech.in`.
  The gateway's public URL is `ROUTER0_GATEWAY_URL` (unset = `https://api.router0.smalltech.in`). Both services are
  deployed with `--no-default-url`: there is no `run.app` URL, only the domains.

- **Zer0 identity (optional).** Off unless repo variable `ROUTER0_ZER0_ISSUER` is set, so the deploy works without it.
  1. Register router0 at Zer0 as OIDC client `router0` with redirect URI
     `<dashboard URL>/auth/zer0/callback`: the `ROUTER0_DASHBOARD_URL` repo variable plus that path
     (default `https://router0.smalltech.in/auth/zer0/callback`).
  2. Store the client secret Zer0 issues **before** setting the issuer variable (the deploy mounts it as
     `ROUTER0_ZER0_CLIENT_SECRET`): rerun the bootstrap with `ZER0_CLIENT_SECRET=...` (plus optional
     `ZER0_ISSUER`, `ZER0_CLIENT_ID`, `ZER0_TENANT_ORGS`, which it sets as repo variables), or
     `printf %s "$SECRET" | gcloud secrets create router0-zer0-client-secret --data-file=-` and grant the runtime SA
     `roles/secretmanager.secretAccessor` on it.
  3. Repo variables (non-secret): `ROUTER0_ZER0_ISSUER` (Zer0's public URL), `ROUTER0_ZER0_CLIENT_ID` (default
     `router0`), `ROUTER0_ZER0_TENANT_ORGS` (`smalltech=<org uuid>`; for MCP it must map to `ROUTER0_MCP_ORG`),
     optional `ROUTER0_REQUIRE_IDENTITY` (`true` refuses `/mcp` calls without `X-Zer0-Identity`) and
     `ROUTER0_LEGACY_LOGIN` (`true` keeps email/password login as a break-glass path).
  With the issuer set, the dashboard login is "Sign in with Google" via Zer0, and email/password login is
  closed unless `ROUTER0_LEGACY_LOGIN=true`. Make sure the people who need access (including the platform
  admin, if it should keep signing in) have a router0 role in Zer0. A user who already belongs to another
  org (e.g. their own, from before Zer0) signs in to that org with the role they hold there; everyone else
  joins the mapped org with the role from Zer0.

## First login

Log in to the dashboard with `ROUTER0_ADMIN_EMAIL` and the generated admin
password (printed once by the bootstrap script; also in Secret Manager as
`router0-admin-password`). Then add provider keys (Provider Keys page), create a
service token (Tokens page), and use it as the API key with base URL
`<gateway-url>/v1`.
