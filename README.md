# Worker Honeypot for Cloudflare Workers

A low-interaction honeypot that runs on the Cloudflare Workers **free plan**. It imitates an exposed internal worker/API dashboard (Celery-style), accepts fake "tasks", and records everything an attacker or scanner sends. All responses are fabricated; nothing real is exposed.

## Features

- Fake recon endpoints: `/`, `/status`, `/health`, `/api/v1/workers`
- Fake task acceptance on `/task`, `/execute`, `/job` (returns `202` with a random `job_id` per request)
- Handles `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`
- Structured JSON logging (one JSON object per hit)
- Enrichment from Cloudflare: client IP, country, ASN and organization, TLS version, Ray ID
- Request body capture capped at 64 KB, header values truncated to 1 KB
- Non-blocking logging via `ctx.waitUntil()`, so responses stay fast
- Optional durable storage in Cloudflare D1

## Project structure

```
cf-honeypot/
├── src/
│   └── index.js        # Worker code (must be inside src/)
├── wrangler.jsonc      # Wrangler / Worker configuration
├── schema.sql          # Optional D1 table schema
└── README.md
```

## Requirements

- A Cloudflare account (free plan is enough)
- Node.js 18 or newer (only for deploying from your own machine)
- Wrangler (used through `npx`, no global install needed)

## Deployment

You can deploy in two ways. Both give you the same Worker.

### Option A: Git-connected deploy (Workers Builds)

1. Push this project to a GitHub or GitLab repository.
2. In the Cloudflare dashboard, go to **Workers & Pages → Create → Import a repository**.
3. Select the repository and set:
   - **Worker name:** must match `name` in `wrangler.jsonc` (default: `cloudflare-honeypot`)
   - **Root directory:** `/` if `wrangler.jsonc` is at the repo root, or the subfolder (for example `cf-honeypot`) if the project lives inside a larger repo
   - **Build command:** leave empty
   - **Deploy command:** `npx wrangler deploy`
4. Save and deploy. Every push to the production branch redeploys automatically.

### Option B: Deploy from your machine

```bash
cd cf-honeypot
npx wrangler login
npx wrangler deploy
```

After either method, the Worker is available at:

```
https://cloudflare-honeypot.<your-subdomain>.workers.dev
```

## Test it

```bash
# Fake status page (returns 200)
curl -i https://cloudflare-honeypot.<your-subdomain>.workers.dev/health

# Fake task submission (returns 202 with a unique job_id each time)
curl -i -X POST -d 'cmd=id' \
  https://cloudflare-honeypot.<your-subdomain>.workers.dev/task

# Unknown path (returns 404)
curl -i https://cloudflare-honeypot.<your-subdomain>.workers.dev/admin
```

## Viewing logs

**Live:**

```bash
npx wrangler tail cloudflare-honeypot
```

**Historical:** Cloudflare dashboard → Workers & Pages → your Worker → **Logs**. Observability is enabled in `wrangler.jsonc`. On the free plan, retention is short (about 3 days) and daily log volume is limited.

## Optional: store hits in D1

D1 gives you a queryable, longer-lived record. The Worker writes to D1 only if a binding named `DB` exists, so this step is optional.

1. Create the database:

   ```bash
   npx wrangler d1 create honeypot
   ```

2. Copy the returned `database_id` into `wrangler.jsonc` and uncomment the `d1_databases` block.

3. Create the table:

   ```bash
   npx wrangler d1 execute honeypot --remote --file=schema.sql
   ```

4. Commit and push (or run `npx wrangler deploy`) to redeploy.

### Example queries

```bash
# Most active source IPs
npx wrangler d1 execute honeypot --remote --command \
  "SELECT source_ip, country, COUNT(*) AS hits FROM hits GROUP BY source_ip ORDER BY hits DESC LIMIT 20"

# Task submission attempts (likely exploitation)
npx wrangler d1 execute honeypot --remote --command \
  "SELECT ts, source_ip, path, body FROM hits WHERE event = 'task_submission' ORDER BY id DESC LIMIT 50"

# Top user agents
npx wrangler d1 execute honeypot --remote --command \
  "SELECT user_agent, COUNT(*) AS n FROM hits GROUP BY user_agent ORDER BY n DESC LIMIT 20"
```

## Log format

Each hit is logged as one JSON object, for example:

```json
{
  "timestamp": "2026-12-04T10:15:30.123Z",
  "event": "task_submission",
  "source_ip": "203.0.113.45",
  "country": "NL",
  "asn": 64500,
  "as_org": "Example Hosting",
  "tls_version": "TLSv1.3",
  "ray_id": "8a1b2c3d4e5f-FRA",
  "method": "POST",
  "host": "cloudflare-honeypot.example.workers.dev",
  "path": "/task",
  "query": {},
  "user_agent": "curl/8.5.0",
  "headers": { "content-type": "application/x-www-form-urlencoded" },
  "body": "cmd=id",
  "body_size": 6,
  "body_truncated": false
}
```

### Event types

| Event                | Meaning                                          |
| -------------------- | ------------------------------------------------ |
| `recon_status`       | GET/HEAD on a fake status endpoint               |
| `recon_unknown_path` | GET/HEAD on any other path                       |
| `task_submission`    | POST/PUT/PATCH to `/task`, `/execute`, or `/job` |
| `invalid_submission` | POST/PUT/PATCH to any other path                 |
| `body_read_failed`   | Request body could not be read                   |
| `options_probe`      | OPTIONS request                                  |
| `delete_attempt`     | DELETE request                                   |
| `other_method`       | Any other HTTP method                            |

## Customization

Edit `src/index.js`:

- `STATUS_PATHS`: endpoints that return the fake status JSON
- `TASK_PREFIXES`: path prefixes that "accept" tasks
- `MAX_BODY` and `MAX_HEADER_VALUE`: capture limits
- The fake status payload (worker name, queues) in the `GET` handler

## Troubleshooting

| Problem                                                | Fix                                                                                                                                                                                                                        |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `The entry-point file at "src/index.js" was not found` | Make sure `index.js` is inside a `src/` folder in the repo, or change `main` in `wrangler.jsonc` to match its real path. If the project is in a repo subfolder, set the **Root directory** in the Workers Builds settings. |
| `Failed to match Worker name` warning                  | The `name` in `wrangler.jsonc` must equal the Worker name in the dashboard. Build still succeeds because Cloudflare overrides it, but fix it to avoid automatic pull requests.                                             |
| No logs appear in the dashboard                        | Confirm `observability.enabled` is `true`, redeploy, and send a test request. Use `npx wrangler tail` for live output.                                                                                                     |
| D1 table not found                                     | Run the `schema.sql` step with `--remote`; without it the command only touches a local database.                                                                                                                           |
| Requests stop working mid-day                          | The free plan's daily request quota may be used up. It resets daily at 00:00 UTC.                                                                                                                                          |

## Limitations

- **Server header:** Cloudflare sets `Server: cloudflare` at the edge, so the Worker cannot present a fake `Werkzeug/Python` header. The deception works at the response-body level only.
- **Free plan quotas:** 100,000 requests per day and about 10 ms CPU per request. Heavy scanning can exhaust the quota. D1 free tier also limits daily row writes; failed writes are caught and do not break responses.
- **Ports:** Only standard HTTP(S) ports are reachable. There is no custom port like 8080 on `workers.dev`.
- **Cloudflare protections:** Bot Fight Mode, WAF rules, and DDoS mitigation may block some traffic before it reaches the Worker. Disable them for the honeypot hostname if you want full visibility.
- **Low interaction only:** The honeypot never executes anything. It records requests and returns canned responses.

## Security and operational notes

- Use a dedicated `workers.dev` subdomain or a separate throwaway domain. Do not host real services on the same hostname.
- Never put real credentials, tokens, or internal hostnames in the fake responses.
- Logged data is attacker-controlled. Treat it as untrusted when you view or process it (for example, do not render bodies as HTML in a dashboard).
- Keep logs for as long as your policies and local privacy law allow. IP addresses may count as personal data in some jurisdictions, including under the GDPR.
- Review Cloudflare's terms of service and acceptable use policy to confirm your use case is allowed.

## Cleanup

```bash
npx wrangler delete                      # remove the Worker
npx wrangler d1 delete honeypot          # remove the D1 database (if created)
```

## Test (after deployment)

### Test
```bash
# test command
bash ./test.sh https://cloudflare-honeypot.helmsman527.workers.dev
```

### Output:
```bash
# Sample output:
Testing https://cloudflare-honeypot.helmsman527.workers.dev
User-Agent: honeypot-selftest/1.0

[Fake status endpoints (GET -> 200)]
  PASS  GET /
  PASS  GET /status
  PASS  GET /health
  PASS  GET /api/v1/workers
  PASS  GET /health has JSON content type
  PASS  GET /health/ (trailing slash)
  PASS  GET /status?x=<script> (query string)

[HEAD requests]
  PASS  HEAD /health
  PASS  HEAD /nope

[Unknown paths (GET -> 404)]
  PASS  GET /admin
  PASS  GET /.env
  PASS  GET /wp-login.php
  PASS  GET /api/v1/workers/extra
  PASS  GET /HEALTH
  FAIL  GET /../../etc/passwd
        -> status 400, expected 404; response missing: "error":"Endpoint not found"; 

[Fake task acceptance (POST/PUT/PATCH -> 202)]
  PASS  POST /task
  PASS  POST /execute
  PASS  POST /job
  PASS  POST /task/123
  PASS  POST /job/run
  PASS  POST /execute/
  PASS  POST /task returns task- job_id
  PASS  PUT /task
  PASS  PATCH /execute
  PASS  POST /task with empty body
  PASS  POST /task with JSON body
  PASS  POST /task?cmd=whoami (query string)
  PASS  POST /task with 200 KB body (over capture limit)

[job_id must be unique per request]
  PASS  3 consecutive job_ids are distinct and non-empty

[Invalid submissions (POST/PUT/PATCH -> 400)]
  PASS  POST /
  PASS  POST /health
  PASS  POST /api/v1/workers
  PASS  POST /tasks
  PASS  POST /jobs
  PASS  POST /execute-now
  PASS  PUT /other
  PASS  PATCH /status

[Other methods]
  PASS  DELETE /task -> 405
  PASS  DELETE / -> 405
  PASS  OPTIONS / -> 200 with Allow header

============================================================
39/40 tests passed, 1 failed

Failures:
  - GET /../../etc/passwd: status 400, expected 404; response missing: "error":"Endpoint not found"; 

Tip: filter your own traffic in the logs with user_agent = 'honeypot-selftest/1.0'.

```

## Original Python version

This project is a port of a standalone Python `http.server` honeypot (`worker_honeypot.py`) that logged to a rotating file on a VPS or container. Use that version if you need a custom port, local file logging, or full control over response headers.