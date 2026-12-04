/**
 * Low-interaction worker/API honeypot for Cloudflare Workers (free plan).
 *
 * Logging:
 *   1. console.log(JSON)  -> Workers Logs (dashboard) / `wrangler tail`
 *   2. Optional D1 table  -> only if a D1 binding named DB exists
 *
 * Nothing real is exposed: all responses are fabricated.
 */

const MAX_BODY = 64 * 1024; // bytes of request body to capture
const MAX_HEADER_VALUE = 1024; // truncate logged header values

const STATUS_PATHS = new Set(["/", "/status", "/health", "/api/v1/workers"]);
const TASK_PREFIXES = ["/task", "/execute", "/job"];

const JSON_HEADERS = { "Content-Type": "application/json" };

function json(status, payload, request) {
  const body = JSON.stringify(payload);
  return new Response(request.method === "HEAD" ? null : body, {
    status,
    headers: { ...JSON_HEADERS, "Content-Length": String(body.length) },
  });
}

/** Read at most MAX_BODY bytes from the request stream. */
async function readBody(request) {
  const declared = parseInt(request.headers.get("content-length") || "0", 10);
  if (!request.body) return { text: "", size: 0, truncated: false };

  const reader = request.body.getReader();
  const chunks = [];
  let received = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (received + value.length > MAX_BODY) {
      chunks.push(value.slice(0, MAX_BODY - received));
      received = MAX_BODY;
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    received += value.length;
  }

  const merged = new Uint8Array(received);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.length;
  }
  return {
    text: new TextDecoder("utf-8", { fatal: false }).decode(merged),
    size: Number.isFinite(declared) && declared > received ? declared : received,
    truncated,
  };
}

function buildRecord(request, url, event, body) {
  const headers = {};
  for (const [k, v] of request.headers) headers[k] = v.slice(0, MAX_HEADER_VALUE);

  const cf = request.cf || {};
  return {
    timestamp: new Date().toISOString(),
    event,
    source_ip: request.headers.get("cf-connecting-ip"),
    country: cf.country ?? null,
    asn: cf.asn ?? null,
    as_org: cf.asOrganization ?? null,
    tls_version: cf.tlsVersion ?? null,
    ray_id: request.headers.get("cf-ray"),
    method: request.method,
    host: url.hostname,
    path: url.pathname,
    query: Object.fromEntries(url.searchParams),
    user_agent: request.headers.get("user-agent"),
    headers,
    body: body?.text ?? "",
    body_size: body?.size ?? 0,
    body_truncated: body?.truncated ?? false,
  };
}

async function persist(env, record) {
  // Structured log line (picked up by Workers Logs when observability is on)
  console.warn(JSON.stringify(record));

  // Optional durable storage in D1
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      `INSERT INTO hits
         (ts, event, source_ip, country, asn, method, path, user_agent, body, raw)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
    )
      .bind(
        record.timestamp,
        record.event,
        record.source_ip,
        record.country,
        record.asn,
        record.method,
        record.path,
        record.user_agent,
        record.body.slice(0, 4096),
        JSON.stringify(record)
      )
      .run();
  } catch (err) {
    console.error("d1_write_failed", String(err));
  }
}

function matchesTask(path) {
  return TASK_PREFIXES.some((p) => path === p || path.startsWith(p + "/"));
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    const log = (event, body) =>
      ctx.waitUntil(persist(env, buildRecord(request, url, event, body)));

    // ---- Read-only recon ----------------------------------------------------
    if (method === "GET" || method === "HEAD") {
      if (STATUS_PATHS.has(path)) {
        log("recon_status");
        return json(
          200,
          {
            status: "active",
            worker_id: "celery@prod-worker-04",
            queues: ["default", "high_priority", "billing_tasks"],
            active_tasks: 2,
          },
          request
        );
      }
      log("recon_unknown_path");
      return json(404, { error: "Endpoint not found" }, request);
    }

    // ---- Body-carrying methods ---------------------------------------------
    if (method === "POST" || method === "PUT" || method === "PATCH") {
      let body;
      try {
        body = await readBody(request);
      } catch (err) {
        log("body_read_failed");
        return json(400, { error: "Invalid job submission format" }, request);
      }

      if (matchesTask(path)) {
        log("task_submission", body);
        return json(
          202,
          {
            status: "queued",
            job_id: `task-${crypto.randomUUID()}`,
            message: "Task accepted for asynchronous execution.",
          },
          request
        );
      }
      log("invalid_submission", body);
      return json(400, { error: "Invalid job submission format" }, request);
    }

    // ---- Everything else ----------------------------------------------------
    if (method === "OPTIONS") {
      log("options_probe");
      return new Response(null, {
        status: 200,
        headers: { Allow: "GET, HEAD, POST, OPTIONS", "Content-Length": "0" },
      });
    }

    log(method === "DELETE" ? "delete_attempt" : "other_method");
    return json(405, { error: "Method not allowed" }, request);
  },
};
