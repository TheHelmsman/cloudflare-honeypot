#!/usr/bin/env bash
# curl-based test suite for the deployed Cloudflare honeypot Worker.
#
# Usage:
#   ./test_honeypot.sh https://cloudflare-honeypot.<subdomain>.workers.dev
#   HONEYPOT_URL=https://... ./test_honeypot.sh
#   DELAY=0.5 TIMEOUT=20 ./test_honeypot.sh <url>
#
# Requirements: bash 4+, curl. Works on Linux, macOS, WSL, Git Bash.
# Every request uses the User-Agent "honeypot-selftest/1.0" so you can filter
# your own test traffic out of the logs.
#
# Exit code: 0 = all passed, 1 = at least one failed, 2 = unreachable / usage.

set -u

URL="${1:-${HONEYPOT_URL:-}}"
DELAY="${DELAY:-0.2}"
TIMEOUT="${TIMEOUT:-15}"
UA="honeypot-selftest/1.0"

if [[ -z "$URL" ]]; then
  echo "Usage: $0 <worker-url>   (or set HONEYPOT_URL)" >&2
  exit 2
fi
if [[ "$URL" != http://* && "$URL" != https://* ]]; then
  echo "URL must start with http:// or https://" >&2
  exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required but was not found in PATH" >&2
  exit 2
fi
URL="${URL%/}"

PASS=0
FAIL=0
FAILURES=()
TMP="$(mktemp)"
BIG="$(mktemp)"
trap 'rm -f "$TMP" "$BIG"' EXIT

# run NAME EXPECTED_STATUS NEEDLE [curl args...]
#   Sends a request (with -i, so response headers are included in the output)
#   and checks the HTTP status plus that NEEDLE appears (case-insensitive,
#   fixed string) in the headers/body. Use "" as NEEDLE to skip that check.
run() {
  local name="$1" want="$2" needle="$3"
  shift 3
  sleep "$DELAY"

  local code
  code="$(curl -sS -i -o "$TMP" -w '%{http_code}' -A "$UA" --max-time "$TIMEOUT" "$@" 2>/dev/null)" || code="000"

  local problems=""
  [[ "$code" != "$want" ]] && problems+="status $code, expected $want; "
  if [[ -n "$needle" ]] && ! grep -qiF -- "$needle" "$TMP"; then
    problems+="response missing: $needle; "
  fi

  if [[ -z "$problems" ]]; then
    PASS=$((PASS + 1))
    printf '  PASS  %s\n' "$name"
  else
    FAIL=$((FAIL + 1))
    FAILURES+=("$name: $problems")
    printf '  FAIL  %s\n        -> %s\n' "$name" "$problems"
  fi
}

section() { printf '\n[%s]\n' "$1"; }

# extract_job_id: POST /task and print the job_id from the response
extract_job_id() {
  sleep "$DELAY"
  curl -sS -A "$UA" --max-time "$TIMEOUT" -X POST -d 'x=1' "$URL/task" 2>/dev/null |
    grep -o 'task-[0-9a-fA-F-]*' | head -n 1
}

echo "Testing $URL"
echo "User-Agent: $UA"

# --- Connectivity pre-check -------------------------------------------------
pre="$(curl -sS -o /dev/null -w '%{http_code}' -A "$UA" --max-time "$TIMEOUT" "$URL/health" 2>/dev/null)" || pre="000"
if [[ "$pre" == "000" ]]; then
  echo
  echo "Could not reach the Worker. Check the URL, your connection, and that it is deployed."
  exit 2
fi
if [[ "$pre" == "403" || "$pre" == "429" || "$pre" == "503" ]]; then
  echo
  echo "Got HTTP $pre. Cloudflare may be blocking the request (Bot Fight Mode / WAF)"
  echo "or the daily request quota is used up."
  exit 2
fi

# --- Fake status endpoints --------------------------------------------------
section "Fake status endpoints (GET -> 200)"
for p in / /status /health /api/v1/workers; do
  run "GET $p" 200 '"worker_id":"celery@prod-worker-04"' "$URL$p"
done
run "GET /health has JSON content type" 200 'content-type: application/json' "$URL/health"
run "GET /health/ (trailing slash)" 200 '"status":"active"' "$URL/health/"
run "GET /status?x=<script> (query string)" 200 '"status":"active"' "$URL/status?verbose=1&x=%3Cscript%3E"

section "HEAD requests"
run "HEAD /health" 200 'content-type: application/json' -I "$URL/health"
run "HEAD /nope" 404 "" -I "$URL/nope"

# --- Unknown paths ------------------------------------------------------------
section "Unknown paths (GET -> 404)"
for p in /admin /.env /wp-login.php /api/v1/workers/extra /HEALTH; do
  run "GET $p" 404 '"error":"Endpoint not found"' "$URL$p"
done
run "GET /../../etc/passwd" 404 '"error":"Endpoint not found"' --path-as-is "$URL/../../etc/passwd"

# --- Fake task acceptance -----------------------------------------------------
section "Fake task acceptance (POST/PUT/PATCH -> 202)"
for p in /task /execute /job /task/123 /job/run /execute/; do
  run "POST $p" 202 '"status":"queued"' -X POST -d 'cmd=id' "$URL$p"
done
run "POST /task returns task- job_id" 202 '"job_id":"task-' -X POST -d 'cmd=id' "$URL/task"
run "PUT /task" 202 '"status":"queued"' -X PUT -H 'Content-Type: application/json' -d '{"a":1}' "$URL/task"
run "PATCH /execute" 202 '"status":"queued"' -X PATCH -H 'Content-Type: application/json' -d '{"a":1}' "$URL/execute"
run "POST /task with empty body" 202 '"status":"queued"' -X POST -d '' "$URL/task"
run "POST /task with JSON body" 202 '"status":"queued"' -X POST -H 'Content-Type: application/json' \
  -d '{"cmd":"cat /etc/passwd","args":["; id"]}' "$URL/task"
run "POST /task?cmd=whoami (query string)" 202 '"status":"queued"' -X POST -d 'x=1' "$URL/task?cmd=whoami"

head -c 200000 /dev/zero | tr '\0' 'A' >"$BIG"
run "POST /task with 200 KB body (over capture limit)" 202 '"status":"queued"' \
  -X POST -H 'Content-Type: text/plain' --data-binary "@$BIG" "$URL/task"

section "job_id must be unique per request"
id1="$(extract_job_id)"
id2="$(extract_job_id)"
id3="$(extract_job_id)"
if [[ -n "$id1" && -n "$id2" && -n "$id3" && "$id1" != "$id2" && "$id2" != "$id3" && "$id1" != "$id3" ]]; then
  PASS=$((PASS + 1))
  echo "  PASS  3 consecutive job_ids are distinct and non-empty"
else
  FAIL=$((FAIL + 1))
  FAILURES+=("job_id uniqueness: got '$id1' '$id2' '$id3'")
  echo "  FAIL  3 consecutive job_ids are distinct and non-empty"
  echo "        -> got '$id1' '$id2' '$id3'"
fi

# --- Invalid submissions ------------------------------------------------------
section "Invalid submissions (POST/PUT/PATCH -> 400)"
for p in / /health /api/v1/workers /tasks /jobs /execute-now; do
  run "POST $p" 400 '"error":"Invalid job submission format"' -X POST -d 'x=1' "$URL$p"
done
run "PUT /other" 400 '"error":"Invalid job submission format"' -X PUT -d 'x=1' "$URL/other"
run "PATCH /status" 400 '"error":"Invalid job submission format"' -X PATCH -d 'x=1' "$URL/status"

# --- Other methods ------------------------------------------------------------
section "Other methods"
run "DELETE /task -> 405" 405 '"error":"Method not allowed"' -X DELETE "$URL/task"
run "DELETE / -> 405" 405 '"error":"Method not allowed"' -X DELETE "$URL/"
run "OPTIONS / -> 200 with Allow header" 200 'allow: GET, HEAD, POST, OPTIONS' -X OPTIONS "$URL/"

# --- Summary ------------------------------------------------------------------
TOTAL=$((PASS + FAIL))
echo
echo "============================================================"
echo "$PASS/$TOTAL tests passed, $FAIL failed"
if ((FAIL > 0)); then
  echo
  echo "Failures:"
  for f in "${FAILURES[@]}"; do echo "  - $f"; done
fi
echo
echo "Tip: filter your own traffic in the logs with user_agent = '$UA'."

((FAIL > 0)) && exit 1
exit 0