# Local REST API v1

`npm-sentinel-api` is a local Node.js 22.12+ HTTP interface over the existing Public SDK and security engine. It listens only on `127.0.0.1:3201`. It does not trust proxy headers, enable CORS, execute analyzed JavaScript or lifecycle commands, or accept client-selected workspaces and output paths.

## Start

Build the package, choose the exact workspace and operation allowlist, and supply a high-entropy base64url token through the environment. Keep the token out of shell arguments, URLs, source code, and logs.

```sh
export NPM_SENTINEL_API_TOKEN="$(node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("base64url"))')"
npm-sentinel-api \
  --workspace /absolute/path/to/project \
  --allow-operations scanPackage,scanJavaScript,scanDependencies,scanThreats,hashArtifact,verifyArtifact,generateReport,compareReports
```

The workspace is fixed for the process. The bind host and port are fixed in this release. Optional `--deadline-ms` accepts 1–120000; `--rate-per-minute` accepts 1–10000. Authentication tokens are 32–96 random bytes encoded as base64url and must contain at least 43 characters. One token is configured per process.

## Endpoints

Every endpoint except `GET /health` requires `Authorization: Bearer <token>`. Requests use `application/json` with UTF-8 and no content encoding. The API accepts no browser `Origin` header. `Host` must be exactly `127.0.0.1:3201`.

| Endpoint | Request body | Result |
| --- | --- | --- |
| `GET /health` | none | Minimal `{ "status": "ok" }` |
| `GET /api/v1/version` | none | API/SDK version and report schema version |
| `GET /api/v1/capabilities` | none | Enabled operations and public limits |
| `POST /api/v1/scan/package` | `{ "path": "package.json" }` | Canonical package report |
| `POST /api/v1/scan/javascript` | `{ "path": "src/index.js", "sourceType": "module" }` | Canonical JavaScript report |
| `POST /api/v1/scan/dependencies` | `{ "path": "package.json", "lockfilePath": "package-lock.json" }` | Canonical dependency report |
| `POST /api/v1/scan/threats` | `{ "path": "analysis-context.json" }` | Canonical threat-context report |
| `POST /api/v1/artifact/hash` | `{ "path": "package.tgz" }` | Canonical hash report; integrity remains unverified |
| `POST /api/v1/artifact/verify` | `{ "path": "package.tgz", "expected": [{ "identity": "pkg@1.0.0", "metadata": "sha512-…" }] }` | Canonical integrity report |
| `POST /api/v1/reports/generate` | `{ "report": { … }, "format": "json" }` | Rendered report text; no file is written |
| `POST /api/v1/reports/compare` | `{ "baseline": { … }, "current": { … } }` | Conservative comparison |

Paths must be workspace-relative. Absolute paths, traversal, symlinks and non-regular files are rejected by strict API validation and the Public SDK workspace policy. Unknown properties and duplicate JSON keys are rejected.

## Errors

Errors use `{ "error": { "code": "…" } }`. Stable codes include `UNAUTHORIZED`, `OPERATION_DISABLED`, `INVALID_INPUT`, `ACCESS_DENIED`, `RESOURCE_LIMIT`, `RESPONSE_TOO_LARGE`, `RESOURCE_BUDGET_EXCEEDED`, `CAPACITY_EXCEEDED`, `DEADLINE_EXCEEDED`, `RATE_LIMITED`, `UNSUPPORTED_MEDIA_TYPE`, `INVALID_HOST`, and `ANALYSIS_FAILED`. A completed analysis returns HTTP 200 regardless of risk level; malware verdict stays `Unknown`.

## curl example

```sh
curl --fail-with-body \
  -H "Authorization: Bearer ${NPM_SENTINEL_API_TOKEN}" \
  -H 'Content-Type: application/json' \
  --data '{"path":"package.json"}' \
  http://127.0.0.1:3201/api/v1/scan/package
```

## TypeScript client

```ts
const response = await fetch('http://127.0.0.1:3201/api/v1/scan/package', {
  method: 'POST',
  headers: {
    authorization: `Bearer ${process.env.NPM_SENTINEL_API_TOKEN}`,
    'content-type': 'application/json',
  },
  body: JSON.stringify({ path: 'package.json' }),
  signal: AbortSignal.timeout(30_000),
});
if (!response.ok) throw new Error(`NPM Sentinel API returned ${response.status}`);
const report = await response.json(); // Treat report evidence as untrusted data.
```

## Resource and trust limits

There are two workers and no pending queue. The default deadline is 30 seconds, with a 120 second maximum. Workers use a 256 MiB V8 old-space limit, which does not cap total process memory. Analysis children are not OS sandboxes and inherit the server process user's filesystem permissions. A worker is terminated on deadline or client disconnect; process scheduling and termination are not hard real-time guarantees.

Scan request bodies are limited to 1 MiB. Report generation is limited to 17 MiB of JSON and comparison to 34 MiB, accounting for JSON encoding around the existing 16 MiB report model limits. Aggregate in-flight request bodies are limited to 40 MiB; at most two serialized worker responses can be in flight, with a 32 MiB aggregate response budget and 16 MiB per response. Existing SDK/parser/rule/report limits remain active. Rate limiting is 60 authenticated requests per minute by default, with bounded limiter state. Connections are capped at 64; HTTP headers at 16 KiB; request and keep-alive timeouts are bounded.

The API binds only to loopback, rejects non-loopback Host values and all Origin headers, and does not use forwarded headers. This reduces DNS rebinding and browser cross-origin exposure but does not authenticate local processes. The bearer token is a local shared secret. Do not expose the listener through a proxy or tunnel.

## Compatibility

All operation results reuse Public SDK contracts and canonical report schema 1.2.0. REST does not add detection rules, scoring, or threat correlation. The v1 CLI, SDK, and MCP remain supported. Existing workspace race, hard-link, mount, redaction, report authenticity, and OS sandbox limitations remain.
