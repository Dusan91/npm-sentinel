# Architecture

## Interfaces

NPM Sentinel exposes the CLI, Public TypeScript SDK, local MCP STDIO service, and the local REST API. Each interface validates its own request shape, then delegates analysis to the same Public SDK adapters and existing security engine. Canonical report schema remains 1.2.0. The engine contains 26 base rules and eight threat patterns; interfaces do not implement separate scoring or correlation.

## REST request path

The Fastify process binds to `127.0.0.1:3201` and uses a fixed workspace and explicit operation allowlist. A request passes Host/Origin/content-type checks, bearer authentication, bounded rate and aggregate body checks, strict duplicate-aware JSON parsing, and an operation-specific Zod schema. The route maps to a fixed worker operation and a compiled `analysis-worker.js`; the child process invokes the SDK. It uses no shell, inherited environment, client-selected executable, or pending queue.

The parent rejects failed workers and validates successful IPC data before serializing the response. Worker responses must be plain JSON-decoded data with the exact `{ok,value}` or `{ok,code}` top-level shape. The 16 MiB check measures serialized JSON wire bytes. Node child-process IPC supplies decoded JSON data; direct in-process calls to the validator can also receive arbitrary JavaScript objects, so validation uses descriptors and bounded traversal without invoking accessors. JavaScript Proxy traps cannot be inspected without invoking reflective traps and are outside the IPC data model.

Each worker is limited to a 256 MiB V8 old-space heap and a bounded execution deadline; V8 heap limits do not bound RSS or other native memory. Child processes are not OS sandboxes. Workspace policy and same-user OS permissions still define file access.

## Capacity and cleanup

At most two analysis children run at a time. Capacity exhaustion is rejected immediately. Client disconnects cancel the worker; deadlines and shutdown terminate children with escalation. Request, response, connection, header, timeout, rate, and aggregate in-flight byte budgets are documented in [resource limits](resource-limits.md). Slow HTTP clients retain response budget until the socket finishes or closes.

MCP optionally accepts a supervisor-inherited Darwin `flock` descriptor through `NPM_SENTINEL_LOCK_FD` with the `NPM_SENTINEL_LOCK_OWNERSHIP=supervisor-darwin-flock-exclusive-v1` assertion. Startup validates that the descriptor is an open regular file, then every analysis worker inherits it on a dedicated stdio slot. Presence and `fstat` do not prove a lock was acquired; ownership is contractual with the trusted supervisor. No process explicitly unlocks the shared flock. MCP shutdown waits until each worker has exited, including SIGKILL escalation, before completing session cleanup. This is Darwin-specific; no lock descriptor is used in standalone mode.

## Stable semantics

Analysis success is HTTP 200 independent of risk classification. Malware verdict stays `Unknown`. Hash-only status stays unverified. Report generation and comparison reuse existing SDK operations and do not write to arbitrary paths. The API does not alter CLI, SDK, or MCP operation contracts.
