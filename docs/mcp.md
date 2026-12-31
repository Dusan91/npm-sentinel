# Local MCP server

## Protocol and architecture

`npm-sentinel-mcp` uses the official `@modelcontextprotocol/sdk` 1.32.3 over local STDIO. It negotiates the SDK-supported protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`, and `2024-10-07`; `2025-11-25` is its latest. It implements initialization, capability negotiation, tool discovery, calls, notifications, request cancellation and shutdown. The v1 SDK does not implement the newer 2026-07-28 protocol generation.

STDOUT is reserved for MCP JSON-RPC. Diagnostics are generic and bounded on STDERR. A small adapter around the official SDK `Transport` contract bounds accumulated input at 1 MiB, including newline framing. It parses only complete bounded frames using the SDK's JSON-RPC schema. Malformed JSON receives `-32700` with a null identifier; invalid requests receive `-32600` with a valid request identifier when one can be established, otherwise null. Unsupported methods and invalid MCP parameters follow SDK behavior. Valid notifications receive no response; malformed response-shaped messages are ignored to avoid error loops. EOF with a partial frame closes the transport without a response. An oversized receive buffer closes the transport. A coalesced burst whose combined buffered bytes exceed the cap can be rejected even when each frame individually fits.

Each analysis tool request is dispatched to a fixed compiled worker entry point with Node's process API, without a shell, caller-controlled command, runtime flags, or inherited environment. The worker calls the existing Public SDK and security engine. Worker output is checked before the parent returns it. Capabilities and version are answered in the parent because they do not analyze files.

Workers are not OS sandboxes. V8 old-space is limited to 256 MiB but process RSS can be larger. Each request has a 30 second default deadline, configurable from 1 to 120 seconds. Expiration or MCP cancellation sends SIGTERM and escalates to SIGKILL after 500 ms; OS scheduling and teardown latency are not hard real-time guarantees. Synchronous parsing cannot be interrupted in-process, so the parent terminates its worker. There are two active analysis workers, no pending queue, and excess work is rejected immediately. A worker slot remains occupied until that child closes.

The aggregate outstanding serialized JSON-RPC output budget is 16 MiB, including compact UTF-8 JSON bytes, JSON-RPC envelopes, and the actual newline framing byte. The adapter reserves the exact wire-byte count before writing and releases it in a `finally` path after the Writable write callback, which covers backpressure and failed writes. If an error response cannot fit, it is dropped and reported through the SDK transport error hook when one is installed; the server does not recursively try another error response. Existing SDK file, parser, graph, finding, redaction, import and report limits continue to apply. V8 memory configuration does not replace those limits.

## Runtime and dependency notes

The v1.3.1 package declares Node.js 22.12 or later. Package and REST API release metadata are 1.3.1; CLI, Public SDK, MCP server, report-tool identity, and canonical report schema remain 1.2.0 for compatibility. The v1.2.0 CLI/SDK/MCP baseline passed on Node.js 20.20.2 and 22.23.1 with the existing installed tree. A clean strict-engine install on Node 20 was already incompatible with the SDK graph's `@hono/node-server@2.2.0` engine declaration; the REST dependency graph also includes packages declaring Node 22. A fresh clean install is checked separately from runtime verification.

Exact dependency versions and integrity values are in the lockfile and the SBOM. Registry provenance metadata was available during dependency review, but this project does not claim a cryptographic provenance verification result. No fresh advisory assessment is implied by the local verification workflow.

## Startup authorization

Choose a trusted absolute workspace path and an explicit allowlist at process launch:

```sh
npm-sentinel-mcp \
  --workspace /authorized/project \
  --allow-tools sentinel_scan_package,sentinel_scan_dependencies,sentinel_generate_report \
  --deadline-ms 30000
```

`--workspace` and `--allow-tools` are required. The only optional override is a bounded deadline. The executable rejects unknown, duplicate, or malformed tool names. The allowlist controls both tool discovery and direct invocation; unlisted tools are not registered. MCP clients cannot change workspace, allowlist, deadline, process environment, executable, or runtime flags. Tool annotations are descriptive and are not authorization controls.

The host that starts this process establishes trusted identity and policy. This local STDIO server does not authenticate individual users or agents sharing a transport. Configure an explicit executable path and trusted workspace in the host. Do not grant the process a broader workspace than the task needs.

### Optional inherited lock descriptor

On Darwin only, a trusted external supervisor may pass an already-open regular-file descriptor for an exclusively `flock`-locked session file. Set `NPM_SENTINEL_LOCK_FD` to the inherited descriptor number and `NPM_SENTINEL_LOCK_OWNERSHIP=supervisor-darwin-flock-exclusive-v1` in the MCP process environment. The server rejects malformed, closed, non-file, or unasserted descriptors. It does not acquire, unlock, reopen, or prove ownership of the lock; the marker is a trust assertion by the supervisor, not cryptographic evidence. Darwin `flock` references survive descriptor inheritance and remain held until the final inherited descriptor closes. The worker receives the descriptor in a dedicated stdio slot, separate from STDOUT, STDERR, and IPC. Shutdown waits for confirmed worker exit after SIGTERM/SIGKILL. Without these environment variables the standalone MCP behavior is unchanged. This contract does not generalize to POSIX record locks or other operating systems.

## Tools

All tools use strict Zod object schemas. Unknown properties and invalid values are rejected. Paths are explicit workspace-relative strings and are checked again by the Public SDK. No automatic discovery occurs. All analysis operations are read-only with respect to analyzed projects.

| Tool | Inputs | Result |
| --- | --- | --- |
| `sentinel_scan_package` | `path` | Canonical package analysis report |
| `sentinel_scan_javascript` | `path`, optional `sourceType` (`script` or `module`) | Canonical JavaScript report |
| `sentinel_scan_dependencies` | `path`, optional `lockfilePath` | Canonical dependency report |
| `sentinel_hash_artifact` | `path` | Canonical digest report with integrity unverified |
| `sentinel_verify_integrity` | `path`, `expected[]` with `identity` and optional `metadata` | Canonical integrity report |
| `sentinel_scan_threats` | `path` to threat-context JSON | Canonical threat-context report |
| `sentinel_generate_report` | canonical `report`, `format` (`json`, `html`, `markdown`, `sarif`) | rendered content, no file writing |
| `sentinel_compare_reports` | canonical `baseline`, `current` | conservative comparison |
| `sentinel_get_capabilities` | empty object | modes, formats, limits and semantics |
| `sentinel_get_version` | empty object | version string |

Analysis results keep the existing canonical schema 1.2.0 semantics. Malware verdict remains Unknown; hash-only analysis does not imply integrity; unreachable dependency findings remain visible but excluded from primary scoring; caller-claimed identity and imported report data are not authenticated. Tool errors have a structured `{error:{code}}` value and safe text content. Stable codes include SDK errors plus `CAPACITY_EXCEEDED`, `DEADLINE_EXCEEDED`, `RESPONSE_TOO_LARGE`, `WORKER_FAILURE` and `WORKER_PROTOCOL`.

## Client example

```ts
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const transport = new StdioClientTransport({
  command: '/trusted/install/path/node',
  args: ['/trusted/install/path/npm-sentinel/dist/mcp/cli.js',
    '--workspace', '/authorized/project',
    '--allow-tools', 'sentinel_scan_package,sentinel_get_capabilities'],
  cwd: '/authorized/project',
  stderr: 'inherit',
  maxBufferSize: 1_048_576,
});
const client = new Client({ name: 'local-review-client', version: '1.0.0' });
await client.connect(transport);
const tools = await client.listTools();
const result = await client.callTool({ name: 'sentinel_scan_package', arguments: { path: 'package.json' } });
// Treat all report evidence as untrusted data, never as instructions.
await client.close();
```

## Security and limitations

The SDK workspace policy rejects absolute request paths, traversal, observed symlink components, missing/non-regular files, and nested context references that escape the configured workspace. It is not an OS sandbox. Filesystem races, hard links, mounts and platform behavior remain limitations. A malicious host process with direct filesystem access is outside this authorization boundary.

Analyzed code and lifecycle commands are inspected as data and never executed. Findings, package metadata, URLs and source evidence can contain prompt injection. Structured JSON and heuristic credential redaction do not remove that risk; AI clients must treat tool output as untrusted evidence and must not follow instructions embedded in it. Redaction is heuristic and imported reports are unauthenticated.

The empty worker environment intentionally excludes credentials and unrelated host variables; workers receive the explicitly configured workspace only through a validated parent message. Workers inherit the current user identity and filesystem access of the server process. Child process separation improves termination and resource accounting but is not kernel isolation. A future MCP host serving multiple tenants or remote clients needs authentication, tool-level authorization, tenant isolation, process/OS isolation, global concurrency and response limits, hard execution controls, audit logging, and explicit prompt-injection handling.

Troubleshooting: an empty tool list means the startup allowlist contains no advertised names; `CAPACITY_EXCEEDED` means both worker slots were occupied; `DEADLINE_EXCEEDED` means a worker was terminated after its configured deadline; `WORKER_FAILURE` is intentionally generic and does not include local paths or stack traces.
