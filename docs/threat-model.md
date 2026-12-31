# Threat model

## Architecture and assets

NPM Sentinel has local readers, parsers and static analyzers for package manifests, lockfiles, lifecycle command text, JavaScript, integrity metadata, threat context, and reports. The Public TypeScript SDK adds a host-selected workspace boundary and bounded per-instance concurrency. The local MCP and REST services add startup operation authorization and fixed child workers. REST also adds a loopback-only listener, bearer authentication, Host/Origin validation, duplicate-aware JSON parsing, strict request schemas, bounded rate and aggregate bytes, and sanitized HTTP errors. Important assets are the user’s source files, package metadata, identities and policy claims, report output, and local credentials that must not be collected or exposed.

## Trust boundaries and attacker assumptions

Inputs may be malformed, oversized, adversarially structured, contain terminal controls, secrets, markup, misleading names or hostile paths. Programmatic inputs are expected to be ordinary records and dense ordinary arrays. Cancellation accepts unmodified same-realm native `AbortSignal` instances; own string properties and symbol accessors are rejected without reading them, while native runtime symbol data properties are retained. Hostile `Proxy` traps cannot be reliably screened before reflective inspection and remain out of scope. SDK workspace checks reject absolute/parent paths, observed symlink components and non-regular files, including nested threat-context references. These in-process checks do not constrain a host application that has direct filesystem access and do not eliminate filesystem races, hard links or mount behavior. Caller-provided identities, trusted references, registry policies and mappings are claims unless supported by inspected input.

## STRIDE summary

| Threat | Mitigations implemented | Residual risk |
| --- | --- | --- |
| Spoofing | Explicit package and installed-instance identities; source-aware dependency graph; report fingerprints | Claims and matching digests do not authenticate a publisher or artifact ownership |
| Tampering | Bounded parsing, input validation, SRI comparison, report validation, exclusive output creation | Concurrent filesystem changes and report authenticity are not proven |
| Repudiation | Deterministic findings, scope metadata, report identities | Reports are unsigned and can be fabricated or modified |
| Information disclosure | Heuristic redaction, path minimization, terminal sanitization | Unknown secret forms may remain; redaction is not guaranteed |
| Denial of service | Per-engine byte, count, work, depth and output limits; two REST/MCP workers with no queue; HTTP request/response and aggregate byte limits; rate, connection and timeout limits; worker termination on deadline/disconnect | Child process limits are not OS resource controls; V8 old-space is not an RSS cap; timing and cleanup are not hard real-time; not every boundary is independently benchmarked |
| Elevation of privilege | No analyzed-code execution, no lifecycle execution, no install/network/extract behavior | This does not make the host OS or Node runtime a sandbox |

## Scope and limitations

No complete semver or npm peer/workspace/link resolution is claimed. Registry policies and trusted identities are explicit caller configuration. Threat correlations are heuristics, not proof of an attack. Integrity matches show byte agreement against supplied metadata only. Report fingerprints aid identity and comparison but are guessable for low-entropy inputs and do not authenticate reports. Filesystem checks have check-to-open races and hard-link, mount and platform limitations. No automatic file discovery occurs.

Out of scope: runtime malware behavior, publisher identity verification, registry compromise, all possible npm resolver behavior, arbitrary hostile Proxy objects, and full filesystem sandboxing.

## REST-specific limits

REST accepts one operator token per process from `NPM_SENTINEL_API_TOKEN`; tokens are not accepted in URLs or arguments and are compared using fixed-size timing-safe digests. Every endpoint except minimal health requires authentication. Authentication does not distinguish local users. The process rejects all Origin headers and accepts only its exact loopback Host value. It does not trust forwarding headers, enable CORS, terminate TLS, support remote deployment, or isolate tenants.

Request and response caps, rate and connection controls, duplicate JSON key handling, and report size encoding budgets are listed in [REST API documentation](rest-api.md) and [resource limits](resource-limits.md). Report content may still include misleading or prompt-injection evidence; callers must treat it as untrusted data. A same-user process can access the same files and can use the local bearer token if it obtains it.
# MCP integration boundary

The local MCP server binds one trusted workspace and one startup tool allowlist per process. Tool arguments cannot set workspace, executable, environment, or worker configuration. Analysis runs in fixed child Node.js workers with a minimal empty environment and bounded request, response, worker-count, deadline, and V8 old-space settings. Child processes are not an OS sandbox; same-user filesystem permissions, hard links, mounts, residual path races, and host access remain relevant. STDIO does not authenticate separate users or agents sharing its transport.

The bounded STDIO adapter returns generic JSON-RPC parse and invalid-request errors for complete malformed frames, does not answer notifications or malformed client response messages, and closes on oversized framing or incomplete EOF. Output accounting includes UTF-8 newline framing and remains charged through the Writable callback. The project passed runtime verification on Node 20.20.2 and 22.23.1 with the current installed dependency tree; fresh offline strict-engine installation could not be verified on Node 22, and Node 20 strict-engine installation is rejected by an SDK HTTP transitive package's engine declaration, although that HTTP module is not on the STDIO import path.

On Darwin, a trusted supervisor may pass an open regular-file descriptor for an exclusively held `flock` session lock. MCP validates the descriptor but cannot query kernel lock ownership; the required ownership marker is a contractual supervisor assertion. The same open-file lock reference is inherited by each analysis worker and remains until every descriptor reference closes. Workers never call `LOCK_UN`; shutdown waits for confirmed worker termination. This retention behavior is verified for Darwin `flock`, not POSIX record locks or other platforms. A supervisor that passes an unlocked file or falsely asserts ownership defeats the intended session-lock guarantee.

Analyzed files and evidence remain untrusted data and may contain prompt injection. MCP structure and credential redaction do not make evidence safe to follow as instructions. Clients must treat it as data. A future remote or multi-tenant integration must add trusted identity assignment, tool authorization, tenant isolation, global resource limits, process/OS isolation, hard execution controls, and audit logging.
