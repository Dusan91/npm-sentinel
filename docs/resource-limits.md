# Resource limits

Limits are enforced in the owning code. Byte limits are bytes; text/identity limits are UTF-16 code units unless stated. “Reachable” means the input/API can exercise the value; this table does not claim every boundary has a dedicated exact and plus-one test. Existing test coverage varies by subsystem; use each owner’s tests as the verification source.

| Owner | Limit | Unit | Enforcement / failure |
| --- | --- | --- | --- |
| Dependency reader | Manifest 1,048,576; lockfile 16,777,216 | bytes | Bounded file reader rejects over limit |
| Dependency normalizer | declarations 20,000; name 214; specifier 4,096; source identity 4,096 | entries/code units | Before normalization |
| Lockfile parser | records 99,999; declarations 200,000; package declaration 20,000; integrity field 16,384 | records/code units | Parser rejects malformed or excess records |
| Dependency rules | references 512; registry hosts 64; typo work 10,000,000 | entries/comparisons | Options validated and work charged |
| Dependency engine | invocations 300,000; findings 10,000; finding text 8,388,608 | calls/entries/code units | Rejects exhausted budget |
| Dependency graph | nodes 100,000; edges 100,000; work 1,000,000 | objects/probes | Rejects graph growth/work excess |
| JavaScript reader | 1,048,576 | bytes | Rejects oversized source |
| Lifecycle package reader | 16,777,216 | bytes | Bounded regular-file read before JSON parsing; exact and plus-one boundary tests |
| Obfuscation engine | source 1,048,576; rules 32; invocations 1,000,000; findings 10,000; text 1,048,576 | code units/rules/calls/entries | Rejects excess |
| Concatenation analyzer | nodes 10,000; work 1,000,000 | nodes/operations | Rejects excess |
| AST/string analysis | AST nodes 100,000; Base64 65,536 | nodes/code units | Rejects excess |
| Integrity reader | artifact 67,108,864; chunk 65,536 | bytes | Streaming cumulative limit; rejects growth/plus-one |
| Integrity metadata | text 16,384; tokens 64; digests 64; sources 64; identity 4,096; package path 2,048 | code units/items | Parser/verifier rejects excess |
| Integrity detection | findings 512; text 1,048,576 | items/code units | Detection rejects excess |
| Threat context | file 262,144; references 35; cumulative non-artifact input 20,971,520; artifacts 67,108,864; JS files 32; instances 128; trusted references 256; policies 128; hosts/policy 64; identity 4,096; name 214; context ID 128; path segments 64 | bytes/items/code units | Validation/read pipeline rejects excess |
| Threat evidence/correlation | findings 50,000; refs 100,000; evidence text 8,388,608; field 1,048,576; lifecycle scripts 3; correlation work 500,000; threat findings 10,000; output text 8,388,608 | entries/code units/operations | Normalizer/correlator rejects excess |
| Risk engine | findings 250,000; input text 8,388,608; work 1,000,000; explanations 64; explanation text 16,384 | entries/code units/operations | Normalizer/scorer rejects excess |
| Reporting | import/model 16,777,216; base findings 50,000; threats 10,000; refs 100,000; text 1,048,576; identity 4,096; redaction work 8,000,000; fingerprint material 16,384; comparison work 500,000; output 16,777,216 | bytes/code units/items/operations | Validation, rendering and writing reject excess |
| Public SDK | concurrent operations 1–16 (default 4); queue length 0 | active operations | Reserves a slot before native AbortSignal state checks; rejects immediately with `CAPACITY_EXCEEDED`; active operation slots release in `finally`. This is per instance only; host integrations need process-wide and tenant-wide limits. Per-analysis limits remain those of the underlying readers and engines. |

## REST API service limits (v1.3.0)

| Owner | Limit | Unit | Enforcement / failure |
| --- | --- | --- | --- |
| REST listener | `127.0.0.1:3201` only; 64 connections; 100 requests per socket | sockets/requests | Non-loopback startup configuration and unexpected Host values are rejected; no proxy trust |
| REST HTTP parser | 16,384 header bytes; 64 headers; 30,000 ms request timeout; 10,000 ms connection timeout; 5,000 ms keep-alive timeout | bytes/count/ms | Node HTTP server and Fastify limits; unsupported content encoding and media type rejected |
| REST scan request | 1,048,576 | bytes | Includes JSON encoding; larger bodies return `RESOURCE_LIMIT` |
| REST report generation request | 17,825,792 | bytes | Bounded JSON body around existing 16 MiB report model limits |
| REST report comparison request | 35,651,584 | bytes | Bounded JSON body for two imported reports plus encoding overhead |
| REST aggregate requests | 41,943,040 | in-flight bytes | Requires a bounded Content-Length and reserves before body parsing; excess rejected with `RESOURCE_BUDGET_EXCEEDED` |
| REST worker service | 2 active workers; queue 0; default deadline 30,000; max deadline 120,000; V8 old-space 256 | workers/ms/MiB | Reuses MCP fixed compiled worker manager; capacity rejects immediately; disconnect/deadline terminates worker |
| Worker IPC request | 39,845,888 | bytes | Worker manager measures serialized request before spawning or sending; larger messages are rejected |
| Worker IPC response validation | nesting depth 64; data nodes 500,000; serialized response 16,777,216 | levels/nodes/bytes | Rejects accessors, symbols, unsupported prototypes, cycles/shared references, malformed top-level shapes and over-budget JSON without invoking accessors |
| REST response | 16,777,216 per serialized response; 33,554,432 aggregate outstanding response bytes | bytes | Checked before HTTP response; aggregate reservation released on finish or socket close |
| REST authentication/rate | One 32–96 random-byte base64url token; 60 requests/minute default; 2,048 limiter entries maximum | token bytes/requests/entries | Bearer-only, bounded and timing-safe digest comparison; rate state is in-memory and per API process |

The HTTP service checks exact request and response serialization sizes. Its report generation body ceiling is slightly above one report model limit; comparison permits two such models. Existing report validation still enforces canonical schema and work limits. A response can still consume more RSS than its serialized size, and two Node children plus the parent can exceed the configured V8 old-space total because V8 old-space is not an OS memory limit.

Exact-boundary status is not uniform. Exact/+1 checks cover imported JSON bytes, cumulative report redaction work, fingerprint identity material, canonical model UTF-8 bytes, serialized JSON output, and HTML/Markdown projected-expansion guards. A direct threat correlator test finds and exercises the exact combined-output-text threshold. The canonical model byte guard was tested with three-byte UTF-8 text split across bounded fields; this reaches 16 MiB before the 8-million-code-unit redaction ceiling. The final HTML/Markdown/SARIF byte ceiling is not separately reached through a renderer: conservative preflight guards reject projected output first, and full rendered expansion across all model shapes remains unverified. SARIF's shared JSON serializer has exact/+1 byte tests. Reporting comparison work is unreachable through canonical model caps (at most 120,000 finding entries across two reports), while its guard remains defense in depth. Threat correlation's 500,000-operation ceiling is reachable in principle but has no dedicated exact/+1 operation-count fixture; the 10,000 threat count and combined output-text bounds are exercised. Risk finding, text, and correlation-work boundaries have exact/+1 tests; risk explanation limits are enforced but not independently driven to both exact boundaries.

## Boundary evidence

- **Exact and plus-one exercised:** dependency manifest/lock reads, declaration and lock-record counts, graph nodes/edges/work, registry/reference lists and typo work; JavaScript reader bytes; obfuscation source/rule/invocation/finding/text/AST and concatenation budgets; integrity artifact bytes, metadata text/tokens, identity and selected package path; threat context bytes, referenced files, cumulative input bytes, registry hosts, evidence count/text and threat count; risk finding count, text and correlation work; report imported bytes, report redaction work, fingerprint material and JSON serialized output; lifecycle package JSON bytes (16 MiB). HTML and Markdown projected-expansion guards have exact/plus-one unit tests, but complete rendered-output expansion is not exhaustively proven for all model shapes.
- **Configured but not independently exact/+1 verified for every limit:** dependency raw finding text, integrity finding count/text and digest count, threat correlation work, most threat identity/count fields, risk explanation count/text, report model byte size, report finding/reference counts, SARIF worst-case expansion, and exact complete HTML/Markdown output at the ceiling.
- **Unreachable in normal validated reports:** comparison work 500,000 entries, because two accepted reports together can contain at most 120,000 base and threat findings. The comparison guard remains defense in depth.
- **Not established by these tests:** hostile `Proxy` behavior, every concurrent filesystem race, worst-case GC/allocator amplification, and platform behavior outside the local POSIX/macOS environment.
# MCP service process limits (v1.2.0)

The optional local MCP executable uses a bounded adapter implementing the official SDK `Transport` contract. It accepts a 1 MiB accumulated STDIO receive buffer, emits at most a 16 MiB aggregate outstanding serialized JSON-RPC budget, runs at most two analysis workers with no queue, defaults to a 30 second worker deadline (bounded to 120 seconds), and starts each worker with a 256 MiB V8 old-space limit. Output is measured as the actual compact UTF-8 wire frame, including its newline, before forwarding and released after the Writable callback or failure. The input cap includes newline framing and can reject coalesced frames whose combined bytes exceed the buffer cap. Protocol parse and invalid-request replies use bounded generic error objects; an error reply is not recursively attempted if the output budget or connection prevents it.

The V8 limit is not a process RSS limit. Termination uses SIGTERM followed by SIGKILL after 500 ms; OS scheduling and process teardown mean the deadline is not a hard wall-clock termination guarantee. Existing analyzer limits remain in force inside each worker. These are per-server limits; future multi-server or multi-tenant hosts need global limits and OS isolation.
