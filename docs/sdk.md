# Public TypeScript SDK

NPM Sentinel 1.2.0 exposes a small ESM SDK from the package root. The SDK adapts the existing analyzers, risk engine, threat correlator and canonical report pipeline; it does not add parallel detection or scoring. It is an in-process integration layer, not an operating-system sandbox. The optional MCP executable is a separate entry point and does not start when consumers import the SDK.

## Import and basic use

```typescript
import { createSentinel, SentinelError } from 'npm-sentinel';

const sentinel = createSentinel({ workspaceRoot: '/authorized/project' });
try {
  const report = await sentinel.scanPackage({ path: 'package.json' });
  console.log(report.riskAssessment.finalScore, report.baseFindings);
  const json = await sentinel.generateReport({ report, format: 'json' });
} catch (error) {
  if (error instanceof SentinelError) {
    console.error(error.code, error.message);
  }
}
```

`createSentinel` requires an existing absolute directory. It rejects a symbolic link in any component of that directory path. Requests accept only workspace-relative POSIX-style paths; absolute paths, empty paths, dot/parent components, NUL bytes, drive/URI forms and unknown properties are rejected. Repeated native path separators such as `nested//package.json` are accepted and normalize to the same in-workspace path.

## Methods

| Method | Input | Result |
| --- | --- | --- |
| `scanPackage({ path, signal? })` | Explicit package manifest path | Validated canonical `package` report |
| `scanJavaScript({ path, sourceType?, signal? })` | Explicit JS path; source type defaults to `module` | Canonical `javascript` report |
| `scanDependencies({ path, lockfilePath?, signal? })` | Explicit manifest and optional explicit lockfile | Canonical `dependencies` report |
| `hashArtifact({ path, signal? })` | Explicit artifact path | Canonical `hash` report with `unverified` integrity state |
| `verifyIntegrity({ path, expected, signal? })` | Artifact and explicit metadata source array | Canonical `integrity` report |
| `scanThreats({ path, signal? })` | Explicit threat-context JSON path | Canonical `supply-chain-threats` report |
| `generateReport({ report, format, signal? })` | Canonical report and `json`, `html`, `markdown` or `sarif` | Rendered string; does not write a file |
| `compareReports({ baseline, current, signal? })` | Two reports | Validated comparison result |
| `getCapabilities()` | None | Frozen capability record |
| `getVersion()` | None | `1.2.0` |

All scan results use canonical schema 1.2.0. New reports identify tool version 1.2.0; validation accepts reports from tool versions 1.0.0 and 1.1.0 under the same schema. The SDK does not change report authenticity semantics. Fingerprints are not signatures. Imported scores are internally checked but not authenticated.

`scanDependencies` uses `path` for the manifest and `lockfilePath` only when the caller explicitly supplies it. Integrity metadata must be supplied in `expected`; the SDK performs no metadata discovery. `scanThreats` follows only the paths explicitly listed by the context document.

## Workspace authorization and filesystem limits

The host chooses `workspaceRoot` at construction. Methods cannot replace it. Before each read, the SDK resolves the request beneath that root and checks every observed path component with `lstat`; all components must be non-symlinks and the final component must be a regular file. Threat-context references are separately checked against the outer SDK root even though the threat analyzer resolves them relative to the context file’s directory. No unrelated files are discovered.

These checks are followed by the project’s existing bounded readers and final-component no-follow checks. Filesystem changes between checks and opens remain possible. Hard links, mount points, platform behavior and races are not fully contained. A host application with direct Node.js filesystem access can bypass SDK policy; the SDK is not an OS sandbox.

## Validation and result handling

Public option records must be ordinary objects with own data properties and only documented keys. Accessors, custom prototypes, symbols, sparse/custom arrays and unsupported values are rejected before reads. Expected integrity sources are copied from bounded dense arrays. Hostile Proxy objects remain outside the trust boundary.

Canonical builders and validators apply the existing heuristic redactor after analysis. Inputs are not redacted before detection, hashing, risk assessment, correlation or fingerprint construction. Results retain `Malware verdict: Unknown`; zero score is not a safety statement; hash-only reports are unverified; unreachable dependency findings remain visible but excluded from primary scoring; threat patterns add no numeric risk points. Unknown secret formats can remain.

## Operation policy and cancellation

The default is four concurrent operations per SDK instance; callers can choose 1–16. A slot is reserved before cancellation state is read. When all slots are occupied, a new operation is rejected immediately with `CAPACITY_EXCEEDED`; there is no queue. Capacity is returned in `finally` on success, failure or cancellation. This limit is per instance, not process-wide or tenant-wide.

Cancellation accepts genuine, unmodified, same-realm native `AbortSignal` instances using the runtime’s base prototype. Ordinary `AbortController` signals and, when provided by the runtime, `AbortSignal.timeout()` and `AbortSignal.any()` signals are supported. Native subclasses, cross-realm signals, modified prototypes, own string properties (including shadowed state), and own symbol accessors are rejected. Node’s runtime-owned symbol data properties are retained; the SDK does not read caller-defined symbol values. The SDK reads cancellation state with a captured native getter and does not read the abort reason or include it in public errors.

The signal is checked before work and after completion. Cancellation does not interrupt active synchronous analysis, Acorn parsing, or CPU-bound scoring/correlation. A cancellation during active work can therefore be reported after that work finishes. No hard timeout, process-wide concurrency control, or process isolation is provided.

Per-operation limits remain those of the existing components: package manifest 16 MiB, dependency manifest 1 MiB, lockfile 16 MiB, JavaScript 1 MiB, artifact 64 MiB, threat-context file 256 KiB and the documented detector, graph, report and redaction budgets in [resource limits](resource-limits.md). An operation slot is not a substitute for those per-analysis limits.

## Error contract

`SentinelError` has stable `code` and `operation` fields and a safe `toJSON()` representation. It intentionally contains no raw path, analyzer source text, filesystem message, cause or stack in serialized output.

| Code | Meaning |
| --- | --- |
| `INVALID_INPUT` | Unsupported runtime input shape or option |
| `ACCESS_DENIED` | Outside root, symbolic link, or non-regular input |
| `RESOURCE_LIMIT` | Existing resource budget exceeded |
| `PARSE_ERROR` | Malformed or invalid text input |
| `UNSUPPORTED_FORMAT` | Unknown report format |
| `IO_ERROR` | Required local file is missing or unavailable |
| `ANALYSIS_FAILED` | Analysis failed for another reason |
| `CANCELLED` | Signal was already aborted or was observed after work |
| `CAPACITY_EXCEEDED` | Concurrent-operation limit reached |

```typescript
try {
  await sentinel.scanJavaScript({ path: 'setup.js' });
} catch (error) {
  if (error instanceof SentinelError) {
    switch (error.code) {
      case 'ACCESS_DENIED':
      case 'RESOURCE_LIMIT':
      case 'PARSE_ERROR':
      case 'CAPACITY_EXCEEDED':
        console.error(error.code);
        break;
    }
  }
}
```

## ACCE-style integration example

[`examples/acce-integration.ts`](../examples/acce-integration.ts) accepts a workspace selected by its host, scans the package and explicit lockfile, inspects findings and risk, catches `SentinelError`, and returns a generated canonical JSON report. Its harmless fixture is under [`examples/sdk-fixture`](../examples/sdk-fixture/). It does not assume ACCE internals or modify another repository.

## Package and versioning

The supported package export is only `npm-sentinel`. Internal source modules are not supported package subpaths. The package root points to the SDK ESM entry and generated declaration file; the `npm-sentinel` executable remains the CLI. Importing the SDK does not import the CLI entry point or start analysis.

SDK API changes follow package semver. Canonical report schema changes are versioned separately and require explicit compatibility handling. Consumers should branch on `SentinelError.code`, not message text.

## Limitations

The SDK inherits heuristic static detection and redaction, incomplete npm resolver semantics, unsigned reports, unverified caller claims, filesystem race and platform limits, bounded fuzz coverage, and no external vulnerability intelligence. It provides no malware-safety certification, hard deadline, execution sandbox or isolation from a privileged host process.
