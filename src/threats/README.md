# Threat correlation policy

`--threats --context context.json` accepts a JSON object with these fields:

```json
{
  "packageIdentity": { "name": "example-root", "version": "1.0.0" },
  "packageJson": "package.json",
  "packageLock": "package-lock.json",
  "javascriptFiles": [{ "path": "src/entry.js", "sourceType": "module", "packageInstanceId": "root" }],
  "lifecycleAssociations": [{ "scriptName": "postinstall", "filePath": "src/entry.js", "packageInstanceId": "root" }],
  "packageInstances": [{ "id": "dep-a", "packageName": "example-dep", "version": "2.0.0", "installedPath": "node_modules/example-dep" }],
  "artifact": { "path": "artifacts/example.tgz", "expectedIntegrity": "sha512-...", "lockfilePackagePath": "node_modules/example-dep", "packageInstanceId": "dep-a" },
  "trustedPackageIdentities": [{ "packageName": "example-dep", "version": "2.0.0" }],
  "expectedRegistryPolicies": [{ "kind": "scope", "selector": "@example", "registryHosts": ["registry.example.invalid"] }]
}
```

Only `packageIdentity` and `packageJson` are required. Package, lock, JavaScript, and artifact paths must be relative to the context file's directory. Absolute paths, backslashes, empty segments, `.` and `..` segments are rejected. The CLI checks every path component with `lstat` and rejects observed symlinks, then uses existing bounded readers for the final file. This does not provide atomic containment: filesystem races, hard links, mount changes, and platform-specific path behavior remain limitations. Inputs are explicitly named; the tool never discovers files. It does not execute commands, source files, packages, or artifacts.

Context package identities, installed-instance mappings, trusted references, registry policies, and script-to-file mappings are caller-provided claims. They are not ownership, provenance, registry precedence, or execution facts. A file association can support an indicator but cannot show that a lifecycle script executed that file. Lockfile integrity selection requires an exact non-root `installedPath`; root-record artifact selection is unsupported. Matching integrity does not establish publisher authenticity or package safety.

The caller package identity is compared with the inspected manifest and lockfile root when those identities are available. Mismatches are displayed and make the analysis partial; contradictory installed-instance claims against a matching lockfile path are rejected by context-file analysis. Missing comparison data is reported as unavailable. Caller claims are not silently rewritten to observed values.

Registry policy selection uses an exact package policy first, then a matching scope policy when no exact policy exists. Host sets are parsed, lowercased, sorted and compared as exact URL hostnames. Source observations are derived from inspected manifest declarations and lockfile records; unsupported or missing source data is not treated as a verified mismatch. A threat pattern does not add to the numeric Risk Score.

The CLI reports dependency source observations with `compatible`, `incompatible`, `missing`, `malformed`, `unsupported`, or `no-policy` status. Lockfile observations preserve reachable, unreachable, or unverified traversal scope. An incompatible source can support SCT-001 only when a matching explicit policy exists; unknown source syntax is not silently converted into an incompatible-source claim.

The exported `correlateThreats` entry point validates ordinary data objects, standard dense arrays, rule/category applicability, evidence fields and collection limits before calling the private correlator. Accessors, custom array methods, custom iterators, sparse arrays and unknown fields are rejected without invoking callbacks. As elsewhere in the project, arbitrary hostile Proxy objects are outside the trust boundary. Context lifecycle associations refer only to explicitly inspected root package scripts; they remain caller-declared and unverified.

## Resource limits

| Resource | Limit |
| --- | ---: |
| Context file | 262,144 bytes |
| Referenced files (package manifest, lock, JavaScript, artifact) | 35 |
| Cumulative context, manifest, lock, and JavaScript bytes | 20,971,520 bytes |
| A single explicitly selected artifact | 67,108,864 bytes |
| JavaScript input count | 32 |
| Recognized lifecycle scripts | 3 |
| Package instance claims | 128 |
| Trusted identity claims | 256 |
| Registry policies | 128 |
| Hosts in each registry policy | 64 |
| Registry hostname | 253 UTF-16 code units |
| Registry policy selector | 214 UTF-16 code units |
| Expected integrity metadata | 16,384 UTF-16 code units |
| Selected lockfile package path | 2,048 UTF-16 code units |
| Identity / relative path text | 4,096 UTF-16 code units |
| Relative path segments | 64 |
| Package name | 214 UTF-16 code units |
| Context instance ID | 128 UTF-16 code units |
| CLI context file path | 4,096 UTF-16 code units |
| Base findings | 50,000 total |
| Evidence references | 100,000 |
| Correlation work units | 500,000 |
| Threat findings | 10,000 |
| Cumulative normalized evidence text | 8,388,608 UTF-16 code units |
| Threat output text | 8,388,608 UTF-16 code units |

The existing manifest, lockfile, JavaScript, artifact, detector, and risk-engine ceilings also apply. Cumulative artifact bytes currently equal the one-artifact ceiling because the context schema accepts at most one artifact. Limits for OS path traversal races, hard-link identity, filesystem changes between checks and opens, and malicious proxy objects are not enforceable by these input checks.

The 100,000 evidence-reference ceiling is unreachable through normalized analyzer input because the stricter 50,000 base-finding ceiling applies first. The 35 referenced-file maximum is reachable with 32 JavaScript inputs, a manifest, lockfile and artifact; one more input is rejected by the schema. The 500,000 work ceiling is enforced before indexing, correlation, identity construction and output sorting, but its exact boundary is not independently exercised by a focused test. Exact-limit tests cover context-file bytes, registry host count, referenced-file count, cumulative non-artifact bytes, threat count, direct correlation evidence count and direct evidence-text limits. The final combined output-text ceiling and several identity-array ceilings do not each have standalone exact-limit tests.

## Threat semantics

The eight SCT rules consume only base analyzer findings or explicitly inspected records. They do not add points to the established Risk Score. Exact repeated analyzer observations are removed before context risk assessment; distinct dependency paths, scopes, installed records and artifacts remain separate. Indicator confidence is reported separately from package-attribution confidence (`unavailable`, `limited`, or `moderate`). These labels describe evidence and relationship quality, not a calibrated probability. Unreachable lockfile findings remain visible with their original scope and never establish active dependency use. Threat patterns do not feed back into correlation.

SCT-001 requires an explicitly selected registry policy and a syntactically incompatible source observation. SCT-002 requires DEP-006 similarity evidence and an exact caller-supplied trusted name. SCT-003 reports a suspicious network-command syntax finding in a named lifecycle script. SCT-004 needs a detected JS-001/JS-002 indicator and a caller-declared mapping to an existing package lifecycle script. SCT-005 reuses OBF-008. SCT-006 requires INT-001 with `mismatch`. SCT-007 requires at least two distinct provenance rule IDs for one dependency name, scope, and installed/source identity. SCT-008 requires three distinct base categories on one package instance identity. No rule confirms an attack or malicious behavior.
