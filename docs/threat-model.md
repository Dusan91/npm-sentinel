# Threat model

## Architecture and assets

NPM Sentinel has local readers, parsers and static analyzers for package manifests, lockfiles, lifecycle command text, JavaScript, integrity metadata, threat context, and reports. The v1.1.0 Public TypeScript SDK adds a host-selected workspace boundary and bounded per-instance concurrency for explicit integration requests. Important assets are the user’s source files, package metadata, identities and policy claims, report output, and local credentials that must not be collected or exposed.

## Trust boundaries and attacker assumptions

Inputs may be malformed, oversized, adversarially structured, contain terminal controls, secrets, markup, misleading names or hostile paths. Programmatic inputs are expected to be ordinary records and dense ordinary arrays. Cancellation accepts unmodified same-realm native `AbortSignal` instances; own string properties and symbol accessors are rejected without reading them, while native runtime symbol data properties are retained. Hostile `Proxy` traps cannot be reliably screened before reflective inspection and remain out of scope. SDK workspace checks reject absolute/parent paths, observed symlink components and non-regular files, including nested threat-context references. These in-process checks do not constrain a host application that has direct filesystem access and do not eliminate filesystem races, hard links or mount behavior. Caller-provided identities, trusted references, registry policies and mappings are claims unless supported by inspected input.

## STRIDE summary

| Threat | Mitigations implemented | Residual risk |
| --- | --- | --- |
| Spoofing | Explicit package and installed-instance identities; source-aware dependency graph; report fingerprints | Claims and matching digests do not authenticate a publisher or artifact ownership |
| Tampering | Bounded parsing, input validation, SRI comparison, report validation, exclusive output creation | Concurrent filesystem changes and report authenticity are not proven |
| Repudiation | Deterministic findings, scope metadata, report identities | Reports are unsigned and can be fabricated or modified |
| Information disclosure | Heuristic redaction, path minimization, terminal sanitization | Unknown secret forms may remain; redaction is not guaranteed |
| Denial of service | Per-engine byte, count, work, depth and output limits; per-instance operation slots reserved before native cancellation checks | No process-wide or tenant-wide concurrency cap, hard deadline or process isolation; not every boundary is independently benchmarked on all supported systems |
| Elevation of privilege | No analyzed-code execution, no lifecycle execution, no install/network/extract behavior | This does not make the host OS or Node runtime a sandbox |

## Scope and limitations

No complete semver or npm peer/workspace/link resolution is claimed. Registry policies and trusted identities are explicit caller configuration. Threat correlations are heuristics, not proof of an attack. Integrity matches show byte agreement against supplied metadata only. Report fingerprints aid identity and comparison but are guessable for low-entropy inputs and do not authenticate reports. Filesystem checks have check-to-open races and hard-link, mount and platform limitations. No automatic file discovery occurs.

Out of scope: runtime malware behavior, publisher identity verification, registry compromise, all possible npm resolver behavior, arbitrary hostile Proxy objects, and full filesystem sandboxing.
