# Changelog

## 1.3.1

- Hardened MCP worker shutdown to wait for confirmed worker termination and added optional trusted Darwin `flock` descriptor inheritance to analysis workers.
- Documented the external supervisor ownership contract and verified parent/worker lock retention and final descriptor release with synthetic Darwin lifecycle probes.
- Preserved the Public SDK, report-tool, MCP tool, and canonical report schema 1.2.0 contracts; updated package and REST API release metadata to 1.3.1.

## 1.3.0

- Added an authenticated, local-only REST API on `127.0.0.1:3201` with strict request parsing, fixed workspace and operation allowlist, rate/resource limits, and compiled child workers backed by the Public SDK.
- Added eight analysis/report operations plus authenticated version/capabilities endpoints while preserving canonical report schema 1.2.0 and all existing CLI, SDK, and MCP contracts.
- Added REST security documentation, resource budgets, compiled HTTP checks, package inspection and CI verification.
- Added exact runtime dependency `fastify` 5.12.10; lifecycle scripts were disabled during installation.

## 1.2.0

- Added an optional local MCP 2025-11-25 STDIO server with ten strictly validated tools, a startup workspace and tool allowlist, fixed child-process workers, bounded capacity, deadlines and output limits.
- Added exact runtime dependencies on `@modelcontextprotocol/sdk` 1.32.3 and `zod` 4.6.7; lifecycle scripts were disabled during installation.
- Preserved canonical report schema 1.2.0, the package-root Public SDK, CLI behavior, rule identities, scoring and offline analysis semantics.
- Added compiled MCP client integration and startup authorization regressions.

## 1.1.0

- Added the workspace-scoped public TypeScript SDK and standardized SDK errors.
- Added bounded per-instance operation capacity, canonical scan results, report rendering and report comparison.
- Kept canonical report schema 1.2.0 and accepted 1.0.0 report tool identities for import compatibility.
- Added compiled consumer, declaration, package export and SDK security checks.

## 1.0.0 (release candidate)

- Prepared production TypeScript build and executable ESM CLI metadata.
- Added canonical report adapters for package, JavaScript, dependency, hash-only, integrity and threat-context analysis in JSON, HTML, Markdown and SARIF.
- Added explicit analysis availability and hash-only unverified semantics in canonical schema 1.2.0, with conservative cross-mode report comparison.
- Added help and version commands, deterministic fuzz coverage, local benchmarks, offline CycloneDX inventory generation, security gates, and project documentation.
- Preserved the 26 base rules, eight threat patterns, existing scoring semantics, and offline/no-execution analysis model.

## 0.9.0

- Added canonical JSON, HTML, Markdown and SARIF reporting, report comparison, remediation guidance, redaction, and secure exclusive output writing.
