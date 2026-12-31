# NPM Sentinel

NPM Sentinel is a local, offline defensive analyzer for npm package supply-chain indicators. It inspects explicitly supplied manifests, lockfiles, JavaScript files and package artifacts. It does not install packages, contact registries, extract archives, or execute analyzed content. Findings are heuristic indicators; the malware verdict is always **Unknown**.

## Requirements

- Node.js 22.12 or later (v1.3.0 REST and package checks target Node.js 22; v1.2.0 CLI/SDK/MCP baseline also passed on Node.js 20.20.2).
- pnpm 9.12.2, pinned by `packageManager` and `pnpm-lock.yaml`.
- Existing dependencies from the repository installation; this project does not fetch them during analysis.

## Local development

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck
pnpm test
pnpm run build
```

The install command above disables dependency lifecycle hooks. Analysis itself is offline and never executes package scripts. `pnpm run verify` runs the configured local gates. `pnpm run test:fuzz` runs fixed-seed bounded fuzz cases (`0x51a7c0de`, plus targeted seed `0x7c31d9a5`) across malformed text, CLI arguments, standalone adapters, report imports, risk scoring, threat correlation, fingerprints, redaction and integrity metadata. It checks deterministic results, score/rule invariants and synthetic credential redaction without running analyzed content. `pnpm run benchmark` runs local synthetic benchmarks. See [resource limits](docs/resource-limits.md) and [release verification](docs/release-checklist.md).

## CLI

After `pnpm run build`, use `node dist/cli.js --help` or `--version`. A packed installation exposes the `npm-sentinel` bin.

```text
npm-sentinel package.json
npm-sentinel --js src/index.js
npm-sentinel --deps package.json --lockfile package-lock.json
npm-sentinel --hash package.tgz
npm-sentinel --integrity package.tgz --expected 'sha512-…'
npm-sentinel --threats --context analysis-context.json
npm-sentinel package.json --format json --output package-report.json
npm-sentinel --js src/index.js --format html --output javascript-report.html
npm-sentinel --deps package.json --lockfile package-lock.json --format markdown --output dependencies.md
npm-sentinel --hash package.tgz --format json --output hashes.json
npm-sentinel --integrity package.tgz --expected 'sha512-…' --format sarif --output integrity.sarif
npm-sentinel --threats --context analysis-context.json --format sarif --output report.sarif
npm-sentinel --compare baseline.json current.json
```

`--format` and `--output` must be supplied together at the end of an analysis command. When absent, existing terminal output is preserved. Report-file generation is available for package, JavaScript, dependency, hash-only, integrity and threat-context modes in JSON, HTML, Markdown and SARIF. Exit codes are 0 for completed analysis (even with findings), 1 for analysis/operational failure, and 2 for invalid arguments.

## Analysis and scoring

The analyzer has 26 base rules and eight correlated threat patterns. The existing risk engine applies base-rule weights, deduplication and bounded correlation adjustments, caps the score at 100, and classifies it using the existing thresholds. Threat patterns are reported separately and add no numeric risk points. Unreachable lockfile findings remain visible outside the primary dependency score. Integrity agreement is not publisher authentication or a malware verdict.

The reusable [TypeScript SDK](docs/sdk.md) is available from the package root. The optional [local MCP server](docs/mcp.md) uses STDIO and a startup workspace/tool allowlist. The optional [local REST API](docs/rest-api.md) binds only to loopback, requires bearer authentication, and uses a startup workspace and operation allowlist. Both use fixed child workers; neither is an OS sandbox. All interfaces return canonical redacted results. Terminal CLI output is staged and passed through the reporting redaction implementation with an 8-million-code-unit operation budget before any output is emitted; exceeding that budget fails closed. Redaction is heuristic and cannot recognize every secret format. Run `pnpm run test:terminal` after the production build to verify compiled CLI canaries and the 24 report combinations. See the [architecture](docs/architecture.md) and [threat model](docs/threat-model.md) for trust boundaries and limitations.

## Reports

Canonical schema 1.2.0 reports represent each mode’s applicable findings and explicitly mark unavailable, not-applicable, unverified and not-analyzed sections. All formats use the same validated canonical model and redaction pipeline. Hash-only reports list computed digests but remain unverified. JSON fingerprints are SHA-256 identity aids, not authenticity proofs. HTML has fixed local styling and no script or remote resource. Markdown safety is source-level neutralization; downstream renderer behavior can vary. SARIF was checked structurally; a full local schema validator was not available. Report comparison treats different modes conservatively, reports input-content changes separately where content identities exist, and never calls missing findings resolved.

## Offline SBOM

`pnpm run sbom` creates `reports/npm-sentinel.cdx.json` from the root manifest and pnpm v9 lockfile, with exclusive creation. It does not query registries. License fields absent from the lockfile are omitted. The current generator does not reconstruct complete pnpm snapshot relationships, which is declared in the SBOM. An SBOM is an inventory, not a vulnerability-free certification.

## Security disclosure

See [SECURITY.md](SECURITY.md). No private reporting contact is configured; use the repository’s public issue or security-reporting facility after checking its current availability. Please do not include credentials or private package contents in a report.

## License

The package currently carries the repository’s existing `ISC` metadata. This release work does not select or change the project license; confirm ownership and licensing before distribution.
# Local MCP server

NPM Sentinel provides an optional local STDIO MCP server in v1.2.0. See [the MCP guide](docs/mcp.md) for startup authorization, tools, worker limits, and AI-client safety guidance. The server does not expose a network listener and does not authenticate multiple users sharing its transport.
