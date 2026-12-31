# Release candidate checklist

- [ ] For v1.3.1, verify the optional Darwin MCP lock descriptor, supervisor trust contract, and confirmed worker-exit lifecycle using the repeated synthetic SIGKILL probes.
- [ ] Confirm package and REST API metadata are 1.3.1 while CLI, SDK, MCP server, report-tool identity, and report schema remain 1.2.0 for compatibility.
- [ ] Review `git diff` and confirm no generated temporary files or secrets.
- [ ] Confirm version and package metadata, then run `pnpm run verify` and inspect its typecheck, full test, security, fuzz, build, SBOM and package-content gates.
- [ ] Run `pnpm run benchmark`; retain environment and dataset notes with the release evidence.
- [ ] Run `node dist/cli.js --help` and `--version` and verify the packed file allowlist with lifecycle scripts disabled.
- [ ] Generate and inspect the offline CycloneDX SBOM; record its relationship and license limitations.
- [ ] Exercise all six analysis modes across JSON, HTML, Markdown and SARIF; verify format equivalence, unverified hash-only status, redaction canaries, scope comparison, input/output collisions and failure behavior.
- [ ] After production build, run the compiled CLI terminal redaction suite across six analysis modes, report comparison, error paths, and all 24 report combinations (`pnpm run test:terminal`).
- [ ] Run SDK functional/security tests and compiled package-root import, declaration, export-boundary, CLI-parity and side-effect checks (`pnpm run test:sdk`, `pnpm run test:sdk-package`).
- [ ] Verify native AbortSignal validation, accessor canaries, re-entrant capacity rejection, exact configured concurrency and cancellation cleanup on supported Node.js runtimes.
- [ ] Review `docs/sdk.md` workspace scope, cancellation limitations, exported API and error contract before release.
- [ ] Review `docs/mcp.md`, launch only with a trusted workspace and explicit tool allowlist, and verify worker termination, protocol framing, resource caps, and prompt-injection guidance.
- [ ] Verify malformed JSON and invalid request responses (`-32700`, `-32600`), notification silence, UTF-8 newline-inclusive output accounting, and backpressure cleanup on the compiled MCP process.
- [ ] Review `docs/rest-api.md` and `docs/architecture.md`; verify only loopback binding, bearer authentication, fixed workspace, explicit allowlist, duplicate-key rejection, request/response budgets and worker lifecycle behavior.
- [ ] Run `pnpm run test:api` against the compiled `npm-sentinel-api`; exercise all eight operations, all disabled-operation behavior, strict Host/Origin checks, worker cancellation, rate limits, malformed IPC, and graceful shutdown.
- [ ] Verify REST returns the existing Public SDK semantics and canonical report schema 1.2.0, including NPM-001/NPM-002, risk 30/100, MEDIUM, and malware verdict Unknown for `fixtures/security/multiple-indicators/package.json`.
- [ ] Inspect the v1.3.1 tarball, including `dist/api/cli.js`, `dist/api/server.js`, and `dist/mcp/analysis-worker.js`, with lifecycle scripts disabled.
- [x] Review Fastify 5.12.10's exact lockfile integrity and transitive graph; `pnpm audit --prod` reported no known vulnerabilities. `npm audit signatures` checked 321 package signatures and 107 attestations in the installed tree.
- [x] Independent lifecycle security audit and LOW-severity test-cleanup remediation completed; run final v1.3.1 release verification before release.
- [x] Record runtime and install evidence separately: the current runtime is Node 22.23.1; the fresh offline production install from the v1.3.0 manifest and lockfile succeeded on Node 22.23.1 with lifecycle scripts disabled. Node 20 is below the declared v1.3.1 engine floor; recheck the v1.3.1 clean install before release.
- [ ] Review schema 1.2.0 availability semantics and remaining resource-boundary evidence in `docs/resource-limits.md`.
- [ ] Obtain explicit human approval before creating a tag or publishing. No automation in this repository publishes or deploys.

This checklist does not certify that a package is benign, authentic, vulnerability-free, or compatible with every npm environment.
# v1.2.0 MCP compatibility checks

- [ ] MCP STDIO initialization, tool discovery, allowlist, worker and cancellation checks pass.
- [ ] Only exact `@modelcontextprotocol/sdk` and `zod` direct runtime dependencies are added; lockfile integrity values are present.
- [ ] Compiled MCP process emits protocol messages only on stdout and uses a fixed, bounded worker policy.
- [ ] No package lifecycle scripts, analysis content, or external network operations are executed by the MCP server.
