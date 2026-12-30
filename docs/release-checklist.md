# Release candidate checklist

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
- [ ] Record that Node 20/22 runtime tests use the current installed tree; strict offline installation fails on Node 20 due to the SDK's unused HTTP transitive engine metadata, while a fresh Node 22 install was unavailable because the SDK tarball is not cached.
- [ ] Review schema 1.2.0 availability semantics and remaining resource-boundary evidence in `docs/resource-limits.md`.
- [ ] Obtain explicit human approval before creating a tag or publishing. No automation in this repository publishes or deploys.

This checklist does not certify that a package is benign, authentic, vulnerability-free, or compatible with every npm environment.
# v1.2.0 MCP release checks

- [ ] MCP STDIO initialization, tool discovery, allowlist, worker and cancellation checks pass.
- [ ] Only exact `@modelcontextprotocol/sdk` and `zod` direct runtime dependencies are added; lockfile integrity values are present.
- [ ] Compiled MCP process emits protocol messages only on stdout and uses a fixed, bounded worker policy.
- [ ] No package lifecycle scripts, analysis content, or external network operations are executed by the MCP server.
