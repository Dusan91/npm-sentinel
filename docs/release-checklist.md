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
- [ ] Review schema 1.2.0 availability semantics and remaining resource-boundary evidence in `docs/resource-limits.md`.
- [ ] Obtain explicit human approval before creating a tag or publishing. No automation in this repository publishes or deploys.

This checklist does not certify that a package is benign, authentic, vulnerability-free, or compatible with every npm environment.
