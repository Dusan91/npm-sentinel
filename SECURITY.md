# Security policy

NPM Sentinel is a defensive offline analyzer, not a sandbox, malware verdict service, package authenticity system, or complete npm resolver.

## Reporting a vulnerability

Do not include credentials, private registry configuration, proprietary package files, or exploit payloads in public issues. Check the GitHub repository page for its current private vulnerability-reporting option before sharing sensitive details. No dedicated email address or response-time commitment is configured here.

## Supported boundary

The program accepts explicitly selected local files and ordinary JavaScript data objects at programmatic APIs. Arbitrary hostile JavaScript `Proxy` objects are outside the API trust boundary. Analyzed JavaScript and lifecycle commands are parsed or inspected as data and are never executed. No registry request or package installation is part of analysis.

Filesystem checks reject many final-component and parent symlink cases and validate opened files, but path checks are subject to operating-system races. Hard links, mount changes, and platform-specific semantics can weaken containment. The tool does not claim atomic filesystem containment or report publication.

## Release checks

Run `pnpm run verify` locally. The GitHub workflow is read-only and does not publish or deploy. Manual review and approval are required before a release.
