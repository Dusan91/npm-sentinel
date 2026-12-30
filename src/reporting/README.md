# Secure reporting

Reports use canonical schema `1.2.0`. NPM Sentinel 1.2.0 creates reports with tool version `1.2.0` and continues to accept tool versions `1.0.0` and `1.1.0` under the same schema. The validated model covers package, JavaScript, dependency, hash-only, integrity, and supply-chain threat analysis. The schema change from 1.1.0 adds explicit analysis mode and availability, lifecycle observations, JavaScript source identities, dependency declarations and graph statistics, plus artifact size and digest observations. Older schema versions are rejected rather than guessed into the new shape.

The CLI accepts `--format json|html|markdown|sarif --output PATH` after any supported analysis mode. The pair is required together. When absent, the established terminal output is retained. Hash-only reports show computed digests and an `unverified` integrity state; they do not claim a match. Dependency reports preserve declaration sections, lockfile graph records, resolved/unresolved edge compatibility, and reachability state where a lockfile was supplied. Unavailable graph, identity, or analyzer data remains explicitly unavailable/not analyzed. Standalone modes do not fabricate threat correlation. Malware verdict remains Unknown.

## Formats

- JSON is UTF-8 canonical model JSON and is structurally validated on import.
- HTML is standalone, static, escaped text with a restrictive CSP. It contains no script, remote resource, form, iframe, dynamic URL, or event handler.
- Markdown escapes structural syntax and emits no links or raw HTML. Rendering behavior still depends on the downstream Markdown implementation.
- SARIF output declares version 2.1.0 and uses explicit severity mapping: critical/high → `error`, medium → `warning`, low → `note`. It is structurally generated; no external schema validator is installed or fetched.

## Identity, privacy and comparison

Finding fingerprints use SHA-256 over structured identity fields. They are identity aids, not authenticity checks. Base and threat fingerprints have separate prefixes. Inputs are reported as relative identities when available; external paths can be represented by opaque deterministic identities. Fingerprints may change when package, source, location, installed instance, artifact, or dependency scope changes. Deterministic hashes may support guessing or cross-report correlation when identity material is low entropy.

Redaction covers common quoted/unquoted credential assignments, JSON-style fields, sensitive URL query fields, URL user information, and recognizable home-directory path prefixes. It does not guarantee removal of every secret, including proprietary formats or values without recognizable labels. Canonical reports redact during validation; default terminal output stages the complete operation, redacts at the output boundary, sanitizes controls, and emits only after bounded preparation succeeds. Structurally valid imported JSON is not authenticated.

Comparison requires equal schema and conservatively compares analysis mode, tool version, rules, analyzer availability, package/instance identity, input identities, completeness, and configuration identity. Input content changes are separate from configuration scope changes. Missing findings are reported as “not observed,” never resolved. Canonical reports omit raw analyzer inputs needed to independently recompute risk scores; imported score arithmetic is checked for internal consistency but is not authenticated.

## Resource and filesystem limits

Configured limits include 16 MiB imported reports, 16 MiB cumulative model UTF-8 bytes, 50,000 base findings, 10,000 threats, 100,000 evidence references, 1 Mi UTF-16 code units per text value, 4,096 code units per identity, 8 million cumulative redaction input code units, 16,384 code units per fingerprint material, 500,000 comparison entries, and 16 MiB serialized UTF-8 output. Validation rejects accessors, custom shapes, cycles/shared references, excessive nesting and aggregate text. JSON/SARIF serialize with incremental ceilings. HTML and Markdown use a projected expansion ceiling and also verify final byte size; that final check can reject after an in-memory string was formed, but the writer is not called on rejection.

The output writer requires an existing parent directory, rejects observed symlink components and existing destinations, uses exclusive creation and restrictive permissions, and never creates directories or opens reports. It writes to the exclusively created destination directly, so incomplete bytes may be visible until cleanup. Cleanup verifies the current device/inode before unlinking, but the check and unlink are not atomic. Check-to-open races, hard links, mount changes, concurrent path replacement, platform-specific no-follow support, and filesystem containment are not eliminated. No atomic containment or publication guarantee is made.
