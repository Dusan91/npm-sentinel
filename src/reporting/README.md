# Secure reporting

Reports use canonical schema `1.1.0`, tool version `0.9.0`, and are built from the existing threat-context result. Schema 1.0.0 is explicitly rejected because 1.1 adds a configuration scope identity, analyzer availability, and rule-set identity. The report preserves base findings, threat patterns, completeness, dependency source scopes, integrity states, scoring explanations, and caller-claimed versus observed root identities. Standalone legacy CLI modes retain their existing terminal reports; report-file generation is currently supported by `--threats --context` because that result includes the available cross-engine context without synthesizing unavailable sections.

## Formats

- JSON is UTF-8 canonical model JSON and is structurally validated on import.
- HTML is standalone, static, escaped text with a restrictive CSP. It contains no script, remote resource, form, iframe, dynamic URL, or event handler.
- Markdown escapes structural syntax and emits no links or raw HTML. Rendering behavior still depends on the downstream Markdown implementation.
- SARIF output declares version 2.1.0 and uses explicit severity mapping: critical/high → `error`, medium → `warning`, low → `note`. It is structurally generated; no external schema validator is installed or fetched.

## Identity, privacy and comparison

Finding fingerprints use SHA-256 over structured, delimited identity fields. They are identity aids, not authenticity checks. Base and threat fingerprints have separate prefixes. Paths supplied by the context are reported as relative input identities where available; some analyzer-originated source identities can still be machine-specific. Fingerprints may change when package, source, location, installed instance, or dependency scope identity changes.

Redaction covers common quoted/unquoted credential assignments, JSON-style credential fields, sensitive URL query fields, URL user information, and recognizable home-directory path prefixes. It does not guarantee removal of every secret, including proprietary formats and values without recognizable labels. Redaction runs before report rendering. Fingerprints and aggregate scope/content digests are deterministic and can support guessing or cross-report correlation when identity material is low-entropy; they are identity aids, not authenticity evidence. Reports make no publisher-authenticity, malware-safety, or maliciousness claim. Structurally valid imported JSON is not authenticated.

Comparison requires the same schema and compares mode, tool version, rule-set identity, analyzer availability, package identity, installed-instance claims, path identities, completeness, minimized configuration identity, and a content identity built from SHA-256 digests of the exact explicitly read inputs. Digests are an identity aid and can support cross-report correlation; they do not authenticate reports. Missing findings are called “not observed,” never resolved. Canonical reports omit raw normalized inputs needed to independently recompute the risk engine result, so score arithmetic is checked for consistency but score comparisons remain unavailable.

## Resource and filesystem limits

Configured limits are 16 MiB imported reports, 16 MiB cumulative model UTF-8 bytes, 50,000 base findings, 10,000 threats, 100,000 evidence references, 1 Mi UTF-16 code units per text value, 4,096 code units per identity, 8 million cumulative redaction input code units, 16,384 code units per fingerprint material, 500,000 comparison entries, and 16 MiB serialized UTF-8 output. Validation checks ordinary objects, dense arrays, cycles/shared references, nesting and aggregate text before rendering. JSON/SARIF serialize incrementally; HTML and Markdown use a text-expansion upper-bound preflight plus record overhead, then verify final byte size. A final size rejection can occur after an in-memory string has been constructed; output is not written on that failure.

The output writer requires an existing parent directory, rejects observed symlink components and existing destinations, uses exclusive creation and restrictive permissions, and never creates directories or opens reports. It writes to the exclusively created destination directly, so incomplete bytes may be visible until cleanup. Cleanup verifies the current device/inode before unlinking, but the check and unlink are not atomic. Check-to-open races, hard links, mount changes, concurrent path replacement, platform-specific `O_NOFOLLOW` support, and filesystem containment are not eliminated. No atomic containment or publication guarantee is made.
