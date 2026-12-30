# Detection and threat rules

Rule metadata below is sourced from the current in-repository registry. Base weights are applied by the Risk Scoring Engine; threat rules are separate patterns and add no numeric points.

## Base security rules (26)

| ID | Rule title | Category | Severity | Weight |
| --- | --- | --- | --- | ---: |
| NPM-001 | Potential curl network activity | network | medium | 15 |
| NPM-002 | Potential wget network activity | network | medium | 15 |
| JS-001 | Potential dynamic code execution | execution | high | 25 |
| JS-002 | Potential dynamic function construction | execution | high | 25 |
| OBF-001 | Potential Base64 string | obfuscation | low | 5 |
| OBF-002 | Potential hex escape obfuscation | obfuscation | low | 5 |
| OBF-003 | Potential Unicode escape obfuscation | obfuscation | low | 5 |
| OBF-004 | Potential large Base64 string | obfuscation | medium | 15 |
| OBF-005 | Potential Base64 decoding operation | obfuscation | low | 5 |
| OBF-006 | Potential character code obfuscation | obfuscation | low | 5 |
| OBF-007 | Potential excessive string concatenation | obfuscation | medium | 15 |
| OBF-008 | Potential encoded content execution | obfuscation | high | 40 |
| DEP-001 | Unrestricted dependency version range | dependency | low | 5 |
| DEP-002 | Mutable dependency registry tag | dependency | low | 5 |
| DEP-003 | Git dependency source | dependency | medium | 10 |
| DEP-004 | Remote archive dependency source | dependency | medium | 15 |
| DEP-005 | Local dependency source | dependency | low | 5 |
| DEP-006 | Potential dependency name typosquatting | dependency | medium | 20 |
| DEP-007 | Resolved registry archive missing integrity metadata | dependency | low | 5 |
| DEP-008 | Unexpected dependency registry host | dependency | medium | 20 |
| INT-001 | Package integrity mismatch | integrity | critical | 70 |
| INT-002 | Invalid integrity metadata | integrity | medium | 15 |
| INT-003 | Weak integrity algorithm | integrity | medium | 15 |
| INT-004 | Unsupported integrity algorithm or syntax | integrity | low | 5 |
| INT-005 | Conflicting integrity metadata | integrity | high | 30 |
| INT-006 | Empty package artifact | integrity | medium | 15 |

## Correlated threat patterns (8)

| ID | Pattern | Category | Severity | Weight |
| --- | --- | --- | --- | --- |
| SCT-001 | Potential dependency confusion | threat | high | 0 |
| SCT-002 | Potential package impersonation | threat | high | 0 |
| SCT-003 | Install-time network activity indicator | threat | high | 0 |
| SCT-004 | Install-time dynamic execution indicator | threat | high | 0 |
| SCT-005 | Obfuscated dynamic execution | threat | high | 0 |
| SCT-006 | Package integrity violation | threat | critical | 0 |
| SCT-007 | Suspicious dependency provenance | threat | high | 0 |
| SCT-008 | Multiple correlated threat categories | threat | high | 0 |

All detections are indicators. Correlation does not prove malicious behavior, observed network access, script execution, publisher compromise, or package ownership. Dependency finding scope and integrity verification limitations remain part of every interpretation.
