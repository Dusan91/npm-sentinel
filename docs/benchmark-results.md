# Local benchmark observation

Command: `pnpm run benchmark` (three rounds, one local process, warm module cache, deterministic synthetic inputs). Runtime: Node.js v22.23.1; macOS 27.2.0; arm64. RSS is sampled after each workload and is process-wide rather than an isolated peak. The benchmark did not execute analyzed content.

| Workload | Dataset size | Duration for 3 rounds | Findings / nodes | RSS after workload |
| --- | ---: | ---: | ---: | ---: |
| Manifest parsing 100 / 200 / 400 | 2,155 / 4,355 / 8,755 UTF-8 bytes | 0.219 / 0.310 / 0.633 ms | n/a | 96.6 MB |
| Lifecycle command detection | 2 scripts | 0.030 ms | 2 | 96.6 MB |
| JavaScript parsing 250 / 500 / 1,000 | 8,779 / 17,779 / 35,779 bytes | 6.152 / 3.930 / 4.620 ms | n/a | 96.9–105.7 MB |
| Obfuscation detection 250 / 500 / 1,000 | 8,779 / 17,779 / 35,779 code units | 8.755 / 6.481 / 10.680 ms | 0 | 103.2–107.4 MB |
| Risk scoring | 2 findings | 0.214 ms | n/a | 107.4 MB |
| Dependency graph 100 / 200 / 400 | 100 / 200 / 400 package records | 2.817 / 3.814 / 4.981 ms | 101 / 201 / 401 nodes | 109.9–120.0 MB |
| Artifact hashing 1 / 2 / 4 MiB | 1 / 2 / 4 MiB | 5.880 / 10.551 / 20.198 ms | n/a | 120.8–127.3 MB |
| Threat correlation | 2 base indicators | 12.506 ms | 2 threat findings | 128.6 MB |
| Canonical report generation | 40,483 serialized input bytes | 6.937 ms | n/a | 128.7 MB |
| Report comparison | 1 report per side | 5.860 ms | n/a | 131.4 MB |
| Integrity metadata parsing | 64 code units | 0.224 ms | n/a | 131.4 MB |

These are one-machine observations, not performance guarantees. Threat correlation, risk, reporting and comparison use small representative cases and do not establish scaling for large finding sets. Short warm-process JavaScript timings varied between sizes. The declared Node.js minimum is 20, but only Node.js 22.23.1 was exercised here.
