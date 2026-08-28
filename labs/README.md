# 隔離Lab Catalog

全Scenarioは`go run ./cmd/ztlab run <name>`で実行する。外部NetworkとCredentialは使用しない。

| 群 | Scenario |
|---|---|
| 基本 | `normal`, `deny`, `architecture-flow` |
| Identity/Device/Workload | `identity-lifecycle`, `device-posture`, `workload-identity` |
| Network/Data | `network-multitier`, `data-protection` |
| PIP/継続評価/失効 | `policy-information`, `continuous-evaluation`, `revocation`, `revocation-propagation`, `isolated-replay` |
| Enforcement/障害/回復 | `enforcement-bypass`, `failure`, `control-plane-failure`, `recovery` |
| 移行/運用/容量 | `migration-shadow-cutover`, `operations-reconstruction`, `deterministic-capacity` |
| Threat/Abuse | `threat-decision-subversion`, `threat-credential-abuse` |
| Agent | `python3 scripts/generate_skill_evidence.py` |

各ArtifactとEvidence Recordは`make evidence`で再生成し、`make release-check`でSource、Harness、Environment、Artifact、Certificate Digestを照合する。
