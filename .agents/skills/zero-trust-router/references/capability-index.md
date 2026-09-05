# Capability Index

利用目的は`mastery.yaml`の8 Outcomeと14 Surfaceを正本とする。この表は技術的な入口から既存Target Setへ到達するためだけに使う。

| 依頼 | Coverage | 主なLab | 正本 |
|---|---|---|---|
| Resource/Subject/PIP/PE/PA/PEP | `subject`, `policy-information`, `policy-decision`, `policy-enforcement`, `resource` | `architecture-flow`, `policy-information`, `enforcement-bypass` | `docs/NIST_CAPABILITY_MODEL.md` |
| Human Identity、Assurance、Lifecycle | `identity` | `identity-lifecycle`, `revocation-propagation` | `coverage.yaml`, `atlas/claims/claims.yaml` |
| 管理Device、Posture、古いSignal | `device` | `device-posture`, `isolated-replay` | `coverage.yaml`, `environments/local.json` |
| Workload ID、Trust Domain、Attestation | `workload` | `workload-identity` | `docs/NIST_CAPABILITY_MODEL.md` |
| 暗号化、多層Network/Identity Policy | `network` | `network-multitier` | `docs/DECISION_GUIDE.md` |
| Data分類、Action、Purpose、Obligation | `data`, `resource` | `data-protection` | `docs/NIST_CAPABILITY_MODEL.md` |
| 継続評価、Step-up、失効 | `continuous-evaluation`, `revocation` | `continuous-evaluation`, `revocation-propagation` | `operations/RUNBOOK.md` |
| 障害、回復、Control Plane保護 | `failure-recovery`, `threat-abuse` | `control-plane-failure`, `recovery`, `threat-decision-subversion` | `operations/FAILURE_CATALOG.md`, `operations/THREAT_MODEL.md` |
| Brownfield移行とRollback | `migration` | `migration-shadow-cutover` | `migrations/BROWNFIELD.md` |
| Decision監査、Evidence、Digest | `telemetry`, `operations` | `operations-reconstruction`, 全Lab | `evidence/records/`, `operations/RUNBOOK.md` |
| Keycloak/OPA/Envoy/OpenFGA/OTel実統合 | `subject`, `policy-decision`, `policy-enforcement` | `definitive-integration`, `policy-comparison` | `integration/manifest.yaml`, `evidence/definitive/` |
| 実測性能とPolicy実装比較 | `policy-decision`, `interoperability` | `integration-benchmark`, `policy-comparison` | `evidence/definitive/performance.json`, `evidence/definitive/policy-comparison.json` |
| Cloud/Hybrid | `interoperability` | 未実装 | `docs/CLOUD_INTEGRATION.md` |
| Routerと安全境界 | `skill` | `skill-eval` | `evidence/generated/skill-eval.json` |

現在は`local`のbounded回帰と`container`の部分統合を実装しています。Cloud Live、Identity Proofing、SPIFFE Workload API、組織横断相互運用はDefinitive Gapとして返します。
