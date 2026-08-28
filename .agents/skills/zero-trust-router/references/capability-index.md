# Capability Index

利用目的は`mastery.yaml`の8 Outcomeと14 Surfaceを正本とする。この表は技術的な入口から既存Target Setへ到達するためだけに使う。

| 依頼 | Coverage | 主なLab | 正本 |
|---|---|---|---|
| 認証済み主体、退職、Account失効 | `identity` | `normal`, `revocation`, `isolated-replay` | `coverage.yaml`, `atlas/claims/claims.yaml` |
| 管理Device、Posture、古いSignal | `device` | `deny`, `isolated-replay` | `coverage.yaml`, `environments/local.json` |
| PDP、Context合成、判断障害 | `policy-decision` | `normal`, `failure`, `recovery` | `docs/ARCHITECTURE.md` |
| PEP、Complete Mediation、失効強制 | `policy-enforcement` | `deny`, `revocation`, `failure` | `atlas/proof-obligations/proof-obligations.yaml` |
| Resource分類、Action、Default Deny | `resource` | `normal`, `deny` | `coverage.yaml` |
| Decision監査、Evidence、Digest | `telemetry` | 全Lab | `evidence/records/`, `operations/RUNBOOK.md` |

このAtlasが実装するProfileは`local`だけです。Masteryが要求するBenchmark、Product間Compatibility、Brownfield Migration等に未実装成果物がある場合はMastery Gapとして返します。製品固有設定、Cloud Live、組織横断相互運用はCoverage Gapとして返します。
