# ゼロトラスト 技術実証アトラス

`zero-trust-reference-atlas`は、ゼロトラストを製品一覧ではなく、Resource/Subject/PIP/Decision/EnforcementからIdentity、Device、Workload、Network、Data、継続評価、Telemetry、失効、障害回復、移行、運用、Threat、Skillまでの有限な制御連鎖としてローカル実証するField Atlasです。

現在のDefinitive状態は`incomplete`です。Release `v1.0.0`の旧CertificateはCoverage Epoch `2026-08-28`、Core Policy `1.0.0`、インメモリ制御モデルのlocal Profileに限るbounded historical evidenceです。暗号実装、実Network隔離、Identity Proofing、外部相互運用、実Cloud構成を代替しないため、分野のDefinitive completeとは扱いません。

## 有限Coverage

対象はZero Trust分野内の次の18集合に固定しています。これは分野追加ではなく、同じ制御連鎖の実装・検証条件を分解したものです。

1. `identity`
2. `device`
3. `policy-decision`
4. `policy-enforcement`
5. `resource`
6. `telemetry`
7. `subject`
8. `policy-information`
9. `workload`
10. `network`
11. `data`
12. `continuous-evaluation`
13. `revocation`
14. `failure-recovery`
15. `migration`
16. `operations`
17. `threat-abuse`
18. `skill`

製品機能の網羅、実在環境への攻撃、全クラウド構成の組合せは対象外です。一次資料と対象外の正本は`sources.lock.yaml`と`atlas.yaml`です。

## Mastery Contract

`mastery.yaml`は18 Target Setを`understand`、`choose`、`build`、`verify`、`operate`、`troubleshoot`、`evolve`、`delegate`の8 Outcomeと14 Surfaceへ接続します。

## ローカル実証

```bash
go run ./cmd/ztlab list
go run ./cmd/ztlab run normal
make evidence
make release-check
```

既存の`make check`はbounded v1 Evidenceの回帰を維持します。Definitive Gateは細粒度Inventory、container integration、実攻撃・障害ScenarioのArtifact、製品比較、性能・可用性、運用演習を別に要求します。Target数や文書だけではDefinitive Gateを閉じません。

## Labの安全境界

既存22 Labはインメモリの架空主体、架空Device、架空Workload、架空Resourceを扱うbounded回帰Harnessです。Definitive v2では、Repository専用Network内の実製品を接続したContainer Labを追加します。攻撃相当Scenarioはその隔離環境だけを対象とし、外部対象を探索・攻撃しません。

## 正本

- Atlas identity: `atlas.yaml`
- Mastery outcomes and surfaces: `mastery.yaml`
- Authority lock: `sources.lock.yaml`
- Finite coverage: `coverage.yaml`
- Skill package: `skill.package.yaml`
- Claims: `atlas/claims/claims.yaml`
- NIST capability model: `atlas/capabilities/nist-baseline.yaml`
- Evidence records: `evidence/records/*.evidence.json`
- Bounded historical Certificate: `evidence/completion-certificate.json`
- Certificate境界: `evidence/historical-certificates.yaml`
- Definitive Inventory: `inventory/definitive-v2.yaml`
- Artifact provenance: `provenance.yaml`
- Core migration: `migrations/core-v1.yaml`
- SPDX SBOM: `sbom.spdx.json`

独自コードと文書はApache-2.0です。第三者依存と一次資料の扱いは`third_party/manifest.yaml`、`NOTICE`、`sources.lock.yaml`を参照してください。
