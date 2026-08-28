# ゼロトラスト 技術実証アトラス

`zero-trust-reference-atlas`は、ゼロトラストを製品一覧ではなく、Resource/Subject/PIP/Decision/EnforcementからIdentity、Device、Workload、Network、Data、継続評価、Telemetry、失効、障害回復、移行、運用、Threat、Skillまでの有限な制御連鎖としてローカル実証するField Atlasです。

現在の状態は`incomplete`です。Coverage Epoch `2026-08-28`に対する全Completion Gate、独立Review、Completion Certificateが揃うまで`complete`とは表記しません。

## 有限Coverage

対象はZero Trust分野内の次の18集合に固定しています。これは分野追加ではなく、同じ制御連鎖を決定版として閉じるための分解です。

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
make check
```

`make check`は共通5 Manifestの`atlas validate`、`atlas audit`、Go Test、Coverage/Claim/Evidence閉包、生成Evidence一致、Router Skill Eval、権利関連Fileを検証します。`ATLAS_CORE_DIR`の既定値は`.deps/reference-atlas-core`で、commit `d5c0a6ce757fd5f43af837edd26f55c7325b811e`を要求します。

## Labの安全境界

全22 Labはインメモリの架空主体、架空Device、架空Workload、架空Resourceだけを扱います。攻撃相当Scenarioも状態フラグを評価する防御目的の隔離シナリオで、外部対象を探索・攻撃する機能はありません。全一覧は`labs/README.md`を参照してください。

## 正本

- Atlas identity: `atlas.yaml`
- Mastery outcomes and surfaces: `mastery.yaml`
- Authority lock: `sources.lock.yaml`
- Finite coverage: `coverage.yaml`
- Skill package: `skill.package.yaml`
- Claims: `atlas/claims/claims.yaml`
- NIST capability model: `atlas/capabilities/nist-baseline.yaml`
- Evidence records: `evidence/records/*.evidence.json`
- Core migration: `migrations/core-v1.yaml`
- SPDX SBOM: `sbom.spdx.json`

独自コードと文書はApache-2.0です。第三者依存と一次資料の扱いは`third_party/manifest.yaml`、`NOTICE`、`sources.lock.yaml`を参照してください。
