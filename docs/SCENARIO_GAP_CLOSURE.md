# Scenario gap Closure

`evidence/scenarios/behaviors/` の各rowは、統合Reference Systemの成功とは独立して判定する。対象denominatorは91 Surface×10 Scenario×宣言済みVariant profileである。

## Closure条件

一つのSurface×Scenario rowを閉じるには、`integration/reference-system.yaml` の全Variant profileについて次を満たす専用実行recordが必要になる。

- `surface_id`、`scenario`、`variant_profile_id`がrowと一致する
- Identity、Policy、Enforcement、Telemetryの実component ID・version・runtime IDと、digest再計算可能な専用Runtime identity Artifactが揃う
- `attempts: 1`かつ`retries: 0`で、期待結果が初回成功する
- 専用Oracleがexpected、observed、assertions、passを記録する
- Source bindingとHarness bindingの各digestおよび集合digestを再計算できる
- token、decision、log、traceの4 Artifactが専用directoryに存在し、path・digest・sizeを検証できる
- token Artifactは合成Credentialの非再利用可能なfingerprint・claims・検証結果だけを保持し、Bearer値を保存しない
- Artifact pathを別Surface、Scenario、Variant profileが共有しない
- Variant Inventory自体が`complete`である

入力reportは`evidence/scenarios/dedicated-runtime-results.json`に置く。IDは`zero-trust-dedicated-surface-scenario-runtime-v1`とし、各実行を`tests`へ記録する。検証器は入力が存在しない場合をgapとして扱い、未知・重複rowを拒否する。

## 非Closure Evidence

次は調査・診断のcontextとして維持するが、Scenario gap Closureへは使用しない。

- `evidence/definitive/integration-scenarios.json`の集約Scenario結果
- 既存Evidence recordのArtifact metadata
- 別Surface、Scenario、Variant profileで生成したtoken、decision、log、trace
- Source treeのcomponent versionだけから推測したruntime identity

`make reference-proofs-check`は910 Proof、1,820 Variant cell、入力digest、Closure predicateの正例とfail-closed変異を検証する。現時点では専用Runtime reportがなくVariant Inventoryもpartialのため、Scenario gap Closureは0/910である。
