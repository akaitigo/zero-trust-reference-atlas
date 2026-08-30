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
- 全Artifactが同一staging directoryで検証され、full-run pass後のdirectory renameによって一世代として公開される
- `bundle-manifest.json`のfile set、digest、sizeが公開bundleと完全一致する
- Closure対象として宣言・固定したRuntime Variant denominatorが`complete`である

Runtime harnessは完成したrunを一時input directoryへ出力し、次のReporterで公開する。

```sh
make dedicated-runtime-report RUN_INPUT=/absolute/path/to/completed-run
```

Reporterは全入力を`evidence/scenarios/.dedicated-runtime-next-<transaction>`へcopyし、`results.json`、全Artifact binding、component identity、`bundle-manifest.json`を検証する。91 Surface×10 Scenario×全宣言Variantの全keyが揃い、全件first-attempt passの場合だけ`evidence/scenarios/dedicated-runtime`へdirectory単位でrenameする。全件成功と自己申告された部分runも公開しない。run検証失敗時は直前成功bundleを保持し、swap途中で失敗した場合はbackupをrollbackする。部分上書き、新旧世代の混在、失敗runによる成功Evidence消去は`make atomic-evidence-test`で拒否する。

公開後の入力reportは`evidence/scenarios/dedicated-runtime/results.json`となる。IDは`zero-trust-dedicated-surface-scenario-runtime-v1`とし、各実行を`tests`へ記録する。検証器はbundleが存在しない場合をgapとして扱い、manifest不一致、未知・重複rowを拒否する。この保存契約はfrontend-behavior-atlas commit `7175de4305afb308722d5b83475e91c18da64957`の原子的Evidence方式をZero Trust Runtime bundleへ写像したものである。

Closure Planのbounded trancheは`make dedicated-tranche-002`、`make dedicated-tranche-003`、`make dedicated-tranche-014`、`make dedicated-tranche-024`、`make dedicated-tranche-047`、`make dedicated-tranche-070`のように専用Harnessで実行する。tranche内の全row×全宣言Variantがfirst-attempt passした場合だけ、`evidence/scenarios/dedicated-runtime-tranches/<tranche-id>`へ別の原子的bundleとして公開する。部分成功、未知・重複key、Artifact共有、component contract不一致では公開せず、直前成功bundleを保持する。公開済みtranche recordは対応するVariant cellだけを`closed-by-dedicated-runtime`にできるが、未実行cell、製品横断Variant Inventory、Authority atomic bindingを代替しない。full-run bundleの全1,820 cell要件も緩和しない。

`baseline/scenario-closure-progress-v1.json`は署名checkpointのclosed row、proof path、closed tranche、completed/planned floorを固定する。候補Reference ProofとClosure Planが既存公開closed集合を包含しない途中状態では公開を保留し、full-pass候補だけを一時fileからrenameする。closed tranche削除、row downgrade、proof binding消失、completed減少/planned増加は`make closure-progress-test`で拒否する。

## 非Closure Evidence

次は調査・診断のcontextとして維持するが、Scenario gap Closureへは使用しない。

- `evidence/definitive/integration-scenarios.json`の集約Scenario結果
- 既存Evidence recordのArtifact metadata
- 別Surface、Scenario、Variant profileで生成したtoken、decision、log、trace
- Source treeのcomponent versionだけから推測したruntime identity

`make reference-proofs-check`は910 Proof、1,820 Variant cell、入力digest、Closure predicateの正例とfail-closed変異を検証する。宣言済みRuntime profile denominatorは2 profileで固定し、両profileの専用Runtime条件を満たすrowだけをruntime-closedへ移す。第二IdP、第二PEP、第二Telemetryを含む製品横断Variant Inventoryはpartialのまま別Gapとして保持し、Authority atomic bindingとcompletion eligibleは人手reviewなしでは0/910を維持する。
