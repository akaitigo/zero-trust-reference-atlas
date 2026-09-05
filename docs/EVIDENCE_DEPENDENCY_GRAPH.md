# Evidence Dependency Graph

`evidence/dependency-graph.json`は、Zero TrustのSource、Harness、Runtime、ProfileからEvidenceへの推移依存と実行記録を固定する。共通契約は`reference-atlas-core`正式main commit `072d7ca77981f51754e824d70c6d4ecd55ea67e5`へpinする。

## Zero Trust固有の入力

Frontendの入力数やEvidence件数は閾値として用いない。入力は、このRepositoryに実在する次の集合から構成する。

- Policy model: ローカルDecision Engine、OPA policy、OpenFGA比較定義
- Identity、Device、Workload: Keycloak realm、Posture/Authz component、Workload PKI
- Control plane config: Docker Compose、Envoy、OPA、OTel、Reference System manifest
- Authority inventory: Source Lock、91 Surface Inventory、Authority review decision、Parity契約
- Harness: local Lab、container統合、Authority監査、Reference Proof、Verification Matrix、Skill Eval、Evidence Dependency生成器とnegative test、continuous/control failure、mixed failure、security/refusal/recoveryの専用Runtime tranche
- Runtime: Go toolchain、Container build、固定component version
- Profile: `local`、`container`、OPA/OpenFGAを含むimplementation variant

`baseline/evidence-dependency-v1.json`は各入力集合のmemberと初期digestを固定する。member削除や既存集合からの退避は入力追加として扱わず、非後退違反とする。`baseline/scenario-closure-progress-v1.json`は署名checkpointのclosed row/trancheとproof pathを別の進捗floorとして固定する。

## Evidenceと再実行

Graphは認証・認可・端末状態・Workload Identity・segmentation・revocation・failure/recovery・audit・performance・compatibility・telemetryの既存Evidence、Evidence Record、Authority snapshot、Skill Eval、910 Scenario Proof、Closure Plan、原子的な専用Runtime trancheを列挙する。現行denominatorは91 Surface×10 Scenario×2宣言Variant、1,820 execution cellである。各trancheで実行したcellとruntime-closed rowだけを減算し、未実行cell、製品横断Variant Inventory、Authority atomic binding、completion eligibleのGapは独立して維持する。

入力の`current_digest`がbaselineと異なる場合、到達可能なoutputは`stale`となる。影響outputを閉じるには次がすべて必要である。

- 変更観測後に対象commandを実行する
- `attempts: 1`のfirst-attempt passを記録する
- runを全祖先inputの現在digestへbindする
- Runtime/Platform実行ではcomponent、version、profile、isolationを含むruntime identityを記録する
- runの`output_ids`へ影響outputを漏れなく列挙し、実Fileの現在digestを固定する

入力、output、Graphのdigestだけを書き換えても、変更観測後のrunがない限りCore Gateは拒否する。`evidence/rerun-ledger.json`は再実行後の全ancestor input digest、全担当output path/digest、first-attempt、実行時刻、Runtime identityを固定する。現在のfile setと一致しないledger entryは無効であり、Graphは影響outputを`stale`のままにする。`make evidence-dependency-check`は生成物の再現性とCore Gateを検証する。

## 構造と非後退

`evidence/scenarios/closure-plan.json`は910 rowをrisk順、1 tranche最大4 row、全Variant必須として機械生成する。Plan件数はCompletion creditにしない。Core互換のStructure Digestに加え、Zero Trust固有のBehavior、Authority locator、component contract、Variant profile、Proof path、tranche membershipを別digestで固定する。

`make evidence-dependency-negative-test`は次を拒否する。

- Source/Harness/Runtime/Profile変更後のdigest-only closure
- 既知outputのGraph列挙漏れ
- Evidenceを別directoryへ退避した上でのrequired output削除
- Proof row、Target相当Behavior、Variant、Source/Authority topologyの縮小
- Closure Plan row、risk順、tranche membershipの縮小
- `local`/`container` profileまたはSkill Eval閾値の格下げ
- rerun ledgerのinput/output digestまたは担当output集合の不一致
- 公開済みclosed trancheの削除、row status downgrade、proof binding消失、completed count減少またはplanned count増加

Graph policy、入力集合、全output path、Proof/Plan構造、profile、閾値は`migrations/non-regression-v1.yaml`へ加法接続する。`definitive.yaml`はGraphを必須参照し、Subject Definitive CertificateはCore Schemaの`evidence_dependency_digest`がない限り発行できない。現Repositoryは他のDefinitive Gapが残るため、Certificateは生成せず`status: incomplete`を維持する。
