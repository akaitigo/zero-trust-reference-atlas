# Definitive Gate v2

## 目的

Zero Trust分野のDefinitive completionは、文書と概念Oracleの網羅ではなく、一次資料から導出した細粒度Behaviorを複数の実製品で構築・検証・運用できる状態を指します。

正本Inventoryは`inventory/definitive-v2.yaml`です。各Required項目は`verified`になるまで未達です。既存の33 Targetと23 Evidenceはbounded回帰として有用ですが、`bounded-only`をDefinitive Closureへ昇格させません。

公開main `fef700605d4aecb7d8f7975a6a4067bfe390ac86`は非後退Baselineです。`baseline/published-main-v1.json`が旧Target/Claim/Proof/Evidence/Source/Lab/Skill/CI契約を固定し、`make non-regression`が現在の成果物にすべて包含されることを検証します。置換が必要な場合は`migrations/non-regression-v1.yaml`へ旧ID、新ID、理由、同等以上のProof、Migration Evidenceを先に記録します。

## Evidence階層

1. `bounded-only`: インメモリEngineまたは状態フラグだけのOracle
2. `partial`: 実Componentを一部接続したが、Scenario、比較、性能、運用のいずれかが未達
3. `verified`: 固定Versionの実Component、隔離Network、再実行Command、Artifact Digest、期待Oracle、Cleanup境界が揃う

`verified`には実行Logだけでなく、Component identity/version、Network topology、Policy/config digest、開始・終了時刻、期待結果、実測結果を含めます。

## 必須Reference環境

- Human access lane: 実OIDC/OAuth IdP、Device posture PIP、Policy Engine、Enforcement Proxy、Resource、Telemetry
- Workload lane: 実Workload Identity issuer/API、mTLSまたはsender-constrained credential、Policy Engine、Enforcement Proxy、Resource、Telemetry
- Comparison lane: IdPまたはPolicy Engineを差し替え、同じScenarioと正規化Decisionで意味差を検出
- Cloud-live lane: 認可済み検証AccountでIdentity、Workload、Policy、Enforcement、Private Network、Telemetryを接続

## 必須隔離Scenario

- token theft/replay
- stale posture
- policy outage
- revocation propagation
- network bypass
- credential rotation
- recovery

ScenarioはRepository専用Container Networkと架空Identity/Resourceだけを対象にします。Host、外部Service、実Credentialへ攻撃操作を行いません。

## 完成禁止条件

次のいずれかが存在する間は`atlas.yaml`を`complete`にしてはなりません。

- Required Inventoryに`planned`、`partial`、`bounded-only`がある
- 二つ以上のReference環境でRuntime Artifactがない
- 必須Scenarioにpass Evidenceがない
- 性能、可用性、Privacy、Control Plane保護、運用演習のEvidenceがない
- 認可済みCloud環境の`cloud-live` Evidenceがない
- Core Definitive Gate v2が未確定または監査未通過
- 新しいDefinitive CertificateがSource Commitと全Artifact Digestを固定していない
