# Cloud-live統合の未達条件

Cloud統合はDefinitive必須項目であり、現在は`planned`です。ローカルContainer LabをCloud実装の代替にはしません。

`cloud-live` Profileで次を実行し、専用Artifact Evidenceへ固定する必要があります。

- 認可された検証専用Account/Projectと架空Identityだけを使用する
- 実OIDC IdP、Workload Identity、Policy Decision、Enforcement、Private Resource pathを接続する
- Public bypass、stale posture、token replay、control-plane outageを隔離境界内で拒否する
- Cloud audit/flow/decision telemetryをDecision IDで結合する
- credential rotation、revocation propagation、backup/recovery、構成rollbackを実測する
- Terraform等の構成、Provider/Module version、Plan、Apply結果、Resource inventory、Artifact digestを保持する

認可済みCloud Account、対象Provider、支出上限、Region、削除権限が与えられていない間は実行せず、`complete`へ移行しません。既存Container、Volume、Evidenceの削除をCloud cleanupの代替にしません。
