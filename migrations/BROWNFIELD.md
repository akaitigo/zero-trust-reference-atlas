# Brownfield段階移行

NIST SP 800-207 §7.3を、停止条件とRollbackを持つ局所手順へ変換する。

1. Inventory: Subject、Device、Workload、Resource、Data flow、上流PIP、下流Telemetryを列挙し、Ownerと分類が欠けた対象は移行候補にしない。
2. Observe-only: Legacy結果を変更せず、新Decisionへ同じ要求を渡して入力欠落とBaselineを観測する。Identity/Deviceの明白な失敗はこの段階でも拒否する。
3. Shadow: Legacyと新DecisionをDecision ID単位で比較する。新しいPermitの差分はCutover阻害、新しいDenyは業務Ownerが理由をReviewする。
4. Cutover: Resource単位でPEPを新Decisionへ接続する。PIP、Decision、PEP、TelemetryのHealthと失効伝播を確認する。
5. Rollback: 新しい誤許可、Telemetry欠落、失効未伝播、復旧SLO超過のいずれかで旧PEPへ戻す。ただし明白な侵害Identityを再許可しない。
6. Retirement: 観測期間とOwner承認後にLegacy経路を閉じ、迂回試験を再実行する。

`go run ./cmd/ztlab run migration-shadow-cutover`はInventory、Observe-only、Cutover、Rollback確認のEventとDecisionを保存する。実環境Cutover自体は行わない。
