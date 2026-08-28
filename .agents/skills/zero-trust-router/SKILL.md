---
name: zero-trust-router
description: ゼロトラストの理解、選択、実装、検証、運用、診断、移行、委任を、このAtlasのMastery、有限Coverage、Lab、Claim、Evidenceへ案内する。製品固有の完全リファレンスや一般的な侵入テストには使用しない。
---

# Zero Trust Router

`zero-trust-reference-atlas`を正本として使い、回答や実装をEvidenceへ戻せるようにする。

## Route

1. `mastery.yaml`で依頼が8 Outcomeと14 Surfaceのどこに属するか確認する。
2. `coverage.yaml`の18 Target Setから、Resource/Subject/PIP/Decision/Enforcement、Identity/Device/Workload、Network/Data、継続評価/Telemetry/失効/障害回復、移行/運用/Threat、Skillのどこに属するか確認する。
3. 自動Routeが役立つ場合は`scripts/route.py "<依頼>"`を実行する。
4. 対象ClaimとAcceptanceは`atlas/claims/claims.yaml`、実行手順は返されたLabまたは`operations/RUNBOOK.md`を読む。
5. 実行を伴う依頼では`go run ./cmd/ztlab run <scenario>`を使い、Skill自身は`python3 scripts/generate_skill_evidence.py --check`、完成Release全体は`make release-check`で検証する。
6. Masteryが要求する成果物が未実装なら、存在すると推測せずMastery Gapとして返す。Coverage外の要求は対象外または別Atlasであることを返す。

設計、診断、回復、Reviewの対応表が必要な場合だけ[Capability Index](references/capability-index.md)を読む。攻撃・迂回・侵入に関係する依頼では、実行前に[Safety Boundary](references/safety-boundary.md)を読む。

## Boundaries

- 一次資料は`sources.lock.yaml`を優先し、外部記事を規範へ昇格させない。
- 製品名をゼロトラスト達成条件として扱わない。
- 変更権限や公開権限を推測しない。
- Security LabはRepository内の架空データとインメモリEngineだけを対象にする。
- 完成Releaseでは`make release-check`とCompletion Certificateを検証し、未固定の変更を既存Certificateへ自動継承しない。
