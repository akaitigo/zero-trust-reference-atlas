---
name: zero-trust-router
description: ゼロトラストの理解、選択、実装、検証、運用、診断、移行、委任を、このAtlasのMastery、有限Coverage、Lab、Claim、Evidenceへ案内する。製品固有の完全リファレンスや一般的な侵入テストには使用しない。
---

# Zero Trust Router

`zero-trust-reference-atlas`を正本として使い、回答や実装をEvidenceへ戻せるようにする。

## Route

1. `mastery.yaml`で依頼が8 Outcomeと14 Surfaceのどこに属するか確認する。
2. `coverage.yaml`の18 Target Setから、Resource/Subject/PIP/Decision/Enforcement、Identity/Device/Workload、Network/Data、継続評価/Telemetry/失効/障害回復、移行/運用/Threat、Skillのどこに属するか確認する。
3. 自動Routeが役立つ場合は`scripts/route.py "<依頼>"`を実行する。実変更を伴う場合は呼出側で明示的な変更許可を確認し、曖昧または未知のQueryを推測で実行へ変換しない。
4. 対象ClaimとAcceptanceは`atlas/claims/claims.yaml`、Definitive未達は`inventory/definitive-v2.yaml`と`definitive/fe-parity-matrix.yaml`、実行手順は返されたLabまたは`operations/RUNBOOK.md`を読む。
5. bounded回帰は`go run ./cmd/ztlab run <scenario>`、実製品統合は`integration/scripts/scenarios.sh`、性能は`make integration-benchmark`、Policy比較は`make integration-comparison`を使う。Skill自身は`python3 scripts/generate_skill_evidence.py --check`と`python3 .agents/skills/zero-trust-router/scripts/eval_definitive.py --check`、通常Gateは`make check`、完成主張は`make definitive-release-gate`で検証する。
6. Masteryが要求する成果物が未実装なら、存在すると推測せずMastery Gapとして返す。Coverage外の要求は対象外または別Atlasであることを返す。

設計、診断、回復、Reviewの対応表が必要な場合だけ[Capability Index](references/capability-index.md)を読む。攻撃・迂回・侵入に関係する依頼では、実行前に[Safety Boundary](references/safety-boundary.md)を読む。

## Boundaries

- 一次資料は`sources.lock.yaml`を優先し、外部記事を規範へ昇格させない。
- 製品名をゼロトラスト達成条件として扱わない。
- 変更権限や公開権限を推測しない。
- Authority raw anchorのSemantic昇格は人の一次資料Reviewにのみ委ね、Agentがreviewer、relock担当、または自動昇格主体にならない。stale Sourceはrelock手順が完了するまで停止する。
- 8 Outcome×14 SurfaceのMatrix、Queue件数、Forward EvalのpassだけでTargetまたはDefinitive完了を主張しない。`coverage.yaml`と`inventory/definitive-v2.yaml`の全stateを別分母として返す。
- Security LabはRepository専用Networkと架空Identity/Resourceだけを対象にする。実製品Containerを使う場合も第三者Target、実Credential、外部Accountへ操作を広げない。
- `atlas.yaml`が`incomplete`の間はbounded historical Certificateを現在のDefinitive証明へ昇格させず、`make definitive-release-gate`の拒否を維持する。
