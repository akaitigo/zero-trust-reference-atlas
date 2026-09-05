# Repository instructions

このRepositoryでは日本語を利用者向け正本とし、Schema Key、ID、Path、API、上流の正式名称は英語表記を維持する。

- 共通Manifestは`reference-atlas-core` Definitive Gate v2へ追随する。v2が正本化されるまではbounded v1 Evidenceを壊さず、subject側Definitive Inventoryの未達を明示する。
- `mastery.yaml`を「その分野ならここを見ればよい」ための8 Outcome・14 Surfaceの正本とする。
- Coverageを拡張する前にEpoch、一次資料、除外、Claim、Lab、Evidenceへの影響を記録する。
- `status: complete`への変更は複数製品の実統合、必須Scenario、性能・可用性、運用演習を含むDefinitive Gate v2、独立Review、生成済みCompletion Certificateが揃った場合だけ行う。インメモリOracleだけで閉じない。
- Security LabはこのRepository内の架空データと隔離Engineだけを対象にする。実在する第三者環境の探索・侵入・回避を追加しない。
- Skillへ百科事典を複製せず、Manifest、Claim、Lab、Runbook、EvidenceへRouteする。
- Evidenceは手編集せず、`make evidence`で生成する。
