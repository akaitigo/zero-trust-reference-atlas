# Decision方式選択Guide

| 条件 | 推奨方式 | Trade-off | このAtlasの確認点 |
|---|---|---|---|
| Resource要件が明確で誤許可Costが高い | Criteria-based、Default Deny | Policy項目が増え運用負荷が上がる | `data-protection`, `deny` |
| Context変化が多い | Contextual評価と短い再評価間隔 | PIP/Telemetry依存と遅延が増える | `continuous-evaluation`, `policy-information` |
| Service間通信が主体 | Workload IDとIdentity-tier Policy | Attestation/Identity配布の運用が必要 | `workload-identity`, `network-multitier` |
| 中央Decisionへの依存を許容できない | 検証済みPolicyの局所配布。ただし失効境界を明示 | 収束遅延と意味差のRisk | `revocation-propagation`, `deterministic-capacity` |
| Restricted Resource | PIP/PE/PEP障害時Fail Closed | Availability低下を受け入れる | `control-plane-failure`, `recovery` |
| Brownfield | Observe-onlyとShadow比較後に段階Cutover | 移行期間中は二系統運用Cost | `migration-shadow-cutover` |

LatencyのWall clock値はHost条件で変動するため規範値にしない。`deterministic-capacity`は64件のDecision、ID、PEP Eventの欠落を決定論的に検査する。実環境のSLOは組織固有の負荷試験で別途設定する。
