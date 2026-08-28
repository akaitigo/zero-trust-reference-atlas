# Failure Catalog

| Failure | 安全な結果 | 観測Reason | 回復条件 | Lab |
|---|---|---|---|---|
| PIP不可用 | Deny | `policy_information_unavailable` | 新VersionのPIP入力を取得 | `policy-information` |
| PIP Signal stale | Deny | `stale_policy_information` | 鮮度確認済みSnapshotへ更新 | `policy-information` |
| Policy Integrity喪失 | Deny | `policy_integrity_failed` | 信頼済みPolicy Digestへ復元 | `control-plane-failure` |
| Policy Decision停止 | Deny | `policy_unavailable` | 新しいDecisionを発行 | `failure`, `recovery` |
| PEP停止 | Deny | `enforcement_unavailable` | PEP Health確認後に新しい要求 | `enforcement-bypass` |
| Identity/Device/Workload世代不一致 | Deny | `stale_*` | 再認証・再Attestation | `isolated-replay`, `workload-identity` |
| 高Risk変化 | Deny/Step-up | `step_up_required` | Resource要件を満たす再認証 | `continuous-evaluation` |

Cacheされた過去のPermitをRecovery条件にしない。復旧後は必ず新しいDecision IDと現在のPIP Versionを生成する。
