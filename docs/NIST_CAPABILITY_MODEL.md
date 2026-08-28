# NIST一次資料から導いた有限能力モデル

この文書はNIST文書を転載せず、`sources.lock.yaml`でDigest固定した一次資料を、このAtlasで判定可能なInvariantへ写像する。正式な機関認証や製品適合宣言ではない。機械可読な正本は`atlas/capabilities/nist-baseline.yaml`である。

## 制御面

| 要素 | このAtlasでの責任 | 拒否条件 | Evidence |
|---|---|---|---|
| Resource | 分類、Action、Assurance、Role、Purpose、Zone要件を所有 | 未登録、未定義Action、要件不一致 | `architecture-flow`, `data-protection` |
| Subject | HumanまたはWorkloadの一意ID、状態、世代、Assuranceを提示 | 未知、無効、古い世代 | `identity-lifecycle`, `workload-identity` |
| Policy Information Point | Device、Identity、Threat等のVersion付きSignalを供給 | 不可用、古いSignal | `policy-information` |
| Policy Engine / Decision | 全入力を同時評価しPermit/Deny、Reason、Obligationを返す | Integrity喪失、不可用、要件不一致 | `architecture-flow`, `control-plane-failure` |
| Policy Administrator | Decisionに従いPEPの許可、停止、再認証を調停する | Decisionなし、失効後の古いContext | `continuous-evaluation`, `revocation-propagation` |
| Policy Enforcement Point | 保護Resourceへの全経路で結果とObligationを強制する | 迂回、PEP不可用 | `enforcement-bypass` |

NIST SP 800-207 §2.1の七原則、§3の論理構成、§3.3のTrust Algorithm入力を主な根拠にした。Network位置は入力の一つに過ぎず、暗黙の許可根拠にはしない。

## Identity、Workload、Network、Data

- Human Identityは有効状態、Context世代、Resourceが要求するAssurance、Roleを評価する。Authenticatorの実装や本人確認そのものはNIST SP 800-63-4の範囲であり、このEngineは結果の入力境界だけを模擬する。
- Device PostureはIdentityと独立したVersion付きSignalであり、Managed、Compliant、Freshの全てを満たす必要がある。
- Workload Identityは一意なURI、Trust Domain、Attestation、世代へ結合する。NIST SP 800-207Aが示すNetwork層とIdentity層の多層Policy、Service間要求連鎖を局所モデル化した。
- Networkは全通信暗号化とResource別Zone制約を評価するが、Zone一致だけでは許可しない。
- Dataは分類、Action、Purposeを評価し、許可後もMask、Audit、TraceのObligationを返す。NIST SP 1800-35のData-level protection実証を有限化した。

## 継続評価とTelemetry

初回Permitは恒久権限ではない。Threat、Identity世代、Device/Workload世代、PIP鮮度の変化は次の評価でStep-upまたはDenyへ反映する。各Decisionは入力Snapshot、Policy版、PIP版、結果、Reason、Obligation、PEP Eventを持ち、`operations-reconstruction`で再構成する。

## 限界

インメモリEngineは制御意味とEvidence閉包を検証するOracleであり、暗号実装、分散合意、実Network隔離、製品性能、組織のIdentity Proofingを代替しない。外部相互運用と実環境固有設定はこのCoverage外である。
