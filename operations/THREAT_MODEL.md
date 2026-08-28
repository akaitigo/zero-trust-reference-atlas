# ThreatとAbuse Case

NIST SP 800-207 §5のうち、このAtlasが有限に検証する防御境界を示す。

| Threat | Asset | 防御Invariant | 隔離Lab |
|---|---|---|---|
| Decision Process/PolicyのSubversion | Policy、PE、PIP | Integrity不明ならFail Closed | `threat-decision-subversion` |
| PEP迂回 | Resource、Telemetry | PEPを経ない要求を拒否 | `enforcement-bypass` |
| Credential窃取・Insider濫用 | Subject、Data | 高RiskでStep-up、失効世代を拒否 | `threat-credential-abuse` |
| Control Plane DoS | PIP、PE、PEP | Restricted ResourceをFail Closedし新Decisionで復旧 | `control-plane-failure`, `recovery` |
| 古いContext Replay | Identity、Device | 世代不一致を拒否 | `isolated-replay` |
| 暗号化通信によるNetwork可視性低下 | Telemetry、Operations | Payloadを復号せずSubject/Resource/Decision/PEP Metadataを観測 | `operations-reconstruction` |
| Control Plane情報の蓄積 | PIP、Policy、Telemetry | 合成ID、世代、Version、Reasonへ最小化しCredential/Payloadを保存しない | `operations-reconstruction` |
| 独自形式とVendor Lock-in | Policy、Evidence | 公開JSON/YAML、安定Reason Code、Digestで交換可能にする | `network-multitier` |
| Non-person Entityの濫用 | Workload、Service Account | 一意Workload ID、Trust Domain、Attestation、世代をHumanと同様に評価 | `workload-identity` |

全Labは状態フラグと架空データだけを使う。Scanner、Exploit、外部Host、実Credential、永続化、検知回避、データ取得は実装しない。
