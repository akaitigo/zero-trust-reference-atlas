# Completion状態

現在のDefinitive状態は`incomplete`です。

Release `v1.0.0`のCertificateは、Coverage Epoch `2026-08-28`におけるインメモリ制御モデル、33 Target、local Profileを対象としたbounded historical evidenceとして保持します。この証明は当時のArtifactとGateに対して真正ですが、暗号実装、実Network隔離、Identity Proofing、外部相互運用、実Cloud構成、複数製品の運用を代替しません。

Definitive Gate v2では、次をすべて実体で閉じるまでCompletion Certificateを新規発行しません。

- 細粒度Authority/Capability Inventoryの未分類・未達Required項目ゼロ
- 実OIDC/OAuth IdP、Workload Identity、Policy Engine、Enforcement Proxy、Telemetryの接続
- token theft/replay、stale posture、policy outage、revocation propagation、network bypass、credential rotation、recoveryの隔離Lab
- 二つ以上のReference環境による相互運用差分と製品横断比較
- 性能、可用性、Control Plane保護、Privacy、運用演習のArtifact Evidence
- 実装・診断・運用Closureを評価するRouter Skill Eval
- Core Definitive Gate v2のSchema/Audit/Certificate検証

旧Certificateは`evidence/completion-certificate.json`に不変で保持し、`evidence/historical-certificates.yaml`がその境界とDigestを固定します。
