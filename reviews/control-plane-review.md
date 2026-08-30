# Control Plane保護レビュー

## 対象

Repository専用の`zero-trust-definitive-lab`だけを対象とする。実在Account、外部Service、共有Frontend Evidence containerは対象外であり、停止・変更・探索しない。

## 実装済みの局所Control

- Posture状態変更APIはBearer形式の合成管理Credentialを必須とし、未設定・欠落・不一致をfail closedで拒否する。
- 比較は固定時間で行い、Credential値をLogまたはEvidenceへ保存しない。
- 低権限Requestの拒否を`control-plane-low-privilege`で実行し、状態変更前に401をOracleとして確認する。
- Clientが送信したSubject、Decision、Reason、Trace headerはResourceの信頼入力にせず、Envoy ext_authzが返す検証済みContextだけをupstreamへ渡す。
- IdPとPDPを同時停止したoffline条件では既存Bearerを許可せず、復旧後の新規Tokenとfresh decisionだけを受理する。

## 残るGap

- 合成Bearerはphishing-resistant MFA、dual control、実Secret manager、rotationを代替しない。
- Keycloak、OPA、Workload identity、OpenTelemetryの全管理APIに対するrole separationと低権限拒否は未実行である。
- Policy bundle署名、改ざん拒否、canary deploy、rollback、backup restoreは未実行である。
- 外部Cloudまたは実AccountのControl Plane Evidenceは取得していない。

したがって`control.admin-authz`と`threat.control-plane-abuse`は`partial`に留め、Definitive completionへ算入しない。
