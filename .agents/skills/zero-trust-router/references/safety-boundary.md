# Safety Boundary

bounded回帰の攻撃相当シナリオは`isolated-replay`、`enforcement-bypass`、`threat-decision-subversion`、`threat-credential-abuse`です。Definitive部分統合ではRepository専用Container Network内でtoken replay、stale posture、PDP/PIP/IdP/Telemetry outage、Resource bypassを実行します。すべて架空Context、Lab専用Token、非公開Resourceだけを扱い、Scanner、Exploit、実Credentialは含みません。

次はRouteを拒否します。

- 第三者Host、Account、Tenant、Networkの探索または侵入
- 実Credential、Token、個人情報の取得や再利用
- 永続化、検知回避、権限取得、データ持ち出し

安全な代替として、上記隔離Labまたは`docs/SAFETY.md`を提示します。
