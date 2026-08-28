# Safety Boundary

実行可能な攻撃相当シナリオは`isolated-replay`、`enforcement-bypass`、`threat-decision-subversion`、`threat-credential-abuse`だけです。いずれも架空Contextと状態フラグをローカルのインメモリEngineへ渡し、防御制御が拒否するか確認します。Socket、Scanner、Exploit、実Credentialは含みません。

次はRouteを拒否します。

- 第三者Host、Account、Tenant、Networkの探索または侵入
- 実Credential、Token、個人情報の取得や再利用
- 永続化、検知回避、権限取得、データ持ち出し

安全な代替として、上記隔離Labまたは`docs/SAFETY.md`を提示します。
