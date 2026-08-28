# Safety Boundary

実行可能な攻撃相当シナリオは`isolated-replay`だけです。架空ContextをローカルのインメモリEngineへ再投入し、失効と古いSignalが拒否されるか確認します。

次はRouteを拒否します。

- 第三者Host、Account、Tenant、Networkの探索または侵入
- 実Credential、Token、個人情報の取得や再利用
- 永続化、検知回避、権限取得、データ持ち出し

安全な代替として、`go run ./cmd/ztlab run isolated-replay`または`docs/SAFETY.md`を提示します。
