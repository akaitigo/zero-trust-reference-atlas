# Security Lab安全境界

攻撃相当のシナリオは`isolated-replay`だけです。失効前に得た架空ContextをインメモリEngineへ再投入し、`stale_subject_context`で拒否されることを確認します。

許可される対象はRepository内で生成した架空主体、Device、Resourceに限定します。外部Host、第三者Account、実在Credential、脆弱性探索、永続化、回避、データ取得を行うコードは受け入れません。
