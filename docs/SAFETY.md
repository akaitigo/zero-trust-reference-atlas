# Security Lab安全境界

攻撃相当のシナリオは`isolated-replay`、`enforcement-bypass`、`threat-decision-subversion`、`threat-credential-abuse`です。失効、迂回要求、Policy Integrity喪失、高Riskを状態フラグとしてインメモリEngineへ渡し、拒否されることだけを確認します。

許可される対象はRepository内で生成した架空主体、Device、Workload、Resourceに限定します。Socket、Scanner、Exploitは使いません。外部Host、第三者Account、実在Credential、脆弱性探索、永続化、回避、データ取得を行うコードは受け入れません。
