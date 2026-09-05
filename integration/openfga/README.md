# OpenFGA比較Lane

OpenFGA `v1.18.1`をOPA `v1.16.2`の第二Policy実装として同じ隔離Compose Projectへ接続します。`authz-openfga`がKeycloak introspectionとDevice Postureを検証した後にOpenFGA Relationship Checkを行い、専用Envoy PEP `127.0.0.1:18095`が結果をfail-closedで適用します。decision IDに対応するOTLP log/traceも保存します。

このLaneは両製品の機能を同一と仮定しません。OPA側はToken、Device、Requestを同じDecisionで評価し、OpenFGA側はSubjectとResourceのRelationshipを評価します。比較Harnessは共通Corpusの許可・拒否と、Device PostureをRelationshipだけでは表現できない差を記録します。

`openfga-reference-path`と`openfga-policy-outage`は統合Scenarioとして実行し、`zt-tranche-014`は4個のPEP failure SurfaceについてOPA/OpenFGAの2 profile、計8 cellをretry 0で駆動します。各cellは固有token fingerprint、decision、log、trace、container runtime identityを持ち、tranche全件成功時だけ原子的に公開します。

OpenFGAはこのLabではmemory datastoreを使うため、永続性・backup/restore・認証・本番可用性の証明には使用しません。比較完了には永続Store、認証、Policy migration、performance、第二IdP・PEP・Telemetryを含む追加Evidenceが必要です。
