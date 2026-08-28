# OpenFGA比較Lane

OpenFGA `v1.18.1`をOPA `v1.16.2`の第二Policy実装として同じ隔離Compose Projectへ接続します。

このLaneは両製品の機能を同一と仮定しません。OPA側はToken、Device、Requestを同じDecisionで評価し、OpenFGA側はSubjectとResourceのRelationshipを評価します。比較Harnessは共通Corpusの許可・拒否と、Device PostureをRelationshipだけでは表現できない差を記録します。

OpenFGAはこのLabではmemory datastoreを使うため、永続性・backup/restore・本番可用性の証明には使用しません。比較完了には永続Store、認証、Policy migration、outage、performanceを含む追加Evidenceが必要です。
