# Local Validation Report — 2026-08-31

## 対象

- Repository: `zero-trust-reference-atlas`
- Archetype: `field`
- Starting checkpoint: `059b9f1`
- Status: `incomplete`
- Core official main commit: `072d7ca77981f51754e824d70c6d4ecd55ea67e5`
- Environment: `local` / `darwin-arm64` / Go 1.26

## 今回再実行した局所Evidence

- Repository専用Compose project `zero-trust-definitive-lab`で22 Scenarioを22/22 passとして再実行した。
- Keycloak、OPA、Envoy、OpenFGA、OpenTelemetry Collector、mTLS Resourceを接続し、Token取得・失効、Policy decision、Enforcement、Posture、Telemetry、障害と回復を実行した。
- 既存Scenarioを維持し、Keycloak/Posture/OpenFGA/専用Envoy/OTLPのend-to-end permitとOpenFGA停止時fail-closedを加法追加した。
- `zt-tranche-014`で`pep.bypass-resistance`、`pep.fail-safe`、`pep.identity-context-forwarding`、`pep.proxy-mediation`のfailureをOPA/OpenFGAの2 profileで実行し、8/8 cellをretry 0で原子的bundleへ公開した。
- `zt-tranche-001`を現在Harness digestで再実行し、4 authentication Surfaceのfailureを8/8 cellで再固定した。`zt-tranche-024`では同じ4 Surfaceのsecurity、`zt-tranche-047`ではrefusal、`zt-tranche-070`ではrecoveryを、Scenario固有の専用Oracleと別Artifactで各8/8 cellとして原子的bundleへ公開した。
- `zt-tranche-070`はAuthenticator復旧、Client secret復元、IdP停止後のfresh token取得、失敗したPKCE transaction後のfresh code交換を実Identity/Policy/Enforcement/Telemetry Runtimeで駆動した。既存trancheのmetadataや統合Traceは流用していない。
- `zt-tranche-002`はpassword ACRのphishing-resistant要求拒否、Posture component停止時のfail-closed、実IdP発行短命Tokenの期限順序拒否、RFC 7009失効後の継続利用拒否をOPA/OpenFGAの両profileで各専用Oracleへ接続し、8/8 cellをretry 0で原子的bundleへ公開した。
- `zt-tranche-003`はPosture risk変化の継続再評価、未認可Control Plane変更拒否、OPA/OpenFGAの不正Policy変更拒否、Keycloak client secret rotationと旧鍵拒否を両profileの専用Oracleで実駆動し、8/8 cellをretry 0で原子的bundleへ公開した。
- decision-bound Scenarioではrun固有Decision IDをLogとTraceへ結合した。Telemetry outageはCollector不達を期待値とし、Log/Trace欠落を成功Telemetryとして扱っていない。
- Performance 310/310、Policy比較4/4、分散Trace3,453件、Runtime Metric 824件、Operations decision 4,841件・correlated 3,175件を最新Scenario Artifactから再生成した。
- Evidence Dependency Graphへcontinuous/control failure、mixed failure、authentication security/refusal/recovery Harness input group、Closure進捗非後退group、7個のruntime-closed trancheの全Artifactを加法固定した。Graphは27 input、1,500 output、10 runで`stale=0`であり、run ledgerは現在のancestor/output digest、runtime identity、first attemptを照合する。
- root `verification.matrix.yaml`は91 Behavior×10 Scenarioの910 required rowを列挙し、各rowを同IDの専用Proofへ接続する。Proof内の2 Variant recordを検証し、28 closed rowと882 gap rowを区別する。未閉鎖rowをnot-applicableへ移していない。
- Evidence Dependency Graphのnegative fixtureは7件で、変更、漏れ、退避、構造縮小、rerun output digest不一致を拒否する。
- 失敗runは`evidence/history/failed-runs/`へ分離保存し、直前成功Evidenceを部分上書きしない。

## 非後退と未完条件

- 公開済みbaselineのTarget、Claim、Proof、Evidence、Source、Skill、Lab、CI denominatorを削除・格下げしていない。
- 10 Scenario×91 Behavior×2 Variantの専用Runtime closureは56/1,820 cell、28/910 rowである。上記22統合Scenarioを各Behavior固有Proofへ流用せず、未実行1,764 cellと882 rowをGapとして保持する。
- Authorityは16 document、2786 raw anchorで、全件`pending-human`、promotion 0、Depth contribution 0である。
- 外部Cloud、実Account、phishing-resistant identity proofing、全Control Plane role separation、署名Policy bundle、backup/restore等は未実証である。
- このため`atlas.yaml`は`status: incomplete`を維持し、Definitive certificateを発行しない。
- `make check`は全成功した。`make definitive-release-gate`はParity Gapを保持し、Core `--gate definitive`はAuthority Human Review 0と未作成の`surface.inventory.yaml`等の未達を意図どおり拒否する。

## 共有環境と公開

- localhost portは`18090`から`18095`、Compose project/networkはZero Trust固有名を使う。
- 共有Frontend Evidence container、network、volume、dataは停止・削除・pruneしていない。
- feature branchとDraft PR #1だけを更新対象とし、main mergeや外部実環境への変更は行っていない。
