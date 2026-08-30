# Local Validation Report — 2026-08-30

## 対象

- Repository: `zero-trust-reference-atlas`
- Archetype: `field`
- Starting checkpoint: `7a060aeaa808485b4d7816569fd05daded7163b5`
- Status: `incomplete`
- Core official main commit: `072d7ca77981f51754e824d70c6d4ecd55ea67e5`
- Environment: `local` / `darwin-arm64` / Go 1.26

## 今回再実行した局所Evidence

- Repository専用Compose project `zero-trust-definitive-lab`で20 Scenarioを20/20 passとして再実行した。
- Keycloak、OPA、Envoy、OpenFGA、OpenTelemetry Collector、mTLS Resourceを接続し、Token取得・失効、Policy decision、Enforcement、Posture、Telemetry、障害と回復を実行した。
- wrong client、client header spoof、未許可Method、低権限Control Plane変更、RFC 7009失効、IdP/PDP同時停止、復旧を既存Scenarioへ加法追加した。
- decision-bound Scenarioではrun固有Decision IDをLogとTraceへ結合した。Telemetry outageはCollector不達を期待値とし、Log/Trace欠落を成功Telemetryとして扱っていない。
- Performance 310/310、Policy比較4/4、分散Trace、Runtime Metric、Operations再構成を最新Scenario Artifactから再生成した。
- Evidence Dependency Graphは17 input、981 output、8 runで`stale=0`。Graph生成器自身を含め、run ledgerは現在のancestor/output digest、runtime identity、first attemptを照合する。
- Evidence Dependency Graphのnegative fixtureは7件で、変更、漏れ、退避、構造縮小、rerun output digest不一致を拒否する。
- 失敗runは`evidence/history/failed-runs/`へ分離保存し、直前成功Evidenceを部分上書きしない。

## 非後退と未完条件

- 公開済みbaselineのTarget、Claim、Proof、Evidence、Source、Skill、Lab、CI denominatorを削除・格下げしていない。
- 10 Scenario×91 Behavior×2 Variantの専用Runtime closureは0/1820である。上記20統合Scenarioを各Behavior固有Proofへ流用していない。
- Authorityは16 document、2786 raw anchorで、全件`pending-human`、promotion 0、Depth contribution 0である。
- 外部Cloud、実Account、phishing-resistant identity proofing、全Control Plane role separation、署名Policy bundle、backup/restore等は未実証である。
- このため`atlas.yaml`は`status: incomplete`を維持し、Definitive certificateを発行しない。
- `make check`は全成功した。`make definitive-release-gate`はFE parity gap 23、Core `--gate definitive`は未作成の`surface.inventory.yaml`で意図どおり拒否した。

## 共有環境と公開

- localhost portは`18090`から`18094`、Compose project/networkはZero Trust固有名を使う。
- 共有Frontend Evidence container、network、volume、dataは停止・削除・pruneしていない。
- GitHub公開や外部実環境への変更は行っていない。
