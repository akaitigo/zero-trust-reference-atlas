# ローカル検証Runbook

## Setup

Go 1.26と、`.deps/reference-atlas-core`へcheckoutした`reference-atlas-core` commit `d5c0a6ce757fd5f43af837edd26f55c7325b811e`を用意します。`ATLAS_CORE_DIR`で別Pathも指定できます。Network接続やCredentialは不要です。

## Execute

```bash
make evidence
make check
```

`make check`は5 ManifestのSchema検証に加えて`atlas audit`でMastery、Coverage、Routerの横断整合性を監査します。

## Failure diagnosis

- Manifest失敗: Core commitと対象Fileを確認する。
- Evidence差分: Source、Harness、Environmentのどれが変わったかDigestを比較する。
- Scenario失敗: `go run ./cmd/ztlab run <name>`でDecision Reasonを確認する。
- Skill Eval失敗: `python3 .agents/skills/zero-trust-router/scripts/eval_skill.py`で誤Routeを確認する。

## Recovery

正本またはHarnessの変更が意図したものならTestを通し、`make evidence`でEvidenceを再生成します。意図しない差分なら対象変更を修正します。Evidence Fileだけを手編集しません。

## Cleanup

LabはProcess、Socket、Credential、外部Resourceを作成しません。生成物を再作成する場合は`evidence/generated/`と`evidence/records/`の同名Fileが原子的に置き換わります。
