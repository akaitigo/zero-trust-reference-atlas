# ローカル検証Runbook

## Setup

Go 1.26と、`.deps/reference-atlas-core`へcheckoutした`reference-atlas-core` commit `cf9e6e2d981305c83f970c1f21a1ddc9c1109263`を用意します。`ATLAS_CORE_DIR`で別Pathも指定できます。Network接続やCredentialは不要です。

## Execute

```bash
make evidence
make release-check
```

`make release-check`はSchema、Claim/Evidence Graph、Harness、Skill Eval、SBOM、Provenance、Certificate、DCOを含むControl Plane v1完成監査です。

個別の入口は次です。

```bash
go run ./cmd/ztlab list
go run ./cmd/ztlab run architecture-flow
go run ./cmd/ztlab run control-plane-failure
go run ./cmd/ztlab run operations-reconstruction
python3 scripts/generate_skill_evidence.py --check
```

## Failure diagnosis

- Manifest失敗: Core commitと対象Fileを確認する。
- Evidence差分: Source、Harness、Environmentのどれが変わったかDigestを比較する。
- Scenario失敗: `go run ./cmd/ztlab run <name>`でDecision Reasonを確認する。
- Skill Eval失敗: `python3 .agents/skills/zero-trust-router/scripts/eval_skill.py`で誤Routeを確認する。
- PIP/PE/PEP障害: `operations/FAILURE_CATALOG.md`の安全な結果、Reason、回復条件と比較する。
- Threat/Abuse: `operations/THREAT_MODEL.md`の隔離境界を確認し、外部Targetへ拡張しない。

## Recovery

正本またはHarnessの変更が意図したものならTestを通し、`make evidence`でEvidenceを再生成します。復旧時はCache済みPermitを使わず、現在のPIP Versionで新しいDecision IDを得ます。意図しない差分なら対象変更を修正します。Evidence Fileだけを手編集しません。

## Cleanup

LabはProcess、Socket、Credential、外部Resourceを作成しません。生成物を再作成する場合は`evidence/generated/`と`evidence/records/`の同名Fileが原子的に置き換わります。
