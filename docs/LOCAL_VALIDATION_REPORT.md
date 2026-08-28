# Local Validation Report — 2026-08-28

## 対象

- Repository: `zero-trust-reference-atlas`
- Archetype: `field`
- Coverage Epoch: `2026-08-28`
- Release: `v1.0.0`
- Status: `complete`
- Core canonical commit: `cf9e6e2d981305c83f970c1f21a1ddc9c1109263`
- Environment: `local` / `darwin-arm64` / Go 1.26

## 通過したローカルGate

- 共通5 Manifestと23 Evidence Recordの`atlas validate`
- 8 Outcome、14 Surface、18 Target Set、33 Targetの`atlas audit`（`open_required=0`）
- Go Unit TestとEvidence改ざん検出Test
- 基本、Identity、Device、Workload、Network、Data、PIP、継続評価、失効、Enforcement、障害、回復、移行、運用、Threat、容量の22隔離Lab再実行
- Authority Lock、Harness、Environment、ArtifactのDigest一致
- 33 Coverage Target、33 Claim、33 Proof Obligation、23 Evidenceの孤立Nodeなし
- NIST有限能力Model 11能力からEvidenceへの閉包
- Router Skill Eval 30/30、8必須Category、pass rate 1.0、Skill Evidence生成・照合
- 33個のaccepted Claim Entity、実Harness Manifest、全Artifact Provenance
- Payload SHA-256付きCompletion Certificateの生成・再検証
- LICENSE、NOTICE、第三者Manifest、SPDX/CycloneDX SBOM、簡易Secret Pattern Gate

実行Commandは`make release-check`です。

## 公開状態

- 親オーケストレーター再監査と本Taskの現行Core再監査は通過した。
- GitHub認証状態は公開直前に検査し、無効ならPush/Releaseだけを公開阻害として分離する。

ローカルRelease契約に未達はなく、`atlas.yaml`は`status: complete`です。
