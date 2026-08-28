# Local Validation Report — 2026-08-28

## 対象

- Repository: `zero-trust-reference-atlas`
- Archetype: `field`
- Coverage Epoch: `2026-08-28`
- Core canonical commit: `d5c0a6ce757fd5f43af837edd26f55c7325b811e`
- Environment: `local` / `darwin-arm64` / Go 1.26

## 通過したローカルGate

- 共通5 Manifestと23 Evidence Recordの`atlas validate`
- 8 Outcome、14 Surface、18 Target Set、33 Targetの`atlas audit`（`open_required=0`）
- Go Unit TestとEvidence改ざん検出Test
- 基本、Identity、Device、Workload、Network、Data、PIP、継続評価、失効、Enforcement、障害、回復、移行、運用、Threat、容量の22隔離Lab再実行
- Authority Lock、Harness、Environment、ArtifactのDigest一致
- 33 Coverage Target、33 Claim、33 Proof Obligation、23 Evidenceの孤立Nodeなし
- NIST有限能力Model 11能力からEvidenceへの閉包
- Router Skill Eval 28/28、pass rate 1.0、Skill Evidence生成・照合
- LICENSE、NOTICE、第三者Manifest、SPDX/CycloneDX SBOM、簡易Secret Pattern Gate

実行Commandは`make check`です。

## 未通過または未実施のRelease Gate

- 独立した第三者による設計・Security・権利Review
- GitHub上のremote CI実行（公開は依頼範囲外）
- Release Artifactの固定と署名
- `evidence/completion-certificate.json`の生成・署名
- Publication Human Gateと商標Review

このため`atlas.yaml`の`status`は`incomplete`を維持します。
