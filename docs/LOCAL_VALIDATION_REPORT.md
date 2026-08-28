# Local Validation Report — 2026-08-28

## 対象

- Repository: `zero-trust-reference-atlas`
- Archetype: `field`
- Coverage Epoch: `2026-08-28`
- Core canonical commit: `d5c0a6ce757fd5f43af837edd26f55c7325b811e`
- Environment: `local` / `darwin-arm64` / Go 1.26

## 通過したローカルGate

- 共通5 Manifestと6 Evidence Recordの`atlas validate`
- 8 Outcome、14 Surface、6 Target Set、12 Targetの`atlas audit`
- Go Unit TestとEvidence改ざん検出Test
- normal / deny / revocation / failure / recovery / isolated-replayの再実行
- Authority Lock、Harness、Environment、ArtifactのDigest一致
- 12 Coverage Target、12 Claim、6 Evidenceの孤立Nodeなし
- Router Skill Eval 17/17、pass rate 1.0
- LICENSE、NOTICE、第三者Manifest、SPDX/CycloneDX SBOM、簡易Secret Pattern Gate

実行Commandは`make check`です。

## 未通過または未実施のRelease Gate

- Masteryで要求したPerformance Benchmark、製品間Compatibility、Brownfield Migration等の実証成果物
- 独立した第三者による設計・Security・権利Review
- GitHub上のremote CI実行（公開は依頼範囲外）
- Release Artifactの固定と署名
- `evidence/completion-certificate.json`の生成・署名
- Publication Human Gateと商標Review

このため`atlas.yaml`の`status`は`incomplete`を維持します。
