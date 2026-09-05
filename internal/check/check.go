// SPDX-License-Identifier: Apache-2.0

package check

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type coverageDocument struct {
	AtlasID             string              `yaml:"atlas_id"`
	AuthorityLockDigest string              `yaml:"authority_lock_digest"`
	TargetSets          []coverageTargetSet `yaml:"target_sets"`
	Targets             []coverageTarget    `yaml:"targets"`
}

type coverageTargetSet struct {
	ID                 string `yaml:"id"`
	CompletionRequired bool   `yaml:"completion_required"`
}

type coverageTarget struct {
	ID          string   `yaml:"id"`
	TargetSet   string   `yaml:"target_set"`
	State       string   `yaml:"state"`
	ClaimIDs    []string `yaml:"claim_ids"`
	EvidenceIDs []string `yaml:"evidence_ids"`
}

type claimsDocument struct {
	AtlasID string  `yaml:"atlas_id"`
	Claims  []claim `yaml:"claims"`
}

type claim struct {
	ID               string   `yaml:"id"`
	Acceptance       string   `yaml:"acceptance"`
	ProofObligations []string `yaml:"proof_obligations"`
}

type proofDocument struct {
	AtlasID          string            `yaml:"atlas_id"`
	ProofObligations []proofObligation `yaml:"proof_obligations"`
}

type proofObligation struct {
	ID     string `yaml:"id"`
	Oracle string `yaml:"oracle"`
}

type atlasDocument struct {
	ID     string `yaml:"id"`
	Status string `yaml:"status"`
}

type evidenceRecord struct {
	ID            string   `json:"id"`
	AtlasID       string   `json:"atlas_id"`
	ClaimIDs      []string `json:"claim_ids"`
	SourceDigest  string   `json:"source_digest"`
	HarnessDigest string   `json:"harness_digest"`
	Verdict       string   `json:"verdict"`
	Artifact      struct {
		URI    string `json:"uri"`
		Digest string `json:"digest"`
	} `json:"artifact"`
}

type capabilityDocument struct {
	AtlasID      string       `yaml:"atlas_id"`
	Capabilities []capability `yaml:"capabilities"`
}

type capability struct {
	ID         string   `yaml:"id"`
	SourceRefs []string `yaml:"source_refs"`
	Invariants []string `yaml:"invariants"`
	Scenarios  []string `yaml:"scenarios"`
}

func Repository(root string) error {
	for _, path := range []string{"atlas.yaml", "mastery.yaml", "sources.lock.yaml", "coverage.yaml", "skill.package.yaml"} {
		if _, err := os.Stat(filepath.Join(root, path)); err != nil {
			return fmt.Errorf("共通Manifestがありません: %s", path)
		}
	}

	var atlas atlasDocument
	if err := readYAML(filepath.Join(root, "atlas.yaml"), &atlas); err != nil {
		return err
	}
	if atlas.Status != "complete" && atlas.Status != "incomplete" {
		return fmt.Errorf("再監査中のAtlas statusはcompleteまたはincompleteである必要があります: %s", atlas.Status)
	}

	var coverage coverageDocument
	if err := readYAML(filepath.Join(root, "coverage.yaml"), &coverage); err != nil {
		return err
	}
	var claims claimsDocument
	if err := readYAML(filepath.Join(root, "atlas/claims/claims.yaml"), &claims); err != nil {
		return err
	}
	if atlas.ID != coverage.AtlasID || atlas.ID != claims.AtlasID {
		return fmt.Errorf("Atlas IDがManifest間で一致しません")
	}
	var proofs proofDocument
	if err := readYAML(filepath.Join(root, "atlas/proof-obligations/proof-obligations.yaml"), &proofs); err != nil {
		return err
	}
	if proofs.AtlasID != atlas.ID {
		return fmt.Errorf("Proof ObligationのAtlas IDが一致しません")
	}
	proofByID := map[string]bool{}
	for _, proof := range proofs.ProofObligations {
		if proof.ID == "" || proof.Oracle == "" || proofByID[proof.ID] {
			return fmt.Errorf("Proof Obligationが空または重複しています: %s", proof.ID)
		}
		proofByID[proof.ID] = true
	}

	sourceDigest, err := fileDigest(filepath.Join(root, "sources.lock.yaml"))
	if err != nil {
		return err
	}
	if coverage.AuthorityLockDigest != sourceDigest {
		return fmt.Errorf("coverage authority_lock_digestがsources.lock.yamlと一致しません: want %s", sourceDigest)
	}

	claimByID := map[string]claim{}
	for _, item := range claims.Claims {
		if item.ID == "" || item.Acceptance == "" || len(item.ProofObligations) == 0 {
			return fmt.Errorf("ClaimにID、Acceptance、Proof Obligationが必要です: %#v", item)
		}
		if _, exists := claimByID[item.ID]; exists {
			return fmt.Errorf("Claim IDが重複しています: %s", item.ID)
		}
		claimByID[item.ID] = item
		for _, proofID := range item.ProofObligations {
			if !proofByID[proofID] {
				return fmt.Errorf("Claim %sが未知Proof Obligationを参照しています: %s", item.ID, proofID)
			}
		}
	}
	if len(proofByID) != len(claimByID) {
		return fmt.Errorf("ClaimとProof Obligationは一対一で閉じる必要があります: claims=%d proofs=%d", len(claimByID), len(proofByID))
	}

	evidenceByID, err := readEvidence(root)
	if err != nil {
		return err
	}
	referencedClaims := map[string]bool{}
	referencedEvidence := map[string]bool{}
	coveredBySet := map[string]int{}
	targetIDs := map[string]bool{}
	for _, target := range coverage.Targets {
		if targetIDs[target.ID] {
			return fmt.Errorf("Coverage Target IDが重複しています: %s", target.ID)
		}
		targetIDs[target.ID] = true
		coveredBySet[target.TargetSet]++
		if target.State != "covered" {
			return fmt.Errorf("このEpochの必須Targetがcoveredではありません: %s (%s)", target.ID, target.State)
		}
		if len(target.ClaimIDs) == 0 || len(target.EvidenceIDs) == 0 {
			return fmt.Errorf("Target %sにClaimとEvidenceが必要です", target.ID)
		}
		for _, id := range target.ClaimIDs {
			if _, exists := claimByID[id]; !exists {
				return fmt.Errorf("Target %sが未知Claimを参照しています: %s", target.ID, id)
			}
			referencedClaims[id] = true
		}
		supportedClaims := map[string]bool{}
		for _, id := range target.EvidenceIDs {
			record, exists := evidenceByID[id]
			if !exists {
				return fmt.Errorf("Target %sが未知Evidenceを参照しています: %s", target.ID, id)
			}
			if record.Verdict != "pass" {
				return fmt.Errorf("Evidence %sのVerdictがpassではありません", id)
			}
			referencedEvidence[id] = true
			for _, claimID := range record.ClaimIDs {
				supportedClaims[claimID] = true
			}
		}
		for _, claimID := range target.ClaimIDs {
			if !supportedClaims[claimID] {
				return fmt.Errorf("Target %sのClaim %sを直接支持するEvidenceがありません", target.ID, claimID)
			}
		}
	}

	expectedSets := []string{
		"identity", "device", "policy-decision", "policy-enforcement", "resource", "telemetry",
		"subject", "policy-information", "workload", "network", "data", "continuous-evaluation",
		"revocation", "failure-recovery", "migration", "operations", "threat-abuse", "skill",
	}
	actualSets := map[string]bool{}
	for _, set := range coverage.TargetSets {
		if actualSets[set.ID] {
			return fmt.Errorf("Coverage Target Set IDが重複しています: %s", set.ID)
		}
		actualSets[set.ID] = true
		if !set.CompletionRequired || coveredBySet[set.ID] == 0 {
			return fmt.Errorf("必須Target Setが有限Coverageで閉じていません: %s", set.ID)
		}
	}
	for _, id := range expectedSets {
		if !actualSets[id] {
			return fmt.Errorf("Zero Trust必須Target Setがありません: %s", id)
		}
	}
	if len(actualSets) != len(expectedSets) {
		return fmt.Errorf("Coverage Target Setは固定18集合である必要があります: %d", len(actualSets))
	}

	for id := range claimByID {
		if !referencedClaims[id] {
			return fmt.Errorf("孤立Claimがあります: %s", id)
		}
	}
	for id, record := range evidenceByID {
		if !referencedEvidence[id] {
			return fmt.Errorf("孤立Evidenceがあります: %s", id)
		}
		if record.AtlasID != atlas.ID || record.SourceDigest != sourceDigest || record.HarnessDigest == "" {
			return fmt.Errorf("Evidence %sのProvenanceが不正です", id)
		}
		artifactDigest, err := fileDigest(filepath.Join(root, record.Artifact.URI))
		if err != nil {
			return err
		}
		if artifactDigest != record.Artifact.Digest {
			return fmt.Errorf("Evidence %sのArtifact Digestが一致しません", id)
		}
		for _, claimID := range record.ClaimIDs {
			if _, exists := claimByID[claimID]; !exists {
				return fmt.Errorf("Evidence %sが未知Claimを参照しています: %s", id, claimID)
			}
		}
	}
	if len(evidenceByID) < 23 {
		return fmt.Errorf("正常・拒否・失効・障害・回復・各能力・Skillを閉じるEvidenceが不足しています: %d", len(evidenceByID))
	}

	var capabilityModel capabilityDocument
	if err := readYAML(filepath.Join(root, "atlas/capabilities/nist-baseline.yaml"), &capabilityModel); err != nil {
		return err
	}
	if capabilityModel.AtlasID != atlas.ID || len(capabilityModel.Capabilities) != 11 {
		return fmt.Errorf("NIST有限能力ModelのAtlas IDまたは能力数が不正です")
	}
	for _, item := range capabilityModel.Capabilities {
		if item.ID == "" || len(item.SourceRefs) == 0 || len(item.Invariants) == 0 || len(item.Scenarios) == 0 {
			return fmt.Errorf("NIST能力にSource、Invariant、Scenarioが必要です: %s", item.ID)
		}
		for _, scenario := range item.Scenarios {
			if _, exists := evidenceByID["evidence."+scenario]; !exists {
				return fmt.Errorf("NIST能力%sが未知Scenarioを参照しています: %s", item.ID, scenario)
			}
		}
	}

	for _, path := range []string{
		".agents/skills/zero-trust-router/SKILL.md",
		".agents/skills/zero-trust-router/agents/openai.yaml",
		"evals/cases.json",
		"LICENSE",
		"NOTICE",
		"third_party/manifest.yaml",
		"sbom.spdx.json",
		"third_party/sbom.cdx.json",
		"atlas/capabilities/nist-baseline.yaml",
		"docs/NIST_CAPABILITY_MODEL.md",
		"docs/DECISION_GUIDE.md",
		"labs/README.md",
		"migrations/BROWNFIELD.md",
		"operations/FAILURE_CATALOG.md",
		"operations/THREAT_MODEL.md",
		"provenance.yaml",
		"evals/zero-trust-router.skill-eval.json",
		"evidence/harnesses/ztlab-manifest.json",
		"evidence/harnesses/skill-eval-manifest.json",
		"evidence/completion-certificate.json",
		"reviews/completion-review.md",
		"docs/DEFINITIVE_GATE_V2.md",
		"inventory/definitive-v2.yaml",
		"integration/manifest.yaml",
		"evidence/historical-certificates.yaml",
		"VERSION",
		"CHANGELOG.md",
	} {
		if _, err := os.Stat(filepath.Join(root, path)); err != nil {
			return fmt.Errorf("Closure必須Fileがありません: %s", path)
		}
	}
	return nil
}

func readEvidence(root string) (map[string]evidenceRecord, error) {
	paths, err := filepath.Glob(filepath.Join(root, "evidence/records/*.evidence.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("Evidence Recordがありません")
	}
	result := map[string]evidenceRecord{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var record evidenceRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return nil, fmt.Errorf("%sは有効なEvidence JSONではありません: %w", path, err)
		}
		if _, exists := result[record.ID]; exists {
			return nil, fmt.Errorf("Evidence IDが重複しています: %s", record.ID)
		}
		result[record.ID] = record
	}
	return result, nil
}

func readYAML(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, target); err != nil {
		return fmt.Errorf("%sは有効なYAMLではありません: %w", path, err)
	}
	return nil
}

func fileDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%sを読み込めません: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
