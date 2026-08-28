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
	AtlasID             string           `yaml:"atlas_id"`
	AuthorityLockDigest string           `yaml:"authority_lock_digest"`
	Targets             []coverageTarget `yaml:"targets"`
}

type coverageTarget struct {
	ID          string   `yaml:"id"`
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
	if atlas.Status != "incomplete" {
		return fmt.Errorf("Completion Certificate発行前はstatusをincompleteに維持する必要があります: %s", atlas.Status)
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
	}

	evidenceByID, err := readEvidence(root)
	if err != nil {
		return err
	}
	referencedClaims := map[string]bool{}
	referencedEvidence := map[string]bool{}
	targetIDs := map[string]bool{}
	for _, target := range coverage.Targets {
		if targetIDs[target.ID] {
			return fmt.Errorf("Coverage Target IDが重複しています: %s", target.ID)
		}
		targetIDs[target.ID] = true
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
		for _, id := range target.EvidenceIDs {
			record, exists := evidenceByID[id]
			if !exists {
				return fmt.Errorf("Target %sが未知Evidenceを参照しています: %s", target.ID, id)
			}
			if record.Verdict != "pass" {
				return fmt.Errorf("Evidence %sのVerdictがpassではありません", id)
			}
			referencedEvidence[id] = true
		}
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

	for _, path := range []string{
		".agents/skills/zero-trust-router/SKILL.md",
		".agents/skills/zero-trust-router/agents/openai.yaml",
		"evals/cases.json",
		"LICENSE",
		"NOTICE",
		"third_party/manifest.yaml",
		"sbom.spdx.json",
		"third_party/sbom.cdx.json",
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
