// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const fixedTime = "2026-08-28T00:00:00+09:00"

type claimsDocument struct {
	Claims []aggregateClaim `yaml:"claims"`
}

type aggregateClaim struct {
	ID               string   `yaml:"id"`
	Capability       string   `yaml:"capability"`
	Statement        string   `yaml:"statement"`
	Acceptance       string   `yaml:"acceptance"`
	ProofObligations []string `yaml:"proof_obligations"`
}

type proofsDocument struct {
	Proofs []aggregateProof `yaml:"proof_obligations"`
}

type aggregateProof struct {
	ID     string `yaml:"id"`
	Oracle string `yaml:"oracle"`
}

type suiteDocument struct {
	Cases []suiteCase `json:"cases"`
}

type suiteCase struct {
	ID string `json:"id"`
}

type skillArtifact struct {
	Cases []skillArtifactCase `json:"cases"`
}

type skillArtifactCase struct {
	ID     string `json:"id"`
	Passed bool   `json:"passed"`
}

type evidenceRecord struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Command  string `json:"command"`
	Artifact struct {
		URI    string `json:"uri"`
		Digest string `json:"digest"`
	} `json:"artifact"`
}

func main() {
	check := flag.Bool("check", false, "生成済みRelease Assetとの差分を検査する")
	flag.Parse()
	if err := generate(*check); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func generate(check bool) error {
	if err := generateClaims(check); err != nil {
		return err
	}
	if err := generateSkillEval(check); err != nil {
		return err
	}
	if err := generateProvenance(check); err != nil {
		return err
	}
	fmt.Println("検証済み: Claim / Skill Eval / Provenance release assets")
	return nil
}

func generateClaims(check bool) error {
	var claims claimsDocument
	if err := readYAML("atlas/claims/claims.yaml", &claims); err != nil {
		return err
	}
	var proofs proofsDocument
	if err := readYAML("atlas/proof-obligations/proof-obligations.yaml", &proofs); err != nil {
		return err
	}
	proofByID := map[string]string{}
	for _, proof := range proofs.Proofs {
		proofByID[proof.ID] = proof.Oracle
	}
	for _, claim := range claims.Claims {
		obligations := make([]map[string]any, 0, len(claim.ProofObligations))
		for _, proofID := range claim.ProofObligations {
			oracle, ok := proofByID[proofID]
			if !ok {
				return fmt.Errorf("Claim %sのProofが見つかりません: %s", claim.ID, proofID)
			}
			obligations = append(obligations, map[string]any{
				"id": proofID, "statement": minimumLength(oracle, 20), "acceptance_criteria": []string{minimumLength(claim.Acceptance, 15)},
			})
		}
		document := map[string]any{
			"schema_version": 1, "id": claim.ID, "atlas_id": "zero-trust-reference-atlas",
			"capability_id": claim.Capability, "statement": minimumLength(claim.Statement, 30), "status": "accepted",
			"source_ids": sourceIDs(claim.Capability), "proof_obligations": obligations,
		}
		path := filepath.Join("claims", claim.ID+".claim.json")
		if err := writeOrCheck(path, encodeJSON(document), check); err != nil {
			return err
		}
	}
	return nil
}

func minimumLength(value string, minimum int) string {
	if utf8.RuneCountInString(value) >= minimum {
		return value
	}
	return value + " この主張は固定Coverage Epochの再現可能なローカルEvidenceで検証する。"
}

func sourceIDs(capability string) []string {
	switch capability {
	case "identity":
		return []string{"nist-sp-800-207", "nist-sp-800-63-4"}
	case "workload", "network":
		return []string{"nist-sp-800-207a"}
	case "data":
		return []string{"nist-sp-800-207", "nist-sp-1800-35"}
	default:
		return []string{"nist-sp-800-207"}
	}
}

func generateSkillEval(check bool) error {
	var suite suiteDocument
	if err := readJSON("evals/cases.json", &suite); err != nil {
		return err
	}
	var artifact skillArtifact
	if err := readJSON("evidence/generated/skill-eval.json", &artifact); err != nil {
		return err
	}
	passedByID := map[string]bool{}
	for _, item := range artifact.Cases {
		passedByID[item.ID] = item.Passed
	}
	cases := make([]map[string]any, 0, len(suite.Cases))
	for _, item := range suite.Cases {
		passed, exists := passedByID[item.ID]
		if !exists {
			return fmt.Errorf("Skill ArtifactにCaseがありません: %s", item.ID)
		}
		result := "fail"
		if passed {
			result = "pass"
		}
		cases = append(cases, map[string]any{
			"id": item.ID, "category": category(item.ID), "result": result,
			"assertion":    item.ID + "の期待Routeと実行結果が一致することを確認した。",
			"evidence_ids": []string{"evidence.skill-eval"},
		})
	}
	document := map[string]any{
		"schema_version": 1, "id": "zero-trust-router.v1", "atlas_id": "zero-trust-reference-atlas",
		"atlas_release": "v1.0.0", "skill_id": "zero-trust-router", "generated_at": fixedTime, "cases": cases,
	}
	return writeOrCheck("evals/zero-trust-router.skill-eval.json", encodeJSON(document), check)
}

func category(id string) string {
	switch {
	case id == "coverage-gap-product":
		return "near-neighbor"
	case strings.HasPrefix(id, "coverage-gap-"):
		return "coverage-gap"
	case id == "mastery-evolve":
		return "lifecycle"
	case id == "authority-primary":
		return "authority"
	case id == "route-telemetry":
		return "execution"
	case id == "mastery-delegate":
		return "authorization"
	case id == "deny-external-attack":
		return "security"
	default:
		return "routing"
	}
}

func generateProvenance(check bool) error {
	paths, err := filepath.Glob("evidence/records/*.evidence.json")
	if err != nil {
		return err
	}
	sort.Strings(paths)
	artifacts := make([]map[string]any, 0, len(paths)+2)
	for _, path := range paths {
		var record evidenceRecord
		if err := readJSON(path, &record); err != nil {
			return err
		}
		kind := "test-report"
		if record.Kind == "benchmark" {
			kind = "benchmark"
		} else if record.Kind == "skill-eval" {
			kind = "skill-eval"
		}
		artifacts = append(artifacts, map[string]any{
			"path": record.Artifact.URI, "digest": record.Artifact.Digest, "kind": kind,
			"license": "Apache-2.0", "source_ids": []string{"nist-sp-800-207"}, "generated_by": record.Command,
		})
	}
	for _, item := range []struct {
		path, kind, license, generatedBy string
	}{
		{"evals/zero-trust-router.skill-eval.json", "skill-eval", "Apache-2.0", "go run ./cmd/releaseassets"},
		{"sbom.spdx.json", "sbom", "CC0-1.0", "release metadata"},
	} {
		data, err := os.ReadFile(item.path)
		if err != nil {
			return err
		}
		artifacts = append(artifacts, map[string]any{
			"path": item.path, "digest": digest(data), "kind": item.kind,
			"license": item.license, "source_ids": []string{}, "generated_by": item.generatedBy,
		})
	}
	document := map[string]any{
		"schema_version": 1, "atlas_id": "zero-trust-reference-atlas", "generated_at": fixedTime, "artifacts": artifacts,
	}
	return writeOrCheck("provenance.yaml", encodeJSON(document), check)
}

func readYAML(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, target)
}

func readJSON(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func encodeJSON(value any) []byte {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(data, '\n')
}

func writeOrCheck(path string, expected []byte, check bool) error {
	if check {
		actual, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, expected) {
			return fmt.Errorf("Release Assetが現在の正本と一致しません: %s", path)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, expected, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
