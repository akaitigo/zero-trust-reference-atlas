// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/akaitigo/zero-trust-reference-atlas/internal/lab"
)

type evidenceRecord struct {
	SchemaVersion int                 `json:"schema_version"`
	ID            string              `json:"id"`
	AtlasID       string              `json:"atlas_id"`
	ClaimIDs      []string            `json:"claim_ids"`
	Kind          string              `json:"kind"`
	Producer      string              `json:"producer"`
	Command       string              `json:"command"`
	CreatedAt     string              `json:"created_at"`
	Environment   evidenceEnvironment `json:"environment"`
	SourceDigest  string              `json:"source_digest"`
	HarnessDigest string              `json:"harness_digest"`
	HarnessPath   string              `json:"harness_path"`
	Artifact      evidenceArtifact    `json:"artifact"`
	Verdict       string              `json:"verdict"`
	Retention     string              `json:"retention"`
}

type evidenceEnvironment struct {
	Profile        string `json:"profile"`
	ManifestDigest string `json:"manifest_digest"`
}

type evidenceArtifact struct {
	URI       string `json:"uri"`
	Digest    string `json:"digest"`
	MediaType string `json:"media_type"`
	SizeBytes int    `json:"size_bytes"`
}

var claimIDs = map[string][]string{
	"normal": {
		"claim.identity.subject-binding",
		"claim.device.posture-input",
		"claim.policy-decision.context-composition",
		"claim.policy-enforcement.complete-mediation",
		"claim.resource.classified-action",
		"claim.telemetry.decision-reconstruction",
		"claim.telemetry.evidence-integrity",
	},
	"deny": {
		"claim.device.posture-input",
		"claim.policy-decision.context-composition",
		"claim.policy-enforcement.complete-mediation",
		"claim.resource.classified-action",
		"claim.resource.default-deny",
		"claim.telemetry.evidence-integrity",
	},
	"revocation": {
		"claim.identity.bounded-revocation",
		"claim.policy-enforcement.revocation-enforcement",
		"claim.telemetry.decision-reconstruction",
		"claim.telemetry.evidence-integrity",
	},
	"failure": {
		"claim.policy-decision.fail-closed",
		"claim.policy-enforcement.complete-mediation",
		"claim.telemetry.decision-reconstruction",
		"claim.telemetry.evidence-integrity",
	},
	"recovery": {
		"claim.policy-decision.fail-closed",
		"claim.telemetry.evidence-integrity",
	},
	"isolated-replay": {
		"claim.identity.bounded-revocation",
		"claim.device.stale-signal-safety",
		"claim.policy-enforcement.revocation-enforcement",
		"claim.telemetry.evidence-integrity",
	},
	"architecture-flow": {
		"claim.architecture.control-chain", "claim.telemetry.decision-reconstruction", "claim.telemetry.evidence-integrity",
	},
	"identity-lifecycle": {
		"claim.identity.lifecycle-assurance", "claim.telemetry.evidence-integrity",
	},
	"device-posture": {
		"claim.device.posture-input", "claim.device.stale-signal-safety", "claim.telemetry.evidence-integrity",
	},
	"workload-identity": {
		"claim.workload.cryptographic-identity", "claim.threat.non-person-entity", "claim.telemetry.evidence-integrity",
	},
	"network-multitier": {
		"claim.network.identity-multitier", "claim.threat.open-interchange", "claim.telemetry.evidence-integrity",
	},
	"data-protection": {
		"claim.data.purpose-obligation", "claim.resource.classified-action", "claim.telemetry.evidence-integrity",
	},
	"continuous-evaluation": {
		"claim.continuous.risk-reevaluation", "claim.telemetry.evidence-integrity",
	},
	"policy-information": {
		"claim.policy-information.fresh-provenance", "claim.policy-decision.fail-closed", "claim.telemetry.evidence-integrity",
	},
	"enforcement-bypass": {
		"claim.policy-enforcement.bypass-resistance", "claim.policy-enforcement.complete-mediation", "claim.telemetry.evidence-integrity",
	},
	"revocation-propagation": {
		"claim.revocation.propagation", "claim.policy-enforcement.revocation-enforcement", "claim.telemetry.evidence-integrity",
	},
	"control-plane-failure": {
		"claim.failure.control-plane", "claim.policy-decision.fail-closed", "claim.telemetry.evidence-integrity",
	},
	"migration-shadow-cutover": {
		"claim.migration.staged-cutover", "claim.telemetry.evidence-integrity",
	},
	"operations-reconstruction": {
		"claim.operations.reconstruction", "claim.threat.network-visibility", "claim.threat.telemetry-minimization", "claim.telemetry.decision-reconstruction", "claim.telemetry.evidence-integrity",
	},
	"threat-decision-subversion": {
		"claim.threat.decision-subversion", "claim.failure.control-plane", "claim.telemetry.evidence-integrity",
	},
	"threat-credential-abuse": {
		"claim.threat.credential-abuse", "claim.continuous.risk-reevaluation", "claim.telemetry.evidence-integrity",
	},
	"deterministic-capacity": {
		"claim.performance.deterministic-capacity", "claim.policy-enforcement.complete-mediation", "claim.telemetry.evidence-integrity",
	},
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("使い方: ztlab list | run <scenario> | verify [--check] [--profile local] [--output evidence/generated]")
	}
	switch args[0] {
	case "list":
		for _, name := range lab.Names() {
			fmt.Println(name)
		}
		return nil
	case "run":
		if len(args) != 2 {
			return errors.New("使い方: ztlab run <scenario>")
		}
		result, err := lab.Run(args[1])
		if err != nil {
			return err
		}
		return writeJSON(os.Stdout, result)
	case "verify":
		flags := flag.NewFlagSet("verify", flag.ContinueOnError)
		check := flags.Bool("check", false, "既存Evidenceと再生成結果を比較する")
		profile := flags.String("profile", "local", "Evidence環境Profile")
		output := flags.String("output", "evidence/generated", "Artifact出力Directory")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *profile != "local" {
			return fmt.Errorf("このAtlasで実装済みのProfileはlocalだけです: %s", *profile)
		}
		return verifyAll(*output, *profile, *check)
	default:
		return fmt.Errorf("未知のCommandです: %s", args[0])
	}
}

func verifyAll(output, profile string, check bool) error {
	sourceDigest, err := fileDigest("sources.lock.yaml")
	if err != nil {
		return err
	}
	environmentDigest, err := fileDigest("environments/local.json")
	if err != nil {
		return err
	}
	harnessPaths := []string{
		"go.mod",
		"go.sum",
		"cmd/ztlab/main.go",
		"internal/lab/engine.go",
		"internal/lab/enterprise.go",
		"internal/lab/enterprise_scenarios.go",
		"internal/lab/scenarios.go",
	}
	harnessData, err := harnessManifest(harnessPaths)
	if err != nil {
		return err
	}
	harnessPath := "evidence/harnesses/ztlab-manifest.json"
	if err := writeOrCheck(harnessPath, harnessData, check); err != nil {
		return err
	}
	harnessDigest := bytesDigest(harnessData)

	for _, name := range lab.Names() {
		result, err := lab.Run(name)
		if err != nil {
			return err
		}
		if !result.Passed {
			return fmt.Errorf("Scenario %sが失敗しました", name)
		}
		artifactData, err := marshalJSON(result)
		if err != nil {
			return err
		}
		artifactPath := filepath.Join(output, name+".json")
		if err := writeOrCheck(artifactPath, artifactData, check); err != nil {
			return err
		}
		kind := "test-report"
		if name == "isolated-replay" || name == "enforcement-bypass" || strings.HasPrefix(name, "threat-") {
			kind = "attack"
		} else if name == "recovery" {
			kind = "recovery"
		} else if name == "revocation" || name == "revocation-propagation" {
			kind = "conformance"
		} else if name == "migration-shadow-cutover" {
			kind = "migration"
		} else if name == "network-multitier" {
			kind = "compatibility"
		} else if name == "deterministic-capacity" {
			kind = "benchmark"
		} else if name == "operations-reconstruction" {
			kind = "trace"
		}
		record := evidenceRecord{
			SchemaVersion: 1,
			ID:            "evidence." + name,
			AtlasID:       "zero-trust-reference-atlas",
			ClaimIDs:      claimIDs[name],
			Kind:          kind,
			Producer:      "ztlab v0.1.0",
			Command:       "go run ./cmd/ztlab run " + name,
			CreatedAt:     lab.FixedTime,
			Environment: evidenceEnvironment{
				Profile:        profile,
				ManifestDigest: environmentDigest,
			},
			SourceDigest:  sourceDigest,
			HarnessDigest: harnessDigest,
			HarnessPath:   harnessPath,
			Artifact: evidenceArtifact{
				URI:       filepath.ToSlash(artifactPath),
				Digest:    bytesDigest(artifactData),
				MediaType: "application/json",
				SizeBytes: len(artifactData),
			},
			Verdict:   "pass",
			Retention: "git",
		}
		recordData, err := marshalJSON(record)
		if err != nil {
			return err
		}
		recordPath := filepath.Join("evidence/records", name+".evidence.json")
		if err := writeOrCheck(recordPath, recordData, check); err != nil {
			return err
		}
		fmt.Printf("検証済み: %s (%s)\n", name, record.Artifact.Digest)
	}
	return nil
}

func marshalJSON(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func writeJSON(file *os.File, value any) error {
	data, err := marshalJSON(value)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return err
}

func writeOrCheck(path string, expected []byte, check bool) error {
	if check {
		actual, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("Evidence %sを読み込めません: %w", path, err)
		}
		if !bytes.Equal(actual, expected) {
			return fmt.Errorf("Evidence %sは現在のSource/Harness/Environmentと一致しません", path)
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

func fileDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%sのDigestを計算できません: %w", path, err)
	}
	return bytesDigest(data), nil
}

func harnessManifest(paths []string) ([]byte, error) {
	type harnessFile struct {
		Path   string `json:"path"`
		Digest string `json:"digest"`
	}
	files := make([]harnessFile, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("Harness %sを読み込めません: %w", path, err)
		}
		files = append(files, harnessFile{Path: path, Digest: bytesDigest(data)})
	}
	return marshalJSON(struct {
		SchemaVersion int           `json:"schema_version"`
		Files         []harnessFile `json:"files"`
	}{SchemaVersion: 1, Files: files})
}

func bytesDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func normalizePath(path string) string {
	return strings.TrimPrefix(filepath.ToSlash(path), "./")
}
