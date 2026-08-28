// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const defaultBaseline = "baseline/published-main-v1.json"

type snapshot struct {
	SchemaVersion         int              `json:"schema_version"`
	SourceCommit          string           `json:"source_commit"`
	HistoricalCertificate string           `json:"historical_certificate_sha256"`
	Documents             map[string]any   `json:"documents"`
	Evidence              []map[string]any `json:"evidence"`
	Labs                  []fileRecord     `json:"labs"`
	CI                    ciContract       `json:"ci"`
}

type fileRecord struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

type ciContract struct {
	Runner       string   `json:"runner"`
	Actions      []string `json:"actions"`
	GoVersion    string   `json:"go_version"`
	MinimumJobs  int      `json:"minimum_jobs"`
	RequiredGate string   `json:"required_gate"`
}

func main() {
	freeze := flag.String("freeze", "", "公開mainのcommitからbaselineを生成する")
	root := flag.String("root", ".", "Repository root")
	baseline := flag.String("baseline", defaultBaseline, "Baseline path")
	flag.Parse()
	var err error
	if *freeze != "" {
		err = freezeSnapshot(*root, *baseline, *freeze)
	} else {
		err = checkSnapshot(*root, *baseline)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func freezeSnapshot(root, output, commit string) error {
	if err := validCommit(root, commit); err != nil {
		return err
	}
	resolved, err := exec.Command("git", "-C", root, "rev-parse", commit+"^{commit}").Output()
	if err != nil {
		return err
	}
	commit = strings.TrimSpace(string(resolved))
	s := snapshot{SchemaVersion: 1, SourceCommit: commit, Documents: map[string]any{}, CI: ciContract{
		Runner: "ubuntu-latest", Actions: []string{"actions/checkout@v4", "actions/setup-go@v5"},
		GoVersion: "1.26.x", MinimumJobs: 1, RequiredGate: "make check",
	}}
	for key, path := range map[string]string{
		"coverage": "coverage.yaml", "claims": "atlas/claims/claims.yaml",
		"proofs": "atlas/proof-obligations/proof-obligations.yaml", "sources": "sources.lock.yaml",
		"skill_cases": "evals/cases.json",
	} {
		data, err := gitFile(root, commit, path)
		if err != nil {
			return err
		}
		s.Documents[key], err = decode(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if key == "coverage" {
			delete(s.Documents[key].(map[string]any), "authority_lock_digest")
		}
	}
	certificate, err := gitFile(root, commit, "evidence/completion-certificate.json")
	if err != nil {
		return err
	}
	s.HistoricalCertificate = digest(certificate)

	evidencePaths, err := gitPaths(root, commit, "evidence/records")
	if err != nil {
		return err
	}
	for _, path := range evidencePaths {
		if !strings.HasSuffix(path, ".evidence.json") {
			continue
		}
		data, err := gitFile(root, commit, path)
		if err != nil {
			return err
		}
		value, err := decodeMap(data)
		if err != nil {
			return err
		}
		delete(value, "source_digest")
		s.Evidence = append(s.Evidence, value)
	}
	labPaths, err := gitPaths(root, commit, "evidence/generated")
	if err != nil {
		return err
	}
	for _, path := range labPaths {
		if !strings.HasSuffix(path, ".json") {
			continue
		}
		data, err := gitFile(root, commit, path)
		if err != nil {
			return err
		}
		s.Labs = append(s.Labs, fileRecord{Path: path, Digest: digest(data)})
	}
	sort.Slice(s.Evidence, func(i, j int) bool { return fmt.Sprint(s.Evidence[i]["id"]) < fmt.Sprint(s.Evidence[j]["id"]) })
	sort.Slice(s.Labs, func(i, j int) bool { return s.Labs[i].Path < s.Labs[j].Path })
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(root, output)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("公開main非後退Baselineを固定しました: %s\n", path)
	return nil
}

func checkSnapshot(root, path string) error {
	data, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		return err
	}
	var s snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s.SchemaVersion != 1 || s.SourceCommit == "" {
		return fmt.Errorf("非後退Baselineのversionまたはsource commitが不正です")
	}
	for key, relative := range map[string]string{
		"coverage": "coverage.yaml", "claims": "atlas/claims/claims.yaml",
		"proofs": "atlas/proof-obligations/proof-obligations.yaml", "sources": "sources.lock.yaml",
		"skill_cases": "evals/cases.json",
	} {
		currentData, err := os.ReadFile(filepath.Join(root, relative))
		if err != nil {
			return err
		}
		current, err := decode(currentData)
		if err != nil {
			return err
		}
		if key == "coverage" {
			delete(current.(map[string]any), "authority_lock_digest")
		}
		if err := requireSubset(s.Documents[key], current, key); err != nil {
			return err
		}
	}

	for _, baselineEvidence := range s.Evidence {
		id := fmt.Sprint(baselineEvidence["id"])
		currentData, err := os.ReadFile(filepath.Join(root, "evidence/records", strings.TrimPrefix(id, "evidence.")+".evidence.json"))
		if err != nil {
			return fmt.Errorf("Baseline Evidenceが削除されました: %s", id)
		}
		current, err := decodeMap(currentData)
		if err != nil {
			return err
		}
		delete(current, "source_digest")
		if err := requireSubset(baselineEvidence, current, "evidence:"+id); err != nil {
			return err
		}
	}
	for _, lab := range s.Labs {
		current, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(lab.Path)))
		if err != nil || digest(current) != lab.Digest {
			return fmt.Errorf("Baseline Lab Artifactが削除または変更されました: %s", lab.Path)
		}
	}
	historical, err := os.ReadFile(filepath.Join(root, "evidence/history/v1.0.0/completion-certificate.json"))
	if err != nil || digest(historical) != s.HistoricalCertificate {
		return fmt.Errorf("公開main Completion Certificate履歴が一致しません")
	}
	if err := checkCI(root, s.CI); err != nil {
		return err
	}
	fmt.Printf("非後退検証済み: source=%s targets/claims/proofs/evidence/sources/skill/labs/ci preserved\n", s.SourceCommit[:12])
	return nil
}

func checkCI(root string, contract ciContract) error {
	data, err := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if err != nil {
		return err
	}
	text := string(data)
	for _, required := range append(contract.Actions, contract.Runner, contract.GoVersion, contract.RequiredGate) {
		if !strings.Contains(text, required) {
			return fmt.Errorf("CI非後退要件がありません: %s", required)
		}
	}
	if strings.Count(text, "runs-on:") < contract.MinimumJobs {
		return fmt.Errorf("CI job数がBaseline未満です")
	}
	return nil
}

func requireSubset(baseline, current any, path string) error {
	switch wanted := baseline.(type) {
	case map[string]any:
		actual, ok := current.(map[string]any)
		if !ok {
			return fmt.Errorf("非後退違反 %s: objectがありません", path)
		}
		for key, value := range wanted {
			if err := requireSubset(value, actual[key], path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		actual, ok := current.([]any)
		if !ok {
			return fmt.Errorf("非後退違反 %s: listがありません", path)
		}
		for _, value := range wanted {
			matched := false
			for _, candidate := range actual {
				if requireSubset(value, candidate, path) == nil {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("非後退違反 %s: Baseline項目が削除・格下げ・変更されました: %v", path, value)
			}
		}
	default:
		if fmt.Sprint(wanted) != fmt.Sprint(current) {
			return fmt.Errorf("非後退違反 %s: want=%v actual=%v", path, wanted, current)
		}
	}
	return nil
}

func decode(data []byte) (any, error) {
	var value any
	if err := yaml.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	return value, nil
}

func decodeMap(data []byte) (map[string]any, error) {
	value, err := decode(data)
	if err != nil {
		return nil, err
	}
	result, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("objectではありません")
	}
	return result, nil
}

func gitFile(root, commit, path string) ([]byte, error) {
	output, err := exec.Command("git", "-C", root, "show", commit+":"+path).Output()
	if err != nil {
		return nil, fmt.Errorf("Baseline取得失敗 %s: %w", path, err)
	}
	return output, nil
}

func gitPaths(root, commit, prefix string) ([]string, error) {
	output, err := exec.Command("git", "-C", root, "ls-tree", "-r", "--name-only", commit, "--", prefix).Output()
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	return lines, nil
}

func validCommit(root, commit string) error {
	return exec.Command("git", "-C", root, "cat-file", "-e", commit+"^{commit}").Run()
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
