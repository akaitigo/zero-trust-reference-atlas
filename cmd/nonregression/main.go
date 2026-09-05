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

const (
	checkoutAction = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
	setupGoAction  = "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff"
)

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
		Runner: "ubuntu-latest", Actions: []string{checkoutAction, setupGoAction},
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
	if err := requireBaselineCommit(root, s.SourceCommit); err != nil {
		return err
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
		if id == "evidence.skill-eval" {
			if err := checkAugmentedSkillEvidence(root, baselineEvidence, current); err != nil {
				return err
			}
			continue
		}
		if err := requireSubset(baselineEvidence, current, "evidence:"+id); err != nil {
			return err
		}
	}
	for _, lab := range s.Labs {
		current, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(lab.Path)))
		if lab.Path == "evidence/generated/skill-eval.json" {
			if err != nil {
				return fmt.Errorf("Baseline Skill Artifactが削除されました: %s", lab.Path)
			}
			if err := checkAugmentedSkillArtifact(root, s.SourceCommit, lab.Path, current); err != nil {
				return err
			}
			continue
		}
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
	if err := checkEvidenceDependencyAddition(root); err != nil {
		return err
	}
	fmt.Printf("非後退検証済み: source=%s targets/claims/proofs/evidence/sources/skill/labs/ci preserved\n", s.SourceCommit[:12])
	return nil
}

func checkEvidenceDependencyAddition(root string) error {
	migrationData, err := os.ReadFile(filepath.Join(root, "migrations/non-regression-v1.yaml"))
	if err != nil {
		return err
	}
	migration, err := decodeMap(migrationData)
	if err != nil {
		return err
	}
	addition, ok := migration["additive_definitive_contract"].(map[string]any)
	if !ok || fmt.Sprint(addition["core_main_commit"]) != "072d7ca77981f51754e824d70c6d4ecd55ea67e5" {
		return fmt.Errorf("Evidence Dependency GraphのCore main pinがありません")
	}
	baselineRef, ok := addition["evidence_dependency_baseline"].(map[string]any)
	if !ok {
		return fmt.Errorf("Evidence Dependency Graphの加法Baseline参照がありません")
	}
	baselinePath := fmt.Sprint(baselineRef["path"])
	baselineData, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(baselinePath)))
	if err != nil || digest(baselineData) != fmt.Sprint(baselineRef["digest"]) {
		return fmt.Errorf("Evidence Dependency Graphの加法Baseline digestが一致しません")
	}
	baseline, err := decodeMap(baselineData)
	if err != nil {
		return err
	}
	graphPath := fmt.Sprint(addition["evidence_dependency_graph"])
	graphData, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(graphPath)))
	if err != nil {
		return err
	}
	graph, err := decodeMap(graphData)
	if err != nil {
		return err
	}
	policy, ok := graph["policy"].(map[string]any)
	if !ok {
		return fmt.Errorf("Evidence Dependency Graph policyがありません")
	}
	for _, key := range []string{"transitive_staleness", "digest_only_closure_forbidden", "actual_rerun_required", "missing_rerun_targets_fail", "proof_structure_invariant", "closure_plan_structure_invariant"} {
		if policy[key] != true {
			return fmt.Errorf("Evidence Dependency Graph policyを格下げできません: %s", key)
		}
	}
	graphPaths := map[string]bool{}
	outputs, ok := graph["outputs"].([]any)
	if !ok {
		return fmt.Errorf("Evidence Dependency Graph outputsが不正です")
	}
	for _, raw := range outputs {
		item, ok := raw.(map[string]any)
		if !ok || fmt.Sprint(item["path"]) == "" {
			return fmt.Errorf("Evidence Dependency Graph output entryが不正です")
		}
		graphPaths[fmt.Sprint(item["path"])] = true
	}
	requiredPaths := map[string]bool{}
	requiredOutputs, ok := graph["required_outputs"].([]any)
	if !ok {
		return fmt.Errorf("Evidence Dependency Graph required_outputsが不正です")
	}
	for _, raw := range requiredOutputs {
		requiredPaths[fmt.Sprint(raw)] = true
	}
	baselineOutputs, ok := baseline["required_output_paths"].([]any)
	if !ok {
		return fmt.Errorf("Evidence Dependency Graph Baseline required_output_pathsが不正です")
	}
	for _, raw := range baselineOutputs {
		path := fmt.Sprint(raw)
		if !graphPaths[path] || !requiredPaths[path] {
			return fmt.Errorf("Evidence Dependency outputを削除・退避できません: %s", path)
		}
	}
	baselineContract, _ := baseline["non_regression"].(map[string]any)
	migrationContract, _ := addition["preserved_denominator"].(map[string]any)
	for _, key := range []string{"scenario_proof_rows", "variant_profiles", "required_variant_execution_cells", "required_profiles", "minimum_skill_pass_rate", "maximum_pattern_rows_per_tranche"} {
		if err := requireSubset(migrationContract[key], baselineContract[key], "evidence-dependency."+key); err != nil {
			return err
		}
	}
	atlasData, err := os.ReadFile(filepath.Join(root, "atlas.yaml"))
	if err != nil {
		return err
	}
	atlas, err := decodeMap(atlasData)
	if err != nil {
		return err
	}
	completion, _ := atlas["completion"].(map[string]any)
	if err := requireSubset(baselineContract["required_profiles"], completion["required_profiles"], "evidence-dependency.required-profiles"); err != nil {
		return err
	}
	fixtures, _ := addition["negative_fixtures"].([]any)
	if len(fixtures) != 8 {
		return fmt.Errorf("Evidence Dependency negative fixture数が不正です: %d", len(fixtures))
	}
	for _, raw := range fixtures {
		id := fmt.Sprint(raw)
		if _, err := os.Stat(filepath.Join(root, "fixtures/evidence-dependency", id+".fixture.json")); err != nil {
			return fmt.Errorf("Evidence Dependency negative fixtureがありません: %s", id)
		}
	}
	return nil
}

func checkAugmentedSkillEvidence(root string, baseline, current map[string]any) error {
	baselineStable, currentStable := cloneMap(baseline), cloneMap(current)
	delete(baselineStable, "artifact")
	delete(currentStable, "artifact")
	delete(baselineStable, "harness_digest")
	delete(currentStable, "harness_digest")
	if err := requireSubset(baselineStable, currentStable, "evidence:evidence.skill-eval"); err != nil {
		return err
	}
	baselineArtifact, ok := baseline["artifact"].(map[string]any)
	if !ok {
		return fmt.Errorf("Baseline Skill Evidence Artifactが不正です")
	}
	currentArtifact, ok := current["artifact"].(map[string]any)
	if !ok || fmt.Sprint(currentArtifact["uri"]) != fmt.Sprint(baselineArtifact["uri"]) || fmt.Sprint(currentArtifact["media_type"]) != fmt.Sprint(baselineArtifact["media_type"]) {
		return fmt.Errorf("Skill Evidence Artifact contractが変更されました")
	}
	baselineSize, baselineOK := integer(baselineArtifact["size_bytes"])
	currentSize, currentOK := integer(currentArtifact["size_bytes"])
	if !baselineOK || !currentOK || currentSize < baselineSize {
		return fmt.Errorf("Skill Evidence ArtifactがBaseline未満へ縮小しました: baseline=%d current=%d", baselineSize, currentSize)
	}
	artifactPath := filepath.Join(root, filepath.FromSlash(fmt.Sprint(currentArtifact["uri"])))
	artifactData, err := os.ReadFile(artifactPath)
	if err != nil || digest(artifactData) != fmt.Sprint(currentArtifact["digest"]) || len(artifactData) != currentSize {
		return fmt.Errorf("Skill Evidence Artifactのdigestまたはsizeが実体と一致しません")
	}
	harnessPath := filepath.Join(root, filepath.FromSlash(fmt.Sprint(current["harness_path"])))
	harnessData, err := os.ReadFile(harnessPath)
	if err != nil || digest(harnessData) != fmt.Sprint(current["harness_digest"]) {
		return fmt.Errorf("Skill Evidence Harness digestが実体と一致しません")
	}
	return nil
}

func checkAugmentedSkillArtifact(root, commit, path string, currentData []byte) error {
	baselineData, err := gitFile(root, commit, path)
	if err != nil {
		return err
	}
	baseline, err := decodeMap(baselineData)
	if err != nil {
		return err
	}
	current, err := decodeMap(currentData)
	if err != nil {
		return err
	}
	for _, key := range []string{"schema_version", "suite", "isolation", "pass_rate", "minimum_pass_rate", "verdict"} {
		if fmt.Sprint(baseline[key]) != fmt.Sprint(current[key]) {
			return fmt.Errorf("Skill Artifact contractが変更されました: %s", key)
		}
	}
	baselineTotal, baselineOK := integer(baseline["total"])
	currentTotal, currentOK := integer(current["total"])
	currentPassed, passedOK := integer(current["passed"])
	if !baselineOK || !currentOK || !passedOK || currentTotal < baselineTotal || currentPassed != currentTotal {
		return fmt.Errorf("Skill Artifact case数または成功数が非後退条件を満たしません: baseline=%d current=%d passed=%d", baselineTotal, currentTotal, currentPassed)
	}
	if err := requireSubset(baseline["cases"], current["cases"], "skill-artifact.cases"); err != nil {
		return err
	}
	return nil
}

func cloneMap(input map[string]any) map[string]any {
	result := make(map[string]any, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

func integer(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, true
	case int64:
		return int(number), true
	case float64:
		return int(number), number == float64(int(number))
	default:
		return 0, false
	}
}

func checkCI(root string, contract ciContract) error {
	data, err := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if err != nil {
		return err
	}
	text := string(data)
	for _, baselineAction := range contract.Actions {
		required := immutableActionReplacement(baselineAction)
		if !strings.Contains(text, required) {
			return fmt.Errorf("CI非後退要件がありません: %s (baseline=%s)", required, baselineAction)
		}
	}
	for _, required := range []string{contract.Runner, contract.GoVersion, contract.RequiredGate} {
		if !strings.Contains(text, required) {
			return fmt.Errorf("CI非後退要件がありません: %s", required)
		}
	}
	if strings.Count(text, "runs-on:") < contract.MinimumJobs {
		return fmt.Errorf("CI job数がBaseline未満です")
	}
	if err := requireSubjectFullHistory(text); err != nil {
		return err
	}
	return nil
}

func immutableActionReplacement(baseline string) string {
	switch baseline {
	case "actions/checkout@v4":
		return checkoutAction
	case "actions/setup-go@v5":
		return setupGoAction
	default:
		return baseline
	}
}

func requireSubjectFullHistory(workflow string) error {
	const checkout = "uses: " + checkoutAction
	const headRef = "ref: ${{ github.event.pull_request.head.sha || github.sha }}"
	if strings.Contains(workflow, "uses: actions/checkout@v4") {
		return fmt.Errorf("Subject checkoutのmutable tagは禁止です: immutable commit SHAへ固定してください")
	}
	start := strings.Index(workflow, checkout)
	if start < 0 {
		return fmt.Errorf("Subject checkoutがありません")
	}
	step := workflow[start:]
	if end := strings.Index(step, "\n      - name:"); end >= 0 {
		step = step[:end]
	}
	if !strings.Contains(step, "fetch-depth: 0") {
		return fmt.Errorf("Subject checkoutがshallowです: 非後退Baseline commit取得のためfetch-depth: 0が必要です")
	}
	if !strings.Contains(step, headRef) {
		return fmt.Errorf("Subject checkoutがfeature head SHAへ固定されていません: pull_request merge commitをDCO対象に含めないでください")
	}
	if !strings.Contains(workflow, `test "$(git rev-parse HEAD)" = "${{ github.event.pull_request.head.sha || github.sha }}"`) {
		return fmt.Errorf("Subject head commit identity検証がありません")
	}
	for _, binding := range []string{
		"DCO_EVENT_NAME: ${{ github.event_name }}",
		"DCO_BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.before }}",
		"DCO_HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}",
	} {
		if !strings.Contains(workflow, binding) {
			return fmt.Errorf("DCO event range bindingがありません: %s", binding)
		}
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

func requireBaselineCommit(root, commit string) error {
	if err := validCommit(root, commit); err != nil {
		return fmt.Errorf("非後退Baseline commitが取得されていません: %s (shallow checkout禁止、current file fallback禁止): %w", commit, err)
	}
	resolved, err := exec.Command("git", "-C", root, "rev-parse", commit+"^{commit}").Output()
	if err != nil {
		return fmt.Errorf("非後退Baseline commit identityを検証できません: %s: %w", commit, err)
	}
	if strings.TrimSpace(string(resolved)) != commit {
		return fmt.Errorf("非後退Baseline commit identityが固定SHAと一致しません: want=%s actual=%s", commit, strings.TrimSpace(string(resolved)))
	}
	return nil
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
