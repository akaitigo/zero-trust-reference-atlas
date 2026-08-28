// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const outputPath = "authority/extraction.snapshot.json"

type sourcesDocument struct {
	AtlasID string `yaml:"atlas_id"`
	Sources []struct {
		ID          string `yaml:"id"`
		Kind        string `yaml:"kind"`
		Title       string `yaml:"title"`
		URL         string `yaml:"url"`
		Version     string `yaml:"version"`
		RetrievedAt string `yaml:"retrieved_at"`
		Digest      string `yaml:"digest"`
	} `yaml:"sources"`
}

type inventoryDocument struct {
	AtlasID string `yaml:"atlas_id"`
	Items   []struct {
		ID           string   `yaml:"id"`
		AuthorityIDs []string `yaml:"authority_ids"`
		Locators     []string `yaml:"locators"`
	} `yaml:"items"`
}

type candidate struct {
	ItemID         string `json:"item_id"`
	Locator        string `json:"locator"`
	LocatorStatus  string `json:"locator_status"`
	ContextDigest  any    `json:"context_digest"`
	ContextStart   any    `json:"context_start"`
	ContextEnd     any    `json:"context_end"`
	ContextUnit    any    `json:"context_unit"`
	ReviewStatus   string `json:"review_status"`
	Classification string `json:"classification"`
}

type sourceRecord struct {
	ID          string      `json:"id"`
	Kind        string      `json:"kind"`
	Title       string      `json:"title"`
	URL         string      `json:"url"`
	Version     string      `json:"version"`
	RetrievedAt string      `json:"retrieved_at"`
	BodyDigest  string      `json:"body_digest"`
	FetchStatus string      `json:"fetch_status"`
	Candidates  []candidate `json:"candidate_locators"`
}

type artifact struct {
	SchemaVersion int    `json:"schema_version"`
	AtlasID       string `json:"atlas_id"`
	GeneratedAt   string `json:"generated_at"`
	Status        string `json:"status"`
	Reference     struct {
		Repository string `json:"repository"`
		Commit     string `json:"commit"`
	} `json:"reference"`
	BodyStorage string `json:"body_storage"`
	Denominator struct {
		Basis                   string `json:"basis"`
		ControlInventoryPath    string `json:"control_inventory_path"`
		AuthorityTextExhaustive bool   `json:"authority_text_surfaces_exhaustive"`
	} `json:"denominator"`
	Summary struct {
		LockedSources              int `json:"locked_sources"`
		FetchedDigestMatched       int `json:"fetched_digest_matched"`
		FetchedDigestStale         int `json:"fetched_digest_stale"`
		FetchFailed                int `json:"fetch_failed"`
		CandidateLocators          int `json:"candidate_locators"`
		LocatorEvaluationsDeferred int `json:"locator_evaluations_deferred"`
		HumanReviewedSurfaces      int `json:"human_reviewed_surfaces"`
		CoreV2EligibleSurfaces     int `json:"core_v2_eligible_surfaces"`
	} `json:"summary"`
	Sources []sourceRecord `json:"sources"`
}

func main() {
	check := flag.Bool("check", false, "generated artifactを検証する")
	flag.Parse()
	expected, err := build(".")
	if err != nil {
		fail(err)
	}
	data, _ := json.MarshalIndent(expected, "", "  ")
	data = append(data, '\n')
	if *check {
		actual, err := os.ReadFile(outputPath)
		if err != nil {
			fail(err)
		}
		if string(actual) != string(data) {
			fail(fmt.Errorf("Authority extraction Artifactが正本入力と一致しません"))
		}
		var raw any
		if err := json.Unmarshal(actual, &raw); err != nil {
			fail(err)
		}
		if err := rejectBodyFields(raw, "$"); err != nil {
			fail(err)
		}
		fmt.Printf("Authority抽出検証済み: sources=%d deferred=%d human_reviewed=0 exhaustive=false\n", expected.Summary.LockedSources, expected.Summary.LocatorEvaluationsDeferred)
		return
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		fail(err)
	}
	if err := os.WriteFile(outputPath+".tmp", data, 0o644); err != nil {
		fail(err)
	}
	if err := os.Rename(outputPath+".tmp", outputPath); err != nil {
		fail(err)
	}
	fmt.Printf("Authority抽出Artifactを生成しました: %s\n", outputPath)
}

func build(root string) (artifact, error) {
	var sources sourcesDocument
	if err := readYAML(filepath.Join(root, "sources.lock.yaml"), &sources); err != nil {
		return artifact{}, err
	}
	var inventory inventoryDocument
	if err := readYAML(filepath.Join(root, "inventory/definitive-v2.yaml"), &inventory); err != nil {
		return artifact{}, err
	}
	if sources.AtlasID != inventory.AtlasID {
		return artifact{}, fmt.Errorf("Atlas IDが一致しません")
	}
	bySource := map[string][]candidate{}
	for _, item := range inventory.Items {
		for _, authorityID := range item.AuthorityIDs {
			for _, locator := range item.Locators {
				bySource[authorityID] = append(bySource[authorityID], candidate{ItemID: item.ID, Locator: locator, LocatorStatus: "not-evaluated-body-not-stored", ContextDigest: nil, ContextStart: nil, ContextEnd: nil, ContextUnit: nil, ReviewStatus: "automated-unreviewed", Classification: "control-projection-candidate-not-authority-exhaustive"})
			}
		}
	}
	result := artifact{SchemaVersion: 1, AtlasID: sources.AtlasID, GeneratedAt: "2026-08-28T00:00:00+09:00", Status: "incomplete-human-review-required", BodyStorage: "url-metadata-body-digest-and-locator-offset-only"}
	result.Reference.Repository, result.Reference.Commit = "frontend-behavior-atlas", "841ec2fa399606a10305021a8bcd396713b8cee5"
	result.Denominator.Basis = "authority-text-entire-body-separate-from-existing-control-projection"
	result.Denominator.ControlInventoryPath = "inventory/definitive-v2.yaml"
	result.Denominator.AuthorityTextExhaustive = false
	for _, source := range sources.Sources {
		candidates := bySource[source.ID]
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].ItemID == candidates[j].ItemID {
				return candidates[i].Locator < candidates[j].Locator
			}
			return candidates[i].ItemID < candidates[j].ItemID
		})
		result.Sources = append(result.Sources, sourceRecord{ID: source.ID, Kind: source.Kind, Title: source.Title, URL: source.URL, Version: source.Version, RetrievedAt: source.RetrievedAt, BodyDigest: source.Digest, FetchStatus: "not-evaluated-local-body-not-stored", Candidates: candidates})
		result.Summary.CandidateLocators += len(candidates)
	}
	result.Summary.LockedSources = len(result.Sources)
	result.Summary.LocatorEvaluationsDeferred = result.Summary.CandidateLocators
	return result, nil
}

func readYAML(path string, output any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, output)
}

func rejectBodyFields(value any, path string) error {
	forbidden := map[string]bool{"body": true, "text": true, "content": true, "excerpt": true, "quote": true, "html": true, "markdown": true, "raw": true}
	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			if forbidden[strings.ToLower(key)] {
				return fmt.Errorf("第三者本文fieldを保存できません: %s.%s", path, key)
			}
			if err := rejectBodyFields(child, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for index, child := range current {
			if err := rejectBodyFields(child, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func fail(err error) { fmt.Fprintln(os.Stderr, "エラー:", err); os.Exit(1) }
