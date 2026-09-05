// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	inventoryPath = "authority/body-inventory.snapshot.json"
	baselinePath  = "baseline/authority-body-inventory-v1.json"
	migrationPath = "migrations/authority-body-inventory-v1.json"
	reportPath    = "evidence/definitive/authority-body-non-regression.json"
)

type sourceDoc struct {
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

type reference struct {
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
}

type anchor struct {
	ID                 string   `json:"id"`
	SelectorID         string   `json:"selector_id"`
	Kind               string   `json:"kind"`
	Tag                string   `json:"tag"`
	Locator            string   `json:"locator"`
	OffsetStart        int      `json:"offset_start"`
	OffsetEnd          any      `json:"offset_end"`
	OffsetUnit         string   `json:"offset_unit"`
	OffsetStatus       string   `json:"offset_status"`
	LocatorDigest      string   `json:"locator_digest"`
	ContextDigest      string   `json:"context_digest"`
	ParentAnchorID     any      `json:"parent_anchor_id"`
	ReviewStatus       string   `json:"review_status"`
	Decision           any      `json:"decision"`
	PromotedSurfaceIDs []string `json:"promoted_surface_ids"`
}

type document struct {
	ID                              string   `json:"id"`
	CanonicalURL                    string   `json:"canonical_url"`
	SourceIDs                       []string `json:"source_ids"`
	LockedBodyDigest                string   `json:"locked_body_digest"`
	FetchStatus                     string   `json:"fetch_status"`
	FetchedBodyDigest               any      `json:"fetched_body_digest"`
	HTTPStatus                      any      `json:"http_status"`
	FinalURL                        any      `json:"final_url"`
	ContentType                     any      `json:"content_type"`
	FetchedBytes                    any      `json:"fetched_bytes"`
	ErrorDigest                     any      `json:"error_digest"`
	SelectorExhaustiveForLockedBody bool     `json:"selector_exhaustive_for_locked_body"`
	StaleBoundary                   string   `json:"stale_boundary"`
	Anchors                         []anchor `json:"anchors"`
}

type inventory struct {
	SchemaVersion int       `json:"schema_version"`
	AtlasID       string    `json:"atlas_id"`
	GeneratedAt   string    `json:"generated_at"`
	Status        string    `json:"status"`
	Reference     reference `json:"reference"`
	BodyStorage   string    `json:"body_storage"`
	Extraction    struct {
		Method           string   `json:"method"`
		Tool             string   `json:"tool"`
		ToolDigest       string   `json:"tool_digest"`
		SelectorContract []string `json:"selector_contract"`
	} `json:"extraction"`
	Denominator struct {
		RawAnchorsAreSemanticSurfaces   bool   `json:"raw_anchors_are_semantic_surfaces"`
		SemanticAchievementContribution int    `json:"semantic_achievement_contribution"`
		PromotionRule                   string `json:"promotion_rule"`
		ControlProjectionPath           string `json:"control_projection_path"`
	} `json:"denominator"`
	Summary struct {
		SourceEntries                 int            `json:"source_entries"`
		UniqueDocuments               int            `json:"unique_documents"`
		RawAnchors                    int            `json:"raw_anchors"`
		PendingHuman                  int            `json:"pending_human"`
		HumanDecisions                int            `json:"human_decisions"`
		PromotedSurfaces              int            `json:"promoted_surfaces"`
		StaleDocuments                int            `json:"stale_documents"`
		StaleStatusUncheckedDocuments int            `json:"stale_status_unchecked_documents"`
		MatchedDocuments              int            `json:"matched_documents"`
		FailedDocuments               int            `json:"failed_documents"`
		SelectorExhaustiveDocuments   int            `json:"selector_exhaustive_documents"`
		DeferredOffsets               int            `json:"deferred_offsets"`
		AnchorsByKind                 map[string]int `json:"anchors_by_kind"`
		AuthoritySemanticsExhaustive  bool           `json:"authority_semantics_exhaustive"`
	} `json:"summary"`
	Documents []document `json:"documents"`
}

type baselineDocument struct {
	ID               string   `json:"id"`
	CanonicalURL     string   `json:"canonical_url"`
	LockedBodyDigest string   `json:"locked_body_digest"`
	SourceIDs        []string `json:"source_ids"`
	AnchorIDs        []string `json:"anchor_ids"`
}

type baseline struct {
	SchemaVersion    int                `json:"schema_version"`
	ID               string             `json:"id"`
	CapturedAt       string             `json:"captured_at"`
	ReferenceCommit  string             `json:"reference_commit"`
	ToolDigest       string             `json:"tool_digest"`
	SelectorContract []string           `json:"selector_contract"`
	Documents        []baselineDocument `json:"documents"`
}

func main() {
	write := flag.Bool("write", false, "一次資料を一時取得し、本文を保存せずinventoryとreportを生成する")
	initialize := flag.Bool("initialize-baseline", false, "初回baselineを生成する")
	flag.Parse()
	inputs, err := build()
	if err != nil {
		fail(err)
	}
	current := inputs
	if *write {
		current = refresh(inputs)
		if err := writeJSON(inventoryPath, current); err != nil {
			fail(err)
		}
		if *initialize {
			base := buildBaseline(current)
			if err := writeJSON(baselinePath, base); err != nil {
				fail(err)
			}
			migration := map[string]any{"schema_version": 1, "baseline_id": base.ID, "reference_commit": base.ReferenceCommit, "replacement_requirements": []string{"old_id_to_new_id_mapping", "equal_or_stronger_execution_proof", "migration_evidence", "reason"}, "replacements": []any{}}
			if err := writeJSON(migrationPath, migration); err != nil {
				fail(err)
			}
		}
	} else {
		current, err = readInventory(inventoryPath)
		if err != nil {
			fail(err)
		}
	}
	if err := verify(current, inputs, *write); err != nil {
		fail(err)
	}
	fmt.Printf("Authority body inventory検証済み: documents=%d raw_anchors=%d pending_human=%d promoted=0\n", current.Summary.UniqueDocuments, current.Summary.RawAnchors, current.Summary.PendingHuman)
}

func build() (inventory, error) {
	data, err := os.ReadFile("sources.lock.yaml")
	if err != nil {
		return inventory{}, err
	}
	var sources sourceDoc
	if err := yaml.Unmarshal(data, &sources); err != nil {
		return inventory{}, err
	}
	toolParts := [][]byte{}
	for _, path := range []string{"cmd/authoritybody/main.go", "cmd/authoritybody/main_test.go"} {
		content, err := os.ReadFile(path)
		if err != nil {
			return inventory{}, err
		}
		toolParts = append(toolParts, []byte(path+"\x00"), content)
	}
	result := inventory{SchemaVersion: 1, AtlasID: sources.AtlasID, GeneratedAt: "2026-08-28T00:00:00+09:00", Status: "incomplete-human-review-required", BodyStorage: "url-metadata-digest-selector-and-offset-only"}
	result.Reference.Repository, result.Reference.Commit = "frontend-behavior-atlas", "841ec2fa399606a10305021a8bcd396713b8cee5"
	result.Extraction.Method, result.Extraction.Tool, result.Extraction.ToolDigest = "unique-document-fixed-selector-raw-anchor-v1", "zero-trust-authority-body-inventory-v1", digest(bytes.Join(toolParts, []byte("\x00")))
	result.Extraction.SelectorContract = []string{"document-root", "h1", "h2", "h3", "h4", "h5", "h6", "dfn", "section", "article", "main", "nav", "aside", "table", "figure", "text-line-heading"}
	result.Denominator.RawAnchorsAreSemanticSurfaces = false
	result.Denominator.SemanticAchievementContribution = 0
	result.Denominator.PromotionRule = "pending-human anchor becomes a Control/behavior Surface only after an explicit human include decision with dedicated evidence"
	result.Denominator.ControlProjectionPath = "authority/extraction.snapshot.json"
	byURL := map[string]*document{}
	for _, source := range sources.Sources {
		canonical, err := canonicalURL(source.URL)
		if err != nil {
			return inventory{}, err
		}
		item := byURL[canonical]
		if item == nil {
			documentID := "document-" + shortDigest(canonical, 20)
			item = &document{ID: documentID, CanonicalURL: canonical, LockedBodyDigest: source.Digest, FetchStatus: "not-fetched", StaleBoundary: "unmatched-or-unchecked-body-cannot-promote", Anchors: []anchor{}}
			byURL[canonical] = item
		}
		if item.LockedBodyDigest != source.Digest {
			return inventory{}, fmt.Errorf("同じdocument URLに異なるlocked digestがあります: %s", canonical)
		}
		item.SourceIDs = append(item.SourceIDs, source.ID)
	}
	for _, item := range byURL {
		sort.Strings(item.SourceIDs)
		result.Documents = append(result.Documents, *item)
	}
	sort.Slice(result.Documents, func(i, j int) bool { return result.Documents[i].ID < result.Documents[j].ID })
	result.Summary.SourceEntries, result.Summary.UniqueDocuments = len(sources.Sources), len(result.Documents)
	result.Summary.StaleStatusUncheckedDocuments = len(result.Documents)
	result.Summary.AnchorsByKind = map[string]int{}
	result.Summary.AuthoritySemanticsExhaustive = false
	return result, nil
}

func refresh(current inventory) inventory {
	client := &http.Client{Timeout: 60 * time.Second}
	previousByID := map[string]document{}
	if previous, err := readInventory(inventoryPath); err == nil {
		for _, item := range previous.Documents {
			previousByID[item.ID] = item
		}
	}
	for index := range current.Documents {
		item := &current.Documents[index]
		request, err := http.NewRequest(http.MethodGet, item.CanonicalURL, nil)
		if err == nil {
			request.Header.Set("User-Agent", "zero-trust-reference-atlas-authority-body-inventory/1.0")
			request.Header.Set("Accept", "text/html,application/xhtml+xml,text/plain,application/pdf;q=0.9,*/*;q=0.2")
		}
		var response *http.Response
		if err == nil {
			response, err = client.Do(request)
		}
		if err != nil {
			item.FetchStatus, item.ErrorDigest = "failed", digest([]byte(err.Error()))
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 100<<20))
		response.Body.Close()
		item.HTTPStatus, item.FinalURL, item.ContentType, item.FetchedBytes = response.StatusCode, response.Request.URL.String(), response.Header.Get("Content-Type"), len(body)
		if readErr != nil || response.StatusCode < 200 || response.StatusCode >= 300 || len(body) == 0 {
			message := fmt.Sprintf("HTTP %d bytes %d", response.StatusCode, len(body))
			if readErr != nil {
				message = readErr.Error()
			}
			item.FetchStatus, item.ErrorDigest = "failed", digest([]byte(message))
			continue
		}
		fetchedDigest := digest(body)
		item.FetchedBodyDigest = fetchedDigest
		if fetchedDigest != item.LockedBodyDigest {
			item.FetchStatus = "stale"
			item.StaleBoundary = "fetched-body-digest-mismatch; preserved locked anchors are hold-only"
			if previous := previousByID[item.ID]; previous.LockedBodyDigest == item.LockedBodyDigest {
				item.Anchors = previous.Anchors
			}
			continue
		}
		item.FetchStatus = "matched"
		item.SelectorExhaustiveForLockedBody = true
		item.StaleBoundary = "locked-body-matched-at-generation; any digest change blocks promotion"
		item.Anchors = extractAnchors(body, item.ID, item.LockedBodyDigest, response.Header.Get("Content-Type"))
	}
	recount(&current)
	return current
}

func extractAnchors(body []byte, documentID, exactDigest, contentType string) []anchor {
	rootID := "anchor-" + shortDigest(documentID+"\x00"+exactDigest+"\x00document-root\x000", 20)
	result := []anchor{{ID: rootID, SelectorID: "document-root", Kind: "document-root", Tag: "document", Locator: "document-root", OffsetStart: 0, OffsetEnd: len(body), OffsetUnit: "byte", OffsetStatus: "locked-body-exact", LocatorDigest: digest([]byte("document-root")), ContextDigest: exactDigest, ParentAnchorID: nil, ReviewStatus: "pending-human", Decision: nil, PromotedSurfaceIDs: []string{}}}
	if strings.Contains(strings.ToLower(contentType), "application/pdf") {
		return result
	}
	masked := maskIgnored(body)
	tagPattern := regexp.MustCompile(`(?i)<(h[1-6]|dfn|section|article|main|nav|aside|table|figure)\b([^>]*)>`)
	headingParents := map[int]string{}
	for _, match := range tagPattern.FindAllSubmatchIndex(masked, -1) {
		tag := strings.ToLower(string(masked[match[2]:match[3]]))
		start, end := match[0], match[1]
		attributes := body[match[4]:match[5]]
		fragment := attributeValue(attributes, "id")
		if fragment == "" {
			fragment = attributeValue(attributes, "name")
		}
		locator := "offset:byte:" + strconv.Itoa(start)
		if fragment != "" {
			locator = "#" + fragment
		}
		kind, level := semanticKind(tag)
		parent := rootID
		for candidate := 6; candidate >= 1; candidate-- {
			if level > 0 && candidate >= level {
				continue
			}
			if value := headingParents[candidate]; value != "" {
				parent = value
				break
			}
		}
		id := "anchor-" + shortDigest(documentID+"\x00"+exactDigest+"\x00"+tag+"\x00"+locator+"\x00"+strconv.Itoa(start), 20)
		contextStart, contextEnd := max(0, start-1024), min(len(body), end+4096)
		result = append(result, anchor{ID: id, SelectorID: tag, Kind: kind, Tag: tag, Locator: locator, OffsetStart: start, OffsetEnd: end, OffsetUnit: "byte", OffsetStatus: "locked-body-exact", LocatorDigest: digest([]byte(locator)), ContextDigest: digest(body[contextStart:contextEnd]), ParentAnchorID: parent, ReviewStatus: "pending-human", Decision: nil, PromotedSurfaceIDs: []string{}})
		if level > 0 {
			headingParents[level] = id
			for deeper := level + 1; deeper <= 6; deeper++ {
				delete(headingParents, deeper)
			}
		}
	}
	if len(result) == 1 && !bytes.Contains(bytes.ToLower(body[:min(len(body), 4096)]), []byte("<html")) {
		lineHeading := regexp.MustCompile(`(?m)^(#{1,6}[ \t]+\S[^\r\n]*|(?:[0-9]+(?:\.[0-9]+)*\.?)?[ \t]{1,4}[A-Z][^\r\n]{2,120})$`)
		for _, location := range lineHeading.FindAllIndex(body, -1) {
			start, end := location[0], location[1]
			locator := "offset:byte:" + strconv.Itoa(start)
			id := "anchor-" + shortDigest(documentID+"\x00"+exactDigest+"\x00text-line-heading\x00"+locator, 20)
			contextStart, contextEnd := max(0, start-1024), min(len(body), end+4096)
			result = append(result, anchor{ID: id, SelectorID: "text-line-heading", Kind: "heading", Tag: "text-heading", Locator: locator, OffsetStart: start, OffsetEnd: end, OffsetUnit: "byte", OffsetStatus: "locked-body-exact", LocatorDigest: digest([]byte(locator)), ContextDigest: digest(body[contextStart:contextEnd]), ParentAnchorID: rootID, ReviewStatus: "pending-human", Decision: nil, PromotedSurfaceIDs: []string{}})
		}
	}
	return result
}

func recount(current *inventory) {
	current.Summary.RawAnchors, current.Summary.PendingHuman, current.Summary.HumanDecisions, current.Summary.PromotedSurfaces = 0, 0, 0, 0
	current.Summary.MatchedDocuments, current.Summary.StaleDocuments, current.Summary.FailedDocuments, current.Summary.SelectorExhaustiveDocuments, current.Summary.StaleStatusUncheckedDocuments, current.Summary.DeferredOffsets = 0, 0, 0, 0, 0, 0
	current.Summary.AnchorsByKind = map[string]int{}
	for _, item := range current.Documents {
		switch item.FetchStatus {
		case "matched":
			current.Summary.MatchedDocuments++
		case "stale":
			current.Summary.StaleDocuments++
		case "failed":
			current.Summary.FailedDocuments++
		default:
			current.Summary.StaleStatusUncheckedDocuments++
		}
		if item.SelectorExhaustiveForLockedBody {
			current.Summary.SelectorExhaustiveDocuments++
		}
		for _, raw := range item.Anchors {
			current.Summary.RawAnchors++
			current.Summary.AnchorsByKind[raw.Kind]++
			if raw.ReviewStatus == "pending-human" {
				current.Summary.PendingHuman++
			} else {
				current.Summary.HumanDecisions++
			}
			if len(raw.PromotedSurfaceIDs) > 0 {
				current.Summary.PromotedSurfaces += len(raw.PromotedSurfaceIDs)
			}
			if raw.OffsetStatus != "locked-body-exact" {
				current.Summary.DeferredOffsets++
			}
		}
	}
}

func readInventory(path string) (inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return inventory{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result inventory
	if err := decoder.Decode(&result); err != nil {
		return inventory{}, err
	}
	return result, nil
}

func verify(expected, inputs inventory, write bool) error {
	data, err := os.ReadFile(inventoryPath)
	if err != nil {
		return err
	}
	wanted, _ := json.MarshalIndent(expected, "", "  ")
	wanted = append(wanted, '\n')
	if string(data) != string(wanted) {
		return fmt.Errorf("Authority body inventoryが正本入力/toolと一致しません")
	}
	if expected.Reference != inputs.Reference || expected.Extraction.ToolDigest != inputs.Extraction.ToolDigest || fmt.Sprint(expected.Extraction.SelectorContract) != fmt.Sprint(inputs.Extraction.SelectorContract) {
		return fmt.Errorf("Authority body inventoryのreference/tool/selector contractが現行入力と一致しません")
	}
	if expected.Status != "incomplete-human-review-required" || expected.Denominator.RawAnchorsAreSemanticSurfaces || expected.Denominator.SemanticAchievementContribution != 0 || expected.Summary.HumanDecisions != 0 || expected.Summary.PromotedSurfaces != 0 || expected.Summary.RawAnchors != expected.Summary.PendingHuman || expected.Summary.AuthoritySemanticsExhaustive {
		return fmt.Errorf("raw anchorのpending-human/非Semantic境界が不正です")
	}
	inputDocs := map[string]document{}
	for _, item := range inputs.Documents {
		inputDocs[item.ID] = item
	}
	if len(expected.Documents) != len(inputDocs) {
		return fmt.Errorf("unique document denominatorが一致しません")
	}
	calculated := expected
	recount(&calculated)
	calculatedSummary, _ := json.Marshal(calculated.Summary)
	expectedSummary, _ := json.Marshal(expected.Summary)
	if string(calculatedSummary) != string(expectedSummary) {
		return fmt.Errorf("Authority body summaryがdocument/anchor実体と一致しません")
	}
	baseData, err := os.ReadFile(baselinePath)
	if err != nil {
		return err
	}
	var base baseline
	if err := json.Unmarshal(baseData, &base); err != nil {
		return err
	}
	if base.ReferenceCommit != expected.Reference.Commit || base.ToolDigest != expected.Extraction.ToolDigest || fmt.Sprint(base.SelectorContract) != fmt.Sprint(expected.Extraction.SelectorContract) {
		return fmt.Errorf("Authority body baseline contractが不正です")
	}
	currentDocs, currentAnchors := map[string]document{}, map[string]bool{}
	for _, item := range expected.Documents {
		input, ok := inputDocs[item.ID]
		if !ok || item.CanonicalURL != input.CanonicalURL || item.LockedBodyDigest != input.LockedBodyDigest || fmt.Sprint(item.SourceIDs) != fmt.Sprint(input.SourceIDs) {
			return fmt.Errorf("Authority document入力がLockと一致しません: %s", item.ID)
		}
		if item.FetchStatus == "matched" {
			if item.FetchedBodyDigest != item.LockedBodyDigest || !item.SelectorExhaustiveForLockedBody || len(item.Anchors) == 0 {
				return fmt.Errorf("matched documentのdigest/selector/anchorが不正です: %s", item.ID)
			}
		} else if item.FetchStatus == "stale" {
			if item.FetchedBodyDigest == nil || item.FetchedBodyDigest == item.LockedBodyDigest || item.SelectorExhaustiveForLockedBody {
				return fmt.Errorf("stale documentのdigest/selector hold境界が不正です: %s", item.ID)
			}
		} else if len(item.Anchors) != 0 || item.SelectorExhaustiveForLockedBody {
			return fmt.Errorf("failed/unchecked documentからraw anchorを昇格候補化できません: %s", item.ID)
		}
		currentDocs[item.ID] = item
		for _, raw := range item.Anchors {
			if currentAnchors[raw.ID] {
				return fmt.Errorf("raw anchor IDが重複しています: %s", raw.ID)
			}
			if raw.ReviewStatus != "pending-human" || raw.Decision != nil || len(raw.PromotedSurfaceIDs) != 0 {
				return fmt.Errorf("初期raw anchorは全件pending-humanかつ未昇格でなければなりません: %s", raw.ID)
			}
			currentAnchors[raw.ID] = true
		}
	}
	retained := 0
	for _, old := range base.Documents {
		current, ok := currentDocs[old.ID]
		if !ok || current.CanonicalURL != old.CanonicalURL || current.LockedBodyDigest != old.LockedBodyDigest || fmt.Sprint(current.SourceIDs) != fmt.Sprint(old.SourceIDs) {
			return fmt.Errorf("Authority document floorが後退しました: %s", old.ID)
		}
		for _, id := range old.AnchorIDs {
			if !currentAnchors[id] {
				return fmt.Errorf("Authority raw anchorがMappingなしで削除されました: %s", id)
			}
			retained++
		}
	}
	report := map[string]any{"schema_version": 1, "baseline_id": base.ID, "reference_commit": expected.Reference.Commit, "tool_digest": expected.Extraction.ToolDigest, "baseline_documents": len(base.Documents), "current_documents": len(expected.Documents), "retained_anchors": retained, "current_anchors": len(currentAnchors), "pending_human": expected.Summary.PendingHuman, "human_decisions": expected.Summary.HumanDecisions, "promoted_surfaces": expected.Summary.PromotedSurfaces, "semantic_achievement_contribution": expected.Denominator.SemanticAchievementContribution, "matched_documents": expected.Summary.MatchedDocuments, "stale_documents": expected.Summary.StaleDocuments, "failed_documents": expected.Summary.FailedDocuments, "status": "pass"}
	reportData, _ := json.MarshalIndent(report, "", "  ")
	reportData = append(reportData, '\n')
	actualReport, err := os.ReadFile(reportPath)
	if err != nil || string(actualReport) != string(reportData) {
		if !write {
			return fmt.Errorf("Authority body非後退reportが固定結果と一致しません")
		}
		if err := writeJSON(reportPath, report); err != nil {
			return err
		}
	}
	semanticPaths := []string{"coverage.yaml", "inventory/definitive-v2.yaml", "definitive/fe-parity-matrix.yaml", "definitive/zero-trust-depth-parity.json", "mastery.yaml"}
	for _, path := range semanticPaths {
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for id := range currentAnchors {
			if strings.Contains(string(content), id) {
				return fmt.Errorf("raw anchorがSemantic Surface/Depth達成へ算入されています: %s (%s)", id, path)
			}
		}
	}
	return nil
}

func maskIgnored(body []byte) []byte {
	masked := append([]byte(nil), body...)
	ignored := regexp.MustCompile(`(?is)<!--.*?-->|<script\b.*?</script\s*>|<style\b.*?</style\s*>`)
	for _, location := range ignored.FindAllIndex(masked, -1) {
		for index := location[0]; index < location[1]; index++ {
			masked[index] = ' '
		}
	}
	return masked
}

func attributeValue(attributes []byte, name string) string {
	pattern := regexp.MustCompile(`(?i)(?:^|\s)` + regexp.QuoteMeta(name) + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	match := pattern.FindSubmatch(attributes)
	if len(match) == 0 {
		return ""
	}
	for _, value := range match[1:] {
		if len(value) > 0 {
			return string(value)
		}
	}
	return ""
}

func semanticKind(tag string) (string, int) {
	if len(tag) == 2 && tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6' {
		return "heading", int(tag[1] - '0')
	}
	switch tag {
	case "dfn":
		return "definition", 0
	case "section":
		return "section", 0
	case "table":
		return "data-table", 0
	case "figure":
		return "figure", 0
	default:
		return "landmark", 0
	}
}

func buildBaseline(current inventory) baseline {
	result := baseline{SchemaVersion: 1, ID: "zero-trust-authority-body-inventory-v1-2026-08-28", CapturedAt: "2026-08-28T00:00:00+09:00", ReferenceCommit: current.Reference.Commit, ToolDigest: current.Extraction.ToolDigest, SelectorContract: append([]string(nil), current.Extraction.SelectorContract...)}
	for _, item := range current.Documents {
		record := baselineDocument{ID: item.ID, CanonicalURL: item.CanonicalURL, LockedBodyDigest: item.LockedBodyDigest, SourceIDs: append([]string(nil), item.SourceIDs...)}
		for _, raw := range item.Anchors {
			record.AnchorIDs = append(record.AnchorIDs, raw.ID)
		}
		result.Documents = append(result.Documents, record)
	}
	return result
}

func canonicalURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	parsed.Fragment = ""
	return parsed.String(), nil
}
func shortDigest(value string, length int) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:length]
}
func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
func fail(err error) { fmt.Fprintln(os.Stderr, "エラー:", err); os.Exit(1) }
