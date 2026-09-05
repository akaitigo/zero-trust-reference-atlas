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
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	bodyPath      = "authority/body-inventory.snapshot.json"
	baselinePath  = "baseline/authority-body-inventory-v1.json"
	queuePath     = "authority/review-queue.snapshot.json"
	batchDir      = "authority/review-queue-draft"
	decisionsPath = "authority/reviews/decisions.json"
)

type bodyAnchor struct {
	ID                 string   `json:"id"`
	SelectorID         string   `json:"selector_id"`
	Kind               string   `json:"kind"`
	Tag                string   `json:"tag"`
	Locator            string   `json:"locator"`
	OffsetStart        int      `json:"offset_start"`
	OffsetEnd          int      `json:"offset_end"`
	OffsetUnit         string   `json:"offset_unit"`
	LocatorDigest      string   `json:"locator_digest"`
	ContextDigest      string   `json:"context_digest"`
	ParentAnchorID     any      `json:"parent_anchor_id"`
	ReviewStatus       string   `json:"review_status"`
	Decision           any      `json:"decision"`
	PromotedSurfaceIDs []string `json:"promoted_surface_ids"`
}

type bodyDocument struct {
	ID                string       `json:"id"`
	CanonicalURL      string       `json:"canonical_url"`
	SourceIDs         []string     `json:"source_ids"`
	LockedBodyDigest  string       `json:"locked_body_digest"`
	FetchStatus       string       `json:"fetch_status"`
	FetchedBodyDigest any          `json:"fetched_body_digest"`
	Anchors           []bodyAnchor `json:"anchors"`
}

type bodyInventory struct {
	AtlasID    string `json:"atlas_id"`
	Status     string `json:"status"`
	Extraction struct {
		ToolDigest string `json:"tool_digest"`
	} `json:"extraction"`
	Documents []bodyDocument `json:"documents"`
}

type baseline struct {
	Documents []struct {
		ID        string   `json:"id"`
		AnchorIDs []string `json:"anchor_ids"`
	} `json:"documents"`
}

type queueItem struct {
	AnchorID              string   `json:"anchor_id"`
	DocumentID            string   `json:"document_id"`
	DocumentURL           string   `json:"document_url"`
	SourceIDs             []string `json:"source_ids"`
	LockedSourceDigest    string   `json:"locked_source_digest"`
	InventoryToolDigest   string   `json:"inventory_tool_digest"`
	ReviewQueueToolDigest string   `json:"review_queue_tool_digest"`
	Locator               string   `json:"locator"`
	LocatorDigest         string   `json:"locator_digest"`
	SemanticKind          string   `json:"semantic_kind"`
	Tag                   string   `json:"tag"`
	ParentAnchorID        any      `json:"parent_anchor_id"`
	ContextStart          int      `json:"context_start"`
	ContextEnd            int      `json:"context_end"`
	ContextUnit           string   `json:"context_unit"`
	ContextDigest         string   `json:"context_digest"`
	Priority              int      `json:"priority"`
	PriorityReasons       []string `json:"priority_reasons"`
	CandidateClusterID    any      `json:"candidate_cluster_id"`
	BatchID               string   `json:"batch_id"`
	State                 string   `json:"state"`
}

type batch struct {
	SchemaVersion     int         `json:"schema_version"`
	QueueID           string      `json:"queue_id"`
	BatchID           string      `json:"batch_id"`
	Status            string      `json:"status"`
	MachineAssistance string      `json:"machine_assistance"`
	SemanticDecisions string      `json:"semantic_decisions"`
	Items             []queueItem `json:"items"`
}

type batchRecord struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	Digest       string `json:"digest"`
	Priority     int    `json:"priority"`
	SemanticKind string `json:"semantic_kind"`
	Bucket       string `json:"bucket"`
	Items        int    `json:"items"`
}

type staleHold struct {
	DocumentID            string   `json:"document_id"`
	DocumentURL           string   `json:"document_url"`
	SourceIDs             []string `json:"source_ids"`
	LockedSourceDigest    string   `json:"locked_source_digest"`
	FetchedDigest         any      `json:"fetched_digest"`
	InventoryToolDigest   string   `json:"inventory_tool_digest"`
	ReviewQueueToolDigest string   `json:"review_queue_tool_digest"`
	Status                string   `json:"status"`
	Reason                string   `json:"reason"`
}

type queueIndex struct {
	SchemaVersion int    `json:"schema_version"`
	AtlasID       string `json:"atlas_id"`
	GeneratedAt   string `json:"generated_at"`
	Status        string `json:"status"`
	Reference     struct {
		Repository string `json:"repository"`
		Commit     string `json:"commit"`
	} `json:"reference"`
	QueueID           string `json:"queue_id"`
	InputDigest       string `json:"input_digest"`
	ToolDigest        string `json:"tool_digest"`
	DecisionLedger    string `json:"decision_ledger"`
	BodyStorage       string `json:"body_storage"`
	MachineAssistance string `json:"machine_assistance"`
	SemanticDecisions string `json:"semantic_decisions"`
	DepthContribution int    `json:"depth_achievement_contribution"`
	Summary           struct {
		EligibleDocuments            int            `json:"eligible_documents"`
		QueuedAnchors                int            `json:"queued_anchors"`
		PendingHuman                 int            `json:"pending_human"`
		HumanReviewed                int            `json:"human_reviewed"`
		PriorityCounts               map[string]int `json:"priority_counts"`
		CandidateClusters            int            `json:"candidate_clusters"`
		ClusteredAnchors             int            `json:"clustered_anchors"`
		Batches                      int            `json:"batches"`
		StaleDocumentHolds           int            `json:"stale_document_holds"`
		Decisions                    int            `json:"decisions"`
		Included                     int            `json:"included"`
		Excluded                     int            `json:"excluded"`
		Merged                       int            `json:"merged"`
		Split                        int            `json:"split"`
		AuthoritySemanticsExhaustive bool           `json:"authority_semantics_exhaustive"`
	} `json:"summary"`
	Batches    []batchRecord `json:"batches"`
	StaleHolds []staleHold   `json:"stale_holds"`
}

type sourceBinding struct {
	AnchorID              string `json:"anchor_id"`
	DocumentID            string `json:"document_id"`
	DocumentURL           string `json:"document_url"`
	LockedSourceDigest    string `json:"locked_source_digest"`
	InventoryToolDigest   string `json:"inventory_tool_digest"`
	ReviewQueueToolDigest string `json:"review_queue_tool_digest"`
	Locator               string `json:"locator"`
	LocatorDigest         string `json:"locator_digest"`
	ContextStart          int    `json:"context_start"`
	ContextEnd            int    `json:"context_end"`
	ContextUnit           string `json:"context_unit"`
	ContextDigest         string `json:"context_digest"`
}

type decisionMapping struct {
	OldAnchorID string   `json:"old_anchor_id"`
	NewItemIDs  []string `json:"new_item_ids"`
}

type resultItem struct {
	ID       string `json:"id"`
	ItemType string `json:"item_type"`
}

type reviewDecision struct {
	DecisionID     string            `json:"decision_id"`
	Action         string            `json:"action"`
	AnchorIDs      []string          `json:"anchor_ids"`
	SourceBindings []sourceBinding   `json:"source_bindings"`
	Reason         string            `json:"reason"`
	Reviewer       string            `json:"reviewer"`
	ReviewedAt     string            `json:"reviewed_at"`
	ReviewMethod   string            `json:"review_method"`
	Mapping        []decisionMapping `json:"mapping"`
	ResultItems    []resultItem      `json:"result_items"`
}

type decisionLedger struct {
	SchemaVersion int              `json:"schema_version"`
	AtlasID       string           `json:"atlas_id"`
	QueueID       string           `json:"queue_id"`
	Status        string           `json:"status"`
	Decisions     []reviewDecision `json:"decisions"`
}

type buildResult struct {
	Index   queueIndex
	Batches []batch
	Ledger  decisionLedger
	Items   map[string]queueItem
	Body    bodyInventory
}

func main() {
	write := flag.Bool("write", false, "Queue、batch、空decision ledgerを生成する")
	flag.Parse()
	built, err := build(*write)
	if err != nil {
		fail(err)
	}
	if *write {
		if err := os.MkdirAll(batchDir, 0o755); err != nil {
			fail(err)
		}
		for _, value := range built.Batches {
			if err := writeJSON(filepath.Join(batchDir, value.BatchID+".json"), value); err != nil {
				fail(err)
			}
		}
		if err := writeJSON(decisionsPath, built.Ledger); err != nil {
			fail(err)
		}
		if err := writeJSON(queuePath, built.Index); err != nil {
			fail(err)
		}
	}
	if err := verify(built); err != nil {
		fail(err)
	}
	fmt.Printf("Authority review queue検証済み: anchors=%d pending=%d batches=%d stale_holds=%d decisions=%d depth_contribution=0\n", built.Index.Summary.QueuedAnchors, built.Index.Summary.PendingHuman, built.Index.Summary.Batches, built.Index.Summary.StaleDocumentHolds, built.Index.Summary.Decisions)
}

func build(allowEmptyLedgerRebind bool) (buildResult, error) {
	var body bodyInventory
	if err := readJSON(bodyPath, &body, false); err != nil {
		return buildResult{}, err
	}
	var base baseline
	if err := readJSON(baselinePath, &base, false); err != nil {
		return buildResult{}, err
	}
	toolDigest, err := filesDigest([]string{"cmd/authorityqueue/main.go", "cmd/authorityqueue/main_test.go"})
	if err != nil {
		return buildResult{}, err
	}
	allAnchorIDs := []string{}
	for _, doc := range body.Documents {
		for _, raw := range doc.Anchors {
			allAnchorIDs = append(allAnchorIDs, raw.ID)
		}
	}
	sort.Strings(allAnchorIDs)
	queueID := "authority-review-" + shortDigest(body.AtlasID+"\x00"+strings.Join(allAnchorIDs, "\x00"), 20)
	ledger := decisionLedger{SchemaVersion: 1, AtlasID: body.AtlasID, QueueID: queueID, Status: "incomplete-human-review-required", Decisions: []reviewDecision{}}
	if _, statErr := os.Stat(decisionsPath); statErr == nil {
		if err := readJSON(decisionsPath, &ledger, true); err != nil {
			return buildResult{}, err
		}
	}
	if allowEmptyLedgerRebind && len(ledger.Decisions) == 0 && ledger.QueueID != queueID {
		ledger = decisionLedger{SchemaVersion: 1, AtlasID: body.AtlasID, QueueID: queueID, Status: "incomplete-human-review-required", Decisions: []reviewDecision{}}
	}
	if ledger.SchemaVersion != 1 || ledger.AtlasID != body.AtlasID || ledger.QueueID != queueID || ledger.Status != "incomplete-human-review-required" {
		return buildResult{}, fmt.Errorf("decision ledger identity/statusが現行Queueと一致しません")
	}

	clusterGroups := map[string][]string{}
	for _, doc := range body.Documents {
		if doc.FetchStatus == "matched" {
			for _, raw := range doc.Anchors {
				key := raw.Kind + "\x00" + raw.LocatorDigest
				clusterGroups[key] = append(clusterGroups[key], raw.ID)
			}
		}
	}
	clusterByAnchor := map[string]string{}
	for key, ids := range clusterGroups {
		if len(ids) > 1 {
			clusterID := "candidate-cluster-" + shortDigest(key, 20)
			for _, id := range ids {
				clusterByAnchor[id] = clusterID
			}
		}
	}

	grouped := map[string][]queueItem{}
	items := map[string]queueItem{}
	holds := []staleHold{}
	eligibleDocuments := 0
	for _, doc := range body.Documents {
		if doc.FetchStatus == "stale" {
			holds = append(holds, staleHold{DocumentID: doc.ID, DocumentURL: doc.CanonicalURL, SourceIDs: doc.SourceIDs, LockedSourceDigest: doc.LockedBodyDigest, FetchedDigest: doc.FetchedBodyDigest, InventoryToolDigest: body.Extraction.ToolDigest, ReviewQueueToolDigest: toolDigest, Status: "hold-stale-document-relock-required", Reason: "locked-document-body-digest-mismatch"})
			continue
		}
		if doc.FetchStatus != "matched" {
			continue
		}
		eligibleDocuments++
		for _, raw := range doc.Anchors {
			priority, reasons := priorityFor(raw)
			batchID := fmt.Sprintf("review-p%d-%s-%02x", priority, raw.Kind, hashByte(raw.ID)%32)
			var cluster any
			if id := clusterByAnchor[raw.ID]; id != "" {
				cluster = id
			}
			item := queueItem{AnchorID: raw.ID, DocumentID: doc.ID, DocumentURL: doc.CanonicalURL, SourceIDs: append([]string(nil), doc.SourceIDs...), LockedSourceDigest: doc.LockedBodyDigest, InventoryToolDigest: body.Extraction.ToolDigest, ReviewQueueToolDigest: toolDigest, Locator: raw.Locator, LocatorDigest: raw.LocatorDigest, SemanticKind: raw.Kind, Tag: raw.Tag, ParentAnchorID: raw.ParentAnchorID, ContextStart: raw.OffsetStart, ContextEnd: raw.OffsetEnd, ContextUnit: raw.OffsetUnit, ContextDigest: raw.ContextDigest, Priority: priority, PriorityReasons: reasons, CandidateClusterID: cluster, BatchID: batchID, State: "pending-human"}
			if _, exists := items[item.AnchorID]; exists {
				return buildResult{}, fmt.Errorf("Queue anchor IDが重複しています: %s", item.AnchorID)
			}
			items[item.AnchorID] = item
			grouped[batchID] = append(grouped[batchID], item)
		}
	}
	sort.Slice(holds, func(i, j int) bool { return holds[i].DocumentID < holds[j].DocumentID })
	if err := validateDenominator(base, items, holds, body); err != nil {
		return buildResult{}, err
	}
	decided, counts, err := validateDecisions(ledger.Decisions, items, body)
	if err != nil {
		return buildResult{}, err
	}

	batchIDs := make([]string, 0, len(grouped))
	for id := range grouped {
		batchIDs = append(batchIDs, id)
	}
	sort.Strings(batchIDs)
	batches := []batch{}
	records := []batchRecord{}
	for _, id := range batchIDs {
		values := grouped[id]
		sort.Slice(values, func(i, j int) bool { return values[i].AnchorID < values[j].AnchorID })
		value := batch{SchemaVersion: 1, QueueID: queueID, BatchID: id, Status: "pending-human", MachineAssistance: "ordering-clustering-and-batching-only", SemanticDecisions: "none", Items: values}
		parts := strings.Split(id, "-")
		records = append(records, batchRecord{ID: id, Path: filepath.ToSlash(filepath.Join(batchDir, id+".json")), Digest: objectDigest(value), Priority: values[0].Priority, SemanticKind: strings.Join(parts[2:len(parts)-1], "-"), Bucket: parts[len(parts)-1], Items: len(values)})
		batches = append(batches, value)
	}
	index := queueIndex{SchemaVersion: 1, AtlasID: body.AtlasID, GeneratedAt: "2026-08-28T00:00:00+09:00", Status: "incomplete-human-review-required", QueueID: queueID, InputDigest: digest([]byte(body.Extraction.ToolDigest + "\x00" + strings.Join(allAnchorIDs, "\x00"))), ToolDigest: toolDigest, DecisionLedger: decisionsPath, BodyStorage: "digest-locator-and-offset-only", MachineAssistance: "priority-cluster-and-batch-proposals-only", SemanticDecisions: "human-primary-source-review-only", DepthContribution: 0, Batches: records, StaleHolds: holds}
	index.Reference.Repository, index.Reference.Commit = "frontend-behavior-atlas", "de2f016b8b44ea67afdb08c0552044807505984e"
	index.Summary.EligibleDocuments, index.Summary.QueuedAnchors, index.Summary.PendingHuman, index.Summary.HumanReviewed = eligibleDocuments, len(items), len(items)-len(decided), len(decided)
	index.Summary.PriorityCounts = map[string]int{"0": 0, "1": 0, "2": 0}
	clusters := map[string]bool{}
	for _, item := range items {
		index.Summary.PriorityCounts[fmt.Sprint(item.Priority)]++
		if item.CandidateClusterID != nil {
			clusters[fmt.Sprint(item.CandidateClusterID)] = true
			index.Summary.ClusteredAnchors++
		}
	}
	index.Summary.CandidateClusters, index.Summary.Batches, index.Summary.StaleDocumentHolds = len(clusters), len(batches), len(holds)
	index.Summary.Decisions, index.Summary.Included, index.Summary.Excluded, index.Summary.Merged, index.Summary.Split = len(ledger.Decisions), counts["include"], counts["exclude"], counts["merge"], counts["split"]
	index.Summary.AuthoritySemanticsExhaustive = false
	return buildResult{Index: index, Batches: batches, Ledger: ledger, Items: items, Body: body}, nil
}

func validateDenominator(base baseline, items map[string]queueItem, holds []staleHold, body bodyInventory) error {
	baselineIDs := map[string]bool{}
	baselineDocumentByAnchor := map[string]string{}
	for _, doc := range base.Documents {
		for _, id := range doc.AnchorIDs {
			baselineIDs[id] = true
			baselineDocumentByAnchor[id] = doc.ID
		}
	}
	heldDocuments := map[string]bool{}
	for _, hold := range holds {
		heldDocuments[hold.DocumentID] = true
	}
	currentIDs := map[string]bool{}
	for _, doc := range body.Documents {
		for _, raw := range doc.Anchors {
			currentIDs[raw.ID] = true
		}
	}
	for id := range currentIDs {
		if !baselineIDs[id] {
			return fmt.Errorf("baseline外raw anchorです: %s", id)
		}
	}
	for id := range baselineIDs {
		if !currentIDs[id] && !heldDocuments[baselineDocumentByAnchor[id]] {
			return fmt.Errorf("baseline raw anchorがbody inventoryから消失しました: %s", id)
		}
	}
	if len(holds) == 0 && len(items) != len(baselineIDs) {
		return fmt.Errorf("全stable anchorがQueue化されていません: queued=%d baseline=%d", len(items), len(baselineIDs))
	}
	for _, hold := range holds {
		if hold.FetchedDigest == nil || hold.FetchedDigest == hold.LockedSourceDigest {
			return fmt.Errorf("stale holdのdigest境界が不正です: %s", hold.DocumentID)
		}
	}
	return nil
}

func validateDecisions(decisions []reviewDecision, items map[string]queueItem, body bodyInventory) (map[string]reviewDecision, map[string]int, error) {
	decided := map[string]reviewDecision{}
	counts := map[string]int{"include": 0, "exclude": 0, "merge": 0, "split": 0}
	decisionIDs, newItemOwners := map[string]bool{}, map[string]string{}
	validID := regexp.MustCompile(`^[a-z][a-z0-9.-]+$`)
	for _, decision := range decisions {
		if decisionIDs[decision.DecisionID] || !strings.HasPrefix(decision.DecisionID, "decision.") {
			return nil, nil, fmt.Errorf("decision IDが不正または重複です: %s", decision.DecisionID)
		}
		decisionIDs[decision.DecisionID] = true
		if _, ok := counts[decision.Action]; !ok {
			return nil, nil, fmt.Errorf("decision actionが不正です: %s", decision.DecisionID)
		}
		if decision.ReviewMethod != "manual-primary-source" || len(strings.TrimSpace(decision.Reviewer)) < 2 || regexp.MustCompile(`(?i)^(auto|agent|bot|system|machine)`).MatchString(strings.TrimSpace(decision.Reviewer)) || len(strings.TrimSpace(decision.Reason)) < 40 {
			return nil, nil, fmt.Errorf("人の一次資料review provenanceが不足しています: %s", decision.DecisionID)
		}
		if _, err := time.Parse(time.RFC3339, decision.ReviewedAt); err != nil {
			return nil, nil, fmt.Errorf("reviewed_atがRFC3339ではありません: %s", decision.DecisionID)
		}
		if len(decision.AnchorIDs) == 0 || len(decision.AnchorIDs) != len(decision.SourceBindings) || len(decision.AnchorIDs) != len(decision.Mapping) {
			return nil, nil, fmt.Errorf("anchor/binding/mapping cardinalityが不正です: %s", decision.DecisionID)
		}
		bindings, mappings := map[string]sourceBinding{}, map[string]decisionMapping{}
		for _, binding := range decision.SourceBindings {
			if _, exists := bindings[binding.AnchorID]; exists {
				return nil, nil, fmt.Errorf("bindingが重複しています: %s", binding.AnchorID)
			}
			bindings[binding.AnchorID] = binding
		}
		for _, mapping := range decision.Mapping {
			if _, exists := mappings[mapping.OldAnchorID]; exists {
				return nil, nil, fmt.Errorf("mappingが重複しています: %s", mapping.OldAnchorID)
			}
			mappings[mapping.OldAnchorID] = mapping
		}
		for _, anchorID := range decision.AnchorIDs {
			item, ok := items[anchorID]
			if !ok || decided[anchorID].DecisionID != "" {
				return nil, nil, fmt.Errorf("Queue外または複数decisionのanchorです: %s", anchorID)
			}
			expectedBinding := sourceBinding{AnchorID: item.AnchorID, DocumentID: item.DocumentID, DocumentURL: item.DocumentURL, LockedSourceDigest: item.LockedSourceDigest, InventoryToolDigest: item.InventoryToolDigest, ReviewQueueToolDigest: item.ReviewQueueToolDigest, Locator: item.Locator, LocatorDigest: item.LocatorDigest, ContextStart: item.ContextStart, ContextEnd: item.ContextEnd, ContextUnit: item.ContextUnit, ContextDigest: item.ContextDigest}
			if objectDigest(bindings[anchorID]) != objectDigest(expectedBinding) {
				return nil, nil, fmt.Errorf("source/tool/digest/locator bindingがQueueと一致しません: %s", anchorID)
			}
			if mappings[anchorID].OldAnchorID != anchorID {
				return nil, nil, fmt.Errorf("旧anchor mappingがありません: %s", anchorID)
			}
			decided[anchorID] = decision
		}
		mapped := map[string]bool{}
		for _, mapping := range decision.Mapping {
			for _, id := range mapping.NewItemIDs {
				if !validID.MatchString(id) {
					return nil, nil, fmt.Errorf("new item IDが不正です: %s", id)
				}
				mapped[id] = true
			}
		}
		results := map[string]bool{}
		for _, result := range decision.ResultItems {
			if !validID.MatchString(result.ID) || (result.ItemType != "surface" && result.ItemType != "atomic-behavior") || results[result.ID] {
				return nil, nil, fmt.Errorf("result itemが不正です: %s", decision.DecisionID)
			}
			results[result.ID] = true
			if owner := newItemOwners[result.ID]; owner != "" && owner != decision.DecisionID {
				return nil, nil, fmt.Errorf("result itemが複数decisionで共有されています: %s", result.ID)
			}
			newItemOwners[result.ID] = decision.DecisionID
		}
		if fmt.Sprint(sortedKeys(mapped)) != fmt.Sprint(sortedKeys(results)) {
			return nil, nil, fmt.Errorf("mappingとresultが一致しません: %s", decision.DecisionID)
		}
		if decision.Action == "exclude" && len(mapped) != 0 {
			return nil, nil, fmt.Errorf("excludeはnew itemへmappingできません: %s", decision.DecisionID)
		}
		if decision.Action == "include" {
			for _, mapping := range decision.Mapping {
				if len(mapping.NewItemIDs) == 0 {
					return nil, nil, fmt.Errorf("include mappingが空です: %s", decision.DecisionID)
				}
			}
		}
		if decision.Action == "merge" && (len(decision.AnchorIDs) < 2 || len(mapped) == 0) {
			return nil, nil, fmt.Errorf("merge mappingが不正です: %s", decision.DecisionID)
		}
		if decision.Action == "split" && (len(decision.AnchorIDs) != 1 || len(decision.Mapping[0].NewItemIDs) < 2) {
			return nil, nil, fmt.Errorf("split mappingが不正です: %s", decision.DecisionID)
		}
		counts[decision.Action]++
	}
	for _, doc := range body.Documents {
		for _, raw := range doc.Anchors {
			decision := decided[raw.ID]
			if len(raw.PromotedSurfaceIDs) > 0 {
				if decision.DecisionID == "" || decision.Action == "exclude" || fmt.Sprint(sortedStrings(raw.PromotedSurfaceIDs)) != fmt.Sprint(sortedKeys(mappingResult(decision.Mapping))) || fmt.Sprint(raw.Decision) != decision.DecisionID {
					return nil, nil, fmt.Errorf("Promotionとhuman decision/mapping/resultが不整合です: %s", raw.ID)
				}
			}
		}
	}
	return decided, counts, nil
}

func verify(expected buildResult) error {
	var index queueIndex
	if err := readJSON(queuePath, &index, true); err != nil {
		return err
	}
	if objectDigest(index) != objectDigest(expected.Index) {
		return fmt.Errorf("review queue indexが入力/tool/decisionと一致しません")
	}
	files, err := filepath.Glob(filepath.Join(batchDir, "*.json"))
	if err != nil {
		return err
	}
	expectedFiles := map[string]bool{}
	for _, value := range expected.Batches {
		expectedFiles[filepath.Join(batchDir, value.BatchID+".json")] = true
		var actual batch
		if err := readJSON(filepath.Join(batchDir, value.BatchID+".json"), &actual, true); err != nil {
			return err
		}
		if objectDigest(actual) != objectDigest(value) {
			return fmt.Errorf("batchが決定論生成値と一致しません: %s", value.BatchID)
		}
	}
	if len(files) != len(expectedFiles) {
		return fmt.Errorf("review batch file集合が不正です")
	}
	for _, path := range files {
		if !expectedFiles[path] {
			return fmt.Errorf("想定外review batchです: %s", path)
		}
	}
	if index.DepthContribution != 0 || index.Summary.QueuedAnchors != len(expected.Items) || index.Summary.PendingHuman != len(expected.Items)-index.Summary.HumanReviewed || index.Summary.AuthoritySemanticsExhaustive {
		return fmt.Errorf("Queue/Depth/human review集計境界が不正です")
	}
	semanticPaths := []string{"coverage.yaml", "inventory/definitive-v2.yaml", "definitive/fe-parity-matrix.yaml", "definitive/zero-trust-depth-parity.json", "mastery.yaml"}
	for _, path := range semanticPaths {
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for id := range expected.Items {
			if strings.Contains(string(content), id) {
				return fmt.Errorf("Queue anchorがDepth/Semantic達成へ算入されています: %s (%s)", id, path)
			}
		}
	}
	return nil
}

func priorityFor(raw bodyAnchor) (int, []string) {
	if raw.Kind == "document-root" {
		return 0, []string{"document-level-primary-source-review-proposal"}
	}
	if raw.Kind == "heading" || raw.Kind == "definition" {
		return 1, []string{"semantic-label-review-proposal"}
	}
	return 2, []string{"structural-anchor-review-proposal"}
}
func hashByte(value string) byte { sum := sha256.Sum256([]byte(value)); return sum[0] }
func shortDigest(value string, length int) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:length]
}
func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func objectDigest(value any) string {
	data, _ := json.MarshalIndent(value, "", "  ")
	return digest(append(data, '\n'))
}
func filesDigest(paths []string) (string, error) {
	parts := [][]byte{}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		parts = append(parts, []byte(path+"\x00"), content)
	}
	return digest(bytes.Join(parts, []byte("\x00"))), nil
}
func readJSON(path string, value any, strict bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if strict {
		decoder.DisallowUnknownFields()
	}
	return decoder.Decode(value)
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
func sortedKeys(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
func sortedStrings(values []string) []string {
	result := append([]string(nil), values...)
	sort.Strings(result)
	return result
}
func mappingResult(values []decisionMapping) map[string]bool {
	result := map[string]bool{}
	for _, value := range values {
		for _, id := range value.NewItemIDs {
			result[id] = true
		}
	}
	return result
}
func fail(err error) { fmt.Fprintln(os.Stderr, "エラー:", err); os.Exit(1) }
