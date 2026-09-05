// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestPriorityIsOnlyAReviewOrderProposal(t *testing.T) {
	cases := []struct {
		kind string
		want int
	}{{"document-root", 0}, {"heading", 1}, {"definition", 1}, {"section", 2}}
	for _, test := range cases {
		got, reasons := priorityFor(bodyAnchor{Kind: test.kind})
		if got != test.want || len(reasons) != 1 || !containsProposal(reasons[0]) {
			t.Fatalf("priority proposal境界が不正です: kind=%s priority=%d reasons=%v", test.kind, got, reasons)
		}
	}
}

func TestDecisionRejectsMachineReviewer(t *testing.T) {
	item := queueItem{AnchorID: "anchor-1", DocumentID: "document-1", DocumentURL: "https://example.invalid/authority", LockedSourceDigest: "sha256:locked", InventoryToolDigest: "sha256:inventory", ReviewQueueToolDigest: "sha256:queue", Locator: "#control", LocatorDigest: "sha256:locator", ContextStart: 1, ContextEnd: 2, ContextUnit: "byte", ContextDigest: "sha256:context"}
	decision := reviewDecision{DecisionID: "decision.test", Action: "include", AnchorIDs: []string{item.AnchorID}, SourceBindings: []sourceBinding{{AnchorID: item.AnchorID, DocumentID: item.DocumentID, DocumentURL: item.DocumentURL, LockedSourceDigest: item.LockedSourceDigest, InventoryToolDigest: item.InventoryToolDigest, ReviewQueueToolDigest: item.ReviewQueueToolDigest, Locator: item.Locator, LocatorDigest: item.LocatorDigest, ContextStart: item.ContextStart, ContextEnd: item.ContextEnd, ContextUnit: item.ContextUnit, ContextDigest: item.ContextDigest}}, Reason: "一次資料の該当locatorを確認し、独立した制御Surfaceとして採用するための具体的判断です。", Reviewer: "agent-reviewer", ReviewedAt: "2026-08-28T12:00:00+09:00", ReviewMethod: "manual-primary-source", Mapping: []decisionMapping{{OldAnchorID: item.AnchorID, NewItemIDs: []string{"surface.test"}}}, ResultItems: []resultItem{{ID: "surface.test", ItemType: "surface"}}}
	if _, _, err := validateDecisions([]reviewDecision{decision}, map[string]queueItem{item.AnchorID: item}, bodyInventory{}); err == nil {
		t.Fatal("machine reviewerのdecisionを拒否しませんでした")
	}
}

func TestDecisionRejectsDigestBindingMismatch(t *testing.T) {
	item := queueItem{AnchorID: "anchor-1", DocumentID: "document-1", DocumentURL: "https://example.invalid/authority", LockedSourceDigest: "sha256:locked", InventoryToolDigest: "sha256:inventory", ReviewQueueToolDigest: "sha256:queue", Locator: "#control", LocatorDigest: "sha256:locator", ContextStart: 1, ContextEnd: 2, ContextUnit: "byte", ContextDigest: "sha256:context"}
	binding := sourceBinding{AnchorID: item.AnchorID, DocumentID: item.DocumentID, DocumentURL: item.DocumentURL, LockedSourceDigest: "sha256:wrong", InventoryToolDigest: item.InventoryToolDigest, ReviewQueueToolDigest: item.ReviewQueueToolDigest, Locator: item.Locator, LocatorDigest: item.LocatorDigest, ContextStart: item.ContextStart, ContextEnd: item.ContextEnd, ContextUnit: item.ContextUnit, ContextDigest: item.ContextDigest}
	decision := reviewDecision{DecisionID: "decision.test", Action: "exclude", AnchorIDs: []string{item.AnchorID}, SourceBindings: []sourceBinding{binding}, Reason: "一次資料を確認した結果、独立Surfaceではなく文書構造だけを表す候補であるため除外します。", Reviewer: "reviewer@example", ReviewedAt: "2026-08-28T12:00:00+09:00", ReviewMethod: "manual-primary-source", Mapping: []decisionMapping{{OldAnchorID: item.AnchorID, NewItemIDs: []string{}}}, ResultItems: []resultItem{}}
	if _, _, err := validateDecisions([]reviewDecision{decision}, map[string]queueItem{item.AnchorID: item}, bodyInventory{}); err == nil {
		t.Fatal("source digest不一致のdecisionを拒否しませんでした")
	}
}

func TestStaleDocumentIsHeldOutsideQueue(t *testing.T) {
	var base baseline
	base.Documents = append(base.Documents, struct {
		ID        string   `json:"id"`
		AnchorIDs []string `json:"anchor_ids"`
	}{ID: "document-stale", AnchorIDs: []string{"anchor-locked"}})
	body := bodyInventory{Documents: []bodyDocument{{ID: "document-stale", FetchStatus: "stale"}}}
	holds := []staleHold{{DocumentID: "document-stale", LockedSourceDigest: "sha256:locked", FetchedDigest: "sha256:changed"}}
	if err := validateDenominator(base, map[string]queueItem{}, holds, body); err != nil {
		t.Fatalf("stale documentをQueue外holdとして扱えませんでした: %v", err)
	}
}

func containsProposal(value string) bool {
	return len(value) >= len("-proposal") && value[len(value)-len("-proposal"):] == "-proposal"
}
