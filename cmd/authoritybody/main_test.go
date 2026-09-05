// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadInventoryRejectsStoredBodyField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"body":"third-party text"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readInventory(path); err == nil {
		t.Fatal("本文fieldを含むinventoryを拒否しませんでした")
	}
}

func TestPDFExtractionOnlyCreatesDocumentRoot(t *testing.T) {
	body := []byte("%PDF-1.7\n1 Introduction\n<h1>not HTML</h1>")
	anchors := extractAnchors(body, "document-test", digest(body), "application/pdf")
	if len(anchors) != 1 || anchors[0].SelectorID != "document-root" {
		t.Fatalf("PDF binaryに非root selectorが作られました: %#v", anchors)
	}
	if anchors[0].ReviewStatus != "pending-human" || len(anchors[0].PromotedSurfaceIDs) != 0 {
		t.Fatal("初期root anchorのreview/promotion境界が不正です")
	}
}

func TestTextHeadingAnchorsStartPendingHuman(t *testing.T) {
	body := []byte("# Identity\n\n1. Policy Decision\n")
	anchors := extractAnchors(body, "document-test", digest(body), "text/plain")
	if len(anchors) < 2 {
		t.Fatalf("固定text selectorが候補を生成しませんでした: %d", len(anchors))
	}
	for _, raw := range anchors {
		if raw.ReviewStatus != "pending-human" || raw.Decision != nil || len(raw.PromotedSurfaceIDs) != 0 {
			t.Fatalf("人手decision前のanchorが昇格可能な状態です: %#v", raw)
		}
	}
}
