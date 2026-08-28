// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteOrCheckDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact.json")
	expected := []byte("{\"result\":\"permit\"}\n")
	if err := writeOrCheck(path, expected, false); err != nil {
		t.Fatal(err)
	}
	if err := writeOrCheck(path, expected, true); err != nil {
		t.Fatalf("生成直後のArtifactを検証できません: %v", err)
	}
	if err := os.WriteFile(path, []byte("{\"result\":\"deny\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeOrCheck(path, expected, true); err == nil {
		t.Fatal("改ざんされたArtifactを検出できませんでした")
	}
}
