// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", root}, args...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return strings.TrimSpace(string(output))
}

func commitFixture(t *testing.T, root, name, content string) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", name)
	runGit(t, root, "-c", "user.name=Non-regression Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-m", name)
	return runGit(t, root, "rev-parse", "HEAD")
}

func initializedRepository(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	runGit(t, root, "init", "--quiet")
	return root
}

func TestRequireBaselineCommitRejectsShallowMissingCommit(t *testing.T) {
	root := initializedRepository(t)
	commitFixture(t, root, "current.txt", "current\n")
	missing := "fef700605d4aecb7d8f7975a6a4067bfe390ac86"
	err := requireBaselineCommit(root, missing)
	if err == nil {
		t.Fatal("shallow checkout相当のmissing baseline commitを受理しました")
	}
	message := err.Error()
	for _, fragment := range []string{"Baseline commitが取得されていません", missing, "shallow checkout禁止", "current file fallback禁止"} {
		if !strings.Contains(message, fragment) {
			t.Fatalf("診断に%qがありません: %s", fragment, message)
		}
	}
}

func TestRequireBaselineCommitAcceptsReachableExactCommit(t *testing.T) {
	root := initializedRepository(t)
	baseline := commitFixture(t, root, "baseline.txt", "baseline\n")
	commitFixture(t, root, "current.txt", "current\n")
	if err := requireBaselineCommit(root, baseline); err != nil {
		t.Fatalf("full historyに存在する固定baseline commitを拒否しました: %v", err)
	}
}

func TestRequireSubjectFullHistory(t *testing.T) {
	full := "DCO_EVENT_NAME: ${{ github.event_name }}\nDCO_BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.before }}\nDCO_HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}\nsteps:\n      - name: Subject\n        uses: " + checkoutAction + "\n        with:\n          fetch-depth: 0\n          ref: ${{ github.event.pull_request.head.sha || github.sha }}\n      - name: Identity\n        run: test \"$(git rev-parse HEAD)\" = \"${{ github.event.pull_request.head.sha || github.sha }}\"\n      - name: Verify\n"
	if err := requireSubjectFullHistory(full); err != nil {
		t.Fatalf("full-history Subject checkoutを拒否しました: %v", err)
	}
	mutable := strings.Replace(full, checkoutAction, "actions/checkout@v4", 1)
	if err := requireSubjectFullHistory(mutable); err == nil || !strings.Contains(err.Error(), "mutable tag") {
		t.Fatalf("mutable checkout tagを明確に拒否しませんでした: %v", err)
	}
	shallow := "steps:\n      - name: Subject\n        uses: " + checkoutAction + "\n      - name: Verify\n"
	if err := requireSubjectFullHistory(shallow); err == nil || !strings.Contains(err.Error(), "shallow") {
		t.Fatalf("shallow Subject checkoutを明確に拒否しませんでした: %v", err)
	}
	mergeRef := "steps:\n      - name: Subject\n        uses: " + checkoutAction + "\n        with:\n          fetch-depth: 0\n      - name: Verify\n"
	if err := requireSubjectFullHistory(mergeRef); err == nil || !strings.Contains(err.Error(), "feature head SHA") {
		t.Fatalf("pull_request merge commit checkoutを明確に拒否しませんでした: %v", err)
	}
}
