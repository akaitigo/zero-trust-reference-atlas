// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type dispatchNegativeFixture struct {
	ID    string `json:"id"`
	Cases []struct {
		ID            string   `json:"id"`
		Args          []string `json:"args"`
		ExpectedError string   `json:"expected_error"`
	} `json:"cases"`
}

func TestResolveInvocationAcceptsTranche005Failure(t *testing.T) {
	t.Parallel()
	workingDir := t.TempDir()
	inv, printContract, err := resolveInvocation([]string{"--tranche-id", "zt-tranche-005", "--output", filepath.Join("tmp", "tranche-005-staging")}, workingDir)
	if err != nil {
		t.Fatalf("resolveInvocation() error = %v", err)
	}
	if printContract {
		t.Fatalf("resolveInvocation() unexpectedly returned printContract")
	}
	if inv.TrancheID != "zt-tranche-005" || inv.Scenario != "failure" {
		t.Fatalf("unexpected invocation: %+v", inv)
	}
	if inv.Output != filepath.Join("tmp", "tranche-005-staging") {
		t.Fatalf("unexpected output root: %s", inv.Output)
	}
}

func TestResolveInvocationRejectsNegativeFixtureCases(t *testing.T) {
	t.Parallel()
	fixture := loadDispatchNegativeFixture(t)
	if len(fixture.Cases) != 13 {
		t.Fatalf("negative fixture size changed: %d", len(fixture.Cases))
	}
	workingDir := t.TempDir()
	for _, tc := range fixture.Cases {
		tc := tc
		t.Run(tc.ID, func(t *testing.T) {
			args := make([]string, len(tc.Args))
			copy(args, tc.Args)
			for index, arg := range args {
				args[index] = strings.ReplaceAll(arg, "__WORKDIR__", workingDir)
			}
			_, _, err := resolveInvocation(args, workingDir)
			if err == nil {
				t.Fatalf("resolveInvocation(%q) unexpectedly succeeded", args)
			}
			if !strings.Contains(err.Error(), tc.ExpectedError) {
				t.Fatalf("resolveInvocation(%q) error = %q, want substring %q", args, err.Error(), tc.ExpectedError)
			}
		})
	}
}

func TestPlannedDispatchContractTracksTranche005WithoutPromotion(t *testing.T) {
	t.Parallel()
	contract := plannedDispatchContract()
	if contract.RequestedTrancheID != "zt-tranche-005" || contract.RequestedScenario != "failure" {
		t.Fatalf("unexpected requested contract: %+v", contract)
	}
	if !contract.RequestedTrancheSupported {
		t.Fatalf("requested tranche should be supported: %+v", contract)
	}
	if contract.Status != "supported-unverified" {
		t.Fatalf("unexpected contract status: %s", contract.Status)
	}
	if !contract.RejectsUnknownFlags || !contract.RejectsDuplicateFlags || !contract.RejectsEmptyValues || !contract.RejectsMalformedTrancheIDs || !contract.RejectsPositionalArgs {
		t.Fatalf("negative parsing protections missing: %+v", contract)
	}
	if !contract.OutputRequiresExplicitStagingRoot || contract.CanonicalLiveRootForbiddenPrefix != liveEvidenceRootPrefix {
		t.Fatalf("output root contract mismatch: %+v", contract)
	}
	if !contract.UnsupportedTrancheFailClosed {
		t.Fatalf("unsupported tranche must fail closed: %+v", contract)
	}
	if len(contract.SupportedTrancheIDs) != 9 {
		t.Fatalf("supported tranche ids changed: %v", contract.SupportedTrancheIDs)
	}
}

func TestObserveRevocationTimingEnforcesAckToDenyBound(t *testing.T) {
	t.Parallel()
	started := time.Date(2026, time.September, 5, 10, 0, 0, 0, time.UTC)
	acknowledged := started.Add(40 * time.Millisecond)
	denied := acknowledged.Add(75 * time.Millisecond)

	observed, err := observeRevocationTiming(started, acknowledged, denied, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("observeRevocationTiming() error = %v", err)
	}
	if observed["ack_to_deny_ms"] != int64(75) || observed["revoke_to_deny_ms"] != int64(115) || observed["within_bound"] != true {
		t.Fatalf("unexpected observation: %+v", observed)
	}
}

func TestObserveRevocationTimingRejectsExceededAndInvalidWindows(t *testing.T) {
	t.Parallel()
	started := time.Date(2026, time.September, 5, 10, 0, 0, 0, time.UTC)

	observed, err := observeRevocationTiming(started, started.Add(10*time.Millisecond), started.Add(211*time.Millisecond), 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "exceeded bound") {
		t.Fatalf("expected exceeded bound error, got observation=%+v error=%v", observed, err)
	}
	if observed["within_bound"] != false {
		t.Fatalf("exceeded observation must remain explicit: %+v", observed)
	}

	if _, err := observeRevocationTiming(started, started.Add(-time.Millisecond), started, 200*time.Millisecond); err == nil || !strings.Contains(err.Error(), "order is invalid") {
		t.Fatalf("expected invalid order rejection, got %v", err)
	}
	if _, err := observeRevocationTiming(started, started, started, 0); err == nil || !strings.Contains(err.Error(), "must be positive") {
		t.Fatalf("expected invalid bound rejection, got %v", err)
	}
}

func TestMatchingJSONLineAllRequiresEveryTelemetryCorrelation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "telemetry.jsonl")
	data := strings.Join([]string{
		`{"decision_id":"deny-1","connection_id":"other","event":"access-revoked"}`,
		`{"decision_id":"deny-1","connection_id":"stream-1","event":"operation-authorized"}`,
		`{"decision_id":"deny-1","connection_id":"stream-1","event":"access-revoked"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	matched := matchingJSONLineAll(path, []string{"deny-1", "stream-1", "access-revoked"})
	if !strings.Contains(string(matched), `"event":"access-revoked"`) {
		t.Fatalf("specific PEP terminal event was not selected: %s", matched)
	}
	if matched := matchingJSONLineAll(path, []string{"deny-1", "missing"}); matched != nil {
		t.Fatalf("partial correlation must not pass: %s", matched)
	}
}

func loadDispatchNegativeFixture(t *testing.T) dispatchNegativeFixture {
	t.Helper()
	path := filepath.Join("..", "..", "fixtures", "tranche-005", "dispatch-negative.fixture.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fixture dispatchNegativeFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return fixture
}
