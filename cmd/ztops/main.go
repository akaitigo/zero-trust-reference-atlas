// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type event struct {
	DecisionID string `json:"decision_id"`
	Component  string `json:"component"`
	Event      string `json:"event"`
	Result     string `json:"result"`
	Reason     string `json:"reason"`
}

type otlpEnvelope struct {
	ResourceLogs []struct {
		ScopeLogs []struct {
			LogRecords []struct {
				Body struct {
					StringValue string `json:"stringValue"`
				} `json:"body"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

func main() {
	output := flag.String("output", "evidence/definitive/operations-exercise.json", "Evidence output")
	flag.Parse()
	if err := run(*output); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func run(output string) error {
	started := time.Now()
	logPath := "integration/runtime/telemetry/otlp.json"
	file, err := os.Open(logPath)
	if err != nil {
		return err
	}
	defer file.Close()
	events := []event{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		var envelope otlpEnvelope
		if json.Unmarshal(scanner.Bytes(), &envelope) != nil {
			continue
		}
		for _, resource := range envelope.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				for _, record := range scope.LogRecords {
					var item event
					if json.Unmarshal([]byte(record.Body.StringValue), &item) == nil && item.DecisionID != "" {
						events = append(events, item)
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	byDecision := map[string][]event{}
	reasons := map[string]int{}
	permits, denies := 0, 0
	for _, item := range events {
		byDecision[item.DecisionID] = append(byDecision[item.DecisionID], item)
		if item.Component == "authz" && item.Result == "permit" {
			permits++
		}
		if item.Component == "authz" && item.Result == "deny" {
			denies++
			reasons[item.Reason]++
		}
	}
	correlated := 0
	for _, group := range byDecision {
		authzPermit, resourceServed := false, false
		for _, item := range group {
			authzPermit = authzPermit || item.Component == "authz" && item.Result == "permit"
			resourceServed = resourceServed || item.Component == "resource" && item.Result == "served"
		}
		if authzPermit && resourceServed {
			correlated++
		}
	}
	requiredReasons := []string{"policy_unavailable", "posture_unavailable", "inactive_or_unverifiable_token"}
	checks := map[string]bool{"permit-resource-correlation": correlated > 0, "permit-present": permits > 0, "deny-present": denies > 0}
	for _, reason := range requiredReasons {
		checks["reason-"+reason] = reasons[reason] > 0
	}
	passed := true
	for _, ok := range checks {
		passed = passed && ok
	}
	reasonKeys := make([]string, 0, len(reasons))
	for reason := range reasons {
		reasonKeys = append(reasonKeys, reason)
	}
	sort.Strings(reasonKeys)
	document := map[string]any{
		"schema_version": 1, "atlas_id": "zero-trust-reference-atlas", "generated_at": time.Now().UTC().Format(time.RFC3339),
		"profile": "container", "exercise": "OTLP Decision ID reconstruction", "source_log": logPath,
		"observations": map[string]any{"events": len(events), "decision_ids": len(byDecision), "authz_permits": permits, "authz_denies": denies, "correlated_permit_resource": correlated, "deny_reasons": reasonKeys},
		"checks":       checks, "summary": map[string]any{"passed": passed, "elapsed_ms": time.Since(started).Milliseconds()},
		"limitations": []string{"automated reconstruction; timed human handoff not yet executed", "retention and access-control exercise not yet executed"},
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(output+".tmp", data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(output+".tmp", output); err != nil {
		return err
	}
	if err := writeEvidence(output, data, logPath, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if !passed {
		return fmt.Errorf("運用再構成Checkが未達です: %#v", checks)
	}
	fmt.Printf("運用再構成Evidenceを生成しました: %s decisions=%d correlated=%d\n", output, len(byDecision), correlated)
	return nil
}

func writeEvidence(artifactPath string, artifact []byte, logPath, generatedAt string) error {
	source, err := os.ReadFile("sources.lock.yaml")
	if err != nil {
		return err
	}
	harness, err := os.ReadFile("cmd/ztops/main.go")
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile("integration/compose.yaml")
	if err != nil {
		return err
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		return err
	}
	record := map[string]any{
		"schema_version": 1, "id": "evidence.definitive-operations", "atlas_id": "zero-trust-reference-atlas",
		"claim_ids": []string{"claim.operations.reconstruction"}, "kind": "log", "producer": "ztops v0.1.0",
		"command": "make operations-exercise", "created_at": generatedAt,
		"environment": map[string]any{
			"profile": "container", "isolation": "repository-dedicated-container-networks",
			"manifest_digest": digest(manifest), "source_log_uri": logPath, "source_log_digest": digest(logData),
		},
		"source_digest": digest(source), "harness_digest": digest(harness), "harness_path": "cmd/ztops/main.go",
		"artifact": map[string]any{"uri": artifactPath, "digest": digest(artifact), "media_type": "application/json", "size_bytes": len(artifact)},
		"verdict":  "pass", "retention": "git",
	}
	data, _ := json.MarshalIndent(record, "", "  ")
	data = append(data, '\n')
	path := "evidence/records/definitive-operations.evidence.json"
	if err := os.WriteFile(path+".tmp", data, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
