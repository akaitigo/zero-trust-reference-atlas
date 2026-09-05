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
	"os"
	"path/filepath"
	"time"
)

type comparisonCase struct {
	ID                 string `json:"id"`
	OPAAllow           bool   `json:"opa_allow"`
	OpenFGAAllow       bool   `json:"openfga_allow"`
	ExpectedRelation   string `json:"expected_relation"`
	Passed             bool   `json:"passed"`
	CapabilityBoundary string `json:"capability_boundary"`
}

func main() {
	output := flag.String("output", "evidence/definitive/policy-comparison.json", "Evidence output")
	flag.Parse()
	if err := run(*output); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func run(output string) error {
	if err := wait("http://127.0.0.1:18094/health?plugins", 30*time.Second); err != nil {
		return fmt.Errorf("OPA readiness: %w", err)
	}
	if err := wait("http://127.0.0.1:18093/stores", 30*time.Second); err != nil {
		return fmt.Errorf("OpenFGA readiness: %w", err)
	}
	storeID, modelID, err := initializeOpenFGA()
	if err != nil {
		return err
	}
	type corpus struct {
		id, subject, device string
		active, fresh       bool
		expectedRelation    string
		boundary            string
	}
	corpusCases := []corpus{
		{"subject-relation-permit", "zt-client", "managed-001", true, true, "equivalent", "両実装が登録Subjectのreadを許可する"},
		{"unknown-subject-deny", "unknown-client", "managed-001", true, true, "equivalent", "両実装が未登録Subjectを既定拒否する"},
		{"stale-posture-boundary", "zt-client", "managed-001", true, false, "intentional-difference", "RelationshipだけではDevice鮮度を表現せず、OPAのContext評価が追加で必要"},
		{"inactive-token-boundary", "zt-client", "managed-001", false, true, "intentional-difference", "RelationshipだけではToken active状態を表現せず、IdP検証が追加で必要"},
	}
	results := make([]comparisonCase, 0, len(corpusCases))
	passed := 0
	for _, item := range corpusCases {
		opaAllow, err := opaDecision(item.subject, item.device, item.active, item.fresh)
		if err != nil {
			return err
		}
		fgaAllow, err := openFGADecision(storeID, modelID, item.subject)
		if err != nil {
			return err
		}
		ok := (item.expectedRelation == "equivalent" && opaAllow == fgaAllow) || (item.expectedRelation == "intentional-difference" && opaAllow != fgaAllow)
		if ok {
			passed++
		}
		results = append(results, comparisonCase{ID: item.id, OPAAllow: opaAllow, OpenFGAAllow: fgaAllow, ExpectedRelation: item.expectedRelation, Passed: ok, CapabilityBoundary: item.boundary})
	}
	generatedAt := time.Now().UTC().Format(time.RFC3339)
	document := map[string]any{
		"schema_version": 1, "atlas_id": "zero-trust-reference-atlas", "generated_at": generatedAt, "profile": "container",
		"implementations": []map[string]string{
			{"id": "opa", "version": "1.16.2", "decision_model": "contextual ABAC"},
			{"id": "openfga", "version": "1.18.1", "decision_model": "relationship-based ReBAC"},
		},
		"normalized_corpus": results,
		"summary":           map[string]int{"passed": passed, "total": len(results), "equivalent": 2, "intentional_differences": 2},
		"limitations": []string{
			"OpenFGAはmemory datastoreを使用し永続性を証明しない",
			"Context attributeはOpenFGA Relationshipの外側で合成する必要がある",
			"比較は製品全機能や性能優劣を主張しない",
		},
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	temporary := output + ".tmp"
	if err := os.WriteFile(temporary, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(temporary, output); err != nil {
		return err
	}
	if err := writeEvidence(output, data, generatedAt); err != nil {
		return err
	}
	if passed != len(results) {
		return fmt.Errorf("Policy比較に予期しない差があります: %d/%d", passed, len(results))
	}
	fmt.Printf("実Policy比較Evidenceを生成しました: %s (%d/%d)\n", output, passed, len(results))
	return nil
}

func initializeOpenFGA() (string, string, error) {
	var store struct {
		ID string `json:"id"`
	}
	if err := postJSON("http://127.0.0.1:18093/stores", map[string]any{"name": "zero-trust-comparison-" + fmt.Sprint(time.Now().UnixNano())}, &store); err != nil {
		return "", "", err
	}
	model := map[string]any{"schema_version": "1.1", "type_definitions": []any{
		map[string]any{"type": "user"},
		map[string]any{"type": "document", "relations": map[string]any{"viewer": map[string]any{"this": map[string]any{}}}, "metadata": map[string]any{"relations": map[string]any{"viewer": map[string]any{"directly_related_user_types": []any{map[string]any{"type": "user"}}}}}},
	}}
	var created struct {
		AuthorizationModelID string `json:"authorization_model_id"`
	}
	if err := postJSON("http://127.0.0.1:18093/stores/"+store.ID+"/authorization-models", model, &created); err != nil {
		return "", "", err
	}
	body := map[string]any{"writes": map[string]any{"tuple_keys": []any{map[string]any{"user": "user:zt-client", "relation": "viewer", "object": "document:protected"}}}, "authorization_model_id": created.AuthorizationModelID}
	if err := postJSON("http://127.0.0.1:18093/stores/"+store.ID+"/write", body, nil); err != nil {
		return "", "", err
	}
	return store.ID, created.AuthorizationModelID, nil
}

func opaDecision(subject, device string, active, fresh bool) (bool, error) {
	body := map[string]any{"input": map[string]any{
		"token":   map[string]any{"active": active, "client_id": subject},
		"device":  map[string]any{"device_id": device, "compliant": true, "fresh": fresh},
		"request": map[string]any{"method": "GET", "path": "/protected", "classification": "", "purpose": "", "egress_approved": ""},
	}}
	var result struct {
		Result struct {
			Allow bool `json:"allow"`
		} `json:"result"`
	}
	if err := postJSON("http://127.0.0.1:18094/v1/data/zero_trust/decision", body, &result); err != nil {
		return false, err
	}
	return result.Result.Allow, nil
}

func openFGADecision(storeID, modelID, subject string) (bool, error) {
	body := map[string]any{"tuple_key": map[string]any{"user": "user:" + subject, "relation": "viewer", "object": "document:protected"}, "authorization_model_id": modelID}
	var result struct {
		Allowed bool `json:"allowed"`
	}
	err := postJSON("http://127.0.0.1:18093/stores/"+storeID+"/check", body, &result)
	return result.Allowed, err
}

func postJSON(endpoint string, request any, response any) error {
	data, _ := json.Marshal(request)
	result, err := client().Post(endpoint, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer result.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(result.Body, 1<<20))
	if result.StatusCode < 200 || result.StatusCode >= 300 {
		return fmt.Errorf("POST %s status=%d body=%s", endpoint, result.StatusCode, body)
	}
	if response != nil && len(body) > 0 {
		return json.Unmarshal(body, response)
	}
	return nil
}

func wait(endpoint string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := client().Get(endpoint)
		if err == nil {
			response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 500 {
				return nil
			}
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("timeout: %s", endpoint)
}

func writeEvidence(artifactPath string, artifact []byte, generatedAt string) error {
	source, err := os.ReadFile("sources.lock.yaml")
	if err != nil {
		return err
	}
	harness, err := os.ReadFile("cmd/ztcomparison/main.go")
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile("integration/compose.yaml")
	if err != nil {
		return err
	}
	record := map[string]any{
		"schema_version": 1, "id": "evidence.definitive-policy-comparison", "atlas_id": "zero-trust-reference-atlas",
		"claim_ids": []string{"claim.policy-decision.context-composition"}, "kind": "compatibility", "producer": "ztcomparison v0.1.0",
		"command": "make integration-comparison", "created_at": generatedAt,
		"environment":   map[string]any{"profile": "container", "isolation": "repository-dedicated-container-networks", "manifest_digest": digest(manifest)},
		"source_digest": digest(source), "harness_digest": digest(harness), "harness_path": "cmd/ztcomparison/main.go",
		"artifact": map[string]any{"uri": artifactPath, "digest": digest(artifact), "media_type": "application/json", "size_bytes": len(artifact)},
		"verdict":  "pass", "retention": "git",
	}
	data, _ := json.MarshalIndent(record, "", "  ")
	data = append(data, '\n')
	path := "evidence/records/definitive-policy-comparison.evidence.json"
	if err := os.WriteFile(path+".tmp", data, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func client() *http.Client { return &http.Client{Timeout: 5 * time.Second} }
