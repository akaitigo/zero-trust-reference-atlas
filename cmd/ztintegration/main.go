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
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type scenarioResult struct {
	ID                    string `json:"id"`
	Passed                bool   `json:"passed"`
	ExpectedStatus        int    `json:"expected_status,omitempty"`
	ActualStatus          int    `json:"actual_status,omitempty"`
	Oracle                string `json:"oracle"`
	DurationMS            int64  `json:"duration_ms"`
	Attempts              int    `json:"attempts"`
	Retries               int    `json:"retries"`
	TokenFingerprint      string `json:"token_fingerprint,omitempty"`
	DecisionID            string `json:"decision_id,omitempty"`
	DecisionReason        string `json:"decision_reason,omitempty"`
	TelemetryExpectation  string `json:"telemetry_expectation"`
	DecisionLogObserved   bool   `json:"decision_log_observed"`
	DecisionTraceObserved bool   `json:"decision_trace_observed"`
}

type report struct {
	SchemaVersion    int                        `json:"schema_version"`
	AtlasID          string                     `json:"atlas_id"`
	GeneratedAt      string                     `json:"generated_at"`
	Profile          string                     `json:"profile"`
	Isolation        map[string]any             `json:"isolation"`
	Components       []map[string]string        `json:"components"`
	ConfigDigests    map[string]string          `json:"config_digests"`
	RuntimeArtifacts map[string]runtimeArtifact `json:"runtime_artifacts"`
	Scenarios        []scenarioResult           `json:"scenarios"`
	Summary          map[string]int             `json:"summary"`
}

type runtimeArtifact struct {
	Digest      string `json:"digest"`
	SizeBytes   int    `json:"size_bytes"`
	RecordCount int    `json:"record_count,omitempty"`
}

func main() {
	compose := flag.String("compose", "integration/compose.yaml", "Compose manifest")
	output := flag.String("output", "evidence/definitive/integration-scenarios.json", "Evidence output")
	flag.Parse()
	if err := run(*compose, *output); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func run(compose, output string) error {
	runStarted := time.Now().UTC()
	if err := waitStatus("http://127.0.0.1:18091/realms/zero-trust/.well-known/openid-configuration", http.StatusOK, 90*time.Second); err != nil {
		return fmt.Errorf("Keycloak readiness: %w", err)
	}
	if err := waitStatus("http://127.0.0.1:18092/health", http.StatusNoContent, 30*time.Second); err != nil {
		return fmt.Errorf("posture readiness: %w", err)
	}
	if err := waitStatus("http://127.0.0.1:18090/protected", http.StatusForbidden, 60*time.Second); err != nil {
		return fmt.Errorf("OPA Envoy lane readiness: %w", err)
	}
	if err := waitStatus("http://127.0.0.1:18095/protected", http.StatusForbidden, 60*time.Second); err != nil {
		return fmt.Errorf("OpenFGA Envoy lane readiness: %w", err)
	}
	token, err := clientToken()
	if err != nil {
		return err
	}
	results := make([]scenarioResult, 0, 22)
	results = append(results, requestScenario("normal", token, "managed-001", http.StatusOK, "実OIDC token、fresh posture、OPA permitをEnvoyがmTLS Resourceへ強制する"))
	results = append(results, requestScenarioAt("openfga-reference-path", "http://127.0.0.1:18095", token, "managed-001", http.StatusOK, "実OIDC tokenとPostureをOpenFGA relationship decisionへ合成し第二Envoy laneで強制する"))
	wrongClientToken, err := clientTokenFor("zt-introspector", "lab-introspector-only")
	if err != nil {
		return err
	}
	results = append(results, requestScenario("wrong-client-identity", wrongClientToken, "managed-001", http.StatusForbidden, "activeでも許可対象Client identityに結合されないCredentialはPolicyで拒否する"))
	results = append(results, requestScenario("token-theft-replay", token, "stolen-device", http.StatusForbidden, "同じBearer tokenを未登録Deviceから再利用してもPosture bindingで拒否する"))
	results = append(results, headerSpoofScenario(token))
	results = append(results, requestScenarioMethod("policy-method-boundary", token, "managed-001", http.MethodPost, "/protected", nil, http.StatusForbidden, "許可Policyの対象外methodはactive tokenでもdefault denyする"))

	results = append(results, postureAdminDeniedScenario())
	if _, err := postWithBearer("http://127.0.0.1:18092/admin/stale", "lab-posture-admin-only"); err != nil {
		return err
	}
	results = append(results, requestScenario("stale-posture", token, "managed-001", http.StatusForbidden, "同じTokenでも古いDevice postureを拒否する"))
	if _, err := postWithBearer("http://127.0.0.1:18092/admin/fresh", "lab-posture-admin-only"); err != nil {
		return err
	}
	if err := composeCommand(compose, "stop", "posture"); err != nil {
		return err
	}
	results = append(results, requestScenario("posture-outage", token, "managed-001", http.StatusForbidden, "Posture PIP停止時は推測済み状態を再利用せずfail closedする"))
	if err := composeCommand(compose, "start", "posture"); err != nil {
		return err
	}
	if err := waitStatus("http://127.0.0.1:18092/health", http.StatusNoContent, 30*time.Second); err != nil {
		return fmt.Errorf("posture recovery: %w", err)
	}

	if err := composeCommand(compose, "stop", "opa"); err != nil {
		return err
	}
	results = append(results, requestScenario("policy-outage", token, "managed-001", http.StatusForbidden, "OPA停止時にEnvoy ext_authz chainがfail closedする"))
	if err := composeCommand(compose, "start", "opa"); err != nil {
		return err
	}
	time.Sleep(time.Second)
	if err := composeCommand(compose, "stop", "openfga"); err != nil {
		return err
	}
	results = append(results, requestScenarioAt("openfga-policy-outage", "http://127.0.0.1:18095", token, "managed-001", http.StatusForbidden, "OpenFGA停止時に第二Envoy ext_authz laneがfail closedする"))
	if err := composeCommand(compose, "start", "openfga"); err != nil {
		return err
	}
	if err := waitStatus("http://127.0.0.1:18093/stores", http.StatusOK, 30*time.Second); err != nil {
		return fmt.Errorf("OpenFGA recovery: %w", err)
	}
	if err := composeCommand(compose, "restart", "authz-openfga"); err != nil {
		return err
	}
	if err := waitStatus("http://127.0.0.1:18095/protected", http.StatusForbidden, 30*time.Second); err != nil {
		return fmt.Errorf("OpenFGA Envoy lane recovery: %w", err)
	}

	results = append(results, networkBypass(compose))
	results = append(results, credentialRotation(compose, token))
	if err := revokeToken(token); err != nil {
		return err
	}
	results = append(results, requestScenario("rfc7009-token-revocation", token, "managed-001", http.StatusForbidden, "実IdPのRFC 7009 revocation endpointでaccess tokenを失効しintrospection inactiveをPEPへ伝播する"))
	tokenForClientDisable, err := clientToken()
	if err != nil {
		return err
	}
	if err := setClientEnabled(false); err != nil {
		return err
	}
	results = append(results, requestScenario("revocation-propagation", tokenForClientDisable, "managed-001", http.StatusForbidden, "IdPでClientを失効するとintrospection経由で既存Tokenを拒否する"))
	if err := setClientEnabled(true); err != nil {
		return err
	}
	newToken, err := clientToken()
	if err != nil {
		return err
	}
	results = append(results, requestScenario("recovery", newToken, "managed-001", http.StatusOK, "PolicyとIdentityを復旧後、新規Tokenとfresh decisionだけを許可する"))

	if err := composeCommand(compose, "stop", "keycloak"); err != nil {
		return err
	}
	results = append(results, requestScenario("idp-outage", newToken, "managed-001", http.StatusForbidden, "実IdP停止中は既存Bearerを自己申告だけで許可せずintrospection failureで拒否する"))
	if err := composeCommand(compose, "start", "keycloak"); err != nil {
		return err
	}
	if err := waitStatus("http://127.0.0.1:18091/realms/zero-trust/.well-known/openid-configuration", http.StatusOK, 90*time.Second); err != nil {
		return fmt.Errorf("Keycloak recovery: %w", err)
	}
	recoveredToken, err := clientToken()
	if err != nil {
		return err
	}
	results = append(results, requestScenario("idp-recovery", recoveredToken, "managed-001", http.StatusOK, "IdP復旧後は新規発行Tokenのfresh introspectionだけを許可する"))

	if err := composeCommand(compose, "stop", "otel"); err != nil {
		return err
	}
	telemetryOutage := requestScenario("telemetry-outage-deny", recoveredToken, "unknown-device", http.StatusForbidden, "Telemetry Collector停止中も未知Deviceの拒否を迂回しない")
	telemetryOutage.TelemetryExpectation = "collector-unavailable"
	results = append(results, telemetryOutage)
	if err := composeCommand(compose, "start", "otel"); err != nil {
		return err
	}
	time.Sleep(time.Second)
	results = append(results, requestScenario("telemetry-recovery", recoveredToken, "managed-001", http.StatusOK, "Collector復旧後もfresh decisionを経由しOTLP exportを再開する"))

	if err := composeCommand(compose, "stop", "keycloak", "opa"); err != nil {
		return err
	}
	results = append(results, requestScenario("offline-default-deny", recoveredToken, "managed-001", http.StatusForbidden, "IdentityとPolicy control planeの同時停止時に既存Credentialを推測で許可せずdefault denyする"))
	if err := composeCommand(compose, "start", "keycloak", "opa"); err != nil {
		return err
	}
	if err := waitStatus("http://127.0.0.1:18091/realms/zero-trust/.well-known/openid-configuration", http.StatusOK, 90*time.Second); err != nil {
		return fmt.Errorf("offline recovery: %w", err)
	}
	time.Sleep(time.Second)
	offlineRecoveredToken, err := clientToken()
	if err != nil {
		return err
	}
	results = append(results, requestScenario("offline-recovery", offlineRecoveredToken, "managed-001", http.StatusOK, "IdentityとPolicy control plane復旧後は新規Tokenとfresh decisionでのみ再開する"))

	digests, err := configDigests([]string{
		compose,
		"integration/keycloak/realm.json",
		"integration/opa/zero_trust.rego",
		"integration/envoy/envoy.yaml",
		"integration/envoy/envoy-openfga.yaml",
		"integration/otel/collector.yaml",
	})
	if err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	if err := bindDecisionTelemetry(results, "integration/runtime/telemetry/otlp.json", "integration/runtime/telemetry/otlp-traces.json"); err != nil {
		return err
	}
	runtimeArtifacts, err := runtimeArtifactMetadata(map[string]string{
		"workload_ca":       "integration/runtime/pki/ca.crt",
		"envoy_identity":    "integration/runtime/pki/envoy.crt",
		"resource_identity": "integration/runtime/pki/resource.crt",
		"otel_log":          "integration/runtime/telemetry/otlp.json",
		"otel_trace":        "integration/runtime/telemetry/otlp-traces.json",
		"otel_metric":       "integration/runtime/telemetry/otlp-metrics.json",
	})
	if err != nil {
		return err
	}
	passed := 0
	for _, item := range results {
		if item.Passed {
			passed++
		}
	}
	completedAt := time.Now().UTC()
	generatedAt := completedAt.Format(time.RFC3339)
	document := report{
		SchemaVersion: 1,
		AtlasID:       "zero-trust-reference-atlas",
		GeneratedAt:   generatedAt,
		Profile:       "container",
		Isolation: map[string]any{
			"compose_project":              "zero-trust-definitive-lab",
			"external_targets":             false,
			"synthetic_data_only":          true,
			"protected_resource_published": false,
		},
		Components: []map[string]string{
			{"id": "keycloak", "version": "26.7.2", "role": "oidc-oauth-idp"},
			{"id": "opa", "version": "1.16.2", "role": "policy-engine"},
			{"id": "openfga", "version": "1.18.1", "role": "comparison-policy-engine"},
			{"id": "envoy", "version": "1.39.0", "role": "enforcement-proxy"},
			{"id": "otel", "version": "0.159.0", "role": "telemetry"},
			{"id": "x509-spiffe-uri", "version": "go1.26", "role": "workload-identity"},
		},
		ConfigDigests:    digests,
		RuntimeArtifacts: runtimeArtifacts,
		Scenarios:        results,
		Summary:          map[string]int{"passed": passed, "total": len(results)},
	}
	document.Isolation["run_started_at"] = runStarted.Format(time.RFC3339)
	document.Isolation["run_completed_at"] = completedAt.Format(time.RFC3339)
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if passed != len(results) {
		failurePath := filepath.Join("evidence", "history", "failed-runs", "integration-scenarios-"+fileTimestamp(completedAt)+".json")
		if err := writeAtomic(failurePath, data); err != nil {
			return err
		}
		fmt.Printf("実統合Scenario失敗Evidenceを分離保存しました: %s (%d/%d)\n", failurePath, passed, len(results))
		return fmt.Errorf("Scenarioに失敗があります: passed=%d total=%d", passed, len(results))
	}
	if err := archiveFailedOutput(output); err != nil {
		return err
	}
	if err := writeAtomic(output, data); err != nil {
		return err
	}
	if err := writeEvidenceRecord(output, data, compose, generatedAt); err != nil {
		return err
	}
	fmt.Printf("実統合Scenario Evidenceを生成しました: %s (%d/%d)\n", output, passed, len(results))
	return nil
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func archiveFailedOutput(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var existing report
	if json.Unmarshal(data, &existing) != nil || existing.Summary["passed"] == existing.Summary["total"] {
		return nil
	}
	when, err := time.Parse(time.RFC3339, existing.GeneratedAt)
	if err != nil {
		return fmt.Errorf("既存失敗Evidenceのgenerated_atが不正です: %w", err)
	}
	failurePath := filepath.Join("evidence", "history", "failed-runs", "integration-scenarios-"+fileTimestamp(when)+".json")
	return writeAtomic(failurePath, data)
}

func fileTimestamp(value time.Time) string {
	return value.UTC().Format("20060102T150405Z")
}

func requestScenario(id, token, device string, expected int, oracle string) scenarioResult {
	return requestScenarioAt(id, "http://127.0.0.1:18090", token, device, expected, oracle)
}

func requestScenarioAt(id, endpoint, token, device string, expected int, oracle string) scenarioResult {
	return requestScenarioMethodAt(id, endpoint, token, device, http.MethodGet, "/protected", nil, expected, oracle)
}

func requestScenarioMethod(id, token, device, method, path string, headers map[string]string, expected int, oracle string) scenarioResult {
	return requestScenarioMethodAt(id, "http://127.0.0.1:18090", token, device, method, path, headers, expected, oracle)
}

func requestScenarioMethodAt(id, endpoint, token, device, method, path string, headers map[string]string, expected int, oracle string) scenarioResult {
	started := time.Now()
	req, _ := http.NewRequest(method, endpoint+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-device-id", device)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	response, err := httpClient().Do(req)
	actual := 0
	decisionID, reason := "", ""
	if err == nil {
		actual = response.StatusCode
		decisionID = response.Header.Get("x-zt-decision-id")
		reason = response.Header.Get("x-zt-reason")
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		response.Body.Close()
		if actual >= 200 && actual < 300 {
			var resource struct {
				DecisionID     string `json:"decision_id"`
				DecisionReason string `json:"decision_reason"`
			}
			if json.Unmarshal(body, &resource) == nil {
				if decisionID == "" {
					decisionID = resource.DecisionID
				}
				if reason == "" {
					reason = resource.DecisionReason
				}
			}
		}
	}
	return scenarioResult{
		ID: id, Passed: err == nil && actual == expected, ExpectedStatus: expected, ActualStatus: actual,
		Oracle: oracle, DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0,
		TokenFingerprint: tokenFingerprint(token), DecisionID: decisionID, DecisionReason: reason,
		TelemetryExpectation: "decision-bound",
	}
}

func headerSpoofScenario(token string) scenarioResult {
	forgedDecision := "attacker-forged-decision"
	result := requestScenarioMethod(
		"decision-header-spoof", token, "managed-001", http.MethodGet, "/protected",
		map[string]string{"x-zt-subject": "attacker", "x-zt-decision-id": forgedDecision, "x-zt-reason": "forged-permit", "x-zt-trace-id": strings.Repeat("0", 32), "x-zt-authz-span-id": strings.Repeat("0", 16)},
		http.StatusOK,
		"Clientが偽造したIdentity/Decision/Trace headerをEnvoy ext_authz結果で置換しResourceへ流用しない",
	)
	result.Passed = result.Passed && result.DecisionID != "" && result.DecisionID != forgedDecision && result.DecisionReason == "policy_satisfied"
	return result
}

func postureAdminDeniedScenario() scenarioResult {
	started := time.Now()
	response, err := httpClient().Post("http://127.0.0.1:18092/admin/stale", "application/json", nil)
	actual := 0
	if err == nil {
		actual = response.StatusCode
		io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		response.Body.Close()
	}
	return scenarioResult{
		ID: "control-plane-low-privilege", Passed: err == nil && actual == http.StatusUnauthorized,
		ExpectedStatus: http.StatusUnauthorized, ActualStatus: actual,
		Oracle:     "Posture control planeの状態変更は管理Credentialなしでは拒否し、data plane状態を変更しない",
		DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0, TelemetryExpectation: "control-plane-log",
	}
}

func networkBypass(compose string) scenarioResult {
	started := time.Now()
	err := composeCommand(compose, "exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "https://resource:8443/protected")
	return scenarioResult{
		ID: "network-bypass", Passed: err != nil,
		Oracle:     "edge/control Networkのrunnerからprotected Network限定Resourceを名前解決・接続できない",
		DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0, TelemetryExpectation: "network-isolation",
	}
}

func credentialRotation(compose, token string) scenarioResult {
	started := time.Now()
	command := exec.Command("go", "run", "./cmd/ztpki", "--output", "integration/runtime/pki", "--validity", "30m")
	command.Stdout, command.Stderr = io.Discard, io.Discard
	if err := command.Run(); err != nil {
		return scenarioResult{ID: "credential-rotation", Passed: false, Oracle: "短命Workload credentialを再発行し旧Processを再読込する", DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0, TelemetryExpectation: "decision-bound"}
	}
	if err := composeCommand(compose, "restart", "resource", "envoy", "envoy-openfga"); err != nil {
		return scenarioResult{ID: "credential-rotation", Passed: false, Oracle: "短命Workload credentialを再発行し旧Processを再読込する", DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0, TelemetryExpectation: "decision-bound"}
	}
	if err := waitStatus("http://127.0.0.1:18090/protected", http.StatusForbidden, 30*time.Second); err != nil {
		return scenarioResult{ID: "credential-rotation", Passed: false, Oracle: "短命Workload credentialを再発行し旧Processを再読込する", DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0, TelemetryExpectation: "decision-bound"}
	}
	if err := waitStatus("http://127.0.0.1:18095/protected", http.StatusForbidden, 30*time.Second); err != nil {
		return scenarioResult{ID: "credential-rotation", Passed: false, Oracle: "短命Workload credentialを再発行し旧Processを再読込する", DurationMS: time.Since(started).Milliseconds(), Attempts: 1, Retries: 0, TelemetryExpectation: "decision-bound"}
	}
	result := requestScenario("credential-rotation", token, "managed-001", http.StatusOK, "SPIFFE URI付きX.509 credentialを再発行しResource/Envoy再読込後もmTLS identityを検証する")
	result.DurationMS = time.Since(started).Milliseconds()
	return result
}

func clientToken() (string, error) {
	return clientTokenFor("zt-client", "lab-client-only")
}

func clientTokenFor(clientID, clientSecret string) (string, error) {
	values := "grant_type=client_credentials&client_id=" + url.QueryEscape(clientID) + "&client_secret=" + url.QueryEscape(clientSecret)
	body, err := post("http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/token", "application/x-www-form-urlencoded", values)
	if err != nil {
		return "", err
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.AccessToken == "" {
		return "", fmt.Errorf("client tokenを取得できません: %w", err)
	}
	return result.AccessToken, nil
}

func revokeToken(token string) error {
	values := "token=" + url.QueryEscape(token) + "&token_type_hint=access_token"
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/revoke", strings.NewReader(values))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("zt-client", "lab-client-only")
	response, err := httpClient().Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("RFC 7009 revocation status=%d", response.StatusCode)
	}
	return nil
}

func adminToken() (string, error) {
	values := "grant_type=password&client_id=admin-cli&username=lab-admin&password=lab-admin-only"
	body, err := post("http://127.0.0.1:18091/realms/master/protocol/openid-connect/token", "application/x-www-form-urlencoded", values)
	if err != nil {
		return "", err
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.AccessToken == "" {
		return "", fmt.Errorf("admin tokenを取得できません: %w", err)
	}
	return result.AccessToken, nil
}

func setClientEnabled(enabled bool) error {
	token, err := adminToken()
	if err != nil {
		return err
	}
	endpoint := "http://127.0.0.1:18091/admin/realms/zero-trust/clients?clientId=zt-client"
	req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := httpClient().Do(req)
	if err != nil {
		return err
	}
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("client lookup status=%d", response.StatusCode)
	}
	var clients []map[string]any
	if err := json.Unmarshal(data, &clients); err != nil || len(clients) != 1 {
		return fmt.Errorf("zt-client representationが一意ではありません")
	}
	id, _ := clients[0]["id"].(string)
	clients[0]["enabled"] = enabled
	payload, _ := json.Marshal(clients[0])
	req, _ = http.NewRequest(http.MethodPut, "http://127.0.0.1:18091/admin/realms/zero-trust/clients/"+id, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response, err = httpClient().Do(req)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("client update status=%d", response.StatusCode)
	}
	return nil
}

func post(endpoint, contentType, value string) ([]byte, error) {
	response, err := httpClient().Post(endpoint, contentType, strings.NewReader(value))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("POST %s status=%d", endpoint, response.StatusCode)
	}
	return data, nil
}

func postWithBearer(endpoint, token string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("POST %s status=%d", endpoint, response.StatusCode)
	}
	return data, nil
}

func tokenFingerprint(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func bindDecisionTelemetry(results []scenarioResult, logPath, tracePath string) error {
	logs, err := os.ReadFile(logPath)
	if err != nil {
		return fmt.Errorf("decision log artifact: %w", err)
	}
	traces, err := os.ReadFile(tracePath)
	if err != nil {
		return fmt.Errorf("decision trace artifact: %w", err)
	}
	for index := range results {
		result := &results[index]
		if result.DecisionID == "" {
			continue
		}
		needle := []byte(result.DecisionID)
		result.DecisionLogObserved = bytes.Contains(logs, needle)
		result.DecisionTraceObserved = bytes.Contains(traces, needle)
		if result.TelemetryExpectation == "decision-bound" && (!result.DecisionLogObserved || !result.DecisionTraceObserved) {
			result.Passed = false
		}
	}
	return nil
}

func waitStatus(endpoint string, expected int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := httpClient().Get(endpoint)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == expected {
				return nil
			}
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("timeout: %s", endpoint)
}

func composeCommand(compose string, args ...string) error {
	commandArgs := append([]string{"compose", "-f", compose}, args...)
	command := exec.Command("docker", commandArgs...)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	return command.Run()
}

func configDigests(paths []string) (map[string]string, error) {
	sort.Strings(paths)
	result := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		result[path] = "sha256:" + hex.EncodeToString(sum[:])
	}
	return result, nil
}

func runtimeArtifactMetadata(paths map[string]string) (map[string]runtimeArtifact, error) {
	result := map[string]runtimeArtifact{}
	for id, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("runtime artifact %s: %w", path, err)
		}
		sum := sha256.Sum256(data)
		item := runtimeArtifact{Digest: "sha256:" + hex.EncodeToString(sum[:]), SizeBytes: len(data)}
		if id == "otel_log" || id == "otel_trace" || id == "otel_metric" {
			item.RecordCount = bytes.Count(data, []byte{'\n'})
			if item.RecordCount == 0 {
				return nil, fmt.Errorf("OTLP ArtifactにRecordがありません")
			}
		}
		result[id] = item
	}
	return result, nil
}

func writeEvidenceRecord(artifactPath string, artifact []byte, composePath, generatedAt string) error {
	source, err := os.ReadFile("sources.lock.yaml")
	if err != nil {
		return err
	}
	harness, err := os.ReadFile("cmd/ztintegration/main.go")
	if err != nil {
		return err
	}
	compose, err := os.ReadFile(composePath)
	if err != nil {
		return err
	}
	record := map[string]any{
		"schema_version": 1,
		"id":             "evidence.definitive-integration",
		"atlas_id":       "zero-trust-reference-atlas",
		"claim_ids": []string{
			"claim.device.posture-input",
			"claim.policy-decision.context-composition",
			"claim.policy-decision.fail-closed",
			"claim.policy-enforcement.complete-mediation",
			"claim.policy-enforcement.bypass-resistance",
			"claim.revocation.propagation",
			"claim.telemetry.decision-reconstruction",
			"claim.workload.cryptographic-identity",
		},
		"kind":       "conformance",
		"producer":   "ztintegration v0.1.0",
		"command":    "integration/scripts/scenarios.sh",
		"created_at": generatedAt,
		"environment": map[string]any{
			"profile":         "container",
			"manifest_digest": sha256Digest(compose),
			"isolation":       "repository-dedicated-container-networks",
		},
		"source_digest":  sha256Digest(source),
		"harness_digest": sha256Digest(harness),
		"harness_path":   "cmd/ztintegration/main.go",
		"artifact": map[string]any{
			"uri": artifactPath, "digest": sha256Digest(artifact), "media_type": "application/json", "size_bytes": len(artifact),
		},
		"verdict":   "pass",
		"retention": "git",
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := "evidence/records/definitive-integration.evidence.json"
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func httpClient() *http.Client { return &http.Client{Timeout: 4 * time.Second} }
