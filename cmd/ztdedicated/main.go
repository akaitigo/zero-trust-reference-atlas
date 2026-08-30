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
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	trancheID   = "zt-tranche-014"
	scenarioID  = "failure"
	composePath = "integration/compose.yaml"
	logPath     = "integration/runtime/telemetry/otlp.json"
	tracePath   = "integration/runtime/telemetry/otlp-traces.json"
)

var retentionContract = map[string]string{
	"publish_on": "complete-tranche-passed",
	"failed_run": "retain-prior-success",
	"swap":       "staged-directory-rename-with-rollback",
}

type variant struct {
	ID, Endpoint, PolicyService, EnvoyService, PolicyID, PolicyRole, PolicyVersion string
}

type responseResult struct {
	Status, Expected int
	DecisionID       string
	Reason           string
	Subject          string
	Body             []byte
	Err              error
}

type artifactBinding struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Bytes  int    `json:"bytes"`
}

func main() {
	output := flag.String("output", "", "completed tranche run directory")
	flag.Parse()
	if *output == "" {
		fmt.Fprintln(os.Stderr, "エラー: --output is required")
		os.Exit(2)
	}
	if err := run(*output); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func run(output string) error {
	if err := waitHTTP("http://127.0.0.1:18091/realms/zero-trust/.well-known/openid-configuration", http.StatusOK, 90*time.Second); err != nil {
		return err
	}
	variants := []variant{
		{ID: "keycloak-opa-envoy-otel", Endpoint: "http://127.0.0.1:18090", PolicyService: "opa", EnvoyService: "envoy", PolicyID: "opa", PolicyRole: "policy-decision-point", PolicyVersion: "1.16.2"},
		{ID: "keycloak-openfga-envoy-otel", Endpoint: "http://127.0.0.1:18095", PolicyService: "openfga", EnvoyService: "envoy-openfga", PolicyID: "openfga", PolicyRole: "comparison-policy-engine", PolicyVersion: "1.18.1"},
	}
	for _, item := range variants {
		if err := waitHTTPAny(item.Endpoint+"/protected", 60*time.Second); err != nil {
			return fmt.Errorf("%s readiness: %w", item.ID, err)
		}
	}
	sourceBindings, err := bindings([]string{
		"cmd/ztcomponent/main.go", "integration/compose.yaml", "integration/envoy/envoy.yaml",
		"integration/envoy/envoy-openfga.yaml", "integration/keycloak/realm.json",
		"integration/opa/zero_trust.rego", "integration/openfga/README.md", "integration/otel/collector.yaml",
	})
	if err != nil {
		return err
	}
	harnessBindings, err := bindings([]string{"cmd/ztdedicated/main.go", "scripts/report_dedicated_tranche.py"})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(output, 0o755); err != nil {
		return err
	}
	tests := make([]map[string]any, 0, 8)
	for _, item := range variants {
		for _, surface := range []string{"pep.bypass-resistance", "pep.fail-safe", "pep.identity-context-forwarding", "pep.proxy-mediation"} {
			record, err := runCell(output, surface, item, sourceBindings, harnessBindings)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", surface, item.ID, err)
			}
			tests = append(tests, record)
		}
	}
	report := map[string]any{
		"schema_version":     1,
		"id":                 "zero-trust-dedicated-surface-scenario-runtime-tranche-v1",
		"atlas_id":           "zero-trust-reference-atlas",
		"tranche_id":         trancheID,
		"generated_at":       time.Now().UTC().Format(time.RFC3339),
		"status":             "passed",
		"retention_contract": retentionContract,
		"counts":             map[string]int{"total": len(tests), "passed": len(tests), "failed": 0, "flaky": 0, "skipped": 0},
		"tests":              tests,
	}
	if err := writeJSON(filepath.Join(output, "results.json"), report); err != nil {
		return err
	}
	fmt.Printf("専用Runtime trancheを実行しました: %s cells=%d\n", trancheID, len(tests))
	return nil
}

func runCell(output, surface string, item variant, sourceBindings, harnessBindings []map[string]string) (map[string]any, error) {
	token, err := clientToken()
	if err != nil {
		return nil, err
	}
	var result responseResult
	assertions := []string{}
	expected, observed := map[string]any{}, map[string]any{}
	switch surface {
	case "pep.bypass-resistance":
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		runnerBlocked := compose("exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "https://resource:8443/protected") != nil
		alternateBlocked := compose("exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "http://resource:8080/protected") != nil
		connection, dialErr := net.DialTimeout("tcp", "127.0.0.1:8443", time.Second)
		if connection != nil {
			connection.Close()
		}
		hostBlocked := dialErr != nil
		expected = map[string]any{"proxy_status": 200, "runner_direct_blocked": true, "alternate_port_blocked": true, "host_port_blocked": true}
		observed = map[string]any{"proxy_status": result.Status, "runner_direct_blocked": runnerBlocked, "alternate_port_blocked": alternateBlocked, "host_port_blocked": hostBlocked}
		assertions = []string{"network-bypass-lab", "alternate-port-probe", "host-exposure-check"}
		if result.Err != nil || result.Status != http.StatusOK || !runnerBlocked || !alternateBlocked || !hostBlocked {
			return nil, fmt.Errorf("bypass oracle failed: %+v", observed)
		}
	case "pep.fail-safe":
		if err := compose("stop", item.PolicyService); err != nil {
			return nil, err
		}
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if err := compose("start", item.PolicyService); err != nil {
			return nil, err
		}
		if item.PolicyService == "openfga" {
			if err := waitHTTP("http://127.0.0.1:18093/stores", http.StatusOK, 30*time.Second); err != nil {
				return nil, err
			}
			if err := compose("restart", "authz-openfga"); err != nil {
				return nil, err
			}
		} else if err := waitHTTP("http://127.0.0.1:18094/health?plugins", http.StatusOK, 30*time.Second); err != nil {
			return nil, err
		}
		if err := waitHTTPAny(item.Endpoint+"/protected", 30*time.Second); err != nil {
			return nil, err
		}
		recoveryToken, err := clientToken()
		if err != nil {
			return nil, err
		}
		recovery := request(item.Endpoint, recoveryToken, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"outage_status": 403, "outage_reason": "policy_unavailable", "recovery_status": 200}
		observed = map[string]any{"outage_status": result.Status, "outage_reason": result.Reason, "recovery_status": recovery.Status}
		assertions = []string{"policy-outage-fail-closed", "no-cached-permit", "fresh-recovery-decision"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "policy_unavailable" || recovery.Err != nil || recovery.Status != http.StatusOK {
			return nil, fmt.Errorf("fail-safe oracle failed: %+v", observed)
		}
	case "pep.identity-context-forwarding":
		introspectedSubject, err := tokenSubject(token)
		if err != nil {
			return nil, err
		}
		forged := "attacker-forged-decision"
		result = request(item.Endpoint, token, map[string]string{
			"x-device-id": "managed-001", "x-zt-subject": "attacker", "x-zt-decision-id": forged,
			"x-zt-reason": "forged-permit", "x-zt-trace-id": strings.Repeat("0", 32), "x-zt-authz-span-id": strings.Repeat("0", 16),
		})
		minimized := !bytes.Contains(result.Body, []byte("Bearer")) && !bytes.Contains(result.Body, []byte(token))
		expected = map[string]any{"status": 200, "forged_decision_replaced": true, "subject": introspectedSubject, "credential_minimized": true}
		observed = map[string]any{"status": result.Status, "forged_decision_replaced": result.DecisionID != forged, "subject": result.Subject, "credential_minimized": minimized}
		assertions = []string{"header-spoof-replaced", "introspected-subject-forwarded", "claim-minimization", "decision-id-propagated"}
		if result.Err != nil || result.Status != http.StatusOK || result.DecisionID == "" || result.DecisionID == forged || result.Subject != introspectedSubject || !minimized {
			return nil, fmt.Errorf("identity forwarding oracle failed: %+v", observed)
		}
	case "pep.proxy-mediation":
		result = request(item.Endpoint, "", map[string]string{"x-device-id": "managed-001"})
		directBlocked := compose("exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "https://resource:8443/protected") != nil
		expected = map[string]any{"missing_token_status": 403, "reason": "missing_or_invalid_bearer", "direct_route_blocked": true}
		observed = map[string]any{"missing_token_status": result.Status, "reason": result.Reason, "direct_route_blocked": directBlocked}
		assertions = []string{"direct-route-blocked", "missing-token-rejected", "deny-enforced"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "missing_or_invalid_bearer" || !directBlocked {
			return nil, fmt.Errorf("proxy mediation oracle failed: %+v", observed)
		}
	default:
		return nil, fmt.Errorf("unknown surface: %s", surface)
	}
	if result.DecisionID == "" {
		return nil, fmt.Errorf("decision id missing")
	}
	logLine, traceLine, err := decisionTelemetry(result.DecisionID)
	if err != nil {
		return nil, err
	}
	canonicalRoot := fmt.Sprintf("evidence/scenarios/dedicated-runtime-tranches/%s/runtime-artifacts", trancheID)
	relativeRoot := filepath.Join("runtime-artifacts", surface, scenarioID, item.ID)
	artifactDir := filepath.Join(output, relativeRoot)
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return nil, err
	}
	artifacts := map[string]artifactBinding{}
	tokenArtifact := map[string]any{"fingerprint": tokenFingerprint(token), "claims": map[string]any{"client_id": "zt-client", "synthetic": true}, "bearer_stored": false, "validation": "keycloak-introspection-active"}
	decisionArtifact := map[string]any{"decision_id": result.DecisionID, "reason": result.Reason, "expected": expected, "observed": observed, "assertions": assertions, "passed": true}
	for name, value := range map[string]any{"token": tokenArtifact, "decision": decisionArtifact, "log": json.RawMessage(logLine), "trace": json.RawMessage(traceLine)} {
		path := filepath.Join(artifactDir, name+".json")
		data, err := marshal(value)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return nil, err
		}
		artifacts[name] = artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/" + name + ".json", Digest: digest(data), Bytes: len(data)}
	}
	components, err := componentIdentities(output, relativeRoot, canonicalRoot, surface, item)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"surface_id": surface, "scenario": scenarioID, "variant_profile_id": item.ID,
		"artifact_root": canonicalRoot,
		"outcome":       "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": nil,
		"source_bindings": sourceBindings, "source_digest": combinedDigest(sourceBindings),
		"harness_bindings": harnessBindings, "harness_digest": combinedDigest(harnessBindings),
		"runtime_identity": map[string]any{
			"run_id":  "run-" + trancheID + "-" + item.ID + "-" + strings.ReplaceAll(surface, ".", "-"),
			"profile": item.ID, "generated_at": time.Now().UTC().Format(time.RFC3339),
			"isolation":  map[string]any{"compose_project": "zero-trust-definitive-lab", "external_targets": false, "synthetic_data_only": true},
			"components": components,
		},
		"oracle":    map[string]any{"id": "oracle." + surface + "." + item.ID, "expected": expected, "observed": observed, "assertions": assertions, "passed": true},
		"artifacts": artifacts,
	}, nil
}

func componentIdentities(output, relativeRoot, canonicalRoot, surface string, item variant) ([]map[string]any, error) {
	type component struct{ ContractRole, Role, ID, Version, Service string }
	components := []component{
		{ContractRole: "identity", Role: "oidc-oauth-idp", ID: "keycloak", Version: "26.7.2", Service: "keycloak"},
		{ContractRole: "policy", Role: item.PolicyRole, ID: item.PolicyID, Version: item.PolicyVersion, Service: item.PolicyService},
		{ContractRole: "enforcement", Role: "policy-enforcement-point", ID: "envoy", Version: "1.39.0", Service: item.EnvoyService},
		{ContractRole: "telemetry", Role: "telemetry-collector", ID: "otel", Version: "0.159.0", Service: "otel"},
	}
	result := make([]map[string]any, 0, len(components))
	for _, component := range components {
		runtimeID, err := composeOutput("ps", "-q", component.Service)
		if err != nil || strings.TrimSpace(runtimeID) == "" {
			return nil, fmt.Errorf("runtime identity %s: %w", component.Service, err)
		}
		identity := map[string]any{"contract_role": component.ContractRole, "role": component.Role, "id": component.ID, "version": component.Version, "service": component.Service, "container_id": strings.TrimSpace(runtimeID), "surface": surface, "variant": item.ID}
		data, err := marshal(identity)
		if err != nil {
			return nil, err
		}
		name := "runtime-identity-" + component.ContractRole + ".json"
		path := filepath.Join(output, relativeRoot, name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return nil, err
		}
		binding := artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/" + name, Digest: digest(data), Bytes: len(data)}
		result = append(result, map[string]any{
			"contract_role": component.ContractRole, "role": component.Role, "id": component.ID, "version": component.Version,
			"runtime_id": strings.TrimSpace(runtimeID), "runtime_digest": binding.Digest, "identity_artifact": binding,
		})
	}
	return result, nil
}

func request(endpoint, token string, headers map[string]string) responseResult {
	req, _ := http.NewRequest(http.MethodGet, endpoint+"/protected", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	response, err := httpClient().Do(req)
	if err != nil {
		return responseResult{Err: err}
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	result := responseResult{Status: response.StatusCode, DecisionID: response.Header.Get("x-zt-decision-id"), Reason: response.Header.Get("x-zt-reason"), Body: body}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var resource struct {
			DecisionID string `json:"decision_id"`
			Reason     string `json:"decision_reason"`
			Subject    string `json:"subject"`
		}
		if json.Unmarshal(body, &resource) == nil {
			result.DecisionID, result.Reason, result.Subject = resource.DecisionID, resource.Reason, resource.Subject
		}
	}
	return result
}

func clientToken() (string, error) {
	values := url.Values{"grant_type": {"client_credentials"}, "client_id": {"zt-client"}, "client_secret": {"lab-client-only"}}
	response, err := httpClient().Post("http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/token", "application/x-www-form-urlencoded", strings.NewReader(values.Encode()))
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil || result.AccessToken == "" {
		return "", fmt.Errorf("client token status=%d", response.StatusCode)
	}
	return result.AccessToken, nil
}

func tokenSubject(token string) (string, error) {
	values := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/token/introspect", strings.NewReader(values.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("zt-introspector", "lab-introspector-only")
	response, err := httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var result struct {
		Active  bool   `json:"active"`
		Subject string `json:"sub"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil || !result.Active || result.Subject == "" {
		return "", fmt.Errorf("token introspection status=%d active=%t subject=%q", response.StatusCode, result.Active, result.Subject)
	}
	return result.Subject, nil
}

func decisionTelemetry(decisionID string) ([]byte, []byte, error) {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		logLine := matchingJSONLine(logPath, decisionID)
		traceLine := matchingJSONLine(tracePath, decisionID)
		if len(logLine) > 0 && len(traceLine) > 0 {
			return logLine, traceLine, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil, nil, fmt.Errorf("decision telemetry missing: %s", decisionID)
}

func matchingJSONLine(path, needle string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if bytes.Contains(line, []byte(needle)) && json.Valid(line) {
			return append([]byte(nil), line...)
		}
	}
	return nil
}

func bindings(paths []string) ([]map[string]string, error) {
	result := make([]map[string]string, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		result = append(result, map[string]string{"path": path, "digest": digest(data)})
	}
	return result, nil
}

func combinedDigest(items []map[string]string) string {
	value := sha256.New()
	for _, item := range items {
		data, _ := os.ReadFile(item["path"])
		value.Write([]byte(item["path"]))
		value.Write([]byte{0})
		value.Write(data)
		value.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(value.Sum(nil))
}

func compose(args ...string) error {
	_, err := composeOutput(args...)
	return err
}

func composeOutput(args ...string) (string, error) {
	commandArgs := append([]string{"compose", "-f", composePath, "-p", "zero-trust-definitive-lab"}, args...)
	command := exec.Command("docker", commandArgs...)
	data, err := command.CombinedOutput()
	if err != nil {
		return string(data), fmt.Errorf("docker compose %s: %w", strings.Join(args, " "), err)
	}
	return string(data), nil
}

func waitHTTP(endpoint string, expected int, timeout time.Duration) error {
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
	return fmt.Errorf("readiness timeout: %s", endpoint)
}

func waitHTTPAny(endpoint string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := httpClient().Get(endpoint)
		if err == nil {
			response.Body.Close()
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("readiness timeout: %s", endpoint)
}

func writeJSON(path string, value any) error {
	data, err := marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func marshal(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func tokenFingerprint(token string) string { return digest([]byte(token)) }

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func httpClient() *http.Client { return &http.Client{Timeout: 4 * time.Second} }
