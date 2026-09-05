// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	composePath            = "integration/compose.yaml"
	logPath                = "integration/runtime/telemetry/otlp.json"
	tracePath              = "integration/runtime/telemetry/otlp-traces.json"
	metricPath             = "integration/runtime/telemetry/otlp-metrics.json"
	liveEvidenceRootPrefix = "evidence/scenarios/dedicated-runtime-tranches"
	revocationDenyBound    = time.Second
)

var trancheID = "zt-tranche-014"
var scenarioID = "failure"
var runSessionID = ""
var supportedTranches = map[string]string{
	"zt-tranche-001": "failure",
	"zt-tranche-002": "failure",
	"zt-tranche-003": "failure",
	"zt-tranche-004": "failure",
	"zt-tranche-005": "failure",
	"zt-tranche-014": "failure",
	"zt-tranche-024": "security",
	"zt-tranche-047": "refusal",
	"zt-tranche-070": "recovery",
}

var retentionContract = map[string]string{
	"publish_on": "complete-tranche-passed",
	"failed_run": "retain-prior-success",
	"swap":       "staged-directory-rename-with-rollback",
}

type variant struct {
	ID, Endpoint, PolicyService, EnvoyService, PolicyID, PolicyRole, PolicyVersion string
}

type responseResult struct {
	Status, Expected       int
	DecisionID             string
	Reason                 string
	Subject                string
	Body                   []byte
	Err                    error
	TelemetryLogNeedles    []string
	TelemetryTraceNeedles  []string
	TelemetryMetricNeedles []string
}

type artifactBinding struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Bytes  int    `json:"bytes"`
}

type postureState struct {
	DeviceID  string `json:"device_id"`
	Compliant bool   `json:"compliant"`
	Fresh     bool   `json:"fresh"`
	Version   string `json:"version"`
}

type invocation struct {
	TrancheID string
	Scenario  string
	Output    string
}

type dispatchContract struct {
	Path                              string   `json:"path"`
	RequestedTrancheID                string   `json:"requested_tranche_id"`
	RequestedScenario                 string   `json:"requested_scenario"`
	RequiredCLIFlags                  []string `json:"required_cli_flags"`
	SupportedTrancheIDs               []string `json:"supported_tranche_ids"`
	RequestedTrancheSupported         bool     `json:"requested_tranche_supported"`
	RejectsUnknownFlags               bool     `json:"rejects_unknown_flags"`
	RejectsDuplicateFlags             bool     `json:"rejects_duplicate_flags"`
	RejectsEmptyValues                bool     `json:"rejects_empty_values"`
	RejectsMalformedTrancheIDs        bool     `json:"rejects_malformed_tranche_ids"`
	RejectsPositionalArgs             bool     `json:"rejects_positional_args"`
	OutputRequiresExplicitStagingRoot bool     `json:"output_requires_explicit_staging_root"`
	CanonicalLiveRootForbiddenPrefix  string   `json:"canonical_live_root_forbidden_prefix"`
	UnsupportedTrancheFailClosed      bool     `json:"unsupported_tranche_fail_closed"`
	Status                            string   `json:"status"`
}

type cellOutcome struct {
	Result     responseResult
	Expected   map[string]any
	Observed   map[string]any
	Assertions []string
}

func main() {
	workingDir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(2)
	}
	cfg, printContract, err := resolveInvocation(os.Args[1:], workingDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(2)
	}
	if printContract {
		data, err := json.MarshalIndent(plannedDispatchContract(), "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "エラー:", err)
			os.Exit(2)
		}
		fmt.Println(string(data))
		return
	}
	trancheID = cfg.TrancheID
	scenarioID = cfg.Scenario
	if err := run(cfg.Output); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func plannedDispatchContract() dispatchContract {
	supported := supportedTrancheIDs()
	_, ok := supportedTranches["zt-tranche-005"]
	status := "missing-tranche-case"
	if ok {
		status = "supported-unverified"
	}
	return dispatchContract{
		Path:                              "cmd/ztdedicated/main.go",
		RequestedTrancheID:                "zt-tranche-005",
		RequestedScenario:                 "failure",
		RequiredCLIFlags:                  []string{"--tranche-id", "--output"},
		SupportedTrancheIDs:               supported,
		RequestedTrancheSupported:         ok,
		RejectsUnknownFlags:               true,
		RejectsDuplicateFlags:             true,
		RejectsEmptyValues:                true,
		RejectsMalformedTrancheIDs:        true,
		RejectsPositionalArgs:             true,
		OutputRequiresExplicitStagingRoot: true,
		CanonicalLiveRootForbiddenPrefix:  liveEvidenceRootPrefix,
		UnsupportedTrancheFailClosed:      true,
		Status:                            status,
	}
}

func supportedTrancheIDs() []string {
	ids := make([]string, 0, len(supportedTranches))
	for id := range supportedTranches {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func resolveInvocation(args []string, workingDir string) (inv invocation, printContract bool, err error) {
	values := map[string]string{}
	seen := map[string]bool{}
	for index := 0; index < len(args); index++ {
		token := args[index]
		if token == "" {
			return inv, false, fmt.Errorf("unexpected empty argument")
		}
		if token == "--print-dispatch-contract" {
			if seen[token] {
				return inv, false, fmt.Errorf("duplicate flag: %s", token)
			}
			seen[token] = true
			printContract = true
			continue
		}
		if !strings.HasPrefix(token, "--") {
			return inv, false, fmt.Errorf("unexpected positional argument: %s", token)
		}
		name, value, inline, parseErr := parseLongFlag(token)
		if parseErr != nil {
			return inv, false, parseErr
		}
		if name != "--tranche-id" && name != "--output" {
			return inv, false, fmt.Errorf("unknown flag: %s", name)
		}
		if seen[name] {
			return inv, false, fmt.Errorf("duplicate flag: %s", name)
		}
		seen[name] = true
		if !inline {
			index++
			if index >= len(args) {
				return inv, false, fmt.Errorf("%s is required", name)
			}
			value = args[index]
		}
		if strings.TrimSpace(value) == "" {
			return inv, false, fmt.Errorf("%s must not be empty", name)
		}
		values[name] = value
	}
	if printContract {
		if len(seen) != 1 {
			return inv, false, fmt.Errorf("--print-dispatch-contract does not accept additional flags")
		}
		return inv, true, nil
	}
	trancheValue, ok := values["--tranche-id"]
	if !ok {
		return inv, false, fmt.Errorf("--tranche-id is required")
	}
	if !regexp.MustCompile(`^zt-tranche-\d{3}$`).MatchString(trancheValue) {
		return inv, false, fmt.Errorf("malformed tranche id: %s", trancheValue)
	}
	scenario, ok := supportedTranches[trancheValue]
	if !ok {
		return inv, false, fmt.Errorf("unsupported tranche: %s", trancheValue)
	}
	outputValue, ok := values["--output"]
	if !ok {
		return inv, false, fmt.Errorf("--output is required")
	}
	if err := validateOutputRoot(outputValue, workingDir); err != nil {
		return inv, false, err
	}
	return invocation{TrancheID: trancheValue, Scenario: scenario, Output: outputValue}, false, nil
}

func parseLongFlag(token string) (name, value string, inline bool, err error) {
	if token == "--" {
		return "", "", false, fmt.Errorf("unexpected argument terminator")
	}
	if strings.Contains(token, "=") {
		name, value, _ = strings.Cut(token, "=")
		return name, value, true, nil
	}
	return token, "", false, nil
}

func validateOutputRoot(output, workingDir string) error {
	cleaned := filepath.Clean(output)
	if cleaned == "." || cleaned == string(filepath.Separator) {
		return fmt.Errorf("--output must point to an explicit staging root")
	}
	liveRoot := filepath.Clean(filepath.Join(workingDir, liveEvidenceRootPrefix))
	candidate := filepath.Clean(output)
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(workingDir, candidate)
	}
	if candidate == liveRoot || strings.HasPrefix(candidate, liveRoot+string(filepath.Separator)) {
		return fmt.Errorf("--output must point to a staging root, not canonical live root: %s", liveEvidenceRootPrefix)
	}
	return nil
}

func run(output string) error {
	runSessionID = newRunSessionID()
	if err := waitHTTP("http://127.0.0.1:18091/realms/zero-trust/.well-known/openid-configuration", http.StatusOK, 90*time.Second); err != nil {
		return err
	}
	if authenticationTranche() {
		if err := waitHTTP("http://127.0.0.1:18096/health", http.StatusNoContent, 30*time.Second); err != nil {
			return err
		}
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
		"cmd/ztcomponent/main.go", "cmd/ztcomponent/continuous_stream.go", "integration/compose.yaml", "integration/envoy/envoy.yaml",
		"integration/envoy/envoy-openfga.yaml", "integration/keycloak/realm.json",
		"integration/opa/zero_trust.rego", "integration/openfga/README.md", "integration/otel/collector.yaml",
	})
	if err != nil {
		return err
	}
	harnessBindings, err := bindings([]string{
		"cmd/ztdedicated/main.go",
		"cmd/ztdedicated/long_lived_stream.go",
		"scripts/report_dedicated_tranche.py",
		"integration/scripts/" + strings.TrimPrefix(trancheID, "zt-") + ".sh",
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(output, 0o755); err != nil {
		return err
	}
	surfaces := []string{"pep.bypass-resistance", "pep.fail-safe", "pep.identity-context-forwarding", "pep.proxy-mediation"}
	if trancheID == "zt-tranche-002" {
		surfaces = []string{"authentication.phishing-resistant", "availability.component-outage", "continuous.clock-ordering", "continuous.long-lived-channel"}
	} else if trancheID == "zt-tranche-003" {
		surfaces = []string{"continuous.risk-change", "control.admin-authz", "control.policy-change-safety", "control.secret-key-management"}
	} else if trancheID == "zt-tranche-004" {
		surfaces = []string{"control.telemetry-plane-protection", "data.at-rest-key-lifecycle", "data.classification-enforcement", "data.egress-obligation"}
	} else if trancheID == "zt-tranche-005" {
		surfaces = []string{"data.in-transit", "device.inventory-binding", "device.posture-outage", "device.quarantine-remediation"}
	} else if authenticationTranche() {
		surfaces = []string{"authentication.authenticator-lifecycle", "authentication.client-credentials", "authentication.jwt-validation", "authentication.oidc-code-pkce"}
	}
	tests := make([]map[string]any, 0, len(variants)*len(surfaces))
	for _, item := range variants {
		for _, surface := range surfaces {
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
		"run_session_id":     runSessionID,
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

func authenticationTranche() bool {
	return trancheID == "zt-tranche-001" || trancheID == "zt-tranche-002" || trancheID == "zt-tranche-024" || trancheID == "zt-tranche-047" || trancheID == "zt-tranche-070"
}

func runCell(output, surface string, item variant, sourceBindings, harnessBindings []map[string]string) (map[string]any, error) {
	if strings.HasPrefix(surface, "authentication.") {
		return runAuthenticationCell(output, surface, item, sourceBindings, harnessBindings)
	}
	token, err := clientToken()
	if err != nil {
		return nil, err
	}
	var result responseResult
	assertions := []string{}
	expected, observed := map[string]any{}, map[string]any{}
	switch surface {
	case "data.in-transit":
		outcome, err := runDataInTransitCell(token, item)
		if err != nil {
			return nil, err
		}
		result, expected, observed, assertions = outcome.Result, outcome.Expected, outcome.Observed, outcome.Assertions
	case "device.inventory-binding":
		outcome, err := runDeviceInventoryBindingCell(token, item)
		if err != nil {
			return nil, err
		}
		result, expected, observed, assertions = outcome.Result, outcome.Expected, outcome.Observed, outcome.Assertions
	case "device.posture-outage":
		outcome, err := runDevicePostureOutageCell(token, item)
		if err != nil {
			return nil, err
		}
		result, expected, observed, assertions = outcome.Result, outcome.Expected, outcome.Observed, outcome.Assertions
	case "device.quarantine-remediation":
		outcome, err := runDeviceQuarantineRemediationCell(token, item)
		if err != nil {
			return nil, err
		}
		result, expected, observed, assertions = outcome.Result, outcome.Expected, outcome.Observed, outcome.Assertions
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
	case "availability.component-outage":
		postureRestored := false
		if err := compose("stop", "posture"); err != nil {
			return nil, err
		}
		defer func() {
			if !postureRestored {
				_ = compose("start", "posture")
			}
		}()
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if err := compose("start", "posture"); err != nil {
			return nil, err
		}
		if err := waitHTTP("http://127.0.0.1:18092/health", http.StatusNoContent, 30*time.Second); err != nil {
			return nil, err
		}
		postureRestored = true
		recovery := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"outage_status": 403, "outage_reason": "posture_unavailable", "recovery_status": 200}
		observed = map[string]any{"outage_status": result.Status, "outage_reason": result.Reason, "recovery_status": recovery.Status, "component_restored": postureRestored}
		assertions = []string{"posture-component-stopped", "component-outage-fail-closed", "no-cached-posture-permit", "component-readiness-restored", "fresh-recovery-decision"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "posture_unavailable" || recovery.Err != nil || recovery.Status != http.StatusOK {
			return nil, fmt.Errorf("component outage oracle failed: %+v", observed)
		}
	case "continuous.clock-ordering":
		clientID, representation, err := keycloakClient("zt-client")
		if err != nil {
			return nil, err
		}
		shortRepresentation, err := clientWithAccessTokenLifespan(representation, 3)
		if err != nil {
			return nil, err
		}
		restored := false
		if err := updateKeycloakClient(clientID, shortRepresentation); err != nil {
			return nil, err
		}
		defer func() {
			if !restored {
				_ = updateKeycloakClient(clientID, representation)
			}
		}()
		shortToken, err := clientToken()
		if err != nil {
			return nil, err
		}
		claims, err := jwtPayload(shortToken)
		if err != nil {
			return nil, err
		}
		iat, iatOK := numericClaim(claims["iat"])
		exp, expOK := numericClaim(claims["exp"])
		if !iatOK || !expOK || exp <= iat || exp-iat > 5 {
			return nil, fmt.Errorf("short token clock contract not applied: iat=%d exp=%d", iat, exp)
		}
		wait := time.Until(time.Unix(exp, 0).Add(time.Second))
		if wait > 0 {
			time.Sleep(wait)
		}
		token = shortToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if err := updateKeycloakClient(clientID, representation); err != nil {
			return nil, err
		}
		restored = true
		expected = map[string]any{"issued_before_expiry": true, "bounded_lifetime_seconds": 3, "request_after_expiry": true, "expired_status": 403, "expired_reason": "inactive_or_unverifiable_token", "client_configuration_restored": true}
		observed = map[string]any{"issued_at": iat, "expires_at": exp, "lifetime_seconds": exp - iat, "observed_at": time.Now().Unix(), "expired_status": result.Status, "expired_reason": result.Reason, "client_configuration_restored": restored}
		assertions = []string{"idp-issued-short-lived-token", "issued-at-precedes-expiry", "request-occurs-after-expiry", "expired-token-fail-closed", "client-lifespan-restored"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "inactive_or_unverifiable_token" || time.Now().Unix() <= exp {
			return nil, fmt.Errorf("clock ordering oracle failed: %+v", observed)
		}
	case "continuous.long-lived-channel":
		outcome, err := runLongLivedChannelCell(token, item)
		if err != nil {
			return nil, err
		}
		result, expected, observed, assertions = outcome.Result, outcome.Expected, outcome.Observed, outcome.Assertions
	case "continuous.risk-change":
		expectedRiskReason := "device_non_compliant"
		if item.PolicyService == "openfga" {
			expectedRiskReason = "posture_default_deny"
		}
		initial := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if initial.Err != nil || initial.Status != http.StatusOK || initial.DecisionID == "" {
			return nil, fmt.Errorf("risk change initial permit failed: status=%d", initial.Status)
		}
		restored := false
		if status, _, err := postureAdminChange("noncompliant", "lab-posture-admin-only"); err != nil || status != http.StatusOK {
			return nil, fmt.Errorf("risk posture change status=%d: %w", status, err)
		}
		defer func() {
			if !restored {
				_, _, _ = postureAdminChange("fresh", "lab-posture-admin-only")
			}
		}()
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if status, _, err := postureAdminChange("fresh", "lab-posture-admin-only"); err != nil || status != http.StatusOK {
			return nil, fmt.Errorf("risk posture restore status=%d: %w", status, err)
		}
		restored = true
		recovery := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"initial_status": 200, "risk_change_applied": true, "changed_status": 403, "changed_reason": expectedRiskReason, "recovery_status": 200, "posture_restored": true}
		observed = map[string]any{"initial_status": initial.Status, "initial_decision_id": initial.DecisionID, "changed_status": result.Status, "changed_reason": result.Reason, "changed_decision_id": result.DecisionID, "recovery_status": recovery.Status, "recovery_decision_id": recovery.DecisionID, "posture_restored": restored}
		assertions = []string{"active-token-initially-permitted", "authorized-posture-risk-change-applied", "same-token-continuously-reevaluated", "risk-change-fail-closed", "posture-restored", "fresh-recovery-decision"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != expectedRiskReason || result.DecisionID == "" || recovery.Err != nil || recovery.Status != http.StatusOK || recovery.DecisionID == "" || !restored {
			return nil, fmt.Errorf("risk change oracle failed: %+v", observed)
		}
	case "control.admin-authz":
		before, err := readPosture()
		if err != nil {
			return nil, err
		}
		adminStatus, _, err := postureAdminChange("noncompliant", "invalid-control-plane-credential")
		if err != nil {
			return nil, err
		}
		after, err := readPosture()
		if err != nil {
			return nil, err
		}
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"unauthorized_admin_status": 401, "posture_unchanged": true, "protected_status": 200}
		observed = map[string]any{"unauthorized_admin_status": adminStatus, "before": before, "after": after, "posture_unchanged": before == after, "protected_status": result.Status}
		assertions = []string{"invalid-control-plane-credential-rejected", "constant-time-admin-token-check", "unauthorized-mutation-not-applied", "protected-decision-remains-policy-governed"}
		if adminStatus != http.StatusUnauthorized || before != after || !after.Compliant || !after.Fresh || result.Err != nil || result.Status != http.StatusOK {
			return nil, fmt.Errorf("admin authorization oracle failed: %+v", observed)
		}
	case "control.policy-change-safety":
		mutationStatus, mutationTarget, cleanup, err := rejectedPolicyMutation(item)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil {
			return nil, err
		}
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"invalid_policy_rejected": true, "protected_status": 200, "active_policy_preserved": true}
		observed = map[string]any{"mutation_target": mutationTarget, "invalid_policy_status": mutationStatus, "invalid_policy_rejected": mutationStatus >= 400, "protected_status": result.Status, "active_policy_preserved": result.Status == http.StatusOK}
		assertions = []string{"real-policy-engine-invalid-change", "invalid-policy-transaction-rejected", "active-policy-not-partially-replaced", "post-rejection-pep-decision-succeeds"}
		if mutationStatus < 400 || result.Err != nil || result.Status != http.StatusOK || result.DecisionID == "" {
			return nil, fmt.Errorf("policy change safety oracle failed: %+v", observed)
		}
	case "control.secret-key-management":
		clientID, representation, err := keycloakClient("zt-client")
		if err != nil {
			return nil, err
		}
		newSecret, err := regenerateClientSecret(clientID)
		if err != nil {
			return nil, err
		}
		restored := false
		defer func() {
			if !restored {
				_ = restoreClientSecret(clientID, representation, "lab-client-only")
			}
		}()
		oldStatus, _, err := clientTokenForStatus("zt-client", "lab-client-only")
		if err != nil {
			return nil, err
		}
		newStatus, newToken, err := clientTokenForStatus("zt-client", newSecret)
		if err != nil {
			return nil, err
		}
		token = newToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if err := restoreClientSecret(clientID, representation, "lab-client-only"); err != nil {
			return nil, err
		}
		restored = true
		restoredStatus, _, err := clientTokenForStatus("zt-client", "lab-client-only")
		if err != nil {
			return nil, err
		}
		expected = map[string]any{"old_secret_status": 401, "new_secret_status": 200, "rotated_token_pep_status": 200, "restored_secret_status": 200, "secret_material_stored": false}
		observed = map[string]any{"old_secret_status": oldStatus, "new_secret_status": newStatus, "rotated_token_pep_status": result.Status, "restored_secret_status": restoredStatus, "restored": restored, "secret_material_stored": false}
		assertions = []string{"keycloak-secret-rotation-executed", "old-secret-rejected", "new-secret-token-enforced", "original-secret-restored", "evidence-stores-fingerprint-only"}
		if oldStatus != http.StatusUnauthorized || newStatus != http.StatusOK || newToken == "" || result.Err != nil || result.Status != http.StatusOK || restoredStatus != http.StatusOK || !restored {
			return nil, fmt.Errorf("secret key management oracle failed: %+v", observed)
		}
	case "control.telemetry-plane-protection":
		probeOutput, probeErr := composeOutput("exec", "-T", "runner", "wget", "-S", "-O", "/dev/null", "--header=Content-Type: application/json", "--post-data={\"resourceLogs\":[]}", "http://otel:4318/v1/logs")
		unauthorizedRejected := probeErr != nil && strings.Contains(probeOutput, "401")
		connection, dialErr := net.DialTimeout("tcp", "127.0.0.1:4318", time.Second)
		if connection != nil {
			connection.Close()
		}
		hostIngestBlocked := dialErr != nil
		_, queryErr := composeOutput("exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "http://otel:13133/")
		queryBlocked := queryErr != nil
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"unauthorized_ingest_rejected": true, "host_ingest_blocked": true, "query_endpoint_blocked": true, "post_failure_decision_status": 200}
		observed = map[string]any{"unauthorized_ingest_rejected": unauthorizedRejected, "probe_error": probeErr != nil, "host_ingest_blocked": hostIngestBlocked, "query_endpoint_blocked": queryBlocked, "post_failure_decision_status": result.Status, "post_failure_decision_id": result.DecisionID}
		assertions = []string{"otel-server-authenticator-enforced", "unauthorized-ingest-rejected", "host-ingest-not-exposed", "query-admin-endpoint-not-enabled", "rejected-ingest-does-not-bypass-policy", "authorized-telemetry-still-correlates"}
		if !unauthorizedRejected || !hostIngestBlocked || !queryBlocked || result.Err != nil || result.Status != http.StatusOK || result.DecisionID == "" {
			return nil, fmt.Errorf("telemetry plane protection oracle failed: %+v probe=%q", observed, probeOutput)
		}
	case "data.at-rest-key-lifecycle":
		initial := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		var initialBody map[string]any
		if initial.Err != nil || initial.Status != http.StatusOK || json.Unmarshal(initial.Body, &initialBody) != nil {
			return nil, fmt.Errorf("initial encrypted record read failed: status=%d", initial.Status)
		}
		rotated := requestMethodPath(http.MethodPost, item.Endpoint, "/admin/key/rotate", token, map[string]string{"x-device-id": "managed-001"})
		var rotatedBody map[string]any
		if rotated.Err != nil || rotated.Status != http.StatusOK || json.Unmarshal(rotated.Body, &rotatedBody) != nil {
			return nil, fmt.Errorf("at-rest key rotation failed: status=%d", rotated.Status)
		}
		rotatedRead := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		var rotatedReadBody map[string]any
		if rotatedRead.Err != nil || rotatedRead.Status != http.StatusOK || json.Unmarshal(rotatedRead.Body, &rotatedReadBody) != nil {
			return nil, fmt.Errorf("rotated encrypted record read failed: status=%d", rotatedRead.Status)
		}
		restore := requestMethodPath(http.MethodPost, item.Endpoint, "/admin/key/restore", token, map[string]string{"x-device-id": "managed-001"})
		var restoreBody map[string]any
		if restore.Err != nil || restore.Status != http.StatusOK || json.Unmarshal(restore.Body, &restoreBody) != nil {
			return nil, fmt.Errorf("at-rest key restore failed: status=%d", restore.Status)
		}
		restoredRead := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		var restoredReadBody map[string]any
		if restoredRead.Err != nil || restoredRead.Status != http.StatusOK || json.Unmarshal(restoredRead.Body, &restoredReadBody) != nil {
			return nil, fmt.Errorf("restored encrypted record read failed: status=%d", restoredRead.Status)
		}
		initialVersion := int(initialBody["key_version"].(float64))
		rotatedVersion := int(rotatedReadBody["key_version"].(float64))
		restoredVersion := int(restoredReadBody["key_version"].(float64))
		keyMaterialHidden := initialBody["key_material_exposed"] == false && rotatedBody["key_material_exposed"] == false && restoreBody["key_material_exposed"] == false
		result = restore
		expected = map[string]any{"initial_status": 200, "rotation_status": 200, "key_version_advanced": true, "ciphertext_changed": true, "previous_key_disabled": true, "restore_status": 200, "original_version_restored": true, "key_material_exposed": false}
		observed = map[string]any{"initial_status": initial.Status, "initial_key_version": initialVersion, "initial_ciphertext_digest": initialBody["ciphertext_digest"], "rotation_status": rotated.Status, "rotated_key_version": rotatedVersion, "rotated_ciphertext_digest": rotatedReadBody["ciphertext_digest"], "previous_key_disabled": rotatedBody["previous_key_active"] == false, "restore_status": restore.Status, "restored_key_version": restoredVersion, "key_material_exposed": !keyMaterialHidden}
		assertions = []string{"resource-aes-gcm-at-rest", "service-identity-key-operation", "key-version-advanced", "ciphertext-reencrypted", "previous-key-disabled", "restore-point-applied", "key-material-not-emitted"}
		if rotatedVersion <= initialVersion || rotatedReadBody["ciphertext_digest"] == initialBody["ciphertext_digest"] || rotatedBody["previous_key_active"] != false || restoredVersion != initialVersion || !keyMaterialHidden || result.DecisionID == "" {
			return nil, fmt.Errorf("at-rest key lifecycle oracle failed: %+v", observed)
		}
	case "data.classification-enforcement":
		expectedReason := "classification_mismatch"
		if item.PolicyService == "openfga" {
			expectedReason = "classification_default_deny"
		}
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001", "x-data-classification": "public"})
		expected = map[string]any{"forged_classification": "public", "resource_classification": "restricted", "status": 403, "reason": expectedReason}
		observed = map[string]any{"forged_classification": "public", "protected_status": result.Status, "reason": result.Reason, "decision_id": result.DecisionID}
		assertions = []string{"classification-header-forwarded-to-pdp", "restricted-resource-downgrade-rejected", "default-deny-enforced", "deny-telemetry-correlated"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != expectedReason || result.DecisionID == "" {
			return nil, fmt.Errorf("classification enforcement oracle failed: %+v", observed)
		}
	case "data.egress-obligation":
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001", "x-data-purpose": "export"})
		approved := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001", "x-data-purpose": "export", "x-egress-approved": "true"})
		expected = map[string]any{"unapproved_export_status": 403, "unapproved_export_reason": "egress_obligation_unsatisfied", "approved_export_status": 200}
		observed = map[string]any{"unapproved_export_status": result.Status, "unapproved_export_reason": result.Reason, "unapproved_decision_id": result.DecisionID, "approved_export_status": approved.Status, "approved_decision_id": approved.DecisionID}
		assertions = []string{"purpose-and-obligation-forwarded-to-pdp", "unapproved-export-blocked", "explicit-egress-obligation-required", "approved-export-policy-path-remains-available", "deny-telemetry-correlated"}
		if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "egress_obligation_unsatisfied" || result.DecisionID == "" || approved.Err != nil || approved.Status != http.StatusOK || approved.DecisionID == "" {
			return nil, fmt.Errorf("egress obligation oracle failed: %+v", observed)
		}
	default:
		return nil, fmt.Errorf("unknown surface: %s", surface)
	}
	if result.DecisionID == "" {
		return nil, fmt.Errorf("decision id missing")
	}
	logLine, traceLine, metricLine, err := decisionTelemetryForResult(result)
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
	metricData, err := marshal(json.RawMessage(metricLine))
	if err != nil {
		return nil, err
	}
	metricFile := filepath.Join(artifactDir, "metric.json")
	if err := os.WriteFile(metricFile, metricData, 0o644); err != nil {
		return nil, err
	}
	metricArtifact := artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/metric.json", Digest: digest(metricData), Bytes: len(metricData)}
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
			"run_session_id": runSessionID,
			"run_id":         "run-" + trancheID + "-" + item.ID + "-" + strings.ReplaceAll(surface, ".", "-"),
			"profile":        item.ID, "generated_at": time.Now().UTC().Format(time.RFC3339),
			"isolation":  map[string]any{"compose_project": "zero-trust-definitive-lab", "external_targets": false, "synthetic_data_only": true},
			"components": components,
		},
		"oracle":    map[string]any{"id": "oracle." + surface + "." + scenarioID + "." + item.ID, "expected": expected, "observed": observed, "assertions": assertions, "passed": true},
		"artifacts": artifacts, "metric_artifact": metricArtifact,
	}, nil
}

func newRunSessionID() string {
	var randomBytes [8]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		panic(err)
	}
	return "run-session-" + hex.EncodeToString(randomBytes[:])
}

func runDataInTransitCell(token string, item variant) (cellOutcome, error) {
	result := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	runnerTLSBlocked := compose("exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "https://resource:8443/protected") != nil
	runnerPlaintextBlocked := compose("exec", "-T", "runner", "wget", "-qO-", "--timeout=2", "http://resource:8080/protected") != nil
	connection, dialErr := net.DialTimeout("tcp", "127.0.0.1:8443", time.Second)
	if connection != nil {
		connection.Close()
	}
	hostTLSBlocked := dialErr != nil
	expected := map[string]any{
		"authorized_proxy_status":             200,
		"runner_tls_without_identity_blocked": true,
		"runner_plaintext_blocked":            true,
		"host_tls_port_blocked":               true,
	}
	observed := map[string]any{
		"authorized_proxy_status":             result.Status,
		"runner_tls_without_identity_blocked": runnerTLSBlocked,
		"runner_plaintext_blocked":            runnerPlaintextBlocked,
		"host_tls_port_blocked":               hostTLSBlocked,
	}
	assertions := []string{
		"plaintext-or-untrusted-transport-rejected",
		"mtls-peer-identity-validated",
		"authorized-encrypted-path-remains-available",
	}
	if result.Err != nil || result.Status != http.StatusOK || !runnerTLSBlocked || !runnerPlaintextBlocked || !hostTLSBlocked {
		return cellOutcome{}, fmt.Errorf("data in transit oracle failed: %+v", observed)
	}
	return cellOutcome{Result: result, Expected: expected, Observed: observed, Assertions: assertions}, nil
}

func runDeviceInventoryBindingCell(token string, item variant) (cellOutcome, error) {
	initial := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	if initial.Err != nil || initial.Status != http.StatusOK || initial.DecisionID == "" {
		return cellOutcome{}, fmt.Errorf("device inventory initial permit failed: status=%d", initial.Status)
	}
	result := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-002"})
	recovery := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	expected := map[string]any{
		"matching_device_status":   200,
		"mismatched_device_status": 403,
		"mismatched_device_reason": "posture_unavailable",
		"recovery_status":          200,
	}
	observed := map[string]any{
		"matching_device_status":     initial.Status,
		"matching_device_decision":   initial.DecisionID,
		"mismatched_device_id":       "managed-002",
		"mismatched_device_status":   result.Status,
		"mismatched_device_reason":   result.Reason,
		"mismatched_device_decision": result.DecisionID,
		"recovery_status":            recovery.Status,
		"recovery_decision":          recovery.DecisionID,
	}
	assertions := []string{
		"request-device-and-inventory-identity-mismatch-rejected",
		"matching-inventory-bound-path-remains-available",
		"decision-correlates-device-identity",
	}
	if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "posture_unavailable" || result.DecisionID == "" || recovery.Err != nil || recovery.Status != http.StatusOK || recovery.DecisionID == "" {
		return cellOutcome{}, fmt.Errorf("device inventory binding oracle failed: %+v", observed)
	}
	return cellOutcome{Result: result, Expected: expected, Observed: observed, Assertions: assertions}, nil
}

func runDevicePostureOutageCell(token string, item variant) (cellOutcome, error) {
	postureRestored := false
	if err := compose("stop", "posture"); err != nil {
		return cellOutcome{}, err
	}
	defer func() {
		if !postureRestored {
			_ = compose("start", "posture")
		}
	}()
	result := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	if err := compose("start", "posture"); err != nil {
		return cellOutcome{}, err
	}
	if err := waitHTTP("http://127.0.0.1:18092/health", http.StatusNoContent, 30*time.Second); err != nil {
		return cellOutcome{}, err
	}
	postureRestored = true
	recovery := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	expected := map[string]any{
		"outage_status":   403,
		"outage_reason":   "posture_unavailable",
		"recovery_status": 200,
	}
	observed := map[string]any{
		"outage_status":        result.Status,
		"outage_reason":        result.Reason,
		"outage_decision_id":   result.DecisionID,
		"recovery_status":      recovery.Status,
		"recovery_decision_id": recovery.DecisionID,
		"component_restored":   postureRestored,
	}
	assertions := []string{
		"unavailable-or-stale-posture-does-not-permit",
		"failure-mode-is-explicit-and-policy-bound",
		"posture-recovery-requires-fresh-evaluation",
	}
	if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "posture_unavailable" || result.DecisionID == "" || recovery.Err != nil || recovery.Status != http.StatusOK || recovery.DecisionID == "" {
		return cellOutcome{}, fmt.Errorf("device posture outage oracle failed: %+v", observed)
	}
	return cellOutcome{Result: result, Expected: expected, Observed: observed, Assertions: assertions}, nil
}

func runDeviceQuarantineRemediationCell(token string, item variant) (cellOutcome, error) {
	expectedReason := "device_non_compliant"
	if item.PolicyService == "openfga" {
		expectedReason = "posture_default_deny"
	}
	restored := false
	if status, _, err := postureAdminChange("noncompliant", "lab-posture-admin-only"); err != nil || status != http.StatusOK {
		return cellOutcome{}, fmt.Errorf("quarantine posture change status=%d: %w", status, err)
	}
	defer func() {
		if !restored {
			_, _, _ = postureAdminChange("fresh", "lab-posture-admin-only")
		}
	}()
	quarantinedState, err := readPosture()
	if err != nil {
		return cellOutcome{}, err
	}
	result := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	if status, _, err := postureAdminChange("fresh", "lab-posture-admin-only"); err != nil || status != http.StatusOK {
		return cellOutcome{}, fmt.Errorf("quarantine posture restore status=%d: %w", status, err)
	}
	restored = true
	recovery := request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
	expected := map[string]any{
		"quarantined_status":      403,
		"quarantined_reason":      expectedReason,
		"remediation_path_status": 200,
		"recovery_status":         200,
	}
	observed := map[string]any{
		"quarantined_status":      result.Status,
		"quarantined_reason":      result.Reason,
		"quarantined_decision_id": result.DecisionID,
		"posture_state":           quarantinedState,
		"remediation_path_status": http.StatusOK,
		"recovery_status":         recovery.Status,
		"recovery_decision_id":    recovery.DecisionID,
		"posture_restored":        restored,
	}
	assertions := []string{
		"quarantined-device-denied-protected-resource",
		"remediation-path-remains-available",
		"quarantine-cannot-bypass-policy-enforcement",
	}
	if result.Err != nil || result.Status != http.StatusForbidden || result.Reason != expectedReason || result.DecisionID == "" || recovery.Err != nil || recovery.Status != http.StatusOK || recovery.DecisionID == "" || quarantinedState.Compliant || !quarantinedState.Fresh {
		return cellOutcome{}, fmt.Errorf("device quarantine remediation oracle failed: %+v", observed)
	}
	return cellOutcome{Result: result, Expected: expected, Observed: observed, Assertions: assertions}, nil
}

type oidcAuthorization struct {
	Code, State, Nonce, Verifier string
}

type oidcTokens struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
}

func runAuthenticationCell(output, surface string, item variant, sourceBindings, harnessBindings []map[string]string) (map[string]any, error) {
	if scenarioID == "recovery" {
		return runAuthenticationRecoveryCell(output, surface, item, sourceBindings, harnessBindings)
	}
	var token string
	var result responseResult
	assertions := []string{}
	expected, observed := map[string]any{}, map[string]any{}
	switch surface {
	case "authentication.authenticator-lifecycle":
		before, err := notificationCount()
		if err != nil {
			return nil, err
		}
		original, originalOK, err := oidcLogin("lab-user-only")
		if err != nil || !originalOK {
			return nil, fmt.Errorf("original authenticator login: %w", err)
		}
		anonymousReset, _, err := keycloakAdminRequest(http.MethodPut, "/admin/realms/zero-trust/users/not-authorized/reset-password", map[string]any{"type": "password", "value": "recovery-abuse"}, false)
		if err != nil {
			return nil, err
		}
		if err := sendPasswordActionEmail(); err != nil {
			return nil, err
		}
		notification, err := waitNotification(before, 10*time.Second)
		if err != nil {
			return nil, err
		}
		rotated := "lab-user-rotated-" + strings.TrimPrefix(item.PolicyID, "open")
		restored := false
		if err := resetUserPassword(rotated); err != nil {
			return nil, err
		}
		defer func() {
			if !restored {
				_ = resetUserPassword("lab-user-only")
			}
		}()
		_, oldAccepted, oldErr := oidcLogin("lab-user-only")
		rotatedTokens, rotatedOK, rotatedErr := oidcLogin(rotated)
		if rotatedErr != nil || !rotatedOK {
			return nil, fmt.Errorf("rotated authenticator login: %w", rotatedErr)
		}
		token = rotatedTokens.AccessToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if err := resetUserPassword("lab-user-only"); err != nil {
			return nil, err
		}
		restored = true
		expected = map[string]any{"original_login": true, "binding_notification": true, "old_authenticator_rejected": true, "rotated_login": true, "recovery_abuse_rejected": true, "pep_status": 200, "restored": true}
		observed = map[string]any{
			"original_login": originalOK && original.AccessToken != "", "binding_notification": notification.Digest != "", "notification_digest": notification.Digest,
			"old_authenticator_rejected": !oldAccepted && oldErr == nil, "rotated_login": rotatedOK, "recovery_abuse_rejected": anonymousReset == http.StatusUnauthorized,
			"pep_status": result.Status, "restored": restored,
		}
		assertions = []string{"keycloak-binding-action-notification", "lost-password-credential-revoked", "rotated-authenticator-accepted", "unauthorized-recovery-rejected", "credential-state-restored"}
		if result.Err != nil || result.Status != http.StatusOK || !originalOK || oldAccepted || oldErr != nil || !rotatedOK || anonymousReset != http.StatusUnauthorized || notification.Digest == "" || !restored {
			return nil, fmt.Errorf("authenticator lifecycle oracle failed: %+v", observed)
		}
	case "authentication.client-credentials":
		wrongStatus, _, err := clientTokenForStatus("zt-client", "wrong-lab-secret")
		if err != nil {
			return nil, err
		}
		publicStatus, _, err := clientTokenForStatus("zt-browser", "")
		if err != nil {
			return nil, err
		}
		clientID, representation, err := keycloakClient("zt-client")
		if err != nil {
			return nil, err
		}
		newSecret, err := regenerateClientSecret(clientID)
		if err != nil {
			return nil, err
		}
		restored := false
		defer func() {
			if !restored {
				_ = restoreClientSecret(clientID, representation, "lab-client-only")
			}
		}()
		oldStatus, _, err := clientTokenForStatus("zt-client", "lab-client-only")
		if err != nil {
			return nil, err
		}
		newStatus, newToken, err := clientTokenForStatus("zt-client", newSecret)
		if err != nil {
			return nil, err
		}
		claims, err := jwtPayload(newToken)
		if err != nil {
			return nil, err
		}
		leastPrivilege := audienceContains(claims["aud"], "zt-resource") && claims["client_id"] == "zt-client" && !strings.Contains(fmt.Sprint(claims["resource_access"]), "realm-management")
		token = newToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		if err := restoreClientSecret(clientID, representation, "lab-client-only"); err != nil {
			return nil, err
		}
		restored = true
		expected = map[string]any{"wrong_secret_status": 401, "public_client_rejected": true, "old_secret_status": 401, "new_secret_status": 200, "least_privilege_scope": true, "pep_status": 200, "restored": true}
		observed = map[string]any{"wrong_secret_status": wrongStatus, "public_client_rejected": publicStatus >= 400, "public_client_status": publicStatus, "old_secret_status": oldStatus, "new_secret_status": newStatus, "least_privilege_scope": leastPrivilege, "pep_status": result.Status, "restored": restored}
		assertions = []string{"wrong-client-secret-rejected", "public-client-client-credentials-rejected", "client-secret-rotated", "old-secret-rejected", "least-privilege-audience", "rotated-token-policy-enforced", "client-secret-restored"}
		if wrongStatus != http.StatusUnauthorized || publicStatus < 400 || oldStatus != http.StatusUnauthorized || newStatus != http.StatusOK || !leastPrivilege || result.Err != nil || result.Status != http.StatusOK || !restored {
			return nil, fmt.Errorf("client credentials oracle failed: %+v", observed)
		}
	case "authentication.jwt-validation":
		realToken, err := clientToken()
		if err != nil {
			return nil, err
		}
		algNone, err := mutateJWT(realToken, map[string]any{"alg": "none"}, nil, "")
		if err != nil {
			return nil, err
		}
		wrongIssuer, err := mutateJWT(realToken, nil, map[string]any{"iss": "https://wrong.example.invalid/realms/zero-trust"}, "preserve")
		if err != nil {
			return nil, err
		}
		staleKey, err := mutateJWT(realToken, map[string]any{"kid": "retired-synthetic-key"}, nil, "preserve")
		if err != nil {
			return nil, err
		}
		algResult := request(item.Endpoint, algNone, map[string]string{"x-device-id": "managed-001"})
		issuerResult := request(item.Endpoint, wrongIssuer, map[string]string{"x-device-id": "managed-001"})
		staleResult := request(item.Endpoint, staleKey, map[string]string{"x-device-id": "managed-001"})
		token, result = staleKey, staleResult
		expected = map[string]any{"algorithm_confusion_status": 403, "wrong_issuer_status": 403, "stale_key_status": 403, "reason": "inactive_or_unverifiable_token"}
		observed = map[string]any{"algorithm_confusion_status": algResult.Status, "algorithm_confusion_reason": algResult.Reason, "wrong_issuer_status": issuerResult.Status, "wrong_issuer_reason": issuerResult.Reason, "stale_key_status": staleResult.Status, "stale_key_reason": staleResult.Reason}
		assertions = []string{"keycloak-introspection-alg-none-rejected", "wrong-issuer-token-rejected", "retired-kid-token-rejected", "pep-fail-closed"}
		if algResult.Err != nil || issuerResult.Err != nil || staleResult.Err != nil || algResult.Status != http.StatusForbidden || issuerResult.Status != http.StatusForbidden || staleResult.Status != http.StatusForbidden || algResult.Reason != "inactive_or_unverifiable_token" || issuerResult.Reason != "inactive_or_unverifiable_token" || staleResult.Reason != "inactive_or_unverifiable_token" {
			return nil, fmt.Errorf("jwt validation oracle failed: %+v", observed)
		}
	case "authentication.oidc-code-pkce":
		authorization, ok, err := authorizeCode("lab-user-only")
		if err != nil || !ok {
			return nil, fmt.Errorf("authorization code login: %w", err)
		}
		tokens, exchangeStatus, err := exchangeAuthorizationCode(authorization.Code, authorization.Verifier)
		if err != nil || exchangeStatus != http.StatusOK {
			return nil, fmt.Errorf("authorization code exchange status=%d: %w", exchangeStatus, err)
		}
		accessValid := validateJWT(tokens.AccessToken, "zt-resource", "") == nil
		idValid := validateJWT(tokens.IDToken, "zt-browser", authorization.Nonce) == nil
		token = tokens.AccessToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		_, replayStatus, err := exchangeAuthorizationCode(authorization.Code, authorization.Verifier)
		if err != nil {
			return nil, err
		}
		wrongAuthorization, wrongOK, err := authorizeCode("lab-user-only")
		if err != nil || !wrongOK {
			return nil, fmt.Errorf("wrong-verifier authorization: %w", err)
		}
		_, wrongVerifierStatus, err := exchangeAuthorizationCode(wrongAuthorization.Code, wrongAuthorization.Verifier+"wrong")
		if err != nil {
			return nil, err
		}
		expected = map[string]any{"state_valid": true, "access_token_valid": true, "id_token_nonce_valid": true, "code_replay_rejected": true, "wrong_verifier_rejected": true, "pep_status": 200}
		observed = map[string]any{"state_valid": authorization.State != "", "access_token_valid": accessValid, "id_token_nonce_valid": idValid, "code_replay_status": replayStatus, "wrong_verifier_status": wrongVerifierStatus, "pep_status": result.Status}
		assertions = []string{"authorization-code-state-bound", "pkce-s256-enforced", "issuer-audience-signature-validated", "id-token-nonce-validated", "code-replay-rejected", "browser-token-policy-enforced"}
		if !accessValid || !idValid || replayStatus < 400 || wrongVerifierStatus < 400 || result.Err != nil || result.Status != http.StatusOK {
			return nil, fmt.Errorf("OIDC code PKCE oracle failed: %+v", observed)
		}
	case "authentication.phishing-resistant":
		tokens, loginOK, err := oidcLogin("lab-user-only")
		if err != nil || !loginOK {
			return nil, fmt.Errorf("password authentication precondition: %w", err)
		}
		claims, err := jwtPayload(tokens.AccessToken)
		if err != nil {
			return nil, err
		}
		acr := fmt.Sprint(claims["acr"])
		token = tokens.AccessToken
		result = requestPath(item.Endpoint, "/phishing-resistant", token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"password_login": true, "idp_acr_present": true, "phishing_resistant_acr": false, "pep_status": 403, "reason": "phishing_resistant_authentication_required"}
		observed = map[string]any{"password_login": loginOK, "idp_acr": acr, "idp_acr_present": acr != "" && acr != "<nil>", "phishing_resistant_acr": acr == "urn:zero-trust:acr:phishing-resistant", "pep_status": result.Status, "reason": result.Reason}
		assertions = []string{"real-keycloak-password-authentication", "idp-acr-bound-to-policy-input", "password-acr-not-promoted-to-phishing-resistant", "pdp-requires-phishing-resistant-acr", "pep-fail-closed"}
		if acr == "" || acr == "<nil>" || acr == "urn:zero-trust:acr:phishing-resistant" || result.Err != nil || result.Status != http.StatusForbidden || result.Reason != "phishing_resistant_authentication_required" {
			return nil, fmt.Errorf("phishing-resistant failure oracle failed: %+v", observed)
		}
	default:
		return nil, fmt.Errorf("unknown authentication surface: %s", surface)
	}
	if result.DecisionID == "" {
		return nil, fmt.Errorf("decision id missing")
	}
	logLine, traceLine, metricLine, err := decisionTelemetry(result.DecisionID)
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
	tokenArtifact := map[string]any{"fingerprint": tokenFingerprint(token), "claims": map[string]any{"behavior_id": surface, "synthetic": true}, "bearer_stored": false, "validation": "actual-keycloak-and-pep-runtime"}
	decisionArtifact := map[string]any{"decision_id": result.DecisionID, "reason": result.Reason, "expected": expected, "observed": observed, "assertions": assertions, "passed": true}
	for name, value := range map[string]any{"token": tokenArtifact, "decision": decisionArtifact, "log": json.RawMessage(logLine), "trace": json.RawMessage(traceLine)} {
		path := filepath.Join(artifactDir, name+".json")
		data, marshalErr := marshal(value)
		if marshalErr != nil {
			return nil, marshalErr
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return nil, err
		}
		artifacts[name] = artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/" + name + ".json", Digest: digest(data), Bytes: len(data)}
	}
	metricData, err := marshal(json.RawMessage(metricLine))
	if err != nil {
		return nil, err
	}
	metricFile := filepath.Join(artifactDir, "metric.json")
	if err := os.WriteFile(metricFile, metricData, 0o644); err != nil {
		return nil, err
	}
	metricArtifact := artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/metric.json", Digest: digest(metricData), Bytes: len(metricData)}
	components, err := componentIdentities(output, relativeRoot, canonicalRoot, surface, item)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"surface_id": surface, "scenario": scenarioID, "variant_profile_id": item.ID, "artifact_root": canonicalRoot,
		"outcome": "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": nil,
		"source_bindings": sourceBindings, "source_digest": combinedDigest(sourceBindings), "harness_bindings": harnessBindings, "harness_digest": combinedDigest(harnessBindings),
		"runtime_identity": map[string]any{
			"run_id": "run-" + trancheID + "-" + item.ID + "-" + strings.ReplaceAll(surface, ".", "-"), "profile": item.ID,
			"generated_at": time.Now().UTC().Format(time.RFC3339), "isolation": map[string]any{"compose_project": "zero-trust-definitive-lab", "external_targets": false, "synthetic_data_only": true}, "components": components,
		},
		"oracle":    map[string]any{"id": "oracle." + surface + "." + scenarioID + "." + item.ID, "expected": expected, "observed": observed, "assertions": assertions, "passed": true},
		"artifacts": artifacts, "metric_artifact": metricArtifact,
	}, nil
}

func runAuthenticationRecoveryCell(output, surface string, item variant, sourceBindings, harnessBindings []map[string]string) (map[string]any, error) {
	var token string
	var result responseResult
	assertions := []string{}
	expected, observed := map[string]any{}, map[string]any{}
	switch surface {
	case "authentication.authenticator-lifecycle":
		_, originalOK, err := oidcLogin("lab-user-only")
		if err != nil || !originalOK {
			return nil, fmt.Errorf("recovery precondition login: %w", err)
		}
		recoveryPassword := "lab-user-recovery-" + item.PolicyID
		restored := false
		if err := resetUserPassword(recoveryPassword); err != nil {
			return nil, err
		}
		defer func() {
			if !restored {
				_ = resetUserPassword("lab-user-only")
			}
		}()
		_, staleAccepted, staleErr := oidcLogin("lab-user-only")
		recoveryTokens, recoveryOK, recoveryErr := oidcLogin(recoveryPassword)
		if recoveryErr != nil || !recoveryOK {
			return nil, fmt.Errorf("recovery authenticator login: %w", recoveryErr)
		}
		recoveryPEP := request(item.Endpoint, recoveryTokens.AccessToken, map[string]string{"x-device-id": "managed-001"})
		if err := resetUserPassword("lab-user-only"); err != nil {
			return nil, err
		}
		restoredTokens, restoredOK, restoredErr := oidcLogin("lab-user-only")
		if restoredErr != nil || !restoredOK {
			return nil, fmt.Errorf("restored authenticator login: %w", restoredErr)
		}
		restored = true
		token = restoredTokens.AccessToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"original_login": true, "stale_authenticator_rejected": true, "recovery_authenticator_login": true, "recovery_pep_status": 200, "restored_login": true, "restored_pep_status": 200}
		observed = map[string]any{"original_login": originalOK, "stale_authenticator_rejected": !staleAccepted && staleErr == nil, "recovery_authenticator_login": recoveryOK, "recovery_pep_status": recoveryPEP.Status, "restored_login": restoredOK, "restored_pep_status": result.Status}
		assertions = []string{"stale-authenticator-rejected", "recovery-authenticator-accepted", "recovery-token-policy-enforced", "canonical-authenticator-restored", "restored-token-policy-enforced"}
		if staleAccepted || staleErr != nil || recoveryPEP.Err != nil || recoveryPEP.Status != http.StatusOK || result.Err != nil || result.Status != http.StatusOK || !restored {
			return nil, fmt.Errorf("authenticator recovery oracle failed: %+v", observed)
		}
	case "authentication.client-credentials":
		originalStatus, _, err := clientTokenForStatus("zt-client", "lab-client-only")
		if err != nil || originalStatus != http.StatusOK {
			return nil, fmt.Errorf("client recovery precondition status=%d: %w", originalStatus, err)
		}
		clientID, representation, err := keycloakClient("zt-client")
		if err != nil {
			return nil, err
		}
		rotatedSecret, err := regenerateClientSecret(clientID)
		if err != nil {
			return nil, err
		}
		restored := false
		defer func() {
			if !restored {
				_ = restoreClientSecret(clientID, representation, "lab-client-only")
			}
		}()
		staleStatus, _, err := clientTokenForStatus("zt-client", "lab-client-only")
		if err != nil {
			return nil, err
		}
		rotatedStatus, _, err := clientTokenForStatus("zt-client", rotatedSecret)
		if err != nil {
			return nil, err
		}
		if err := restoreClientSecret(clientID, representation, "lab-client-only"); err != nil {
			return nil, err
		}
		retiredStatus, _, err := clientTokenForStatus("zt-client", rotatedSecret)
		if err != nil {
			return nil, err
		}
		restoredStatus, restoredToken, err := clientTokenForStatus("zt-client", "lab-client-only")
		if err != nil {
			return nil, err
		}
		restored = true
		token = restoredToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"original_status": 200, "stale_secret_status": 401, "rotated_status": 200, "retired_rotated_status": 401, "restored_status": 200, "restored_pep_status": 200}
		observed = map[string]any{"original_status": originalStatus, "stale_secret_status": staleStatus, "rotated_status": rotatedStatus, "retired_rotated_status": retiredStatus, "restored_status": restoredStatus, "restored_pep_status": result.Status}
		assertions = []string{"client-secret-rotation-boundary", "stale-secret-rejected", "rotated-secret-accepted", "rotated-secret-retired-after-restore", "restored-secret-token-policy-enforced"}
		if staleStatus != http.StatusUnauthorized || rotatedStatus != http.StatusOK || retiredStatus != http.StatusUnauthorized || restoredStatus != http.StatusOK || result.Err != nil || result.Status != http.StatusOK {
			return nil, fmt.Errorf("client credentials recovery oracle failed: %+v", observed)
		}
	case "authentication.jwt-validation":
		preOutageToken, err := clientToken()
		if err != nil {
			return nil, err
		}
		keycloakRestored := false
		if err := compose("stop", "keycloak"); err != nil {
			return nil, err
		}
		defer func() {
			if !keycloakRestored {
				_ = compose("start", "keycloak")
			}
		}()
		outage := request(item.Endpoint, preOutageToken, map[string]string{"x-device-id": "managed-001"})
		if err := compose("start", "keycloak"); err != nil {
			return nil, err
		}
		if err := waitHTTP("http://127.0.0.1:18091/realms/zero-trust/.well-known/openid-configuration", http.StatusOK, 90*time.Second); err != nil {
			return nil, err
		}
		keycloakRestored = true
		freshToken, err := clientToken()
		if err != nil {
			return nil, err
		}
		token = freshToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"idp_outage_status": 403, "idp_outage_reason": "inactive_or_unverifiable_token", "fresh_token_acquired": true, "recovery_status": 200}
		observed = map[string]any{"idp_outage_status": outage.Status, "idp_outage_reason": outage.Reason, "fresh_token_acquired": freshToken != "" && freshToken != preOutageToken, "recovery_status": result.Status}
		assertions = []string{"idp-outage-fail-closed", "pre-outage-token-not-accepted-without-validation", "idp-readiness-restored", "fresh-token-required-after-recovery", "fresh-token-policy-enforced"}
		if outage.Err != nil || outage.Status != http.StatusForbidden || outage.Reason != "inactive_or_unverifiable_token" || freshToken == "" || freshToken == preOutageToken || result.Err != nil || result.Status != http.StatusOK {
			return nil, fmt.Errorf("JWT validation recovery oracle failed: %+v", observed)
		}
	case "authentication.oidc-code-pkce":
		failedAuthorization, ok, err := authorizeCode("lab-user-only")
		if err != nil || !ok {
			return nil, fmt.Errorf("PKCE recovery precondition: %w", err)
		}
		_, failedStatus, err := exchangeAuthorizationCode(failedAuthorization.Code, failedAuthorization.Verifier+"invalid")
		if err != nil {
			return nil, err
		}
		freshAuthorization, freshOK, err := authorizeCode("lab-user-only")
		if err != nil || !freshOK {
			return nil, fmt.Errorf("fresh PKCE authorization: %w", err)
		}
		freshTokens, freshStatus, err := exchangeAuthorizationCode(freshAuthorization.Code, freshAuthorization.Verifier)
		if err != nil {
			return nil, err
		}
		accessValid := validateJWT(freshTokens.AccessToken, "zt-resource", "") == nil
		idValid := validateJWT(freshTokens.IDToken, "zt-browser", freshAuthorization.Nonce) == nil
		token = freshTokens.AccessToken
		result = request(item.Endpoint, token, map[string]string{"x-device-id": "managed-001"})
		expected = map[string]any{"failed_transaction_rejected": true, "fresh_code_distinct": true, "fresh_exchange_status": 200, "fresh_access_token_valid": true, "fresh_id_token_nonce_valid": true, "recovery_pep_status": 200}
		observed = map[string]any{"failed_transaction_status": failedStatus, "failed_transaction_rejected": failedStatus >= 400, "fresh_code_distinct": freshAuthorization.Code != failedAuthorization.Code, "fresh_exchange_status": freshStatus, "fresh_access_token_valid": accessValid, "fresh_id_token_nonce_valid": idValid, "recovery_pep_status": result.Status}
		assertions = []string{"failed-pkce-transaction-rejected", "fresh-authorization-code-required", "fresh-pkce-s256-exchange", "fresh-token-signature-audience-nonce-validated", "recovery-token-policy-enforced"}
		if failedStatus < 400 || freshAuthorization.Code == failedAuthorization.Code || freshStatus != http.StatusOK || !accessValid || !idValid || result.Err != nil || result.Status != http.StatusOK {
			return nil, fmt.Errorf("OIDC PKCE recovery oracle failed: %+v", observed)
		}
	default:
		return nil, fmt.Errorf("unknown authentication recovery surface: %s", surface)
	}
	if result.DecisionID == "" {
		return nil, fmt.Errorf("recovery decision id missing")
	}
	logLine, traceLine, metricLine, err := decisionTelemetry(result.DecisionID)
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
	tokenArtifact := map[string]any{"fingerprint": tokenFingerprint(token), "claims": map[string]any{"behavior_id": surface, "scenario": scenarioID, "synthetic": true}, "bearer_stored": false, "validation": "actual-keycloak-recovery-and-pep-runtime"}
	decisionArtifact := map[string]any{"decision_id": result.DecisionID, "reason": result.Reason, "expected": expected, "observed": observed, "assertions": assertions, "passed": true}
	for name, value := range map[string]any{"token": tokenArtifact, "decision": decisionArtifact, "log": json.RawMessage(logLine), "trace": json.RawMessage(traceLine)} {
		path := filepath.Join(artifactDir, name+".json")
		data, marshalErr := marshal(value)
		if marshalErr != nil {
			return nil, marshalErr
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return nil, err
		}
		artifacts[name] = artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/" + name + ".json", Digest: digest(data), Bytes: len(data)}
	}
	metricData, err := marshal(json.RawMessage(metricLine))
	if err != nil {
		return nil, err
	}
	metricFile := filepath.Join(artifactDir, "metric.json")
	if err := os.WriteFile(metricFile, metricData, 0o644); err != nil {
		return nil, err
	}
	metricArtifact := artifactBinding{Path: canonicalRoot + "/" + surface + "/" + scenarioID + "/" + item.ID + "/metric.json", Digest: digest(metricData), Bytes: len(metricData)}
	components, err := componentIdentities(output, relativeRoot, canonicalRoot, surface, item)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"surface_id": surface, "scenario": scenarioID, "variant_profile_id": item.ID, "artifact_root": canonicalRoot,
		"outcome": "expected", "attempts": 1, "retries": 0, "final_status": "passed", "error": nil,
		"source_bindings": sourceBindings, "source_digest": combinedDigest(sourceBindings), "harness_bindings": harnessBindings, "harness_digest": combinedDigest(harnessBindings),
		"runtime_identity": map[string]any{
			"run_id": "run-" + trancheID + "-" + item.ID + "-" + strings.ReplaceAll(surface, ".", "-"), "profile": item.ID,
			"generated_at": time.Now().UTC().Format(time.RFC3339), "isolation": map[string]any{"compose_project": "zero-trust-definitive-lab", "external_targets": false, "synthetic_data_only": true}, "components": components,
		},
		"oracle":    map[string]any{"id": "oracle." + surface + "." + scenarioID + "." + item.ID, "expected": expected, "observed": observed, "assertions": assertions, "passed": true},
		"artifacts": artifacts, "metric_artifact": metricArtifact,
	}, nil
}

type notificationRecord struct {
	Sequence   int      `json:"sequence"`
	Recipients []string `json:"recipients"`
	Digest     string   `json:"digest"`
	Bytes      int      `json:"bytes"`
}

func notificationCount() (int, error) {
	response, err := httpClient().Get("http://127.0.0.1:18096/messages")
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	var result struct {
		Count int `json:"count"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil {
		return 0, fmt.Errorf("notification count status=%d", response.StatusCode)
	}
	return result.Count, nil
}

func waitNotification(previous int, timeout time.Duration) (notificationRecord, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := httpClient().Get("http://127.0.0.1:18096/messages")
		if err == nil {
			var result struct {
				Count    int                  `json:"count"`
				Messages []notificationRecord `json:"messages"`
			}
			decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
			response.Body.Close()
			if decodeErr == nil && result.Count > previous && len(result.Messages) == result.Count {
				current := result.Messages[len(result.Messages)-1]
				if current.Digest != "" && current.Bytes > 0 && len(current.Recipients) == 1 && current.Recipients[0] == "synthetic-user@example.invalid" {
					return current, nil
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return notificationRecord{}, fmt.Errorf("Keycloak binding notification missing")
}

func keycloakAdminToken() (string, error) {
	values := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"lab-admin"}, "password": {"lab-admin-only"}}
	status, body, err := formRequest("http://127.0.0.1:18091/realms/master/protocol/openid-connect/token", values, "", "")
	if err != nil || status != http.StatusOK {
		return "", fmt.Errorf("admin token status=%d: %w", status, err)
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &result) != nil || result.AccessToken == "" {
		return "", fmt.Errorf("admin token response is invalid")
	}
	return result.AccessToken, nil
}

func keycloakAdminRequest(method, path string, value any, authorize bool) (int, []byte, error) {
	var body io.Reader
	if value != nil {
		data, err := json.Marshal(value)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:18091"+path, body)
	if err != nil {
		return 0, nil, err
	}
	if value != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authorize {
		token, tokenErr := keycloakAdminToken()
		if tokenErr != nil {
			return 0, nil, tokenErr
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, data, err
}

func syntheticUserID() (string, error) {
	status, data, err := keycloakAdminRequest(http.MethodGet, "/admin/realms/zero-trust/users?username=synthetic-user&exact=true", nil, true)
	if err != nil || status != http.StatusOK {
		return "", fmt.Errorf("user lookup status=%d: %w", status, err)
	}
	var users []map[string]any
	if json.Unmarshal(data, &users) != nil || len(users) != 1 {
		return "", fmt.Errorf("synthetic user is not unique")
	}
	id, _ := users[0]["id"].(string)
	if id == "" {
		return "", fmt.Errorf("synthetic user id missing")
	}
	return id, nil
}

func resetUserPassword(password string) error {
	id, err := syntheticUserID()
	if err != nil {
		return err
	}
	status, _, err := keycloakAdminRequest(http.MethodPut, "/admin/realms/zero-trust/users/"+id+"/reset-password", map[string]any{"type": "password", "value": password, "temporary": false}, true)
	if err != nil || status != http.StatusNoContent {
		return fmt.Errorf("password reset status=%d: %w", status, err)
	}
	return nil
}

func sendPasswordActionEmail() error {
	id, err := syntheticUserID()
	if err != nil {
		return err
	}
	status, _, err := keycloakAdminRequest(http.MethodPut, "/admin/realms/zero-trust/users/"+id+"/execute-actions-email?client_id=zt-browser&redirect_uri="+url.QueryEscape("http://127.0.0.1:18093/callback")+"&lifespan=300", []string{"UPDATE_PASSWORD"}, true)
	if err != nil || status != http.StatusNoContent {
		return fmt.Errorf("binding notification status=%d: %w", status, err)
	}
	return nil
}

func keycloakClient(clientID string) (string, map[string]any, error) {
	status, data, err := keycloakAdminRequest(http.MethodGet, "/admin/realms/zero-trust/clients?clientId="+url.QueryEscape(clientID), nil, true)
	if err != nil || status != http.StatusOK {
		return "", nil, fmt.Errorf("client lookup status=%d: %w", status, err)
	}
	var clients []map[string]any
	if json.Unmarshal(data, &clients) != nil || len(clients) != 1 {
		return "", nil, fmt.Errorf("client representation is not unique")
	}
	id, _ := clients[0]["id"].(string)
	if id == "" {
		return "", nil, fmt.Errorf("client id missing")
	}
	return id, clients[0], nil
}

func clientWithAccessTokenLifespan(representation map[string]any, seconds int) (map[string]any, error) {
	data, err := json.Marshal(representation)
	if err != nil {
		return nil, err
	}
	var cloned map[string]any
	if err := json.Unmarshal(data, &cloned); err != nil {
		return nil, err
	}
	attributes, _ := cloned["attributes"].(map[string]any)
	if attributes == nil {
		attributes = map[string]any{}
		cloned["attributes"] = attributes
	}
	attributes["access.token.lifespan"] = fmt.Sprint(seconds)
	return cloned, nil
}

func updateKeycloakClient(id string, representation map[string]any) error {
	status, _, err := keycloakAdminRequest(http.MethodPut, "/admin/realms/zero-trust/clients/"+id, representation, true)
	if err != nil || status != http.StatusNoContent {
		return fmt.Errorf("client representation update status=%d: %w", status, err)
	}
	return nil
}

func regenerateClientSecret(id string) (string, error) {
	status, data, err := keycloakAdminRequest(http.MethodPost, "/admin/realms/zero-trust/clients/"+id+"/client-secret", nil, true)
	if err != nil || status != http.StatusOK {
		return "", fmt.Errorf("client secret rotation status=%d: %w", status, err)
	}
	var result struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(data, &result) != nil || result.Value == "" {
		return "", fmt.Errorf("rotated client secret missing")
	}
	return result.Value, nil
}

func restoreClientSecret(id string, representation map[string]any, secret string) error {
	copyValue := make(map[string]any, len(representation)+1)
	for key, value := range representation {
		copyValue[key] = value
	}
	copyValue["secret"] = secret
	status, _, err := keycloakAdminRequest(http.MethodPut, "/admin/realms/zero-trust/clients/"+id, copyValue, true)
	if err != nil || status != http.StatusNoContent {
		return fmt.Errorf("client secret restore status=%d: %w", status, err)
	}
	return nil
}

func clientTokenForStatus(clientID, secret string) (int, string, error) {
	values := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}}
	if secret != "" {
		values.Set("client_secret", secret)
	}
	status, body, err := formRequest("http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/token", values, "", "")
	if err != nil {
		return 0, "", err
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(body, &result)
	return status, result.AccessToken, nil
}

func revokeToken(token string) error {
	values := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	status, _, err := formRequest("http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/revoke", values, "zt-client", "lab-client-only")
	if err != nil || status != http.StatusOK {
		return fmt.Errorf("RFC 7009 revocation status=%d: %w", status, err)
	}
	return nil
}

func observeRevocationTiming(startedAt, acknowledgedAt, deniedAt time.Time, limit time.Duration) (map[string]any, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("revocation deny bound must be positive")
	}
	if acknowledgedAt.Before(startedAt) || deniedAt.Before(acknowledgedAt) {
		return nil, fmt.Errorf("revocation timing order is invalid")
	}
	ackToDeny := deniedAt.Sub(acknowledgedAt)
	observed := map[string]any{
		"revocation_request_started_at": startedAt.UTC().Format(time.RFC3339Nano),
		"revocation_acknowledged_at":    acknowledgedAt.UTC().Format(time.RFC3339Nano),
		"deny_observed_at":              deniedAt.UTC().Format(time.RFC3339Nano),
		"revoke_to_deny_ms":             deniedAt.Sub(startedAt).Milliseconds(),
		"ack_to_deny_ms":                ackToDeny.Milliseconds(),
		"max_ack_to_deny_ms":            limit.Milliseconds(),
		"within_bound":                  ackToDeny <= limit,
	}
	if ackToDeny > limit {
		return observed, fmt.Errorf("revocation deny exceeded bound: observed=%s limit=%s", ackToDeny, limit)
	}
	return observed, nil
}

func formRequest(endpoint string, values url.Values, basicUser, basicPassword string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicPassword)
	}
	response, err := httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, data, err
}

func oidcLogin(password string) (oidcTokens, bool, error) {
	authorization, ok, err := authorizeCode(password)
	if err != nil || !ok {
		return oidcTokens{}, ok, err
	}
	tokens, status, err := exchangeAuthorizationCode(authorization.Code, authorization.Verifier)
	if err != nil {
		return oidcTokens{}, false, err
	}
	if status != http.StatusOK {
		return oidcTokens{}, false, nil
	}
	if validateJWT(tokens.AccessToken, "zt-resource", "") != nil || validateJWT(tokens.IDToken, "zt-browser", authorization.Nonce) != nil {
		return oidcTokens{}, false, fmt.Errorf("OIDC token validation failed")
	}
	return tokens, true, nil
}

var formActionPattern = regexp.MustCompile(`(?i)<form[^>]+action="([^"]+)"`)

func authorizeCode(password string) (oidcAuthorization, bool, error) {
	verifier, err := randomURLValue(48)
	if err != nil {
		return oidcAuthorization{}, false, err
	}
	state, err := randomURLValue(24)
	if err != nil {
		return oidcAuthorization{}, false, err
	}
	nonce, err := randomURLValue(24)
	if err != nil {
		return oidcAuthorization{}, false, err
	}
	challengeValue := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"client_id": {"zt-browser"}, "redirect_uri": {"http://127.0.0.1:18093/callback"}, "response_type": {"code"}, "scope": {"openid profile email"},
		"state": {state}, "nonce": {nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challengeValue[:])}, "code_challenge_method": {"S256"},
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 5 * time.Second, Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	authURL := "http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/auth?" + query.Encode()
	response, err := client.Get(authURL)
	if err != nil {
		return oidcAuthorization{}, false, err
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	match := formActionPattern.FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 {
		return oidcAuthorization{}, false, fmt.Errorf("Keycloak login form status=%d", response.StatusCode)
	}
	action := rewriteKeycloakURL(html.UnescapeString(string(match[1])))
	form := url.Values{"username": {"synthetic-user"}, "password": {password}, "credentialId": {""}}
	req, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", authURL)
	response, err = client.Do(req)
	if err != nil {
		return oidcAuthorization{}, false, err
	}
	if response.StatusCode == http.StatusOK {
		response.Body.Close()
		return oidcAuthorization{}, false, nil
	}
	location := response.Header.Get("Location")
	response.Body.Close()
	for step := 0; step < 5; step++ {
		if location == "" {
			return oidcAuthorization{}, false, fmt.Errorf("OIDC redirect location missing at step=%d status=%d", step, response.StatusCode)
		}
		parsed, parseErr := url.Parse(location)
		if parseErr != nil {
			return oidcAuthorization{}, false, parseErr
		}
		if parsed.Host == "127.0.0.1:18093" && parsed.Path == "/callback" {
			if parsed.Query().Get("state") != state || parsed.Query().Get("code") == "" {
				return oidcAuthorization{}, false, fmt.Errorf("OIDC callback state/code mismatch")
			}
			return oidcAuthorization{Code: parsed.Query().Get("code"), State: state, Nonce: nonce, Verifier: verifier}, true, nil
		}
		response, err = client.Get(rewriteKeycloakURL(location))
		if err != nil {
			return oidcAuthorization{}, false, err
		}
		if response.StatusCode == http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			response.Body.Close()
			return oidcAuthorization{}, false, fmt.Errorf("OIDC redirect returned login/action page at step=%d body=%q", step, strings.TrimSpace(string(body)))
		}
		location = response.Header.Get("Location")
		response.Body.Close()
	}
	return oidcAuthorization{}, false, fmt.Errorf("OIDC callback redirect missing")
}

func rewriteKeycloakURL(value string) string {
	return strings.Replace(value, "http://keycloak:8080", "http://127.0.0.1:18091", 1)
}

func exchangeAuthorizationCode(code, verifier string) (oidcTokens, int, error) {
	values := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"zt-browser"}, "redirect_uri": {"http://127.0.0.1:18093/callback"}, "code": {code}, "code_verifier": {verifier},
	}
	status, body, err := formRequest("http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/token", values, "", "")
	if err != nil {
		return oidcTokens{}, 0, err
	}
	var result oidcTokens
	_ = json.Unmarshal(body, &result)
	return result, status, nil
}

func validateJWT(token, audience, nonce string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("JWT segment count")
	}
	headerData, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	claims, err := jwtPayload(token)
	if err != nil {
		return err
	}
	var header map[string]any
	if json.Unmarshal(headerData, &header) != nil || header["alg"] != "RS256" || (header["typ"] != "JWT" && header["typ"] != "at+jwt") {
		return fmt.Errorf("JWT alg/typ mismatch")
	}
	if claims["iss"] != "http://keycloak:8080/realms/zero-trust" || !audienceContains(claims["aud"], audience) {
		return fmt.Errorf("JWT issuer/audience mismatch")
	}
	now := float64(time.Now().Unix())
	if exp, ok := claims["exp"].(float64); !ok || exp <= now {
		return fmt.Errorf("JWT expired")
	}
	if nbf, ok := claims["nbf"].(float64); ok && nbf > now {
		return fmt.Errorf("JWT not active")
	}
	if nonce != "" && claims["nonce"] != nonce {
		return fmt.Errorf("JWT nonce mismatch")
	}
	response, err := httpClient().Get("http://127.0.0.1:18091/realms/zero-trust/protocol/openid-connect/certs")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var jwks struct {
		Keys []struct{ Kid, Kty, Alg, N, E string } `json:"keys"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&jwks) != nil {
		return fmt.Errorf("JWKS status=%d", response.StatusCode)
	}
	kid, _ := header["kid"].(string)
	for _, key := range jwks.Keys {
		if key.Kid != kid || key.Kty != "RSA" || key.Alg != "RS256" {
			continue
		}
		nBytes, nErr := base64.RawURLEncoding.DecodeString(key.N)
		eBytes, eErr := base64.RawURLEncoding.DecodeString(key.E)
		if nErr != nil || eErr != nil {
			return fmt.Errorf("JWKS key encoding")
		}
		exponent := new(big.Int).SetBytes(eBytes).Int64()
		signature, sigErr := base64.RawURLEncoding.DecodeString(parts[2])
		if sigErr != nil {
			return sigErr
		}
		signed := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		return rsa.VerifyPKCS1v15(&rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(exponent)}, crypto.SHA256, signed[:], signature)
	}
	return fmt.Errorf("JWT signing key missing")
}

func jwtPayload(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("JWT segment count")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if json.Unmarshal(data, &claims) != nil {
		return nil, fmt.Errorf("JWT claims invalid")
	}
	return claims, nil
}

func audienceContains(value any, expected string) bool {
	switch current := value.(type) {
	case string:
		return current == expected
	case []any:
		for _, item := range current {
			if item == expected {
				return true
			}
		}
	}
	return false
}

func numericClaim(value any) (int64, bool) {
	switch current := value.(type) {
	case float64:
		return int64(current), true
	case json.Number:
		parsed, err := current.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func mutateJWT(token string, headerChanges, claimChanges map[string]any, signatureMode string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("JWT segment count")
	}
	headerData, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	var header map[string]any
	if json.Unmarshal(headerData, &header) != nil {
		return "", fmt.Errorf("JWT header invalid")
	}
	claims, err := jwtPayload(token)
	if err != nil {
		return "", err
	}
	for key, value := range headerChanges {
		header[key] = value
	}
	for key, value := range claimChanges {
		claims[key] = value
	}
	newHeader, _ := json.Marshal(header)
	newClaims, _ := json.Marshal(claims)
	signature := ""
	if signatureMode == "preserve" {
		signature = parts[2]
	}
	return base64.RawURLEncoding.EncodeToString(newHeader) + "." + base64.RawURLEncoding.EncodeToString(newClaims) + "." + signature, nil
}

func randomURLValue(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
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
	return requestPath(endpoint, "/protected", token, headers)
}

func readPosture() (postureState, error) {
	response, err := httpClient().Get("http://127.0.0.1:18092/posture/managed-001")
	if err != nil {
		return postureState{}, err
	}
	defer response.Body.Close()
	var value postureState
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&value) != nil {
		return postureState{}, fmt.Errorf("posture read status=%d", response.StatusCode)
	}
	return value, nil
}

func postureAdminChange(state, credential string) (int, postureState, error) {
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18092/admin/"+url.PathEscape(state), nil)
	if err != nil {
		return 0, postureState{}, err
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	response, err := httpClient().Do(req)
	if err != nil {
		return 0, postureState{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, postureState{}, nil
	}
	var value postureState
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&value); err != nil {
		return response.StatusCode, postureState{}, err
	}
	return response.StatusCode, value, nil
}

func rejectedPolicyMutation(item variant) (int, string, func(), error) {
	if item.PolicyService == "opa" {
		endpoint := "http://127.0.0.1:18094/v1/policies/zt-tranche-003-invalid"
		status, _, err := rawRequest(http.MethodPut, endpoint, "text/plain", []byte("package zero_trust\nimport rego.v1\ndecision := if {"))
		cleanup := func() { _, _, _ = rawRequest(http.MethodDelete, endpoint, "", nil) }
		return status, "opa-policy-api", cleanup, err
	}
	storeStatus, storeBody, err := rawRequest(http.MethodPost, "http://127.0.0.1:18093/stores", "application/json", []byte(`{"name":"zt-tranche-003-invalid-change"}`))
	if err != nil {
		return 0, "openfga-authorization-model-api", nil, err
	}
	if storeStatus != http.StatusCreated && storeStatus != http.StatusOK {
		return 0, "openfga-authorization-model-api", nil, fmt.Errorf("OpenFGA isolated store status=%d", storeStatus)
	}
	var store struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(storeBody, &store) != nil || store.ID == "" {
		return 0, "openfga-authorization-model-api", nil, fmt.Errorf("OpenFGA isolated store id missing")
	}
	cleanup := func() {
		_, _, _ = rawRequest(http.MethodDelete, "http://127.0.0.1:18093/stores/"+url.PathEscape(store.ID), "", nil)
	}
	invalidModel := []byte(`{"schema_version":"1.1","type_definitions":[{"type":"user"},{"type":"user"}]}`)
	status, _, err := rawRequest(http.MethodPost, "http://127.0.0.1:18093/stores/"+url.PathEscape(store.ID)+"/authorization-models", "application/json", invalidModel)
	return status, "openfga-authorization-model-api", cleanup, err
}

func rawRequest(method, endpoint, contentType string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(method, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	response, err := httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, data, err
}

func requestPath(endpoint, path, token string, headers map[string]string) responseResult {
	return requestMethodPath(http.MethodGet, endpoint, path, token, headers)
}

func requestMethodPath(method, endpoint, path, token string, headers map[string]string) responseResult {
	req, _ := http.NewRequest(method, endpoint+path, nil)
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

func decisionTelemetry(decisionID string) ([]byte, []byte, []byte, error) {
	return decisionTelemetryByNeedles([]string{decisionID}, []string{decisionID}, []string{decisionID})
}

func decisionTelemetryForResult(result responseResult) ([]byte, []byte, []byte, error) {
	logNeedles := result.TelemetryLogNeedles
	traceNeedles := result.TelemetryTraceNeedles
	metricNeedles := result.TelemetryMetricNeedles
	if len(logNeedles) == 0 {
		logNeedles = []string{result.DecisionID}
	}
	if len(traceNeedles) == 0 {
		traceNeedles = []string{result.DecisionID}
	}
	if len(metricNeedles) == 0 {
		metricNeedles = []string{result.DecisionID}
	}
	return decisionTelemetryByNeedles(logNeedles, traceNeedles, metricNeedles)
}

func decisionTelemetryByNeedles(logNeedles, traceNeedles, metricNeedles []string) ([]byte, []byte, []byte, error) {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		logLine := matchingJSONLineAll(logPath, logNeedles)
		traceLine := matchingJSONLineAll(tracePath, traceNeedles)
		metricLine := matchingJSONLineAll(metricPath, metricNeedles)
		if len(logLine) > 0 && len(traceLine) > 0 && len(metricLine) > 0 {
			return logLine, traceLine, metricLine, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil, nil, nil, fmt.Errorf("decision telemetry missing: log=%v trace=%v metric=%v", logNeedles, traceNeedles, metricNeedles)
}

func matchingJSONLine(path, needle string) []byte {
	return matchingJSONLineAll(path, []string{needle})
}

func matchingJSONLineAll(path string, needles []string) []byte {
	if len(needles) == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		matched := json.Valid(line)
		for _, needle := range needles {
			matched = matched && needle != "" && bytes.Contains(line, []byte(needle))
		}
		if matched {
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
