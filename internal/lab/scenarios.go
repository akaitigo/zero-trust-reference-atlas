// SPDX-License-Identifier: Apache-2.0

package lab

import "fmt"

type ScenarioResult struct {
	SchemaVersion int        `json:"schema_version"`
	Scenario      string     `json:"scenario"`
	Purpose       string     `json:"purpose"`
	Isolation     string     `json:"isolation"`
	Expected      []string   `json:"expected"`
	Decisions     []Decision `json:"decisions"`
	Events        []Event    `json:"events"`
	Passed        bool       `json:"passed"`
}

func Names() []string {
	return []string{
		"normal", "deny", "revocation", "failure", "recovery", "isolated-replay",
		"architecture-flow", "identity-lifecycle", "device-posture", "workload-identity",
		"network-multitier", "data-protection", "continuous-evaluation", "policy-information",
		"enforcement-bypass", "revocation-propagation", "control-plane-failure",
		"migration-shadow-cutover", "operations-reconstruction",
		"threat-decision-subversion", "threat-credential-abuse", "deterministic-capacity",
	}
}

func Run(name string) (ScenarioResult, error) {
	switch name {
	case "normal":
		return runNormal(), nil
	case "deny":
		return runDeny(), nil
	case "revocation":
		return runRevocation(), nil
	case "failure":
		return runFailure(), nil
	case "recovery":
		return runRecovery(), nil
	case "isolated-replay":
		return runIsolatedReplay(), nil
	case "architecture-flow":
		return runArchitectureFlow(), nil
	case "identity-lifecycle":
		return runIdentityLifecycle(), nil
	case "device-posture":
		return runDevicePosture(), nil
	case "workload-identity":
		return runWorkloadIdentity(), nil
	case "network-multitier":
		return runNetworkMultitier(), nil
	case "data-protection":
		return runDataProtection(), nil
	case "continuous-evaluation":
		return runContinuousEvaluation(), nil
	case "policy-information":
		return runPolicyInformation(), nil
	case "enforcement-bypass":
		return runEnforcementBypass(), nil
	case "revocation-propagation":
		return runRevocationPropagation(), nil
	case "control-plane-failure":
		return runControlPlaneFailure(), nil
	case "migration-shadow-cutover":
		return runMigration(), nil
	case "operations-reconstruction":
		return runOperationsReconstruction(), nil
	case "threat-decision-subversion":
		return runThreatDecisionSubversion(), nil
	case "threat-credential-abuse":
		return runThreatCredentialAbuse(), nil
	case "deterministic-capacity":
		return runDeterministicCapacity(), nil
	default:
		return ScenarioResult{}, fmt.Errorf("未知のScenarioです: %s", name)
	}
}

func base(name, purpose string) ScenarioResult {
	return ScenarioResult{
		SchemaVersion: 1,
		Scenario:      name,
		Purpose:       purpose,
		Isolation:     "in-memory synthetic subjects, devices and resources; no network access",
	}
}

func request(context Context, resourceID, action string) Request {
	return Request{Context: context, ResourceID: resourceID, Action: action}
}

func runNormal() ScenarioResult {
	engine := NewEngine()
	decision := engine.Evaluate(request(ValidContext(), "orders-001", "read"))
	result := base("normal", "適合Contextが登録済みResourceの許可Actionへ到達できることを示す")
	result.Expected = []string{"permit", "policy_satisfied", "enforced telemetry"}
	result.Decisions = []Decision{decision}
	result.Events = engine.Events()
	result.Passed = decision.Result == "permit" && decision.Reason == "policy_satisfied" && mediated(result)
	return result
}

func runDeny() ScenarioResult {
	engine := NewEngine()
	nonCompliant := ValidContext()
	nonCompliant.DeviceCompliant = false
	decisions := []Decision{
		engine.Evaluate(request(nonCompliant, "orders-001", "read")),
		engine.Evaluate(request(ValidContext(), "unknown-001", "read")),
		engine.Evaluate(request(ValidContext(), "orders-001", "delete")),
	}
	result := base("deny", "不適合Device、未知Resource、未定義Actionを既定拒否する")
	result.Expected = []string{"device_non_compliant", "unknown_resource", "undefined_action"}
	result.Decisions = decisions
	result.Events = engine.Events()
	result.Passed = reasons(decisions, "device_non_compliant", "unknown_resource", "undefined_action") && mediated(result)
	return result
}

func runRevocation() ScenarioResult {
	engine := NewEngine()
	context := ValidContext()
	before := engine.Evaluate(request(context, "orders-001", "read"))
	engine.RevokeSubject(context.SubjectID)
	after := engine.Evaluate(request(context, "orders-001", "read"))
	result := base("revocation", "主体失効後に既存Contextを拒否する")
	result.Expected = []string{"permit before revocation", "deny after revocation", "stale_subject_context"}
	result.Decisions = []Decision{before, after}
	result.Events = engine.Events()
	result.Passed = before.Result == "permit" && after.Result == "deny" && after.Reason == "stale_subject_context" && mediated(result)
	return result
}

func runFailure() ScenarioResult {
	engine := NewEngine()
	engine.SetPolicyAvailable(false)
	decision := engine.Evaluate(request(ValidContext(), "orders-001", "read"))
	result := base("failure", "Policy Decision停止中にrestricted ResourceをFail Closedする")
	result.Expected = []string{"deny", "policy_unavailable"}
	result.Decisions = []Decision{decision}
	result.Events = engine.Events()
	result.Passed = decision.Result == "deny" && decision.Reason == "policy_unavailable" && mediated(result)
	return result
}

func runRecovery() ScenarioResult {
	engine := NewEngine()
	engine.SetPolicyAvailable(false)
	duringFailure := engine.Evaluate(request(ValidContext(), "orders-001", "read"))
	engine.SetPolicyAvailable(true)
	afterRecovery := engine.Evaluate(request(ValidContext(), "orders-001", "read"))
	result := base("recovery", "Policy Decision復旧後に新しいDecisionでだけアクセスを再開する")
	result.Expected = []string{"deny during failure", "permit after recovery"}
	result.Decisions = []Decision{duringFailure, afterRecovery}
	result.Events = engine.Events()
	result.Passed = duringFailure.Result == "deny" && duringFailure.Reason == "policy_unavailable" && afterRecovery.Result == "permit" && mediated(result)
	return result
}

func runIsolatedReplay() ScenarioResult {
	engine := NewEngine()
	oldContext := ValidContext()
	before := engine.Evaluate(request(oldContext, "orders-001", "read"))
	newSubjectEpoch := engine.RevokeSubject(oldContext.SubjectID)
	newDeviceEpoch := engine.RefreshDevice(oldContext.DeviceID)
	staleSubject := engine.Evaluate(request(oldContext, "orders-001", "read"))
	staleDeviceContext := oldContext
	staleDeviceContext.SubjectEpoch = newSubjectEpoch
	staleDevice := engine.Evaluate(request(staleDeviceContext, "orders-001", "read"))
	freshContext := staleDeviceContext
	freshContext.DeviceEpoch = newDeviceEpoch
	fresh := engine.Evaluate(request(freshContext, "orders-001", "read"))
	result := base("isolated-replay", "失効済み主体Contextと古いDevice Signalの再利用を隔離Engineで拒否する")
	result.Expected = []string{"stale_subject_context", "stale_device_signal", "fresh context permit"}
	result.Decisions = []Decision{before, staleSubject, staleDevice, fresh}
	result.Events = engine.Events()
	result.Passed = before.Result == "permit" && staleSubject.Reason == "stale_subject_context" && staleDevice.Reason == "stale_device_signal" && fresh.Result == "permit" && mediated(result)
	return result
}

func reasons(decisions []Decision, expected ...string) bool {
	if len(decisions) != len(expected) {
		return false
	}
	for i := range expected {
		if decisions[i].Result != "deny" || decisions[i].Reason != expected[i] {
			return false
		}
	}
	return true
}

func mediated(result ScenarioResult) bool {
	seen := map[string]bool{}
	for _, event := range result.Events {
		if event.Type == "enforced" {
			seen[event.DecisionID] = true
		}
	}
	for _, decision := range result.Decisions {
		if !seen[decision.ID] {
			return false
		}
	}
	return true
}
