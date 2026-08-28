// SPDX-License-Identifier: Apache-2.0

package lab

func enterpriseBase(name, purpose string) ScenarioResult {
	result := base(name, purpose)
	result.Isolation = "deterministic in-memory enterprise model; synthetic identities, signals and resources; no sockets, credentials or external targets"
	return result
}

func runArchitectureFlow() ScenarioResult {
	e := NewEnterpriseEngine()
	d := e.Evaluate(ValidHumanRequest())
	r := enterpriseBase("architecture-flow", "Resource、Subject、PIP、PE/PA、PEPのDecision連鎖を一つの再構成可能な記録にする")
	r.Expected = []string{"permit", "all policy inputs captured", "PEP enforcement event"}
	r.Decisions, r.Events = []Decision{d}, e.Events()
	r.Passed = d.Result == "permit" && d.Snapshot.SubjectKind == "human" && d.Snapshot.PolicyInformationVersion != "" && d.Snapshot.NetworkEncrypted && mediated(r)
	return r
}

func runIdentityLifecycle() ScenarioResult {
	e := NewEnterpriseEngine()
	disabled := ValidHumanRequest()
	disabled.SubjectID = "disabled-001"
	low := ValidHumanRequest()
	s := e.Subjects[low.SubjectID]
	s.AssuranceLevel = 1
	e.Subjects[low.SubjectID] = s
	d1 := e.Evaluate(disabled)
	d2 := e.Evaluate(low)
	s.AssuranceLevel = 2
	e.Subjects[low.SubjectID] = s
	d3 := e.Evaluate(low)
	r := enterpriseBase("identity-lifecycle", "Identityの無効化、Assurance不足、再認証後の許可を検証する")
	r.Expected = []string{"inactive_subject", "insufficient_assurance", "permit after assurance restored"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = reasons(r.Decisions[:2], "inactive_subject", "insufficient_assurance") && d3.Result == "permit" && mediated(r)
	return r
}

func runDevicePosture() ScenarioResult {
	e := NewEnterpriseEngine()
	good := ValidHumanRequest()
	unsafe := good
	unsafe.DeviceID = "unsafe-001"
	stale := good
	stale.DeviceEpoch = 0
	d1, d2, d3 := e.Evaluate(good), e.Evaluate(unsafe), e.Evaluate(stale)
	r := enterpriseBase("device-posture", "Managed/Compliant/FreshなDevice Signalだけを許可する")
	r.Expected = []string{"permit", "device_non_compliant", "stale_device_signal"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Result == "permit" && d2.Reason == "device_non_compliant" && d3.Reason == "stale_device_signal" && mediated(r)
	return r
}

func runWorkloadIdentity() ScenarioResult {
	e := NewEnterpriseEngine()
	good := ValidWorkloadRequest()
	foreign := good
	foreign.WorkloadID = "spiffe://foreign.test/orders"
	stale := good
	stale.WorkloadEpoch = 0
	d1, d2, d3 := e.Evaluate(good), e.Evaluate(foreign), e.Evaluate(stale)
	r := enterpriseBase("workload-identity", "暗号的Workload ID、Trust Domain、Attestation世代をService間Policyへ結合する")
	r.Expected = []string{"permit", "workload_not_attested", "stale_workload_identity"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Result == "permit" && d2.Reason == "workload_not_attested" && d3.Reason == "stale_workload_identity" && mediated(r)
	return r
}

func runNetworkMultitier() ScenarioResult {
	e := NewEnterpriseEngine()
	good := ValidHumanRequest()
	clear := good
	clear.NetworkEncrypted = false
	wrongZone := good
	wrongZone.NetworkZone = "public"
	d1, d2, d3 := e.Evaluate(good), e.Evaluate(clear), e.Evaluate(wrongZone)
	r := enterpriseBase("network-multitier", "Network位置を信頼根拠にせず、暗号化とResource別Zone制約をIdentity Policyと同時評価する")
	r.Expected = []string{"permit", "insecure_transport", "network_zone_not_allowed"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Result == "permit" && d2.Reason == "insecure_transport" && d3.Reason == "network_zone_not_allowed" && mediated(r)
	return r
}

func runDataProtection() ScenarioResult {
	e := NewEnterpriseEngine()
	good := ValidHumanRequest()
	wrongPurpose := good
	wrongPurpose.Purpose = "marketing"
	write := good
	write.Action = "write"
	d1, d2, d3 := e.Evaluate(good), e.Evaluate(wrongPurpose), e.Evaluate(write)
	r := enterpriseBase("data-protection", "Data分類、Action、利用目的、Mask/Audit Obligationを同じ判断で強制する")
	r.Expected = []string{"permit with masking", "purpose_not_allowed", "undefined_action"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Result == "permit" && contains(d1.Obligations, "mask_sensitive_fields") && hasEvent(r.Events, "enforced", "obligations=mask_sensitive_fields,emit_audit_event") && d2.Reason == "purpose_not_allowed" && d3.Reason == "undefined_action" && mediated(r)
	return r
}

func runContinuousEvaluation() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	d1 := e.Evaluate(req)
	e.PolicyInformation.ThreatLevel = "high"
	d2 := e.Evaluate(req)
	s := e.Subjects[req.SubjectID]
	s.AssuranceLevel = 3
	e.Subjects[req.SubjectID] = s
	d3 := e.Evaluate(req)
	r := enterpriseBase("continuous-evaluation", "Session中のThreat変化で再評価し、Step-up完了まで権限を増加させない")
	r.Expected = []string{"initial permit", "step_up_required", "permit after step-up"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Result == "permit" && d2.Reason == "step_up_required" && d3.Result == "permit" && mediated(r)
	return r
}

func runPolicyInformation() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	e.PolicyInformation.Fresh = false
	d1 := e.Evaluate(req)
	e.PolicyInformation.Available = false
	d2 := e.Evaluate(req)
	e.RefreshPolicyInformation()
	d3 := e.Evaluate(req)
	r := enterpriseBase("policy-information", "PIPの鮮度、可用性、VersionをDecisionへ結合し、欠落時はFail Closedする")
	r.Expected = []string{"stale_policy_information", "policy_information_unavailable", "permit after refresh"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Reason == "stale_policy_information" && d2.Reason == "policy_information_unavailable" && d3.Result == "permit" && d3.Snapshot.PolicyInformationVersion == "pip-2026-08-28.2" && mediated(r)
	return r
}

func runEnforcementBypass() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	bypass := req
	bypass.BypassRequested = true
	d1 := e.Evaluate(bypass)
	e.EnforcementAvailable = false
	d2 := e.Evaluate(req)
	e.EnforcementAvailable = true
	d3 := e.Evaluate(req)
	r := enterpriseBase("enforcement-bypass", "PEP迂回要求とPEP障害を隔離モデルで拒否し、復旧後だけ強制する")
	r.Expected = []string{"enforcement_bypass_blocked", "enforcement_unavailable", "mediated permit"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Reason == "enforcement_bypass_blocked" && d2.Reason == "enforcement_unavailable" && d3.Result == "permit" && mediated(r)
	return r
}

func runRevocationPropagation() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	d1 := e.Evaluate(req)
	e.Revoke(req.SubjectID)
	d2 := e.Evaluate(req)
	req.SubjectEpoch++
	d3 := e.Evaluate(req)
	r := enterpriseBase("revocation-propagation", "Identity世代の失効をDecisionとPEPへ伝播し、古いContextを拒否する")
	r.Expected = []string{"permit", "stale_subject_context", "permit after fresh authentication"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = d1.Result == "permit" && d2.Reason == "stale_subject_context" && d3.Result == "permit" && mediated(r)
	return r
}

func runControlPlaneFailure() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	e.PolicyIntegrity = false
	d1 := e.Evaluate(req)
	e.PolicyIntegrity = true
	e.DecisionAvailable = false
	d2 := e.Evaluate(req)
	e.DecisionAvailable = true
	e.PolicyInformation.Available = false
	d3 := e.Evaluate(req)
	r := enterpriseBase("control-plane-failure", "Policy改ざん、Decision停止、PIP停止を個別にFail Closedする")
	r.Expected = []string{"policy_integrity_failed", "policy_unavailable", "policy_information_unavailable"}
	r.Decisions, r.Events = []Decision{d1, d2, d3}, e.Events()
	r.Passed = reasons(r.Decisions, "policy_integrity_failed", "policy_unavailable", "policy_information_unavailable") && mediated(r)
	return r
}

func runMigration() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	e.SetStage("inventory")
	e.SetStage("observe-only")
	e.SetStage("shadow")
	shadow := e.Evaluate(req)
	e.SetStage("cutover")
	cutover := e.Evaluate(req)
	e.SetStage("rollback-tested")
	rollback := e.Evaluate(req)
	r := enterpriseBase("migration-shadow-cutover", "Inventory、Observe-only、Shadow、Cutover、Rollbackの段階移行を同じOracleで検証する")
	r.Expected = []string{"shadow decision", "cutover decision", "rollback-tested"}
	r.Decisions, r.Events = []Decision{shadow, cutover, rollback}, e.Events()
	r.Passed = shadow.Result == "permit" && cutover.Result == "permit" && rollback.Result == "permit" && hasEvent(r.Events, "migration_stage", "rollback-tested") && mediated(r)
	return r
}

func runOperationsReconstruction() ScenarioResult {
	e := NewEnterpriseEngine()
	good := ValidHumanRequest()
	bad := good
	bad.Purpose = "marketing"
	d1, d2 := e.Evaluate(good), e.Evaluate(bad)
	r := enterpriseBase("operations-reconstruction", "運用者がDecision IDから入力、Policy/PIP版、結果、理由、PEP Eventを再構成する")
	r.Expected = []string{"permit reconstruction", "deny reconstruction", "one enforcement per decision"}
	r.Decisions, r.Events = []Decision{d1, d2}, e.Events()
	r.Passed = d1.ID != d2.ID && d2.Reason == "purpose_not_allowed" && d1.Snapshot.PolicyInformationVersion != "" && mediated(r)
	return r
}

func runThreatDecisionSubversion() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	e.PolicyIntegrity = false
	d1 := e.Evaluate(req)
	e.PolicyIntegrity = true
	d2 := e.Evaluate(req)
	r := enterpriseBase("threat-decision-subversion", "Decision Process改ざんを外部接続なしの隔離モデルで検出しFail Closedする")
	r.Expected = []string{"deny tampered policy", "permit restored trusted policy"}
	r.Decisions, r.Events = []Decision{d1, d2}, e.Events()
	r.Passed = d1.Reason == "policy_integrity_failed" && d2.Result == "permit" && mediated(r)
	return r
}

func runThreatCredentialAbuse() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	e.PolicyInformation.ThreatLevel = "high"
	d1 := e.Evaluate(req)
	e.Revoke(req.SubjectID)
	d2 := e.Evaluate(req)
	r := enterpriseBase("threat-credential-abuse", "窃取Credentialを模した高Riskと失効済みContextを隔離モデルで拒否する")
	r.Expected = []string{"step_up_required", "stale_subject_context"}
	r.Decisions, r.Events = []Decision{d1, d2}, e.Events()
	r.Passed = d1.Reason == "step_up_required" && d2.Reason == "stale_subject_context" && mediated(r)
	return r
}

func runDeterministicCapacity() ScenarioResult {
	e := NewEnterpriseEngine()
	req := ValidHumanRequest()
	decisions := make([]Decision, 0, 64)
	for i := 0; i < 64; i++ {
		decisions = append(decisions, e.Evaluate(req))
	}
	r := enterpriseBase("deterministic-capacity", "Wall clockに依存せず64 Decisionの完全強制、順序、記録量を容量Budgetとして検証する")
	r.Expected = []string{"64 permits", "64 unique decisions", "64 enforcement events"}
	r.Decisions, r.Events = decisions, e.Events()
	r.Passed = len(r.Events) == 64 && decisions[0].ID == "enterprise-decision-001" && decisions[63].ID == "enterprise-decision-064" && mediated(r)
	return r
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func hasEvent(events []Event, eventType, detail string) bool {
	for _, event := range events {
		if event.Type == eventType && event.Detail == detail {
			return true
		}
	}
	return false
}
