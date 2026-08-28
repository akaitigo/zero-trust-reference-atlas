// SPDX-License-Identifier: Apache-2.0

package lab

import (
	"fmt"
	"strings"
)

// EnterpriseEngine is a deterministic, in-memory reference model of the
// resource/subject/PIP/PE/PA/PEP chain described by NIST SP 800-207. It is a
// teaching and conformance harness, not a production authorization server.
type EnterpriseEngine struct {
	DecisionAvailable    bool
	EnforcementAvailable bool
	PolicyIntegrity      bool
	PolicyInformation    EnterprisePolicyInformation
	Subjects             map[string]EnterpriseSubject
	Devices              map[string]EnterpriseDevice
	Workloads            map[string]EnterpriseWorkload
	Resources            map[string]EnterpriseResource
	decisionCounter      int
	eventCounter         int
	events               []Event
}

type EnterpriseSubject struct {
	ID             string
	Kind           string
	Active         bool
	Epoch          int
	AssuranceLevel int
	Roles          map[string]bool
}

type EnterpriseDevice struct {
	ID        string
	Managed   bool
	Compliant bool
	Epoch     int
}

type EnterpriseWorkload struct {
	ID          string
	TrustDomain string
	Attested    bool
	Epoch       int
}

type EnterpriseResource struct {
	ID                string
	Classification    string
	Actions           map[string]bool
	RequiredRole      string
	RequiredAssurance int
	AllowedPurposes   map[string]bool
	AllowedZones      map[string]bool
	Obligations       []string
}

type EnterprisePolicyInformation struct {
	Available   bool
	Fresh       bool
	Version     string
	ThreatLevel string
}

type EnterpriseRequest struct {
	SubjectID        string
	SubjectEpoch     int
	DeviceID         string
	DeviceEpoch      int
	WorkloadID       string
	WorkloadEpoch    int
	ResourceID       string
	Action           string
	Purpose          string
	NetworkZone      string
	NetworkEncrypted bool
	BypassRequested  bool
}

func NewEnterpriseEngine() *EnterpriseEngine {
	return &EnterpriseEngine{
		DecisionAvailable:    true,
		EnforcementAvailable: true,
		PolicyIntegrity:      true,
		PolicyInformation: EnterprisePolicyInformation{
			Available: true, Fresh: true, Version: "pip-2026-08-28.1", ThreatLevel: "normal",
		},
		Subjects: map[string]EnterpriseSubject{
			"analyst-001":    {ID: "analyst-001", Kind: "human", Active: true, Epoch: 1, AssuranceLevel: 2, Roles: map[string]bool{"analyst": true}},
			"service-orders": {ID: "service-orders", Kind: "workload", Active: true, Epoch: 1, AssuranceLevel: 3, Roles: map[string]bool{"service": true}},
			"disabled-001":   {ID: "disabled-001", Kind: "human", Active: false, Epoch: 1, AssuranceLevel: 2, Roles: map[string]bool{"analyst": true}},
		},
		Devices: map[string]EnterpriseDevice{
			"managed-001": {ID: "managed-001", Managed: true, Compliant: true, Epoch: 1},
			"unsafe-001":  {ID: "unsafe-001", Managed: true, Compliant: false, Epoch: 1},
		},
		Workloads: map[string]EnterpriseWorkload{
			"spiffe://example.test/orders": {ID: "spiffe://example.test/orders", TrustDomain: "example.test", Attested: true, Epoch: 1},
			"spiffe://foreign.test/orders": {ID: "spiffe://foreign.test/orders", TrustDomain: "foreign.test", Attested: true, Epoch: 1},
		},
		Resources: map[string]EnterpriseResource{
			"customer-records": {
				ID: "customer-records", Classification: "restricted", Actions: map[string]bool{"read": true},
				RequiredRole: "analyst", RequiredAssurance: 2, AllowedPurposes: map[string]bool{"support": true},
				AllowedZones: map[string]bool{"enterprise": true}, Obligations: []string{"mask_sensitive_fields", "emit_audit_event"},
			},
			"orders-api": {
				ID: "orders-api", Classification: "internal", Actions: map[string]bool{"invoke": true},
				RequiredRole: "service", RequiredAssurance: 3, AllowedPurposes: map[string]bool{"fulfillment": true},
				AllowedZones: map[string]bool{"service-mesh": true}, Obligations: []string{"emit_service_trace"},
			},
		},
	}
}

func ValidHumanRequest() EnterpriseRequest {
	return EnterpriseRequest{
		SubjectID: "analyst-001", SubjectEpoch: 1, DeviceID: "managed-001", DeviceEpoch: 1,
		ResourceID: "customer-records", Action: "read", Purpose: "support",
		NetworkZone: "enterprise", NetworkEncrypted: true,
	}
}

func ValidWorkloadRequest() EnterpriseRequest {
	return EnterpriseRequest{
		SubjectID: "service-orders", SubjectEpoch: 1,
		WorkloadID: "spiffe://example.test/orders", WorkloadEpoch: 1,
		ResourceID: "orders-api", Action: "invoke", Purpose: "fulfillment",
		NetworkZone: "service-mesh", NetworkEncrypted: true,
	}
}

func (e *EnterpriseEngine) Evaluate(request EnterpriseRequest) Decision {
	e.decisionCounter++
	subject, subjectKnown := e.Subjects[request.SubjectID]
	device, deviceKnown := e.Devices[request.DeviceID]
	workload, workloadKnown := e.Workloads[request.WorkloadID]
	resource, resourceKnown := e.Resources[request.ResourceID]
	snapshot := Snapshot{
		SubjectID: request.SubjectID, SubjectEpoch: request.SubjectEpoch,
		DeviceID: request.DeviceID, DeviceEpoch: request.DeviceEpoch,
		WorkloadID: request.WorkloadID, WorkloadEpoch: request.WorkloadEpoch,
		ResourceID: request.ResourceID, Action: request.Action, Purpose: request.Purpose,
		NetworkZone: request.NetworkZone, NetworkEncrypted: request.NetworkEncrypted,
		PolicyInformationVersion: e.PolicyInformation.Version,
		SignalsFresh:             e.PolicyInformation.Fresh,
	}
	if subjectKnown {
		snapshot.SubjectKind = subject.Kind
		snapshot.AssuranceLevel = subject.AssuranceLevel
	}
	if deviceKnown {
		snapshot.DeviceCompliant = device.Managed && device.Compliant
	}
	if workloadKnown {
		snapshot.WorkloadAttested = workload.Attested
	}
	if resourceKnown {
		snapshot.Classification = resource.Classification
	} else {
		snapshot.Classification = "unknown"
	}

	result, reason := "permit", "policy_satisfied"
	switch {
	case request.BypassRequested:
		result, reason = "deny", "enforcement_bypass_blocked"
	case !e.EnforcementAvailable:
		result, reason = "deny", "enforcement_unavailable"
	case !e.DecisionAvailable:
		result, reason = "deny", "policy_unavailable"
	case !e.PolicyIntegrity:
		result, reason = "deny", "policy_integrity_failed"
	case !e.PolicyInformation.Available:
		result, reason = "deny", "policy_information_unavailable"
	case !e.PolicyInformation.Fresh:
		result, reason = "deny", "stale_policy_information"
	case !subjectKnown:
		result, reason = "deny", "unknown_subject"
	case !subject.Active:
		result, reason = "deny", "inactive_subject"
	case request.SubjectEpoch != subject.Epoch:
		result, reason = "deny", "stale_subject_context"
	case subject.Kind == "human" && !deviceKnown:
		result, reason = "deny", "unknown_device"
	case subject.Kind == "human" && request.DeviceEpoch != device.Epoch:
		result, reason = "deny", "stale_device_signal"
	case subject.Kind == "human" && (!device.Managed || !device.Compliant):
		result, reason = "deny", "device_non_compliant"
	case subject.Kind == "workload" && !workloadKnown:
		result, reason = "deny", "unknown_workload"
	case subject.Kind == "workload" && request.WorkloadEpoch != workload.Epoch:
		result, reason = "deny", "stale_workload_identity"
	case subject.Kind == "workload" && (!workload.Attested || workload.TrustDomain != "example.test"):
		result, reason = "deny", "workload_not_attested"
	case !request.NetworkEncrypted:
		result, reason = "deny", "insecure_transport"
	case !resourceKnown:
		result, reason = "deny", "unknown_resource"
	case !resource.Actions[request.Action]:
		result, reason = "deny", "undefined_action"
	case !resource.AllowedZones[request.NetworkZone]:
		result, reason = "deny", "network_zone_not_allowed"
	case !resource.AllowedPurposes[request.Purpose]:
		result, reason = "deny", "purpose_not_allowed"
	case !subject.Roles[resource.RequiredRole]:
		result, reason = "deny", "role_not_allowed"
	case subject.AssuranceLevel < resource.RequiredAssurance:
		result, reason = "deny", "insufficient_assurance"
	case e.PolicyInformation.ThreatLevel == "high" && subject.AssuranceLevel < 3:
		result, reason = "deny", "step_up_required"
	}

	decision := Decision{
		ID: fmt.Sprintf("enterprise-decision-%03d", e.decisionCounter), Result: result, Reason: reason,
		PolicyRevision: "policy-2026-08-28.2", EvaluatedAt: FixedTime, Snapshot: snapshot,
	}
	if result == "permit" {
		decision.Obligations = append([]string(nil), resource.Obligations...)
	}
	detail := ""
	if result == "permit" && len(decision.Obligations) > 0 {
		detail = "obligations=" + strings.Join(decision.Obligations, ",")
	}
	e.appendEnterpriseEvent(Event{
		Type: "enforced", DecisionID: decision.ID, SubjectID: request.SubjectID,
		ResourceID: request.ResourceID, Result: result, Reason: reason, Detail: detail,
	})
	return decision
}

func (e *EnterpriseEngine) SetStage(stage string) {
	e.appendEnterpriseEvent(Event{Type: "migration_stage", Detail: stage})
}

func (e *EnterpriseEngine) Revoke(subjectID string) {
	subject := e.Subjects[subjectID]
	subject.Epoch++
	e.Subjects[subjectID] = subject
	e.appendEnterpriseEvent(Event{Type: "subject_revoked", SubjectID: subjectID, Detail: fmt.Sprintf("epoch=%d", subject.Epoch)})
}

func (e *EnterpriseEngine) RefreshPolicyInformation() {
	e.PolicyInformation.Available = true
	e.PolicyInformation.Fresh = true
	e.PolicyInformation.Version = "pip-2026-08-28.2"
	e.appendEnterpriseEvent(Event{Type: "policy_information_refreshed", Detail: e.PolicyInformation.Version})
}

func (e *EnterpriseEngine) Events() []Event {
	result := make([]Event, len(e.events))
	copy(result, e.events)
	return result
}

func (e *EnterpriseEngine) appendEnterpriseEvent(event Event) {
	e.eventCounter++
	event.Sequence = e.eventCounter
	event.At = FixedTime
	e.events = append(e.events, event)
}
