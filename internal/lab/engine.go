// SPDX-License-Identifier: Apache-2.0

package lab

import "fmt"

const FixedTime = "2026-08-28T00:00:00+09:00"

type Context struct {
	SubjectID       string `json:"subject_id"`
	SubjectEpoch    int    `json:"subject_epoch"`
	DeviceID        string `json:"device_id"`
	DeviceEpoch     int    `json:"device_epoch"`
	DeviceCompliant bool   `json:"device_compliant"`
	AuthenticatedAt string `json:"authenticated_at"`
}

type Request struct {
	Context    Context `json:"context"`
	ResourceID string  `json:"resource_id"`
	Action     string  `json:"action"`
}

type Resource struct {
	ID             string          `json:"id"`
	Classification string          `json:"classification"`
	AllowedActions map[string]bool `json:"-"`
}

type Snapshot struct {
	SubjectID                string `json:"subject_id"`
	SubjectKind              string `json:"subject_kind,omitempty"`
	SubjectEpoch             int    `json:"subject_epoch"`
	AssuranceLevel           int    `json:"assurance_level,omitempty"`
	DeviceID                 string `json:"device_id"`
	DeviceEpoch              int    `json:"device_epoch"`
	DeviceCompliant          bool   `json:"device_compliant"`
	WorkloadID               string `json:"workload_id,omitempty"`
	WorkloadEpoch            int    `json:"workload_epoch,omitempty"`
	WorkloadAttested         bool   `json:"workload_attested,omitempty"`
	ResourceID               string `json:"resource_id"`
	Classification           string `json:"resource_classification"`
	Action                   string `json:"action"`
	Purpose                  string `json:"purpose,omitempty"`
	NetworkZone              string `json:"network_zone,omitempty"`
	NetworkEncrypted         bool   `json:"network_encrypted,omitempty"`
	PolicyInformationVersion string `json:"policy_information_version,omitempty"`
	SignalsFresh             bool   `json:"signals_fresh,omitempty"`
}

type Decision struct {
	ID             string   `json:"decision_id"`
	Result         string   `json:"result"`
	Reason         string   `json:"reason"`
	PolicyRevision string   `json:"policy_revision"`
	EvaluatedAt    string   `json:"evaluated_at"`
	Snapshot       Snapshot `json:"snapshot"`
	Obligations    []string `json:"obligations,omitempty"`
}

type Event struct {
	Sequence   int    `json:"sequence"`
	Type       string `json:"type"`
	DecisionID string `json:"decision_id,omitempty"`
	SubjectID  string `json:"subject_id,omitempty"`
	Result     string `json:"result,omitempty"`
	Reason     string `json:"reason,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	Detail     string `json:"detail,omitempty"`
	At         string `json:"at"`
}

type Engine struct {
	policyAvailable bool
	policyRevision  string
	decisionCounter int
	eventCounter    int
	subjectEpochs   map[string]int
	deviceEpochs    map[string]int
	resources       map[string]Resource
	events          []Event
}

func NewEngine() *Engine {
	return &Engine{
		policyAvailable: true,
		policyRevision:  "policy-2026-08-28.1",
		subjectEpochs:   map[string]int{"employee-001": 1},
		deviceEpochs:    map[string]int{"device-001": 1},
		resources: map[string]Resource{
			"orders-001": {
				ID:             "orders-001",
				Classification: "restricted",
				AllowedActions: map[string]bool{"read": true},
			},
		},
	}
}

func ValidContext() Context {
	return Context{
		SubjectID:       "employee-001",
		SubjectEpoch:    1,
		DeviceID:        "device-001",
		DeviceEpoch:     1,
		DeviceCompliant: true,
		AuthenticatedAt: FixedTime,
	}
}

func (e *Engine) Evaluate(request Request) Decision {
	e.decisionCounter++
	resource, resourceKnown := e.resources[request.ResourceID]
	snapshot := Snapshot{
		SubjectID:       request.Context.SubjectID,
		SubjectEpoch:    request.Context.SubjectEpoch,
		DeviceID:        request.Context.DeviceID,
		DeviceEpoch:     request.Context.DeviceEpoch,
		DeviceCompliant: request.Context.DeviceCompliant,
		ResourceID:      request.ResourceID,
		Action:          request.Action,
	}
	if resourceKnown {
		snapshot.Classification = resource.Classification
	} else {
		snapshot.Classification = "unknown"
	}

	result, reason := "permit", "policy_satisfied"
	switch {
	case !e.policyAvailable:
		result, reason = "deny", "policy_unavailable"
	case e.subjectEpochs[request.Context.SubjectID] == 0:
		result, reason = "deny", "unknown_subject"
	case request.Context.SubjectEpoch != e.subjectEpochs[request.Context.SubjectID]:
		result, reason = "deny", "stale_subject_context"
	case e.deviceEpochs[request.Context.DeviceID] == 0:
		result, reason = "deny", "unknown_device"
	case request.Context.DeviceEpoch != e.deviceEpochs[request.Context.DeviceID]:
		result, reason = "deny", "stale_device_signal"
	case !request.Context.DeviceCompliant:
		result, reason = "deny", "device_non_compliant"
	case !resourceKnown:
		result, reason = "deny", "unknown_resource"
	case !resource.AllowedActions[request.Action]:
		result, reason = "deny", "undefined_action"
	}

	decision := Decision{
		ID:             fmt.Sprintf("decision-%03d", e.decisionCounter),
		Result:         result,
		Reason:         reason,
		PolicyRevision: e.policyRevision,
		EvaluatedAt:    FixedTime,
		Snapshot:       snapshot,
	}
	e.appendEvent(Event{
		Type:       "enforced",
		DecisionID: decision.ID,
		SubjectID:  request.Context.SubjectID,
		Result:     result,
		Reason:     reason,
	})
	return decision
}

func (e *Engine) RevokeSubject(subjectID string) int {
	e.subjectEpochs[subjectID]++
	e.appendEvent(Event{Type: "subject_revoked", SubjectID: subjectID, Reason: "administrative_revocation"})
	return e.subjectEpochs[subjectID]
}

func (e *Engine) RefreshDevice(deviceID string) int {
	e.deviceEpochs[deviceID]++
	e.appendEvent(Event{Type: "device_signal_refreshed", Reason: deviceID})
	return e.deviceEpochs[deviceID]
}

func (e *Engine) SetPolicyAvailable(available bool) {
	e.policyAvailable = available
	e.appendEvent(Event{Type: "policy_availability_changed", Result: fmt.Sprintf("%t", available)})
}

func (e *Engine) Events() []Event {
	result := make([]Event, len(e.events))
	copy(result, e.events)
	return result
}

func (e *Engine) appendEvent(event Event) {
	e.eventCounter++
	event.Sequence = e.eventCounter
	event.At = FixedTime
	e.events = append(e.events, event)
}
