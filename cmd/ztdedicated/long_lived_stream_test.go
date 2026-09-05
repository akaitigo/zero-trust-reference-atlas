// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func longLivedEvent(connectionID, profile, eventType, decisionID, reason string, sequence, successfulOperations int, succeeded bool, eventAt, receivedAt time.Time) observedRuntimeStreamEvent {
	status := http.StatusOK
	if eventType == "access-revoked" {
		status = http.StatusForbidden
	}
	operationID := ""
	if eventType == "operation-authorized" {
		operationID = "pre-operation"
	} else if eventType == "access-revoked" {
		operationID = "post-operation"
	}
	return observedRuntimeStreamEvent{
		Event: runtimeStreamEvent{
			ConnectionID:         connectionID,
			Sequence:             sequence,
			Type:                 eventType,
			EventAt:              eventAt.UTC().Format(time.RFC3339Nano),
			PolicyProfile:        profile,
			DecisionID:           decisionID,
			Reason:               reason,
			Status:               status,
			ExistingConnection:   true,
			OperationSucceeded:   succeeded,
			SuccessfulOperations: successfulOperations,
			OperationID:          operationID,
		},
		ReceivedAt: receivedAt,
	}
}

func validLongLivedInputs() ([]observedRuntimeStreamEvent, time.Time, time.Time, responseResult, responseResult, observedRuntimeStreamEvent, variant) {
	base := time.Date(2026, time.September, 5, 12, 0, 0, 0, time.UTC)
	started := base.Add(20 * time.Millisecond)
	acknowledged := base.Add(30 * time.Millisecond)
	connectionID := "stream-existing"
	profile := "opa"
	events := []observedRuntimeStreamEvent{
		longLivedEvent(connectionID, profile, "connection-authorized", "initial", "policy_satisfied", 1, 0, false, base, base),
		longLivedEvent(connectionID, profile, "operation-authorized", "permit-1", "policy_satisfied", 2, 1, true, base.Add(10*time.Millisecond), base.Add(10*time.Millisecond)),
		longLivedEvent(connectionID, profile, "access-revoked", "deny-2", "inactive_or_unverifiable_token", 3, 1, false, base.Add(90*time.Millisecond), base.Add(90*time.Millisecond)),
	}
	same := responseResult{Status: http.StatusForbidden, DecisionID: "reconnect-deny", Reason: "inactive_or_unverifiable_token"}
	fresh := responseResult{Status: http.StatusOK}
	freshEvent := longLivedEvent("stream-fresh", profile, "connection-authorized", "fresh-permit", "policy_satisfied", 1, 0, false, base.Add(100*time.Millisecond), base.Add(100*time.Millisecond))
	item := variant{ID: "keycloak-opa-envoy-otel", PolicyService: profile}
	return events, started, acknowledged, same, fresh, freshEvent, item
}

func TestAssessLongLivedRevocationRequiresTerminationAndFreshReconnect(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	outcome, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Result.Status != http.StatusForbidden || outcome.Result.DecisionID != "deny-2" {
		t.Fatalf("unexpected terminal result: %+v", outcome.Result)
	}
	if outcome.Observed["post_ack_successful_operations"] != 0 || outcome.Observed["fresh_connection_differs"] != true {
		t.Fatalf("unexpected observation: %+v", outcome.Observed)
	}
	if len(outcome.Assertions) != 10 {
		t.Fatalf("unexpected assertions: %v", outcome.Assertions)
	}
}

func TestAssessLongLivedRevocationBindsOpenFGAProfileResponsibility(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	item.ID = "keycloak-openfga-envoy-otel"
	item.PolicyService = "openfga"
	for index := range events {
		events[index].Event.PolicyProfile = "openfga"
	}
	freshEvent.Event.PolicyProfile = "openfga"
	outcome, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true)
	if err != nil {
		t.Fatal(err)
	}
	responsibility := outcome.Observed["implementation_responsibility"].(map[string]any)
	if responsibility["policy"] != "openfga" || responsibility["enforcement"] != "envoy-initial-plus-resource-operation-pep" {
		t.Fatalf("unexpected OpenFGA responsibility: %+v", responsibility)
	}
}

func TestAssessLongLivedRevocationRejectsPostAckPermit(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	postAckPermit := longLivedEvent("stream-existing", "opa", "operation-authorized", "permit-after-ack", "policy_satisfied", 3, 2, true, acknowledged.Add(time.Millisecond), acknowledged.Add(time.Millisecond))
	postAckPermit.Event.OperationID = "post-ack-permit"
	events = append(events[:2], postAckPermit, events[2])
	events[3].Event.Sequence = 4
	events[3].Event.SuccessfulOperations = 2
	_, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true)
	if err == nil || !strings.Contains(err.Error(), "long-lived revocation oracle failed") {
		t.Fatalf("post-ack permit must fail closed: %v", err)
	}
}

func TestAssessLongLivedRevocationRecordsInFlightReevaluationWithoutCountingOperation(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	inFlight := longLivedEvent("stream-existing", "opa", "reevaluation-authorized", "in-flight-permit", "policy_satisfied", 3, 1, false, acknowledged.Add(time.Millisecond), acknowledged.Add(time.Millisecond))
	events = append(events[:2], inFlight, events[2])
	events[3].Event.Sequence = 4
	outcome, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Observed["post_ack_successful_operations"] != 0 || outcome.Observed["post_ack_reevaluation_permits"] != 1 {
		t.Fatalf("in-flight reevaluation was not distinguished from operation success: %+v", outcome.Observed)
	}
}

func TestAssessLongLivedRevocationAcceptsIdleDenyThatPreemptsPostAckOperation(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	events[2].Event.OperationID = ""
	events[2].ReceivedAt = acknowledged.Add(-time.Millisecond)
	events[2].Event.EventAt = events[2].ReceivedAt.UTC().Format(time.RFC3339Nano)
	outcome, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", false)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Observed["termination_trigger"] != "idle-reevaluation-preempted-operation" {
		t.Fatalf("preemptive idle deny was not distinguished: %+v", outcome.Observed)
	}
	timing := outcome.Observed["revocation_timing"].(map[string]any)
	if timing["deny_preceded_revocation_ack"] != true || timing["ack_to_deny_ms"] != int64(0) {
		t.Fatalf("pre-ack deny timing is not explicit: %+v", timing)
	}
}

func TestAssessLongLivedRevocationRejectsOpenConnectionAndReconnectAmbiguity(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	if _, err := assessLongLivedRevocation(events, started, acknowledged, false, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true); err == nil {
		t.Fatal("connection remaining open must fail")
	}
	same.Status, same.Reason = http.StatusOK, "policy_satisfied"
	if _, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true); err == nil {
		t.Fatal("revoked-token reconnect permit must fail")
	}
	same.Status, same.Reason = http.StatusForbidden, "inactive_or_unverifiable_token"
	freshEvent.Event.ConnectionID = events[0].Event.ConnectionID
	if _, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true); err == nil {
		t.Fatal("fresh reconnect reusing connection identity must fail")
	}
}

func TestAssessLongLivedRevocationKeepsOneSecondBound(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	events[2].ReceivedAt = acknowledged.Add(time.Second + time.Millisecond)
	events[2].Event.EventAt = events[2].ReceivedAt.UTC().Format(time.RFC3339Nano)
	_, err := assessLongLivedRevocation(events, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true)
	if err == nil || !strings.Contains(err.Error(), "long-lived revocation oracle failed") {
		t.Fatalf("one-second bound must not be relaxed: %v", err)
	}
}

func TestAssessLongLivedRevocationRejectsUnknownEventAndCounterTamper(t *testing.T) {
	events, started, acknowledged, same, fresh, freshEvent, item := validLongLivedInputs()
	unknown := append([]observedRuntimeStreamEvent(nil), events...)
	unknown[1].Event.Type = "maybe-authorized"
	if _, err := assessLongLivedRevocation(unknown, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true); err == nil || !strings.Contains(err.Error(), "unknown continuous event type") {
		t.Fatalf("unknown event must fail closed: %v", err)
	}
	tampered := append([]observedRuntimeStreamEvent(nil), events...)
	tampered[1].Event.SuccessfulOperations = 0
	if _, err := assessLongLivedRevocation(tampered, started, acknowledged, true, same, fresh, freshEvent, item, time.Second, "pre-operation", "post-operation", true); err == nil || !strings.Contains(err.Error(), "counter mismatch") {
		t.Fatalf("counter tamper must fail closed: %v", err)
	}
}
