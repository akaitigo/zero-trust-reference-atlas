// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const streamCloseObservationWindow = 250 * time.Millisecond

type runtimeStreamEvent struct {
	ConnectionID         string `json:"connection_id"`
	Sequence             int    `json:"sequence"`
	Type                 string `json:"type"`
	EventAt              string `json:"event_at"`
	PolicyProfile        string `json:"policy_profile"`
	DecisionID           string `json:"decision_id"`
	Reason               string `json:"reason"`
	Status               int    `json:"status"`
	ExistingConnection   bool   `json:"existing_connection"`
	OperationSucceeded   bool   `json:"operation_succeeded"`
	SuccessfulOperations int    `json:"successful_operations"`
	OperationID          string `json:"operation_id"`
}

type observedRuntimeStreamEvent struct {
	Event      runtimeStreamEvent
	ReceivedAt time.Time
}

type runtimeStreamDelivery struct {
	Observed observedRuntimeStreamEvent
	Err      error
}

type runtimeStreamConnection struct {
	response   *http.Response
	deliveries <-chan runtimeStreamDelivery
	writer     *io.PipeWriter
}

func openRuntimeStream(endpoint, token string) (*runtimeStreamConnection, responseResult) {
	reader, writer := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, endpoint+"/protected/stream", reader)
	if err != nil {
		reader.Close()
		writer.Close()
		return nil, responseResult{Err: err}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-device-id", "managed-001")
	req.Header.Set("Content-Type", "application/x-ndjson")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = revocationDenyBound
	response, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		writer.CloseWithError(err)
		return nil, responseResult{Err: err}
	}
	if response.StatusCode != http.StatusOK {
		writer.Close()
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return nil, responseResult{Status: response.StatusCode, DecisionID: response.Header.Get("x-zt-decision-id"), Reason: response.Header.Get("x-zt-reason"), Body: body}
	}
	deliveries := make(chan runtimeStreamDelivery, 16)
	go func() {
		defer close(deliveries)
		scanner := bufio.NewScanner(response.Body)
		for scanner.Scan() {
			var event runtimeStreamEvent
			if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
				deliveries <- runtimeStreamDelivery{Err: fmt.Errorf("decode continuous event: %w", err)}
				return
			}
			deliveries <- runtimeStreamDelivery{Observed: observedRuntimeStreamEvent{Event: event, ReceivedAt: time.Now()}}
		}
		if err := scanner.Err(); err != nil {
			deliveries <- runtimeStreamDelivery{Err: err}
			return
		}
		deliveries <- runtimeStreamDelivery{Err: io.EOF}
	}()
	return &runtimeStreamConnection{response: response, deliveries: deliveries, writer: writer}, responseResult{Status: response.StatusCode}
}

func (connection *runtimeStreamConnection) close() {
	if connection != nil && connection.response != nil {
		connection.writer.Close()
		connection.response.Body.Close()
	}
}

func (connection *runtimeStreamConnection) sendOperation(operationID string) error {
	if connection == nil || connection.writer == nil || operationID == "" {
		return fmt.Errorf("continuous operation is incomplete")
	}
	data, err := json.Marshal(continuousStreamCommand{Type: "operation", OperationID: operationID})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = connection.writer.Write(data)
	return err
}

type continuousStreamCommand struct {
	Type        string `json:"type"`
	OperationID string `json:"operation_id"`
}

func (connection *runtimeStreamConnection) next(timeout time.Duration) (observedRuntimeStreamEvent, error) {
	if connection == nil {
		return observedRuntimeStreamEvent{}, fmt.Errorf("continuous stream is nil")
	}
	select {
	case delivery, ok := <-connection.deliveries:
		if !ok {
			return observedRuntimeStreamEvent{}, io.EOF
		}
		return delivery.Observed, delivery.Err
	case <-time.After(timeout):
		return observedRuntimeStreamEvent{}, fmt.Errorf("continuous stream event timeout after %s", timeout)
	}
}

func runLongLivedChannelCell(token string, item variant) (cellOutcome, error) {
	connection, initialResponse := openRuntimeStream(item.Endpoint, token)
	if initialResponse.Err != nil || initialResponse.Status != http.StatusOK || connection == nil {
		return cellOutcome{}, fmt.Errorf("long-lived connection establishment failed: status=%d error=%v", initialResponse.Status, initialResponse.Err)
	}
	defer connection.close()

	events := make([]observedRuntimeStreamEvent, 0, 4)
	initial, err := connection.next(revocationDenyBound)
	if err != nil || initial.Event.Type != "connection-authorized" {
		return cellOutcome{}, fmt.Errorf("long-lived initial event missing: event=%+v error=%v", initial.Event, err)
	}
	events = append(events, initial)
	preOperationID := "pre-revocation-" + runSessionID
	if err := connection.sendOperation(preOperationID); err != nil {
		return cellOutcome{}, err
	}
	for len(events) < 32 {
		operation, err := connection.next(revocationDenyBound)
		if err != nil {
			return cellOutcome{}, fmt.Errorf("long-lived pre-revocation operation missing: %w", err)
		}
		events = append(events, operation)
		if operation.Event.Type == "operation-authorized" && operation.Event.OperationID == preOperationID {
			break
		}
	}
	if events[len(events)-1].Event.OperationID != preOperationID || !events[len(events)-1].Event.OperationSucceeded {
		return cellOutcome{}, fmt.Errorf("long-lived pre-revocation operation was not authorized")
	}

	revocationStartedAt := time.Now()
	if err := revokeToken(token); err != nil {
		return cellOutcome{}, err
	}
	revocationAcknowledgedAt := time.Now()
	postOperationID := "post-revocation-" + runSessionID
	postOperationSendErr := connection.sendOperation(postOperationID)
	postOperationSent := postOperationSendErr == nil
	for len(events) < 64 {
		observed, nextErr := connection.next(revocationDenyBound)
		if nextErr != nil {
			return cellOutcome{}, fmt.Errorf("long-lived terminal deny missing after post-ack operation sent=%t send_error=%v: %w", postOperationSent, postOperationSendErr, nextErr)
		}
		events = append(events, observed)
		if observed.Event.Type == "access-revoked" {
			break
		}
	}
	if events[len(events)-1].Event.Type != "access-revoked" {
		return cellOutcome{}, fmt.Errorf("long-lived terminal deny event limit exceeded")
	}

	_, closeErr := connection.next(streamCloseObservationWindow)
	existingConnectionClosed := closeErr == io.EOF
	sameConnection, sameTokenReconnect := openRuntimeStream(item.Endpoint, token)
	if sameConnection != nil {
		sameConnection.close()
	}
	freshToken, err := clientToken()
	if err != nil {
		return cellOutcome{}, err
	}
	freshConnection, freshResponse := openRuntimeStream(item.Endpoint, freshToken)
	freshEvent := observedRuntimeStreamEvent{}
	if freshConnection != nil {
		freshEvent, err = freshConnection.next(revocationDenyBound)
		freshConnection.close()
	}
	if err != nil {
		return cellOutcome{}, fmt.Errorf("fresh-token reconnect event missing: %w", err)
	}

	return assessLongLivedRevocation(
		events,
		revocationStartedAt,
		revocationAcknowledgedAt,
		existingConnectionClosed,
		sameTokenReconnect,
		freshResponse,
		freshEvent,
		item,
		revocationDenyBound,
		preOperationID,
		postOperationID,
		postOperationSent,
	)
}

func assessLongLivedRevocation(
	events []observedRuntimeStreamEvent,
	revocationStartedAt time.Time,
	revocationAcknowledgedAt time.Time,
	existingConnectionClosed bool,
	sameTokenReconnect responseResult,
	freshResponse responseResult,
	freshEvent observedRuntimeStreamEvent,
	item variant,
	limit time.Duration,
	preOperationID string,
	postOperationID string,
	postOperationSent bool,
) (cellOutcome, error) {
	if len(events) < 3 {
		return cellOutcome{}, fmt.Errorf("continuous event sequence is incomplete")
	}
	connectionID := events[0].Event.ConnectionID
	if connectionID == "" || events[0].Event.Type != "connection-authorized" || events[0].Event.OperationSucceeded || events[0].Event.Status != http.StatusOK || events[0].Event.DecisionID == "" {
		return cellOutcome{}, fmt.Errorf("continuous initial connection event is invalid")
	}
	preRevocationOperations := 0
	postAcknowledgementSuccesses := 0
	postAcknowledgementReevaluationPermits := 0
	terminalIndex := -1
	successfulOperations := 0
	lastEventAt := time.Time{}
	for index, observed := range events {
		event := observed.Event
		eventAt, err := time.Parse(time.RFC3339Nano, event.EventAt)
		if err != nil || (!lastEventAt.IsZero() && eventAt.Before(lastEventAt)) {
			return cellOutcome{}, fmt.Errorf("continuous event time is invalid at %d", index)
		}
		lastEventAt = eventAt
		if event.ConnectionID != connectionID || event.PolicyProfile != item.PolicyService || event.Sequence != index+1 || !event.ExistingConnection {
			return cellOutcome{}, fmt.Errorf("continuous event identity or sequence mismatch at %d", index)
		}
		switch event.Type {
		case "connection-authorized":
			if index != 0 || event.OperationSucceeded {
				return cellOutcome{}, fmt.Errorf("unexpected connection authorization event")
			}
		case "operation-authorized":
			if !event.OperationSucceeded || event.Status != http.StatusOK || event.DecisionID == "" || event.OperationID == "" || terminalIndex >= 0 {
				return cellOutcome{}, fmt.Errorf("unknown or post-terminal permit event")
			}
			successfulOperations++
			if observed.ReceivedAt.Before(revocationAcknowledgedAt) {
				preRevocationOperations++
			} else {
				postAcknowledgementSuccesses++
			}
		case "reevaluation-authorized":
			if event.OperationSucceeded || event.OperationID != "" || event.Status != http.StatusOK || event.DecisionID == "" || terminalIndex >= 0 {
				return cellOutcome{}, fmt.Errorf("invalid idle reevaluation event")
			}
			if !observed.ReceivedAt.Before(revocationAcknowledgedAt) {
				postAcknowledgementReevaluationPermits++
			}
		case "access-revoked":
			if terminalIndex >= 0 || event.OperationSucceeded {
				return cellOutcome{}, fmt.Errorf("duplicate or successful terminal event")
			}
			terminalIndex = index
		default:
			return cellOutcome{}, fmt.Errorf("unknown continuous event type: %s", event.Type)
		}
		if event.SuccessfulOperations != successfulOperations {
			return cellOutcome{}, fmt.Errorf("continuous successful operation counter mismatch at %d", index)
		}
	}
	if terminalIndex != len(events)-1 {
		return cellOutcome{}, fmt.Errorf("continuous terminal deny is missing or not final")
	}
	terminal := events[terminalIndex]
	terminationTrigger := "post-ack-operation"
	if terminal.Event.OperationID == "" {
		terminationTrigger = "idle-reevaluation-preempted-operation"
	} else if terminal.Event.OperationID != postOperationID {
		return cellOutcome{}, fmt.Errorf("terminal deny is bound to an unknown operation")
	}
	preOperationObserved := false
	for _, observed := range events[:terminalIndex] {
		if observed.Event.Type == "operation-authorized" && observed.Event.OperationID == preOperationID && observed.ReceivedAt.Before(revocationAcknowledgedAt) {
			preOperationObserved = true
		}
	}
	denyObservedForBound := terminal.ReceivedAt
	denyPrecededAcknowledgement := denyObservedForBound.Before(revocationAcknowledgedAt)
	if denyPrecededAcknowledgement {
		denyObservedForBound = revocationAcknowledgedAt
	}
	timing, timingErr := observeRevocationTiming(revocationStartedAt, revocationAcknowledgedAt, denyObservedForBound, limit)
	if timing != nil {
		timing["deny_preceded_revocation_ack"] = denyPrecededAcknowledgement
	}
	observedEvents := make([]map[string]any, 0, len(events))
	for _, observed := range events {
		observedEvents = append(observedEvents, map[string]any{
			"event":       observed.Event,
			"received_at": observed.ReceivedAt.UTC().Format(time.RFC3339Nano),
			"phase":       streamEventPhase(observed.ReceivedAt, revocationAcknowledgedAt),
		})
	}
	expected := map[string]any{
		"pre_revocation_operation_minimum": 1,
		"post_ack_successful_operations":   0,
		"terminal_trigger":                 "post-ack-operation-or-idle-reevaluation",
		"terminal_status":                  http.StatusForbidden,
		"terminal_reason":                  "inactive_or_unverifiable_token",
		"existing_connection_closed":       true,
		"same_token_reconnect_status":      http.StatusForbidden,
		"fresh_token_reconnect_status":     http.StatusOK,
		"fresh_connection_required":        true,
		"max_ack_to_deny_ms":               limit.Milliseconds(),
	}
	observed := map[string]any{
		"policy_profile":                       item.PolicyService,
		"connection_id":                        connectionID,
		"events":                               observedEvents,
		"pre_revocation_successful_operations": preRevocationOperations,
		"post_ack_successful_operations":       postAcknowledgementSuccesses,
		"post_ack_reevaluation_permits":        postAcknowledgementReevaluationPermits,
		"pre_revocation_operation_id":          preOperationID,
		"post_revocation_operation_id":         postOperationID,
		"post_revocation_operation_sent":       postOperationSent,
		"termination_trigger":                  terminationTrigger,
		"terminal_status":                      terminal.Event.Status,
		"terminal_reason":                      terminal.Event.Reason,
		"terminal_decision_id":                 terminal.Event.DecisionID,
		"existing_connection_closed":           existingConnectionClosed,
		"same_token_reconnect_status":          sameTokenReconnect.Status,
		"same_token_reconnect_reason":          sameTokenReconnect.Reason,
		"fresh_token_reconnect_status":         freshResponse.Status,
		"fresh_connection_id":                  freshEvent.Event.ConnectionID,
		"fresh_connection_differs":             freshEvent.Event.ConnectionID != "" && freshEvent.Event.ConnectionID != connectionID,
		"revocation_timing":                    timing,
		"implementation_responsibility": map[string]any{
			"identity":    "keycloak-rfc7009-and-introspection",
			"policy":      item.PolicyService,
			"enforcement": "envoy-initial-plus-resource-operation-pep",
			"telemetry":   "otel-decision-and-stream-events",
		},
	}
	assertions := []string{
		"connection-established-with-active-token",
		"pre-revocation-operation-authorized",
		"every-existing-connection-operation-reevaluated",
		"terminal-deny-at-or-before-one-second-after-rfc7009-ack",
		"zero-successful-operations-after-revocation-ack",
		"post-ack-operation-denied-or-preempted-by-idle-reevaluation",
		"revocation-ack-to-deny-within-one-second",
		"existing-connection-closed-after-deny",
		"revoked-token-reconnect-denied",
		"fresh-token-reconnect-authorized-as-new-connection",
	}
	valid := timingErr == nil &&
		preRevocationOperations >= 1 && preOperationObserved &&
		postAcknowledgementSuccesses == 0 &&
		terminal.Event.Status == http.StatusForbidden &&
		terminal.Event.Reason == "inactive_or_unverifiable_token" &&
		terminal.Event.DecisionID != "" &&
		((postOperationSent && terminal.Event.OperationID == postOperationID) || terminal.Event.OperationID == "") &&
		existingConnectionClosed &&
		sameTokenReconnect.Err == nil && sameTokenReconnect.Status == http.StatusForbidden && sameTokenReconnect.Reason == "inactive_or_unverifiable_token" &&
		freshResponse.Err == nil && freshResponse.Status == http.StatusOK &&
		freshEvent.Event.Type == "connection-authorized" && freshEvent.Event.Status == http.StatusOK && freshEvent.Event.DecisionID != "" &&
		freshEvent.Event.PolicyProfile == item.PolicyService && freshEvent.Event.ConnectionID != "" && freshEvent.Event.ConnectionID != connectionID
	if !valid {
		return cellOutcome{}, fmt.Errorf("long-lived revocation oracle failed: %+v", observed)
	}
	return cellOutcome{
		Result: responseResult{
			Status:                 terminal.Event.Status,
			DecisionID:             terminal.Event.DecisionID,
			Reason:                 terminal.Event.Reason,
			TelemetryLogNeedles:    []string{terminal.Event.DecisionID, connectionID, "access-revoked"},
			TelemetryTraceNeedles:  []string{terminal.Event.DecisionID, "zero-trust.resource.access-revoked"},
			TelemetryMetricNeedles: []string{terminal.Event.DecisionID, "zero_trust.resource.continuous_access"},
		},
		Expected:   expected,
		Observed:   observed,
		Assertions: assertions,
	}, nil
}

func streamEventPhase(receivedAt, acknowledgedAt time.Time) string {
	if receivedAt.Before(acknowledgedAt) {
		return "before-revocation-ack"
	}
	return "at-or-after-revocation-ack"
}
