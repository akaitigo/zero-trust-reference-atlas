// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	continuousReevaluationInterval = 100 * time.Millisecond
	continuousAuthorizationTimeout = 750 * time.Millisecond
)

type continuousAuthorization struct {
	Status        int
	DecisionID    string
	Reason        string
	TraceID       string
	AuthzSpanID   string
	EvaluatedAt   time.Time
	PolicyProfile string
}

type continuousStreamEvent struct {
	ConnectionID         string `json:"connection_id"`
	Sequence             int    `json:"sequence"`
	Type                 string `json:"type"`
	EventAt              string `json:"event_at"`
	PolicyProfile        string `json:"policy_profile"`
	DecisionID           string `json:"decision_id,omitempty"`
	Reason               string `json:"reason"`
	Status               int    `json:"status"`
	ExistingConnection   bool   `json:"existing_connection"`
	OperationSucceeded   bool   `json:"operation_succeeded"`
	SuccessfulOperations int    `json:"successful_operations"`
	OperationID          string `json:"operation_id,omitempty"`
}

type continuousStreamCommand struct {
	Type        string `json:"type"`
	OperationID string `json:"operation_id"`
}

type continuousCommandDelivery struct {
	Command continuousStreamCommand
	Err     error
}

type continuousTicker interface {
	C() <-chan time.Time
	Stop()
}

type realContinuousTicker struct{ ticker *time.Ticker }

func (ticker realContinuousTicker) C() <-chan time.Time { return ticker.ticker.C }
func (ticker realContinuousTicker) Stop()               { ticker.ticker.Stop() }

type continuousStreamDependencies struct {
	Now          func() time.Time
	NewTicker    func(time.Duration) continuousTicker
	Reauthorize  func(context.Context, *http.Request) (continuousAuthorization, error)
	Observe      func(continuousStreamEvent, continuousAuthorization)
	ConnectionID func() string
}

func productionContinuousStreamDependencies() continuousStreamDependencies {
	return continuousStreamDependencies{
		Now: time.Now,
		NewTicker: func(interval time.Duration) continuousTicker {
			return realContinuousTicker{ticker: time.NewTicker(interval)}
		},
		Reauthorize: reauthorizeContinuousAccess,
		Observe: func(event continuousStreamEvent, authorization continuousAuthorization) {
			go observeContinuousStreamEvent(event, authorization)
		},
		ConnectionID: func() string {
			return "stream-" + mustRandomHex(8)
		},
	}
}

func continuousStreamHandler(dependencies continuousStreamDependencies, interval time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		profile := r.Header.Get("x-zt-policy-profile")
		initialDecisionID := r.Header.Get("x-zt-decision-id")
		initialReason := r.Header.Get("x-zt-reason")
		_, tokenErr := bearer(r.Header.Get("Authorization"))
		if interval <= 0 || dependencies.Now == nil || dependencies.NewTicker == nil || dependencies.Reauthorize == nil || dependencies.ConnectionID == nil {
			http.Error(w, "continuous enforcement unavailable", http.StatusServiceUnavailable)
			return
		}
		if !knownContinuousProfile(profile) || tokenErr != nil || r.Header.Get("x-device-id") == "" || initialDecisionID == "" || initialReason == "" || r.Header.Get("x-zt-subject") == "" || len(r.Header.Get("x-zt-trace-id")) != 32 || len(r.Header.Get("x-zt-authz-span-id")) != 16 {
			http.Error(w, "verified continuous context missing", http.StatusForbidden)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			http.Error(w, "full duplex streaming unsupported", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)

		encoder := json.NewEncoder(w)
		connectionID := dependencies.ConnectionID()
		sequence := 0
		successfulOperations := 0
		emitEvent := func(eventType, operationID, reason string, status int, decisionID string, succeeded bool, authorization continuousAuthorization) bool {
			sequence++
			if succeeded {
				successfulOperations++
			}
			event := continuousStreamEvent{
				ConnectionID:         connectionID,
				Sequence:             sequence,
				Type:                 eventType,
				EventAt:              dependencies.Now().UTC().Format(time.RFC3339Nano),
				PolicyProfile:        profile,
				DecisionID:           decisionID,
				Reason:               reason,
				Status:               status,
				ExistingConnection:   true,
				OperationSucceeded:   succeeded,
				SuccessfulOperations: successfulOperations,
				OperationID:          operationID,
			}
			if err := encoder.Encode(event); err != nil {
				return false
			}
			flusher.Flush()
			if dependencies.Observe != nil {
				dependencies.Observe(event, authorization)
			}
			return true
		}

		initial := continuousAuthorization{
			Status:        http.StatusOK,
			DecisionID:    initialDecisionID,
			Reason:        initialReason,
			TraceID:       r.Header.Get("x-zt-trace-id"),
			AuthzSpanID:   r.Header.Get("x-zt-authz-span-id"),
			EvaluatedAt:   dependencies.Now(),
			PolicyProfile: profile,
		}
		if !emitEvent("connection-authorized", "", initialReason, http.StatusOK, initialDecisionID, false, initial) {
			return
		}

		commands := continuousCommands(r.Context(), r.Body)
		ticker := dependencies.NewTicker(interval)
		defer ticker.Stop()
		evaluate := func(eventType, operationID string) bool {
			authorization, err := dependencies.Reauthorize(r.Context(), r)
			if err != nil {
				authorization = continuousAuthorization{Status: http.StatusForbidden, Reason: "continuous_authorization_unavailable", EvaluatedAt: dependencies.Now(), PolicyProfile: profile}
				_ = emitEvent("access-revoked", operationID, authorization.Reason, authorization.Status, authorization.DecisionID, false, authorization)
				return false
			}
			if authorization.Status != http.StatusOK || authorization.DecisionID == "" || authorization.Reason == "" {
				if authorization.Reason == "" {
					authorization.Reason = "continuous_authorization_unknown"
				}
				_ = emitEvent("access-revoked", operationID, authorization.Reason, authorization.Status, authorization.DecisionID, false, authorization)
				return false
			}
			return emitEvent(eventType, operationID, authorization.Reason, authorization.Status, authorization.DecisionID, eventType == "operation-authorized", authorization)
		}
		handleCommand := func(delivery continuousCommandDelivery) bool {
			if delivery.Err != nil {
				authorization := continuousAuthorization{Status: http.StatusForbidden, Reason: "invalid_stream_command", EvaluatedAt: dependencies.Now(), PolicyProfile: profile}
				_ = emitEvent("access-revoked", delivery.Command.OperationID, authorization.Reason, authorization.Status, "", false, authorization)
				return false
			}
			return evaluate("operation-authorized", delivery.Command.OperationID)
		}
		for {
			select {
			case delivery, ok := <-commands:
				if !ok || !handleCommand(delivery) {
					return
				}
				continue
			default:
			}
			select {
			case <-r.Context().Done():
				return
			case delivery, ok := <-commands:
				if !ok || !handleCommand(delivery) {
					return
				}
			case <-ticker.C():
				if !evaluate("reevaluation-authorized", "") {
					return
				}
			}
		}
	}
}

func continuousCommands(ctx context.Context, body io.Reader) <-chan continuousCommandDelivery {
	if body == nil || body == http.NoBody {
		return nil
	}
	deliveries := make(chan continuousCommandDelivery, 1)
	go func() {
		defer close(deliveries)
		scanner := bufio.NewScanner(body)
		for scanner.Scan() {
			var command continuousStreamCommand
			err := json.Unmarshal(scanner.Bytes(), &command)
			if err == nil && (command.Type != "operation" || command.OperationID == "") {
				err = fmt.Errorf("unknown or incomplete stream command")
			}
			delivery := continuousCommandDelivery{Command: command, Err: err}
			select {
			case deliveries <- delivery:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case deliveries <- continuousCommandDelivery{Err: err}:
			case <-ctx.Done():
			}
		}
	}()
	return deliveries
}

func knownContinuousProfile(profile string) bool {
	return profile == "opa" || profile == "openfga"
}

func continuousAuthorizationURL(profile string) (string, error) {
	var endpoint string
	switch profile {
	case "opa":
		endpoint = os.Getenv("CONTINUOUS_AUTHZ_OPA_URL")
	case "openfga":
		endpoint = os.Getenv("CONTINUOUS_AUTHZ_OPENFGA_URL")
	default:
		return "", fmt.Errorf("unknown continuous policy profile: %q", profile)
	}
	if endpoint == "" {
		return "", fmt.Errorf("continuous authorization endpoint is not configured for %s", profile)
	}
	return strings.TrimRight(endpoint, "/") + "/check/protected/stream", nil
}

func reauthorizeContinuousAccess(ctx context.Context, original *http.Request) (continuousAuthorization, error) {
	return reauthorizeContinuousAccessWithClient(ctx, original, &http.Client{Timeout: continuousAuthorizationTimeout})
}

type continuousHTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

func reauthorizeContinuousAccessWithClient(ctx context.Context, original *http.Request, doer continuousHTTPDoer) (continuousAuthorization, error) {
	profile := original.Header.Get("x-zt-policy-profile")
	endpoint, err := continuousAuthorizationURL(profile)
	if err != nil {
		return continuousAuthorization{}, err
	}
	authorizationContext, cancel := context.WithTimeout(ctx, continuousAuthorizationTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(authorizationContext, http.MethodPost, endpoint, nil)
	if err != nil {
		return continuousAuthorization{}, err
	}
	for _, header := range []string{"Authorization", "x-device-id", "x-data-classification", "x-data-purpose", "x-egress-approved"} {
		if value := original.Header.Get(header); value != "" {
			req.Header.Set(header, value)
		}
	}
	response, err := doer.Do(req)
	if err != nil {
		return continuousAuthorization{}, err
	}
	defer response.Body.Close()
	return continuousAuthorization{
		Status:        response.StatusCode,
		DecisionID:    response.Header.Get("x-zt-decision-id"),
		Reason:        response.Header.Get("x-zt-reason"),
		TraceID:       response.Header.Get("x-zt-trace-id"),
		AuthzSpanID:   response.Header.Get("x-zt-authz-span-id"),
		EvaluatedAt:   time.Now(),
		PolicyProfile: profile,
	}, nil
}

func observeContinuousStreamEvent(event continuousStreamEvent, authorization continuousAuthorization) {
	result := "deny"
	if event.Status == http.StatusOK && event.Type != "access-revoked" {
		result = "permit"
	}
	fields := map[string]any{
		"connection_id":         event.ConnectionID,
		"sequence":              event.Sequence,
		"decision_id":           event.DecisionID,
		"result":                result,
		"reason":                event.Reason,
		"policy_profile":        event.PolicyProfile,
		"successful_operations": event.SuccessfulOperations,
	}
	emit("resource", event.Type, fields)
	emitMetric("resource", "zero_trust.resource.continuous_access", result, event.DecisionID, resourceServeCounter.Add(1))
	if len(authorization.TraceID) == 32 && len(authorization.AuthzSpanID) == 16 {
		_, spanID := traceIdentifiers()
		emitSpan("resource", "zero-trust.resource."+event.Type, authorization.TraceID, spanID, authorization.AuthzSpanID, event.DecisionID, result, authorization.EvaluatedAt)
	}
}
