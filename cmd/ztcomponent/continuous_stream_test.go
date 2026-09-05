// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type manualContinuousTicker struct{ channel chan time.Time }

func (ticker *manualContinuousTicker) C() <-chan time.Time { return ticker.channel }
func (ticker *manualContinuousTicker) Stop()               {}

type fullDuplexRecorder struct{ *httptest.ResponseRecorder }

func (recorder *fullDuplexRecorder) EnableFullDuplex() error { return nil }

func newFullDuplexRecorder() *fullDuplexRecorder {
	return &fullDuplexRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func continuousRequest(t *testing.T, profile string) *http.Request {
	return continuousRequestWithBody(t, profile, nil)
}

func continuousRequestWithBody(t *testing.T, profile string, body io.Reader) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://resource/protected/stream", body)
	req.Header.Set("Authorization", "Bearer synthetic-token")
	req.Header.Set("x-device-id", "managed-001")
	req.Header.Set("x-zt-policy-profile", profile)
	req.Header.Set("x-zt-decision-id", "initial-decision")
	req.Header.Set("x-zt-reason", "policy_satisfied")
	req.Header.Set("x-zt-subject", "synthetic-subject")
	req.Header.Set("x-zt-trace-id", strings.Repeat("1", 32))
	req.Header.Set("x-zt-authz-span-id", strings.Repeat("2", 16))
	return req
}

func decodeContinuousEvents(t *testing.T, body string) []continuousStreamEvent {
	t.Helper()
	result := []continuousStreamEvent{}
	scanner := bufio.NewScanner(strings.NewReader(body))
	for scanner.Scan() {
		var event continuousStreamEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("decode event: %v", err)
		}
		result = append(result, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestContinuousStreamReevaluatesAndClosesOnRevocation(t *testing.T) {
	ticker := &manualContinuousTicker{channel: make(chan time.Time)}
	reader, writer := io.Pipe()
	defer writer.Close()
	base := time.Date(2026, time.September, 5, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	authorizations := 0
	observed := []continuousStreamEvent{}
	dependencies := continuousStreamDependencies{
		Now:       func() time.Time { return base.Add(time.Duration(len(observed)) * time.Millisecond) },
		NewTicker: func(time.Duration) continuousTicker { return ticker },
		Reauthorize: func(context.Context, *http.Request) (continuousAuthorization, error) {
			mu.Lock()
			defer mu.Unlock()
			authorizations++
			if authorizations == 1 {
				return continuousAuthorization{Status: http.StatusOK, DecisionID: "permit-1", Reason: "policy_satisfied", PolicyProfile: "opa", EvaluatedAt: base}, nil
			}
			return continuousAuthorization{Status: http.StatusForbidden, DecisionID: "deny-2", Reason: "inactive_or_unverifiable_token", PolicyProfile: "opa", EvaluatedAt: base}, nil
		},
		Observe: func(event continuousStreamEvent, _ continuousAuthorization) {
			observed = append(observed, event)
		},
		ConnectionID: func() string { return "stream-test" },
	}

	recorder := newFullDuplexRecorder()
	request := continuousRequestWithBody(t, "opa", reader)
	done := make(chan struct{})
	go func() {
		continuousStreamHandler(dependencies, 100*time.Millisecond)(recorder, request)
		close(done)
	}()
	encoder := json.NewEncoder(writer)
	if err := encoder.Encode(continuousStreamCommand{Type: "operation", OperationID: "pre-revocation"}); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Encode(continuousStreamCommand{Type: "operation", OperationID: "post-revocation"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream did not close after denied reevaluation")
	}

	events := decodeContinuousEvents(t, recorder.Body.String())
	if len(events) != 3 || len(observed) != 3 {
		t.Fatalf("unexpected event count: body=%d observed=%d", len(events), len(observed))
	}
	if events[0].Type != "connection-authorized" || events[0].OperationSucceeded {
		t.Fatalf("initial connection event is invalid: %+v", events[0])
	}
	if events[1].Type != "operation-authorized" || events[1].OperationID != "pre-revocation" || !events[1].OperationSucceeded || events[1].SuccessfulOperations != 1 {
		t.Fatalf("authorized operation event is invalid: %+v", events[1])
	}
	terminal := events[2]
	if terminal.Type != "access-revoked" || terminal.OperationID != "post-revocation" || terminal.OperationSucceeded || terminal.SuccessfulOperations != 1 || terminal.DecisionID != "deny-2" {
		t.Fatalf("terminal revocation event is invalid: %+v", terminal)
	}
}

func TestContinuousStreamSerializesInFlightReevaluationBeforeQueuedOperation(t *testing.T) {
	ticker := &manualContinuousTicker{channel: make(chan time.Time, 1)}
	reader, writer := io.Pipe()
	defer writer.Close()
	started := make(chan struct{})
	release := make(chan struct{})
	authorizations := 0
	dependencies := continuousStreamDependencies{
		Now:       func() time.Time { return time.Date(2026, time.September, 5, 12, 0, 0, 0, time.UTC) },
		NewTicker: func(time.Duration) continuousTicker { return ticker },
		Reauthorize: func(context.Context, *http.Request) (continuousAuthorization, error) {
			authorizations++
			if authorizations == 1 {
				close(started)
				<-release
				return continuousAuthorization{Status: http.StatusOK, DecisionID: "in-flight-permit", Reason: "policy_satisfied", PolicyProfile: "opa"}, nil
			}
			return continuousAuthorization{Status: http.StatusForbidden, DecisionID: "post-ack-deny", Reason: "inactive_or_unverifiable_token", PolicyProfile: "opa"}, nil
		},
		ConnectionID: func() string { return "stream-race" },
	}
	recorder := newFullDuplexRecorder()
	request := continuousRequestWithBody(t, "opa", reader)
	done := make(chan struct{})
	go func() {
		continuousStreamHandler(dependencies, 100*time.Millisecond)(recorder, request)
		close(done)
	}()
	ticker.channel <- time.Now()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("idle reevaluation did not start")
	}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- json.NewEncoder(writer).Encode(continuousStreamCommand{Type: "operation", OperationID: "after-ack"})
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("post-ack operation was not queued while reevaluation was in flight")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("queued operation was not denied after in-flight reevaluation")
	}
	events := decodeContinuousEvents(t, recorder.Body.String())
	if len(events) != 3 || events[1].Type != "reevaluation-authorized" || events[1].OperationSucceeded || events[2].Type != "access-revoked" || events[2].OperationID != "after-ack" || events[2].OperationSucceeded || events[2].SuccessfulOperations != 0 {
		t.Fatalf("in-flight reevaluation race was not serialized: %+v", events)
	}
}

func TestContinuousStreamFailsClosedOnUnknownOrUnavailableDecision(t *testing.T) {
	for _, test := range []struct {
		name          string
		authorization continuousAuthorization
		err           error
		wantReason    string
	}{
		{name: "unknown decision", authorization: continuousAuthorization{Status: http.StatusOK}, wantReason: "continuous_authorization_unknown"},
		{name: "unknown status", authorization: continuousAuthorization{Status: http.StatusAccepted, DecisionID: "ambiguous", Reason: "unexpected_status"}, wantReason: "unexpected_status"},
		{name: "authorization unavailable", err: errors.New("synthetic outage"), wantReason: "continuous_authorization_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ticker := &manualContinuousTicker{channel: make(chan time.Time, 1)}
			dependencies := continuousStreamDependencies{
				Now:       func() time.Time { return time.Date(2026, time.September, 5, 12, 0, 0, 0, time.UTC) },
				NewTicker: func(time.Duration) continuousTicker { return ticker },
				Reauthorize: func(context.Context, *http.Request) (continuousAuthorization, error) {
					return test.authorization, test.err
				},
				ConnectionID: func() string { return "stream-negative" },
			}
			recorder := newFullDuplexRecorder()
			done := make(chan struct{})
			go func() {
				continuousStreamHandler(dependencies, 100*time.Millisecond)(recorder, continuousRequest(t, "opa"))
				close(done)
			}()
			ticker.channel <- time.Now()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("stream did not fail closed")
			}
			events := decodeContinuousEvents(t, recorder.Body.String())
			if len(events) != 2 || events[1].Type != "access-revoked" || events[1].Reason != test.wantReason || events[1].OperationSucceeded {
				t.Fatalf("unexpected fail-closed events: %+v", events)
			}
		})
	}
}

func TestContinuousReevaluationBudgetFitsOneSecondBound(t *testing.T) {
	if continuousReevaluationInterval+continuousAuthorizationTimeout > time.Second {
		t.Fatalf("continuous enforcement budget exceeds one second: interval=%s timeout=%s", continuousReevaluationInterval, continuousAuthorizationTimeout)
	}
}

func TestContinuousStreamRejectsUnknownProfileBeforeOperation(t *testing.T) {
	recorder := newFullDuplexRecorder()
	called := false
	continuousStreamHandler(continuousStreamDependencies{
		Now:       time.Now,
		NewTicker: func(time.Duration) continuousTicker { return &manualContinuousTicker{channel: make(chan time.Time)} },
		Reauthorize: func(context.Context, *http.Request) (continuousAuthorization, error) {
			called = true
			return continuousAuthorization{}, nil
		},
		ConnectionID: func() string { return "unused" },
	}, 100*time.Millisecond)(recorder, continuousRequest(t, "unknown"))
	if recorder.Code != http.StatusForbidden || called {
		t.Fatalf("unknown profile must fail before authorization: status=%d called=%v", recorder.Code, called)
	}
}

func TestContinuousStreamRejectsIncompleteReevaluationContext(t *testing.T) {
	for _, header := range []string{"Authorization", "x-device-id", "x-zt-decision-id", "x-zt-reason", "x-zt-subject", "x-zt-trace-id", "x-zt-authz-span-id"} {
		t.Run(header, func(t *testing.T) {
			req := continuousRequest(t, "opa")
			req.Header.Del(header)
			recorder := newFullDuplexRecorder()
			continuousStreamHandler(continuousStreamDependencies{
				Now:       time.Now,
				NewTicker: func(time.Duration) continuousTicker { return &manualContinuousTicker{channel: make(chan time.Time)} },
				Reauthorize: func(context.Context, *http.Request) (continuousAuthorization, error) {
					return continuousAuthorization{}, nil
				},
				ConnectionID: func() string { return "unused" },
			}, 100*time.Millisecond)(recorder, req)
			if recorder.Code != http.StatusForbidden {
				t.Fatalf("missing %s must fail closed: status=%d", header, recorder.Code)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestReauthorizeContinuousAccessBindsProfileAndRequestContext(t *testing.T) {
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/check/protected/stream" || r.Header.Get("Authorization") != "Bearer synthetic-token" || r.Header.Get("x-device-id") != "managed-001" {
			t.Errorf("unexpected reauthorization request: method=%s path=%s headers=%v", r.Method, r.URL.Path, r.Header)
		}
		header := make(http.Header)
		header.Set("x-zt-decision-id", "runtime-permit")
		header.Set("x-zt-reason", "relationship_satisfied")
		header.Set("x-zt-trace-id", strings.Repeat("3", 32))
		header.Set("x-zt-authz-span-id", strings.Repeat("4", 16))
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	t.Setenv("CONTINUOUS_AUTHZ_OPENFGA_URL", "http://authz-openfga:8080")

	authorization, err := reauthorizeContinuousAccessWithClient(context.Background(), continuousRequest(t, "openfga"), &http.Client{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	if authorization.Status != http.StatusOK || authorization.DecisionID != "runtime-permit" || authorization.PolicyProfile != "openfga" {
		t.Fatalf("unexpected authorization: %+v", authorization)
	}
}

func TestContinuousAuthorizationURLRejectsUnknownAndMissingConfiguration(t *testing.T) {
	t.Setenv("CONTINUOUS_AUTHZ_OPA_URL", "")
	if _, err := continuousAuthorizationURL("opa"); err == nil {
		t.Fatal("missing OPA endpoint must fail closed")
	}
	if _, err := continuousAuthorizationURL("unknown"); err == nil {
		t.Fatal("unknown profile must fail closed")
	}
}
