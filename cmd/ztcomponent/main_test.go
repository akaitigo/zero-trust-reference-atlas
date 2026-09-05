// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPostureAdminAuthorized(t *testing.T) {
	t.Setenv("POSTURE_ADMIN_TOKEN", "synthetic-admin-token")
	tests := []struct {
		name   string
		header string
		want   bool
	}{
		{name: "exact bearer", header: "Bearer synthetic-admin-token", want: true},
		{name: "missing", header: "", want: false},
		{name: "wrong token", header: "Bearer low-privilege", want: false},
		{name: "prefix only", header: "synthetic-admin-token", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "http://posture/admin/stale", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", test.header)
			if got := postureAdminAuthorized(req); got != test.want {
				t.Fatalf("postureAdminAuthorized()=%v want=%v", got, test.want)
			}
		})
	}
}

func TestDenyReturnsTraceBindingBeforeTelemetry(t *testing.T) {
	recorder := httptest.NewRecorder()
	traceID := strings.Repeat("a", 32)
	spanID := strings.Repeat("b", 16)
	deny(recorder, "deny-stream", "inactive_or_unverifiable_token", nil, traceID, spanID, time.Now())
	response := recorder.Result()
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden || response.Header.Get("x-zt-decision-id") != "deny-stream" || response.Header.Get("x-zt-trace-id") != traceID || response.Header.Get("x-zt-authz-span-id") != spanID {
		t.Fatalf("deny response lacks telemetry binding: status=%d headers=%v", response.StatusCode, response.Header)
	}
}

func TestPostureAdminAuthorizedFailsClosedWithoutConfiguredToken(t *testing.T) {
	t.Setenv("POSTURE_ADMIN_TOKEN", "")
	req, err := http.NewRequest(http.MethodPost, "http://posture/admin/fresh", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer anything")
	if postureAdminAuthorized(req) {
		t.Fatal("empty control-plane credential configuration must fail closed")
	}
}
