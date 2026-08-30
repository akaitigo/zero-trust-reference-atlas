// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"testing"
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
