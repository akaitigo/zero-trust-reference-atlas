// SPDX-License-Identifier: Apache-2.0

package lab

import "testing"

func TestAllScenariosPass(t *testing.T) {
	for _, name := range Names() {
		t.Run(name, func(t *testing.T) {
			result, err := Run(name)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Passed {
				t.Fatalf("Scenario %s failed: %#v", name, result)
			}
		})
	}
}

func TestUnknownScenarioFails(t *testing.T) {
	if _, err := Run("external-target"); err == nil {
		t.Fatal("未知Scenarioを受理しました")
	}
}

func TestPolicyFailureDeniesRestrictedResource(t *testing.T) {
	result, err := Run("failure")
	if err != nil {
		t.Fatal(err)
	}
	decision := result.Decisions[0]
	if decision.Result != "deny" || decision.Reason != "policy_unavailable" {
		t.Fatalf("fail closedではありません: %#v", decision)
	}
}
