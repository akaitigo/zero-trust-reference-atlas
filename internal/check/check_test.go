// SPDX-License-Identifier: Apache-2.0

package check

import "testing"

func TestRepositoryClosure(t *testing.T) {
	if err := Repository("../.."); err != nil {
		t.Fatal(err)
	}
}

func TestDefinitiveIncompleteIsExplicit(t *testing.T) {
	result, err := Definitive("../..", false)
	if err != nil {
		t.Fatal(err)
	}
	if result.OpenRequired == 0 || result.VerifiedLabs != result.RequiredLabs {
		t.Fatalf("Definitive未達が明示されていません: %#v", result)
	}
}

func TestDefinitiveReleaseRefusesOpenInventory(t *testing.T) {
	if _, err := Definitive("../..", true); err == nil {
		t.Fatal("未達InventoryでDefinitive releaseを許可しました")
	}
}
