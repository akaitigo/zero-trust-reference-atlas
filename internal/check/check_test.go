// SPDX-License-Identifier: Apache-2.0

package check

import "testing"

func TestRepositoryClosure(t *testing.T) {
	if err := Repository("../.."); err != nil {
		t.Fatal(err)
	}
}
