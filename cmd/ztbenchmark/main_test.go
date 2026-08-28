// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestPercentileUsesObservedValue(t *testing.T) {
	values := []float64{1, 2, 3, 4, 5}
	if got := percentile(values, 0.95); got != 4 {
		t.Fatalf("p95=%v", got)
	}
}
