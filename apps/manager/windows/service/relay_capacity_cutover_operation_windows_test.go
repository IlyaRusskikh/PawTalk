//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsRelayCapacityLineageOperationBindsOperatorID(t *testing.T) {
	first := strings.Repeat("1", 64)
	derived, valid := windowsRelayCapacityLineageOperation(first)
	if !valid || !windowsRelayFloorOperation.MatchString(derived) {
		t.Fatal("native lineage operation was not derived")
	}
	again, valid := windowsRelayCapacityLineageOperation(first)
	if !valid || again != derived {
		t.Fatal("same durable operator ID did not reproduce the same lineage operation")
	}
	other, valid := windowsRelayCapacityLineageOperation(strings.Repeat("2", 64))
	if !valid || other == derived {
		t.Fatal("foreign operator ID reused the same lineage operation")
	}
	for _, invalid := range []string{"", strings.Repeat("A", 64), strings.Repeat("1", 32),
		strings.Repeat("g", 64)} {
		if _, ok := windowsRelayCapacityLineageOperation(invalid); ok {
			t.Fatal("invalid operator ID was accepted")
		}
	}
}
