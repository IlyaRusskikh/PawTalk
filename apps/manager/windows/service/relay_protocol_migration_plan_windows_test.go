//go:build windows

package main

import (
	"context"
	"errors"
	"testing"
)

func TestWindowsRelayMigrationCleanPredecessorMarkerUsesStoppedInspector(t *testing.T) {
	// A crash after saving the negative intent marker makes ordinary startup
	// inspection reject CLEAN F3/F4. The stopped-only inspector must still
	// qualify the exact room so the Host driver can check the marker and retry.
	for _, source := range []int{3, 4} {
		ordinaryCalls, specialCalls, stoppedChecks := 0, 0, 0
		plan := windowsRelayQualifiedInstalledPlan{native: true,
			binding: windowsRelayWorkerBinding{Project: "pawtalk-aaaaaaaaaaaa"}}
		observed, err := chooseWindowsRelayStoppedMigrationPlan(context.Background(),
			func() error { stoppedChecks++; return nil },
			func() (windowsRelayQualifiedInstalledPlan, error) {
				ordinaryCalls++
				return windowsRelayQualifiedInstalledPlan{}, errors.New("CLEAN predecessor fenced by retained marker")
			}, func() (windowsRelayQualifiedInstalledPlan, error) {
				specialCalls++
				return plan, nil
			})
		if err != nil || observed != plan || ordinaryCalls != 1 || specialCalls != 1 || stoppedChecks < 2 {
			t.Fatalf("source F%d cannot reach stopped exact-intent inspection: %v", source, err)
		}
	}
}

func TestWindowsRelayMigrationInspectorNeverUsesUnqualifiedFallback(t *testing.T) {
	_, err := chooseWindowsRelayStoppedMigrationPlan(context.Background(), func() error { return nil },
		func() (windowsRelayQualifiedInstalledPlan, error) {
			return windowsRelayQualifiedInstalledPlan{}, errors.New("closed")
		},
		func() (windowsRelayQualifiedInstalledPlan, error) { return windowsRelayQualifiedInstalledPlan{}, nil })
	if err == nil {
		t.Fatal("unsigned special inspector result accepted")
	}
	called := false
	_, err = chooseWindowsRelayStoppedMigrationPlan(context.Background(), func() error { return errors.New("SCM running") },
		func() (windowsRelayQualifiedInstalledPlan, error) {
			called = true
			return windowsRelayQualifiedInstalledPlan{}, nil
		},
		func() (windowsRelayQualifiedInstalledPlan, error) {
			called = true
			return windowsRelayQualifiedInstalledPlan{}, nil
		})
	if err == nil || called {
		t.Fatal("inspector ran after stopped fence was lost")
	}
}
