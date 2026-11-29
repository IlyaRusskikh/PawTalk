package main

import (
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/windows/svc"
)

func TestWindowsRelayEnrollmentTransitionBoundaries(t *testing.T) {
	failure := errors.New("storage or SCM failure")
	for _, failurePoint := range []string{"record PREPARED", "apply MARKER_PUBLISHED", "record MARKER_PUBLISHED",
		"apply WRAPPER_STOPPED", "record WRAPPER_STOPPED", "apply FENCE_CREATED", "record FENCE_CREATED",
		"apply ENROLLED", "record ENROLLED", ""} {
		t.Run("point="+failurePoint, func(t *testing.T) {
			var observed []string
			advance := func(action string) error {
				observed = append(observed, action)
				if action == failurePoint {
					return failure
				}
				return nil
			}
			steps := []windowsRelayEnrollmentStep{{phase: windowsRelayEnrollmentPrepared}}
			for _, phase := range windowsRelayEnrollmentPhases[1:] {
				steps = append(steps, windowsRelayEnrollmentStep{phase: phase, apply: func() error {
					return advance("apply " + string(phase))
				}})
			}
			err := runWindowsRelayEnrollmentSteps(steps, func() bool { return true },
				func(phase windowsRelayEnrollmentPhase) error { return advance("record " + string(phase)) })
			expected := []string{"record PREPARED", "apply MARKER_PUBLISHED", "record MARKER_PUBLISHED",
				"apply WRAPPER_STOPPED", "record WRAPPER_STOPPED", "apply FENCE_CREATED", "record FENCE_CREATED",
				"apply ENROLLED", "record ENROLLED"}
			if failurePoint != "" {
				expected = expected[:slices.Index(expected, failurePoint)+1]
				if !errors.Is(err, failure) {
					t.Fatalf("expected boundary failure, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(observed, expected) {
				t.Fatalf("observed %v, want %v", observed, expected)
			}
		})
	}
}

func TestWindowsRelayEnrollmentTransitionDoesNotRecordAfterRevocation(t *testing.T) {
	current := true
	steps := []windowsRelayEnrollmentStep{{phase: windowsRelayEnrollmentMarkerPublished, apply: func() error {
		current = false
		return nil
	}}}
	err := runWindowsRelayEnrollmentSteps(steps, func() bool { return current },
		func(windowsRelayEnrollmentPhase) error { t.Fatal("recorded marker after revocation"); return nil })
	if !errors.Is(err, errWindowsRelayEnrollmentAuthority) {
		t.Fatalf("expected authorization failure, got %v", err)
	}
}

func TestWindowsRelayVerifiedLaunchRequiresCompleteEnrollment(t *testing.T) {
	journal, err := pinWindowsRelayEnrollmentJournalForOwner(testEnrollmentJournalRoot(t), true, testEnrollmentJournalOwner(t))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	identity := testEnrollmentJournalIdentity()
	for _, phase := range windowsRelayEnrollmentPhases {
		if err := journal.append(identity, phase, func() bool { return true }); err != nil {
			t.Fatal(err)
		}
		err := requireWindowsRelayCompletedEnrollment(journal, identity.Project)
		if phase != windowsRelayEnrollmentEnrolled && !errors.Is(err, errWindowsRelayEnrollmentJournalUnfinished) {
			t.Fatalf("accepted or misclassified incomplete enrollment after %s: %v", phase, err)
		}
		if phase == windowsRelayEnrollmentEnrolled && err != nil {
			t.Fatalf("completed enrollment: %v", err)
		}
	}
	if err := requireWindowsRelayCompletedEnrollment(journal, "pawtalk-abcdef123456"); !errors.Is(err, errWindowsRelayEnrollmentJournalIdentity) {
		t.Fatalf("accepted journal from another project: %v", err)
	}
}

func TestWindowsRelayEnrollmentStopStatusUsesOnlyAuthoritativePID(t *testing.T) {
	const pid = 17
	for _, test := range []struct {
		name      string
		state     svc.State
		reported  uint32
		alive     bool
		wantError bool
	}{
		{"running exact", svc.Running, pid, true, false},
		{"running foreign", svc.Running, 18, true, true},
		{"running stale exact", svc.Running, pid, false, true},
		{"pending stop", svc.StopPending, 0, true, false},
		{"stopped", svc.Stopped, 0, false, false},
		{"pending start", svc.StartPending, pid, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := verifyWindowsRelayEnrollmentStopStatus(svc.Status{State: test.state, ProcessId: test.reported},
				pid, func() bool { return test.alive })
			if (err != nil) != test.wantError {
				t.Fatalf("status %v, PID %d: %v", test.state, test.reported, err)
			}
		})
	}
}

func TestWindowsRelayEnrollmentRecoveryNeedsRecordedFenceAndExactIntent(t *testing.T) {
	journal, err := pinWindowsRelayEnrollmentJournalForOwner(testEnrollmentJournalRoot(t), true, testEnrollmentJournalOwner(t))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	exact := testEnrollmentJournalIdentity()
	intent := exact
	intent.WrapperPID, intent.WrapperCreated = 0, 0
	if _, _, err := readWindowsRelayEnrollmentFinish(journal, intent); !errors.Is(err, errWindowsRelayEnrollmentJournalAbsent) {
		t.Fatalf("empty journal: %v", err)
	}
	for _, phase := range windowsRelayEnrollmentPhases {
		if err := journal.append(exact, phase, func() bool { return true }); err != nil {
			t.Fatal(err)
		}
		saved, last, err := readWindowsRelayEnrollmentFinish(journal, intent)
		if saved != exact || last != phase {
			t.Fatalf("read %s: last=%s, wrapper=%d, err=%v", phase, last, saved.WrapperPID, err)
		}
		if phase == windowsRelayEnrollmentFenceCreated || phase == windowsRelayEnrollmentEnrolled {
			if err != nil {
				t.Fatalf("recovery point %s: %v", phase, err)
			}
		} else if !errors.Is(err, errWindowsRelayEnrollmentJournalUnfinished) {
			t.Fatalf("unproven recovery point %s: %v", phase, err)
		}
	}
	intent.Generation = exact.RelayID
	if _, _, err := readWindowsRelayEnrollmentFinish(journal, intent); !errors.Is(err, errWindowsRelayEnrollmentJournalIdentity) {
		t.Fatalf("journal accepted a different generation: %v", err)
	}
}
