package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestWindowsRecoveredCommunitySCMArgumentsAreExact(t *testing.T) {
	_, _, root := fixtureStoppedRelaySCM(t)
	service := serviceName("server", root)
	operation := strings.Repeat("a", 64)
	if got, err := windowsRelayRequestedCommunityRecovery(root, []string{service, windowsRelayCommunityRecoveryArgument, operation}); err != nil || got != operation {
		t.Fatalf("recovery start rejected: %q %v", got, err)
	}
	for _, args := range [][]string{
		{service, windowsRelayCommunityRecoveryArgument},
		{service, windowsRelayCommunityRecoveryArgument, operation, "extra"},
		{service, "relay-community-recovery-v2", operation},
		{service, windowsRelayCommunityRecoveryArgument, strings.ToUpper(operation)},
		{"other-service", windowsRelayCommunityRecoveryArgument, operation},
	} {
		if _, err := windowsRelayRequestedCommunityRecovery(root, args); !errors.Is(err, errWindowsRelayCommunityRecovery) {
			t.Fatalf("bad recovery args accepted: %v", args)
		}
	}
	if got, err := windowsRelayRequestedCommunityRecovery(root, []string{service}); err != nil || got != "" {
		t.Fatalf("ordinary start changed: %q %v", got, err)
	}
	if err := launchWithObservedJob(t.Context(), root, []string{"run-recovered-community", operation}, 0, true, nil); !errors.Is(err, errWindowsRelayCommunityRecovery) {
		t.Fatalf("foreground recovery started without a Job: %v", err)
	}
}

func TestWindowsRecoveredCommunityRequestsOnlyAnExactStoppedService(t *testing.T) {
	operation := strings.Repeat("a", 64)
	for _, scenario := range []string{"stopped", "running", "automatic", "wrong-account", "concurrent-start"} {
		t.Run(scenario, func(t *testing.T) {
			service, launcher, root := fixtureStoppedRelaySCM(t)
			switch scenario {
			case "running":
				service.status = svc.Status{State: svc.Running, ProcessId: 42}
			case "automatic":
				service.config.StartType = windows.SERVICE_AUTO_START
			case "wrong-account":
				service.config.ServiceStartName = "LocalSystem"
			case "concurrent-start":
				service.onQuery = func() {
					if service.queryReads > 1 {
						service.status = svc.Status{State: svc.StartPending, ProcessId: 42}
					}
				}
			}
			err := requestWindowsRelayRecoveredCommunity(service, launcher, root, operation)
			if scenario == "stopped" {
				if err != nil || service.startCalls != 1 ||
					!slices.Equal(service.args, []string{windowsRelayCommunityRecoveryArgument, operation}) {
					t.Fatalf("start request mismatch: %#v %v", service.args, err)
				}
			} else if !errors.Is(err, errWindowsRelayCommunityRecovery) || service.startCalls != 0 {
				t.Fatalf("unqualified launch attempted: %#v %v", service.args, err)
			}
		})
	}
}
