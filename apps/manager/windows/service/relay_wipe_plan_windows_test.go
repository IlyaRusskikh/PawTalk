package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func testWindowsRelayWipeScope(t *testing.T, detached bool) (*windowsRelayRetirementFixture, windowsRelayWipeScope) {
	t.Helper()
	fixture := newWindowsRelayRetirementFixture(t, detached)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(fixture.room, "membership-v2.sqlite"), []byte("fixture database identity"))
	return fixture, windowsRelayWipeScope{
		Project: fixture.scope.Project, Volume: fixture.scope.Volume, RestoreOperation: fixture.scope.RestoreOperation,
		RelayID: fixture.scope.PreviousRelayID, Generation: fixture.scope.PreviousGeneration, Room: fixture.scope.Room,
		StateBinding: strings.Repeat("3", 64), HeadRevision: 7, HeadOperation: strings.Repeat("4", 64), HeadDigest: strings.Repeat("5", 64),
	}
}

func TestWindowsRelayWipePlanPinsOnlySelectedGeneration(t *testing.T) {
	for _, detached := range []bool{false, true} {
		name := "current"
		if detached {
			name = "detached"
		}
		t.Run(name, func(t *testing.T) {
			fixture, scope := testWindowsRelayWipeScope(t, detached)
			namespace := filepath.Join(fixture.room, "relay-payload-"+scope.RelayID+"-"+scope.Generation)
			broker := filepath.Join(fixture.control, windowsRelayBrokerLeaf(scope.RelayID, scope.Generation, scope.Volume))
			other := filepath.Join(fixture.control, windowsRelayBrokerLeaf(scope.RelayID, fixture.scope.Generation, scope.Volume))
			for _, directory := range []string{namespace, broker, other} {
				if err := os.Mkdir(directory, 0700); err != nil {
					t.Fatal(err)
				}
				fixtureWindowsRelayPlanWrite(t, filepath.Join(directory, "fixture"), []byte(directory))
			}
			checks := 0
			verify := func(_ context.Context, current windowsRelayWipeScope) error {
				checks++
				if current != scope {
					return errWindowsRelayWipePlan
				}
				return nil
			}
			inspect := func() windowsRelayWipePlan {
				t.Helper()
				plan, err := inspectWindowsRelayWipePlan(t.Context(), fixture.root, fixture.fence, scope, verify, fixture.access.control, fixture.access.room)
				if err != nil || plan.Scope != scope || plan.Database.File == 0 || plan.Attachments.File == 0 || plan.Broker.File == 0 ||
					plan.Attachments == plan.Broker || len(plan.digest()) != 64 {
					t.Fatalf("invalid exact plan %+v: %v", plan, err)
				}
				return plan
			}
			first := inspect()
			if second := inspect(); first != second || first.digest() != second.digest() || checks != 4 {
				t.Fatalf("recheck did not bind stable evidence, %d checks", checks)
			}
			scope.HeadRevision++
			scope.HeadDigest = strings.Repeat("6", 64)
			if inspect().digest() == first.digest() {
				t.Fatal("changed authority head reused previous evidence")
			}
			for _, directory := range []string{namespace, broker, other} {
				content, err := os.ReadFile(filepath.Join(directory, "fixture"))
				if err != nil || string(content) != directory {
					t.Fatalf("read-only plan changed %s: %v", directory, err)
				}
			}
		})
	}
}

func TestWindowsRelayWipePlanDeniesUnverifiedScope(t *testing.T) {
	fixture, scope := testWindowsRelayWipeScope(t, true)
	verified := func(context.Context, windowsRelayWipeScope) error { return nil }
	refused := func(windows.Handle) bool { return false }
	t.Run("fresh authority required after pin", func(t *testing.T) {
		changed := errors.New("authority head changed")
		checks := 0
		verify := func(context.Context, windowsRelayWipeScope) error {
			checks++
			if checks > 1 {
				return changed
			}
			return nil
		}
		plan, err := inspectWindowsRelayWipePlan(t.Context(), fixture.root, fixture.fence, scope, verify, fixture.access.control, fixture.access.room)
		if !errors.Is(err, changed) || plan != (windowsRelayWipePlan{}) {
			t.Fatalf("stale plan escaped: %+v %v", plan, err)
		}
	})
	t.Run("wrong original fence", func(t *testing.T) {
		other := newWindowsRelayRetirementFixture(t, false)
		if _, err := inspectWindowsRelayWipePlan(t.Context(), fixture.root, other.fence, scope, verified, fixture.access.control, fixture.access.room); err == nil {
			t.Fatal("foreign fence accepted")
		}
	})
	t.Run("wrong detached operation", func(t *testing.T) {
		wrong := scope
		wrong.RestoreOperation = strings.Repeat("0", 64)
		if _, err := inspectWindowsRelayWipePlan(t.Context(), fixture.root, fixture.fence, wrong, verified, fixture.access.control, fixture.access.room); err == nil {
			t.Fatal("foreign restore accepted")
		}
	})
	t.Run("wrong room identity", func(t *testing.T) {
		wrong := scope
		wrong.Room.File++
		if _, err := inspectWindowsRelayWipePlan(t.Context(), fixture.root, fixture.fence, wrong, verified, fixture.access.control, fixture.access.room); err == nil {
			t.Fatal("foreign room accepted")
		}
	})
	t.Run("ACL rejected", func(t *testing.T) {
		if _, err := inspectWindowsRelayWipePlan(t.Context(), fixture.root, fixture.fence, scope, verified, fixture.access.control, refused); err == nil {
			t.Fatal("untrusted room accepted")
		}
	})
	t.Run("absent is distinct from junction", func(t *testing.T) {
		inspect := func() (windowsRelayWipePlan, error) {
			return inspectWindowsRelayWipePlan(t.Context(), fixture.root, fixture.fence, scope, verified, fixture.access.control, fixture.access.room)
		}
		plan, err := inspect()
		if err != nil || plan.Attachments.File != 0 || plan.Broker.File != 0 {
			t.Fatalf("absent payload not captured: %+v %v", plan, err)
		}
		target := filepath.Join(fixture.root, "junction-target")
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		shortLink := filepath.Join(fixture.root, "junction")
		link := filepath.Join(fixture.room, "relay-payload-"+scope.RelayID+"-"+scope.Generation)
		if output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", shortLink, target).CombinedOutput(); err != nil {
			t.Fatalf("create fixture junction: %v %s", err, output)
		}
		if err := os.Rename(shortLink, link); err != nil {
			os.Remove(shortLink)
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(link) })
		if _, err := inspect(); err == nil {
			t.Fatal("junction treated as an ordinary namespace or as absent")
		}
	})
}
