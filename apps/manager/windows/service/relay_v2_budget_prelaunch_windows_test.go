//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The fixture is provisioned outside Git by an installed LocalSystem QA run.
// It must contain an isolated signed F7 Host state, schema-5 SQL, a real v1
// ciphertext backlog and an empty v2 stream from the exact Server candidate.
// The test stops/starts only the disposable SCM service named by this root.
type windowsRelayV2PrelaunchNativeFixture struct {
	Root              string                       `json:"root"`
	CapacityKey       string                       `json:"capacityKey"`
	ServerImageSHA256 string                       `json:"serverImageSha256"`
	CheckpointLimits  windowsRelayCheckpointLimits `json:"checkpointLimits"`
}

func readWindowsRelayV2PrelaunchNativeFixture(path string) (windowsRelayV2PrelaunchNativeFixture, error) {
	var fixture windowsRelayV2PrelaunchNativeFixture
	if !filepath.IsAbs(path) {
		return fixture, errWindowsRelayV2BudgetPolicy
	}
	file, err := os.Open(path)
	if err != nil {
		return fixture, errWindowsRelayV2BudgetPolicy
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 4097))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		!filepath.IsAbs(fixture.Root) || !windowsRelayExistingParkRoot(fixture.Root) ||
		!strings.HasPrefix(filepath.Base(fixture.Root), "PawTalk-F7-QA-") ||
		!windowsRelayLaunchHex(strings.TrimPrefix(filepath.Base(fixture.Root), "PawTalk-F7-QA-"), 16) ||
		!windowsRelayLaunchHex(fixture.CapacityKey, 64) ||
		!windowsRelayLaunchHex(fixture.ServerImageSHA256, 64) ||
		!fixture.CheckpointLimits.valid() {
		return windowsRelayV2PrelaunchNativeFixture{}, errWindowsRelayV2BudgetPolicy
	}
	return fixture, nil
}

// A bounded exact-file fingerprint catches writes to the original generation
// while the Server verifier is permitted to open only its disposable copy.
func windowsRelayV2PrelaunchRoomFingerprint(root string) ([32]byte, error) {
	var denied [32]byte
	digest := sha256.New()
	var count int
	var total int64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.Type()&os.ModeSymlink != 0 {
			return errWindowsRelayV2BudgetPolicy
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 64<<20 ||
			count >= 512 || total+info.Size() > 64<<20 {
			return errWindowsRelayV2BudgetPolicy
		}
		count++
		total += info.Size()
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		file, err := os.Open(path)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		_, _ = digest.Write([]byte(relative))
		_, _ = digest.Write([]byte{0})
		copied, copyErr := io.Copy(digest, io.LimitReader(file, info.Size()+1))
		closeErr := file.Close()
		final, finalErr := os.Stat(path)
		if copyErr != nil || closeErr != nil || finalErr != nil || !os.SameFile(info, final) ||
			copied != info.Size() {
			return errWindowsRelayV2BudgetPolicy
		}
		return nil
	})
	if err != nil || count == 0 {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	copy(denied[:], digest.Sum(nil))
	return denied, nil
}

func TestWindowsRelayV2StoppedSnapshotSCMNative(t *testing.T) {
	fixturePath := os.Getenv("PAWTALK_TEST_F7_W05_FIXTURE_JSON")
	if fixturePath == "" {
		t.Skip("requires an isolated installed F7 QA fixture and LocalSystem runner")
	}
	fixture, err := readWindowsRelayV2PrelaunchNativeFixture(fixturePath)
	if err != nil {
		t.Fatal("F7_QA_FIXTURE_INVALID")
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		t.Fatal("F7_QA_LOCAL_SYSTEM_REQUIRED")
	}
	service, err := windowsRelayParkServiceSID(fixture.Root)
	if err != nil {
		t.Fatal("F7_QA_DISPOSABLE_SERVICE_REQUIRED")
	}
	keyBytes, _ := hex.DecodeString(fixture.CapacityKey)
	var capacityKey [32]byte
	copy(capacityKey[:], keyBytes)
	clear(keyBytes)
	defer clear(capacityKey[:])
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	owner := &windowsRelayResidentOwner{root: fixture.Root, life: ctx}
	stage := "F7_QA_STOPPED_FENCE_FAILED"
	err = withStoppedWindowsRelayRecovery(ctx, fixture.Root, system, func(fence windows.Handle) error {
		stopped, closeStopped, err := openWindowsRelayProtectedResetStoppedVerifier(fixture.Root, fence)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer closeStopped()
		verifyStopped := func() error {
			if ctx.Err() != nil || stopped() != nil {
				return errWindowsRelayV2BudgetPolicy
			}
			return nil
		}
		stage = "F7_QA_INSTALLED_PLAN_FAILED"
		installed, err := owner.inspectStoppedMigrationInstalledPlan(ctx, verifyStopped)
		if err != nil || !validWindowsRelayInstalledStartSnapshot(fixture.Root, installed) ||
			hex.EncodeToString(installed.imageSHA256[:]) != fixture.ServerImageSHA256 {
			return errWindowsRelayV2BudgetPolicy
		}
		pins, err := pinWindowsRelayInstalledStartMode(installed,
			windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity, true)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer pins.close()
		address, err := netip.ParseAddr(installed.publicIP)
		port, portErr := strconv.Atoi(installed.port)
		chatMax, chatErr := strconv.Atoi(installed.chatMaxMB)
		update, updateErr := strconv.ParseBool(installed.updateProxy)
		if err != nil || portErr != nil || chatErr != nil || updateErr != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		policy := &windowsRelayInstalledLaunchPolicy{archiveSHA256: installed.archiveSHA256,
			serverSHA256: installed.imageSHA256, liveKitSHA256: installed.liveKitSHA256,
			publicIP: address, port: port, chatMaxMB: chatMax, updateProxy: update,
			checkpointLimits: fixture.CheckpointLimits}
		lease, err := acquireWindowsRelayHostOperationLock(ctx, fixture.Root)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer lease.close()
		dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control,
			windowsRelayFloorControlSecurity)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer dir.close()
		before, err := windowsRelayV2PrelaunchRoomFingerprint(installed.dataDir)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		stage = "F7_QA_W05_SNAPSHOT_VERIFY_FAILED"
		live, err := prepareWindowsRelayV2PhysicalLaunchHeld(ctx, fixture.Root,
			lease, dir, installed, policy, pins, capacityKey, system, service, fence)
		if err != nil || !live.f7PhysicalPrelaunch || live.releaseCapabilities == nil {
			return errWindowsRelayV2BudgetPolicy
		}
		live.releaseCapabilities() // second parked SCM source; never start the user Relay
		stage = "F7_QA_ORIGINAL_BROKER_CHANGED"
		after, err := windowsRelayV2PrelaunchRoomFingerprint(installed.dataDir)
		if err != nil || before != after || verifyStopped() != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		return nil
	})
	if err != nil || ctx.Err() != nil {
		t.Fatal(stage)
	}
}
