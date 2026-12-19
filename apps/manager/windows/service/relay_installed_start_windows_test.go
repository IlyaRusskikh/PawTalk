package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayInstalledLaunchPinsExactConfig(t *testing.T) {
	owner, access := fixtureWindowsRelayInstalledStart(t, true, true)
	config := []byte("PAWTALK_PUBLIC_IP=127.0.0.1\nPAWTALK_PORT=18443\nPAWTALK_CHAT_MAX_MB=128\nPAWTALK_UPDATE_PROXY=true\n")
	path := filepath.Join(owner.root, "etc", "pawtalk", "config.env")
	fixtureWindowsRelayPlanWrite(t, path, config)
	digest := sha256.Sum256(config)
	request, err := newWindowsRelayInstalledPlanRequest(owner.root)
	if err != nil {
		t.Fatal(err)
	}
	request.Schema = windowsRelayRuntimePlanSchema
	fields := fixtureWindowsRelayInstalledPlanFields(request)
	fields["authorityMode"], fields["floorSHA256"] = "native", strings.Repeat("a", 64)
	fields["serverSHA256"] = fixtureWindowsRelayPlanDigest([]byte("fixture Server"))
	fields["livekitSHA256"] = fixtureWindowsRelayPlanDigest([]byte("fixture LiveKit"))
	installed, err := os.ReadFile(filepath.Join(owner.root, "var", "lib", "pawtalk-manager", "installed.json"))
	if err != nil {
		t.Fatal(err)
	}
	fields["installedSHA256"] = fixtureWindowsRelayPlanDigest(installed)
	fields["configSHA256"], fields["publicIP"], fields["port"] = hex.EncodeToString(digest[:]), "127.0.0.1", "18443"
	fields["chatMaxMB"], fields["updateProxy"] = "128", "true"
	reply, err := decodeWindowsRelayInstalledPlan(request, fixtureWindowsRelayPlanJSON(t, fields))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := qualifyWindowsRelayInstalledPlan(owner.root, reply, access.readOnly, access.volumeOwner)
	if err != nil || plan.configSHA256 != fields["configSHA256"] {
		t.Fatalf("installed config qualification failed: %v", err)
	}
	pins, err := pinWindowsRelayInstalledStart(plan, access.readOnly, access.volumeOwner)
	if err != nil {
		t.Fatal(err)
	}
	pins.close()
	fixtureWindowsRelayPlanWrite(t, filepath.Join(owner.root, "etc", "config.env"), config)
	fixtureWindowsRelayPlanWrite(t, path, []byte("PAWTALK_PUBLIC_IP=127.0.0.2\n"))
	if _, err := qualifyWindowsRelayInstalledPlan(owner.root, reply, access.readOnly, access.volumeOwner); err == nil {
		t.Fatal("wrong config path satisfied installed qualification")
	}
	if pins, err = pinWindowsRelayInstalledStart(plan, access.readOnly, access.volumeOwner); err == nil {
		pins.close()
		t.Fatal("changed installed config accepted")
	}
}

func fixtureWindowsRelayInstalledStart(t *testing.T, complete, marker bool, serverImage ...[]byte) (*windowsRelayResidentOwner, windowsRelayInstalledStartAccess) {
	t.Helper()
	publisher := fixtureWindowsRelayEnrollmentPublisher(t)
	root := publisher.root
	fixtureWindowsRelayPlanWrite(t, windowsRelayRegistrationPath(root), []byte(windowsRelayRegistrationRootMarker))
	journal, err := pinWindowsRelayEnrollmentJournalForOwner(root, true, publisher.owner)
	if err != nil {
		t.Fatal(err)
	}
	identity := testEnrollmentJournalIdentity()
	identity.Project = "pawtalk-012345abcdef"
	for _, phase := range windowsRelayEnrollmentPhases {
		if !complete && phase == windowsRelayEnrollmentEnrolled {
			break
		}
		if err := journal.append(identity, phase, func() bool { return true }); err != nil {
			journal.close()
			t.Fatal(err)
		}
	}
	journal.close()
	if marker {
		if err := publisher.publishMarker(func() bool { return true }); err != nil {
			t.Fatal(err)
		}
	}

	fields := fixtureWindowsRelayInstalledPlanFields(windowsRelayInstalledPlanRequest{Root: root})
	server, liveKit := []byte("fixture Server"), []byte("fixture LiveKit")
	if len(serverImage) > 0 {
		server = serverImage[0]
	}
	fields["serverSHA256"] = fixtureWindowsRelayPlanDigest(server)
	fields["livekitSHA256"] = fixtureWindowsRelayPlanDigest(liveKit)
	raw := fixtureWindowsRelayPlanJSON(t, map[string]any{
		"project": fields["project"], "version": fields["version"], "volume": fields["volume"],
		"windows": map[string]string{"sha256": fields["archiveSHA256"]},
	})
	fields["installedSHA256"] = fixtureWindowsRelayPlanDigest(raw)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(root, "var/lib/pawtalk-manager/installed.json"), raw)
	workDir := filepath.Join(root, "opt/pawtalk-server", fields["version"])
	fixtureWindowsRelayPlanWrite(t, filepath.Join(workDir, "verified.json"), fixtureWindowsRelayPlanJSON(t, map[string]any{
		"sha256": fields["archiveSHA256"], "files": map[string]string{
			"pawtalk-server.exe": fields["serverSHA256"], "livekit-server.exe": fields["livekitSHA256"],
		},
	}))
	fixtureWindowsRelayPlanWrite(t, filepath.Join(workDir, "pawtalk-server.exe"), server)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(workDir, "livekit-server.exe"), liveKit)
	dataDir := filepath.Join(root, "var/lib/pawtalk-data", fields["volume"])
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureWindowsRelayPlanWrite(t, dataDir+".owner", []byte(fields["project"]))
	fixtureACL := func(windows.Handle) bool { return true }
	inspect := func(context.Context) (windowsRelayQualifiedInstalledPlan, error) {
		request, err := newWindowsRelayInstalledPlanRequest(root)
		if err != nil {
			return windowsRelayQualifiedInstalledPlan{}, err
		}
		fields["schema"], fields["nonce"], fields["runtimeId"] = request.Schema, request.Nonce, request.RuntimeID
		reply, err := decodeWindowsRelayInstalledPlan(request, fixtureWindowsRelayPlanJSON(t, fields))
		if err != nil {
			return windowsRelayQualifiedInstalledPlan{}, err
		}
		return qualifyWindowsRelayInstalledPlan(root, reply, fixtureACL, fixtureACL)
	}
	return &windowsRelayResidentOwner{root: root, life: t.Context()}, windowsRelayInstalledStartAccess{
		inspect: inspect, registration: lockFixtureWindowsRelayRegistration,
		journal: func(root string) (*windowsRelayEnrollmentJournal, error) {
			return pinWindowsRelayEnrollmentJournalForOwner(root, false, publisher.owner)
		},
		serviceSIDs: func(string) (*windows.SID, *windows.SID, error) { return publisher.owner, publisher.service, nil },
		readOnly:    fixtureACL, volumeOwner: fixtureACL,
	}
}

func TestWindowsRelayInstalledStartReachesUnavailablePolicyOnlyAfterFreshQualification(t *testing.T) {
	owner, access := fixtureWindowsRelayInstalledStart(t, true, true)
	inspect := access.inspect
	var scopes []string
	access.inspect = func(ctx context.Context) (windowsRelayQualifiedInstalledPlan, error) {
		plan, err := inspect(ctx)
		scopes = append(scopes, plan.binding.RuntimeID)
		return plan, err
	}
	for range 2 {
		if err := owner.startInstalledWith(t.Context(), access); !errors.Is(err, errWindowsRelayInstalledLaunchPolicyUnavailable) {
			t.Fatalf("qualified native fixture did not reach launch policy gate: %v", err)
		}
	}
	if len(scopes) != 2 || scopes[0] == scopes[1] || scopes[0] == "" || scopes[1] == "" {
		t.Fatal("preparation reused the inspection/runtime binding")
	}
	if state, _ := owner.dispatch(windowsRelayResidentStatus, [windowsRelayResidentID]byte{}); state != windowsRelayResidentUnavailable {
		t.Fatal("preparation created a resident run without a launch policy")
	}
}

func TestWindowsRelayInstalledStartRejectsIncompleteOrChangedPrerequisites(t *testing.T) {
	for _, scenario := range []string{"unfinished-enrollment", "missing-marker", "changed-installed", "changed-server",
		"changed-livekit", "changed-owner", "mismatched-plan-path", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			owner, access := fixtureWindowsRelayInstalledStart(t, scenario != "unfinished-enrollment", scenario != "missing-marker")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errWindowsRelayInstalledPlan
			switch scenario {
			case "unfinished-enrollment":
				want = errWindowsRelayEnrollmentJournalUnfinished
			case "missing-marker":
				want = errWindowsRelayEnrollmentInvalid
			case "canceled":
				want = context.Canceled
			}
			inspect := access.inspect
			access.inspect = func(ctx context.Context) (windowsRelayQualifiedInstalledPlan, error) {
				plan, err := inspect(ctx)
				if err != nil {
					return plan, err
				}
				var path string
				switch scenario {
				case "changed-installed":
					path = filepath.Join(owner.root, "var/lib/pawtalk-manager/installed.json")
				case "changed-server":
					path = plan.serverImage
				case "changed-livekit":
					path = plan.liveKitImage
				case "changed-owner":
					path = plan.dataDir + ".owner"
				case "mismatched-plan-path":
					plan.serverImage = filepath.Join(owner.root, "other-server.exe")
				case "canceled":
					cancel()
				}
				if path != "" {
					fixtureWindowsRelayPlanWrite(t, path, []byte("replaced after inspection"))
				}
				return plan, nil
			}
			if err := owner.startInstalledWith(ctx, access); !errors.Is(err, want) {
				t.Fatalf("incomplete prerequisite misclassified: %v; want %v", err, want)
			}
		})
	}
}

func TestWindowsRelayInstalledStartPinsHoldAndReleaseExactInputs(t *testing.T) {
	_, access := fixtureWindowsRelayInstalledStart(t, true, true)
	plan, err := access.inspect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pinWindowsRelayInstalledStart(plan, access.readOnly, access.volumeOwner)
	if err != nil {
		t.Fatal(err)
	}
	inputs := []string{filepath.Join(plan.root, "var/lib/pawtalk-manager/installed.json"), plan.serverImage, plan.liveKitImage, plan.dataDir + ".owner"}
	for _, path := range inputs {
		handle, err := windows.CreateFile(wide(path), windows.GENERIC_WRITE|windows.DELETE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			if err == nil {
				windows.CloseHandle(handle)
			}
			pins.close()
			t.Fatalf("prepared input could be replaced: %s: %v", filepath.Base(path), err)
		}
	}
	pins.close()
	readCopy, err := os.ReadFile(plan.serverImage)
	if err != nil || !bytes.Equal(readCopy, []byte("fixture Server")) {
		t.Fatalf("prepared image could not be read after release: %v", err)
	}
	handle, err := windows.CreateFile(wide(plan.serverImage), windows.GENERIC_WRITE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("prepared image handle was retained past policy decision: %v", err)
	}
	windows.CloseHandle(handle)
}
