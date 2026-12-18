package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func fixtureWindowsRelayInstalledPlanFields(request windowsRelayInstalledPlanRequest) map[string]string {
	return map[string]string{
		"schema": request.Schema, "nonce": request.Nonce, "root": request.Root, "runtimeId": request.RuntimeID,
		"project": "pawtalk-012345abcdef", "relayId": strings.Repeat("a", 64), "generation": strings.Repeat("b", 64),
		"genesis": strings.Repeat("c", 64), "version": "1.2.3", "volume": "pawtalk-012345abcdef-restore-123456abcdef",
		"archiveSHA256": strings.Repeat("d", 64), "serverSHA256": strings.Repeat("e", 64),
		"livekitSHA256": strings.Repeat("f", 64), "installedSHA256": strings.Repeat("a", 64),
	}
}

func TestWindowsRelayRuntimePlanRequiresExactConfigFields(t *testing.T) {
	request, err := newWindowsRelayInstalledPlanRequest(windowsRelayQualifiedTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	request.Schema = windowsRelayRuntimePlanSchema
	base := fixtureWindowsRelayInstalledPlanFields(request)
	base["authorityMode"], base["floorSHA256"] = "native", strings.Repeat("a", 64)
	base["configSHA256"], base["publicIP"], base["port"] = strings.Repeat("b", 64), "127.0.0.1", "18443"
	base["chatMaxMB"], base["updateProxy"] = "128", "true"
	if _, err := decodeWindowsRelayInstalledPlan(request, fixtureWindowsRelayPlanJSON(t, base)); err != nil {
		t.Fatalf("exact runtime config rejected: %v", err)
	}
	for _, missing := range []string{"configSHA256", "publicIP", "port", "chatMaxMB", "updateProxy"} {
		copy := make(map[string]string, len(base))
		for key, value := range base {
			copy[key] = value
		}
		delete(copy, missing)
		if _, err := decodeWindowsRelayInstalledPlan(request, fixtureWindowsRelayPlanJSON(t, copy)); err == nil {
			t.Fatalf("missing %s accepted", missing)
		}
	}
}

func TestWindowsRelayPlanInstallerACLAcceptsOnlyExactReadExpansion(t *testing.T) {
	const writers = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	const fileWriters = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	const localDirect = "(A;OICI;GRGX;;;LS)"
	const usersDirect = "(A;OICI;GRGX;;;BU)"
	const localSplit = "(A;;0x1200a9;;;LS)(A;OICIIO;GRGX;;;LS)"
	const usersSplit = "(A;;0x1200a9;;;BU)(A;OICIIO;GRGX;;;BU)"
	const localFile = "(A;;0x1200a9;;;LS)"
	const usersFile = "(A;;0x1200a9;;;BU)"
	for _, test := range []struct {
		name, acl string
		directory bool
		want      bool
	}{
		{"direct-directory", writers + localDirect + usersDirect, true, true},
		{"both-split-directory", writers + localSplit + usersSplit, true, true},
		{"local-split-directory", writers + localSplit + usersDirect, true, true},
		{"users-split-directory", writers + localDirect + usersSplit, true, true},
		{"effective-file", fileWriters + localFile + usersFile, false, true},
		{"effective-directory-without-inheritance", writers + localFile + usersFile, true, false},
		{"missing-file-read", writers + localFile, false, false},
		{"missing-inherited-read", writers + localFile + usersDirect, true, false},
		{"inherited-write", writers + localFile + "(A;OICIIO;GW;;;LS)" + usersDirect, true, false},
		{"foreign-extra", writers + localSplit + usersSplit + "(A;;GR;;;AU)", true, false},
		{"extra-applicable", writers + localSplit + localDirect + usersDirect, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			descriptor, err := windows.SecurityDescriptorFromString(test.acl)
			if err != nil {
				t.Fatal(err)
			}
			if got := windowsRelayPlanDescriptorSecurity(descriptor, true, test.directory); got != test.want {
				t.Fatalf("qualified = %t, want %t", got, test.want)
			}
		})
	}
}

func fixtureWindowsRelayPlanJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestWindowsRelayInstalledPlanBindsExactPrivateChallenge(t *testing.T) {
	request, err := newWindowsRelayInstalledPlanRequest(windowsRelayQualifiedTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"valid", "different-nonce", "different-runtime", "different-root", "alternate-schema", "traversal-version",
		"foreign-volume", "extra-field", "field-case", "duplicate", "null-genesis", "trailing-json", "invalid-utf8", "oversize"} {
		t.Run(variant, func(t *testing.T) {
			fields := fixtureWindowsRelayInstalledPlanFields(request)
			switch variant {
			case "different-nonce":
				fields["nonce"] = request.RuntimeID
			case "different-runtime":
				fields["runtimeId"] = request.Nonce
			case "different-root":
				fields["root"] = filepath.Join(request.Root, "other")
			case "alternate-schema":
				fields["schema"] = "pawtalk-windows-relay-plan-v2"
			case "traversal-version":
				fields["version"] = `..\1.2.3`
			case "foreign-volume":
				fields["volume"] = "pawtalk-000000000000"
			case "extra-field":
				fields["command"] = "serve"
			case "field-case":
				fields["RelayId"] = fields["relayId"]
				delete(fields, "relayId")
			}
			encoded := fixtureWindowsRelayPlanJSON(t, fields)
			switch variant {
			case "duplicate":
				encoded = bytes.Replace(encoded, []byte(`"version":"1.2.3"`), []byte(`"version":"1.0.0","version":"1.2.3"`), 1)
			case "null-genesis":
				encoded = bytes.Replace(encoded, []byte(`"genesis":"`+fields["genesis"]+`"`), []byte(`"genesis":null`), 1)
			case "trailing-json":
				encoded = append(encoded, []byte("{}")...)
			case "invalid-utf8":
				encoded = bytes.Replace(encoded, []byte("1.2.3"), []byte{0xff}, 1)
			case "oversize":
				encoded = append(encoded, bytes.Repeat([]byte(" "), windowsRelayFrameLimit)...)
			}
			decoded, err := decodeWindowsRelayInstalledPlan(request, encoded)
			if variant == "valid" {
				if err != nil || decoded.RuntimeID != request.RuntimeID || decoded.Project != fields["project"] {
					t.Fatalf("valid private response rejected: %v", err)
				}
			} else if !errors.Is(err, errWindowsRelayInstalledPlan) {
				t.Fatalf("invalid private response accepted: %v", err)
			}
		})
	}
}

func TestWindowsRelayObservationPlanRequiresExactAuthorityModeAndFloor(t *testing.T) {
	request, err := newWindowsRelayInstalledPlanRequest(windowsRelayQualifiedTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	request.Schema = windowsRelayObservationPlanSchema
	for _, variant := range []string{"native", "legacy", "missing-mode", "foreign-mode", "missing-floor", "wrong-floor", "old-schema"} {
		t.Run(variant, func(t *testing.T) {
			fields := fixtureWindowsRelayInstalledPlanFields(request)
			fields["authorityMode"] = "native"
			fields["floorSHA256"] = strings.Repeat("a", 64)
			switch variant {
			case "legacy":
				fields["authorityMode"] = "legacy"
			case "missing-mode":
				delete(fields, "authorityMode")
			case "foreign-mode":
				fields["authorityMode"] = "unknown"
			case "missing-floor":
				delete(fields, "floorSHA256")
			case "wrong-floor":
				fields["floorSHA256"] = strings.Repeat("0", 63)
			case "old-schema":
				fields["schema"] = windowsRelayInstalledPlanSchema
			}
			decoded, err := decodeWindowsRelayInstalledPlan(request, fixtureWindowsRelayPlanJSON(t, fields))
			if variant == "native" || variant == "legacy" {
				if err != nil || decoded.AuthorityMode != variant {
					t.Fatalf("valid observation plan rejected: %v", err)
				}
			} else if !errors.Is(err, errWindowsRelayInstalledPlan) {
				t.Fatalf("invalid observation plan accepted: %v", err)
			}
		})
	}
}

func TestWindowsRelayInstalledPlanWorkerFixture(t *testing.T) {
	if len(os.Args) != 4 || os.Args[2] != "--" {
		return
	}
	var request windowsRelayInstalledPlanRequest
	body, err := readWindowsRelayWorkerFrame(os.Stdin)
	if err != nil || json.Unmarshal(body, &request) != nil {
		t.Fatalf("fixture received invalid request: %v", err)
	}
	if n, _ := os.Stdin.Read(make([]byte, 1)); n != 0 {
		t.Fatal("fixture stdin contained another request")
	}
	response := fixtureWindowsRelayInstalledPlanFields(request)
	switch os.Args[3] {
	case "stage-precheck":
		_, _ = os.Stderr.WriteString("PAWTALK_RELAY_PLAN_STAGE=PRECHECK\n")
		os.Exit(1)
	case "exit-silent":
		os.Exit(1)
	case "stage-authority":
		_, _ = os.Stderr.WriteString("PAWTALK_RELAY_PLAN_STAGE=AUTHORITY\n")
		os.Exit(1)
	case "stage-files-trust":
		_, _ = os.Stderr.WriteString("PAWTALK_RELAY_PLAN_STAGE=FILES_TRUST\n")
		os.Exit(1)
	case "stage-noise":
		_, _ = os.Stderr.WriteString("PAWTALK_RELAY_PLAN_STAGE=AUTHORITY secret=must-not-surface\n")
		os.Exit(1)
	case "wrong-challenge":
		response["nonce"] = request.RuntimeID
	case "over-limit":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), 2*windowsRelayFrameLimit))
		os.Exit(0)
	}
	if err := writeWindowsRelayWorkerFrame(os.Stdout, fixtureWindowsRelayPlanJSON(t, response)); err != nil {
		t.Fatal(err)
	}
	if os.Args[3] == "surplus" {
		_, _ = os.Stdout.Write([]byte("more"))
	}
	os.Exit(0)
}

func TestWindowsRelayInstalledPlanUsesOneBoundedWorkerReply(t *testing.T) {
	request, err := newWindowsRelayInstalledPlanRequest(windowsRelayQualifiedTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, behavior := range []string{"ok", "wrong-challenge", "over-limit", "surplus", "stage-precheck", "stage-authority", "stage-files-trust", "stage-noise", "exit-silent"} {
		t.Run(behavior, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayInstalledPlanWorkerFixture$", "--", behavior)
			result, err := exchangeWindowsRelayInstalledPlan(command, request)
			if behavior == "ok" {
				if err != nil || result.RuntimeID != request.RuntimeID {
					t.Fatalf("private fixture reply rejected: %v", err)
				}
			} else if !errors.Is(err, errWindowsRelayInstalledPlan) {
				t.Fatalf("unsafe fixture reply accepted: %v", err)
			} else if behavior == "stage-authority" || behavior == "stage-precheck" || behavior == "stage-files-trust" || behavior == "exit-silent" {
				var stage windowsRelayPlanWorkerStage
				want := map[string]windowsRelayPlanWorkerStage{"stage-authority": "AUTHORITY", "stage-precheck": "PRECHECK", "stage-files-trust": "FILES_TRUST", "exit-silent": "EXIT"}[behavior]
				if !errors.As(err, &stage) || stage != want {
					t.Fatalf("fixed worker stage was lost: %v", err)
				}
			} else if behavior == "stage-noise" {
				var stage windowsRelayPlanWorkerStage
				if !errors.As(err, &stage) || stage != "EXIT" || strings.Contains(err.Error(), "secret") {
					t.Fatalf("unsafe worker diagnostic escaped: %v", err)
				}
			}
		})
	}
}

func fixtureWindowsRelayPlanWrite(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
}

func fixtureWindowsRelayPlanDigest(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func TestWindowsRelayInstalledPlanQualifiesOnlyExactLocalFilesAndOwner(t *testing.T) {
	for _, variant := range []string{"valid", "installed-state-changed", "installed-project-mismatch", "artifact-mismatch",
		"marker-digest-mismatch", "local-package", "server-tamper", "livekit-tamper", "owner-mismatch", "owner-hard-link"} {
		t.Run(variant, func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			request, err := newWindowsRelayInstalledPlanRequest(root)
			if err != nil {
				t.Fatal(err)
			}
			fields := fixtureWindowsRelayInstalledPlanFields(request)
			server := []byte("fixture server bytes")
			livekit := []byte("fixture LiveKit bytes")
			fields["serverSHA256"] = fixtureWindowsRelayPlanDigest(server)
			fields["livekitSHA256"] = fixtureWindowsRelayPlanDigest(livekit)
			installed := map[string]any{"project": fields["project"], "version": fields["version"], "volume": fields["volume"],
				"windows": map[string]string{"sha256": fields["archiveSHA256"]}}
			switch variant {
			case "installed-project-mismatch":
				installed["project"] = "pawtalk-aaaaaaaaaaaa"
			case "artifact-mismatch":
				installed["windows"] = map[string]string{"sha256": strings.Repeat("0", 64)}
			case "local-package":
				installed["localPackage"] = strings.Repeat("a", 64)
			}
			raw := fixtureWindowsRelayPlanJSON(t, installed)
			fields["installedSHA256"] = fixtureWindowsRelayPlanDigest(raw)
			if variant == "installed-state-changed" {
				raw = append(raw, '\n')
			}
			fixtureWindowsRelayPlanWrite(t, filepath.Join(root, "var/lib/pawtalk-manager/installed.json"), raw)
			work := filepath.Join(root, "opt/pawtalk-server", fields["version"])
			verified := map[string]string{"pawtalk-server.exe": fields["serverSHA256"], "livekit-server.exe": fields["livekitSHA256"]}
			if variant == "marker-digest-mismatch" {
				verified["pawtalk-server.exe"] = strings.Repeat("0", 64)
			}
			fixtureWindowsRelayPlanWrite(t, filepath.Join(work, "verified.json"),
				fixtureWindowsRelayPlanJSON(t, map[string]any{"sha256": fields["archiveSHA256"], "files": verified}))
			if variant == "server-tamper" {
				server = append(server, '!')
			}
			if variant == "livekit-tamper" {
				livekit = append(livekit, '!')
			}
			fixtureWindowsRelayPlanWrite(t, filepath.Join(work, "pawtalk-server.exe"), server)
			fixtureWindowsRelayPlanWrite(t, filepath.Join(work, "livekit-server.exe"), livekit)
			volume := filepath.Join(root, "var/lib/pawtalk-data", fields["volume"])
			if err := os.MkdirAll(volume, 0700); err != nil {
				t.Fatal(err)
			}
			project := fields["project"]
			if variant == "owner-mismatch" {
				project = "pawtalk-000000000000"
			}
			fixtureWindowsRelayPlanWrite(t, volume+".owner", []byte(project))
			if variant == "owner-hard-link" {
				if err := os.Link(volume+".owner", volume+".alias"); err != nil {
					t.Fatal(err)
				}
			}
			reply, err := decodeWindowsRelayInstalledPlan(request, fixtureWindowsRelayPlanJSON(t, fields))
			if err != nil {
				t.Fatal(err)
			}
			// A fresh fixture is owned by the interactive test account. The
			// native path/handle checks are real; production ACLs require a VM.
			fixtureACL := func(windows.Handle) bool { return true }
			plan, err := qualifyWindowsRelayInstalledPlan(root, reply, fixtureACL, fixtureACL)
			if variant == "valid" {
				if err != nil || plan.serverImage != filepath.Join(work, "pawtalk-server.exe") || plan.liveKitImage != filepath.Join(work, "livekit-server.exe") ||
					plan.dataDir != volume || plan.stateBinding != fields["installedSHA256"] || plan.binding.RuntimeID != request.RuntimeID {
					t.Fatalf("qualified paths or binding drifted: %+v, %v", plan, err)
				}
			} else if !errors.Is(err, errWindowsRelayInstalledPlan) {
				t.Fatalf("inconsistent installed state accepted: %v", err)
			}
		})
	}
}
