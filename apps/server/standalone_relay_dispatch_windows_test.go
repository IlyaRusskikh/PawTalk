package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "serve" && os.Args[2] == standaloneWindowsInstalledRelayCommand {
		if err := runWindowsInstalledRelayDispatchFixture(os.Args[3:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			if room := stateDir(); filepath.IsAbs(room) && filepath.Base(filepath.Dir(room)) == "pawtalk-data" {
				_ = os.WriteFile(filepath.Join(room, "fixture-dispatch-error"), []byte(err.Error()), 0600)
			}
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Test-binary-only compiled policy. It grants no accounts, sessions or routes
// and shares the real protected dispatcher with the release executable.
func runWindowsInstalledRelayDispatchFixture(args []string) error {
	if len(args) != 4 {
		return errRelayHostObservationDenied
	}
	binding, err := parseRelayStartupBinding(args[2])
	if err != nil {
		return err
	}
	sid, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	owner := sid.User.Sid
	ctx, cancel := standaloneShutdownContext()
	defer cancel()
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", os.Getenv("PAWTALK_PORT")))
	if err != nil {
		return err
	}
	defer listener.Close()
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	policy := standaloneRelayPolicy{
		sessions: relaySessionLimits{MaxActive: 2, MaxPending: 2, ChallengeTTL: 10 * time.Second, SessionTTL: 20 * time.Second},
		authorize: func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, relaySessionClaim,
			relayRequestScope, time.Time) (relaySessionAuthority, error) {
			return relaySessionAuthority{}, errRelaySessionDenied
		},
		directRoute: func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, relaypolicy.DeviceEnvelopeAddress,
			time.Time) (relayDirectRouteWindow, error) {
			return relayDirectRouteWindow{}, errRelayDirectRouteDenied
		},
		embeddedBroker: true, maxTTL: time.Minute, maxInFlight: 2,
		intakeControl:  &relayIngressPausePolicy{maxResponseBytes: 32},
		operatorAccess: &admission,
		queue: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2,
			DeviceBrokerBudget: &relaypolicy.DeviceMailboxBrokerBudget{
				MaxRecords: 8, MaxBytes: 8 << 10, PayloadOverheadBytes: 512, MarkerBytes: 512,
			}},
		attachments: &standaloneRelayAttachmentPolicy{limits: relaypolicy.AttachmentLimits{
			MaxAttachmentBytes: 64, MaxReservedBytes: 128, MaxReservations: 2, MaxRetainedReservations: 4,
			MaxSenderReservedBytes: 64, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Minute,
		}},
		checkpoint: &relayCheckpointWirePolicy{maxAttachments: 2, maxBrokerBytes: 64 << 10, retainUntilRelease: true,
			requirePaused: func(observed relayHostBinding) error {
				if observed != binding {
					return errRelayCheckpointWireDenied
				}
				return ctx.Err()
			}},
	}
	authorize := func(handle windows.Handle, _ bool) bool {
		descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return false
		}
		actual, _, err := descriptor.Owner()
		return err == nil && actual != nil && actual.Equals(owner)
	}
	return dispatchStandaloneWindowsInstalledRelay(ctx, args, filepath.Dir(args[1]), owner, authorize, &policy, listener)
}

func TestWindowsRelayInstalledDispatchPrepareFixture(t *testing.T) {
	if len(os.Args) != 7 || os.Args[2] != "--" || os.Args[3] != "prepare-installed" {
		return
	}
	room := os.Args[4]
	binding, err := parseRelayStartupBinding(os.Args[5])
	volume := filepath.Base(room)
	restore, restored := strings.CutPrefix(volume, binding.Project+"-restore-")
	if err != nil || !filepath.IsAbs(room) || filepath.Base(filepath.Dir(room)) != "pawtalk-data" ||
		(volume != binding.Project && (!restored || !validHexID(restore, 12))) {
		t.Fatal("invalid installed fixture room", err)
	}
	state, err := createState("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveState(room, state); err != nil {
		t.Fatal(err)
	}
	_, fingerprint, err := stateCertificate(state)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(room, membershipDatabaseFile)
	if err := initializeProtectedStandalone(path); err != nil {
		t.Fatal(err)
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &membershipStore{db: db, now: time.Now}
	signer := newTestMemberSigner(1)
	owner := protectedSelfhostOwner{ProfileKey: hex.EncodeToString(signer.root.Public().(ed25519.PublicKey)),
		DeviceKey: hex.EncodeToString(signer.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 13),
		Nickname: "Installed fixture owner", DeviceLabel: "Installed fixture device"}
	prepared, err := prepareProtectedSelfhost(t.Context(), store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = prepared.activateWithReceipt(t.Context(), store,
		signProtectedSelfhostFixture(t, prepared.offer, fingerprint, owner.AgreementKey, signer),
		func(tx *sql.Tx, ready protectedSelfhostReady) error {
			receipt, err := json.Marshal(ready)
			if err != nil {
				return err
			}
			_, err = tx.Exec(`UPDATE protected_standalone_bootstrap SET receipt=? WHERE id=1`, receipt)
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(room, "fixture-tls.pem"), []byte(state.Certificate), 0600); err != nil {
		t.Fatal(err)
	}
	device := publicKeyID(signer.device.Public().(ed25519.PublicKey))
	if err := os.WriteFile(filepath.Join(room, "fixture-operator-device"), []byte(device), 0600); err != nil {
		t.Fatal(err)
	}
	head, err := planRelayGenesis(t.Context(), relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}, os.Args[6])
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(room, "fixture-genesis-plan.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayInstalledDispatchRejectsNonPipeBeforeRoomAccess(t *testing.T) {
	parent := t.TempDir()
	root, room := filepath.Join(parent, "fixture-installation"), filepath.Join(parent, "not-created")
	t.Setenv("PAWTALK_MANAGED_STDIN", "true")
	t.Setenv("PAWTALK_DATA_DIR", room)
	file, err := os.Create(filepath.Join(parent, "not-a-bootstrap-pipe"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	handle := windows.Handle(file.Fd())
	if err := windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("5", 32)}
	wire, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{strconv.FormatUint(uint64(handle), 10), root, string(wire), ""}
	if err := dispatchStandaloneWindowsInstalledRelay(t.Context(), args, parent, user.User.Sid, func(windows.Handle, bool) bool {
		t.Error("an invalid inherited object reached installation authorization")
		return false
	}, &standaloneRelayPolicy{embeddedBroker: true}, nil); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("non-pipe bootstrap returned %v", err)
	}
	if _, err := os.Stat(room); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("non-pipe bootstrap changed the room: %v", err)
	}
}
