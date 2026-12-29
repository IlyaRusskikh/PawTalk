package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func runStandaloneWindowsInstalledRelay(args []string) error {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return errRelayHostObservationDenied
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return errRelayHostObservationDenied
	}
	ctx, stop := standaloneShutdownContext()
	defer stop()
	// An installed artifact must select its approved compiled policy here.
	// Stock builds have no policy. Launch arguments cannot select one.
	return dispatchStandaloneWindowsInstalledRelay(ctx, args, programData, system, verifyWindowsRelayInstalledFileSecurity, nil, nil)
}

func dispatchStandaloneWindowsInstalledRelay(ctx context.Context, args []string, installParent string, owner *windows.SID,
	authorize func(windows.Handle, bool) bool, policy *standaloneRelayPolicy, listener net.Listener) error {
	if len(args) != 4 || policy == nil || !policy.embeddedBroker || os.Getenv("PAWTALK_MANAGED_STDIN") != "true" ||
		!filepath.IsAbs(args[1]) || filepath.Clean(args[1]) != args[1] || !strings.EqualFold(filepath.Dir(args[1]), installParent) {
		return errRelayHostObservationDenied
	}
	value, err := strconv.ParseUint(args[0], 10, 64)
	handle := windows.Handle(value)
	if err != nil || value == 0 || uint64(handle) != value || strconv.FormatUint(value, 10) != args[0] {
		return errRelayHostObservationDenied
	}
	binding, err := parseRelayStartupBinding(args[2])
	genesis := args[3]
	if err != nil || (genesis != "" && !validHexID(genesis, 64)) {
		return errRelayHostObservationDenied
	}
	bootstrap, err := readWindowsRelayScopedBootstrap(handle, owner)
	if err != nil {
		return err
	}
	defer bootstrap.close()
	root, room := args[1], stateDir()
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, room, binding.Project, authorize)
	if err != nil {
		return fmt.Errorf("pin installed Windows Relay state: %w", err)
	}
	defer snapshot.close()
	expected := relayWindowsScopedBootstrapMetadata{relayHostBinding: binding, Genesis: genesis,
		Policy: relayWindowsScopedBootstrapPolicy, StateBinding: snapshot.digest}
	if bootstrap.metadata != expected || bootstrap.payload == 0 || bootstrap.brokerDirectory == 0 || ctx.Err() != nil {
		return errRelayHostObservationDenied
	}
	if _, err := qualifyWindowsRelayCheckpoint(*policy, snapshot.digest); err != nil {
		return fmt.Errorf("qualify installed Windows Relay checkpoint policy: %w", err)
	}
	artifacts, err := pinWindowsRelayDispatchArtifacts(snapshot, root, authorize)
	if err != nil {
		return fmt.Errorf("pin installed Windows Relay artifacts: %w", err)
	}
	defer artifacts.close()
	checkpoint, err := openWindowsRelayCheckpoint(root, binding.RuntimeID, bootstrap.checkpointPipe, bootstrap.checkpointStage, owner)
	if err != nil {
		return fmt.Errorf("authenticate installed Windows Relay checkpoint capability: %w", err)
	}
	defer checkpoint.close()
	if err := preflightWindowsRelayDispatchCapabilities(snapshot, root, room, owner, &bootstrap); err != nil {
		return err
	}
	limit, err := chatStorageLimit()
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(os.Getenv("PAWTALK_PORT"))
	if err != nil || port < 1024 || port > 65532 {
		return errRelayHostObservationDenied
	}
	path := filepath.Join(room, membershipDatabaseFile)
	// The main database may be written by SQLite once qualified. This pin
	// excludes replacement by name between the read-only and writable opens.
	database, err := openWindowsRelayPinnedObjectWithShare(path, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return err
	}
	defer database.Close()
	stateFile, err := openWindowsRelayPinnedObject(filepath.Join(room, "state.json"), false)
	if err != nil {
		return err
	}
	snapshot.handles = append(snapshot.handles, stateFile)
	state, err := readState(room)
	if err != nil {
		return err
	}
	if !net.ParseIP(os.Getenv("PAWTALK_PUBLIC_IP")).Equal(net.ParseIP(state.IP)) {
		return errRelayHostObservationDenied
	}
	certificate, _, err := stateCertificate(state)
	if err != nil {
		return err
	}
	localAppData, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || !filepath.IsAbs(localAppData) {
		return errRelayHostObservationDenied
	}
	mediaTemp := filepath.Join(localAppData, "Temp")
	temp, err := openWindowsRelayPinnedObject(mediaTemp, true)
	if err != nil {
		return fmt.Errorf("pin Windows Relay media temporary directory: %w", err)
	}
	defer temp.Close()
	qualified, err := qualifyWindowsRelayProtectedRoom(ctx, room, path, owner, &bootstrap)
	if err != nil {
		return err
	}
	writer, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer writer.Close()
	store := &membershipStore{db: writer, now: time.Now, maxBytes: limit}
	runtime, err := qualified.open(ctx, store, room)
	if err != nil {
		return err
	}
	standalonePort = port
	mediaAddress = fmt.Sprintf("http://127.0.0.1:%d", port+3)
	return serveStandaloneRuntime(ctx, runtime, state, certificate, room,
		func(ctx context.Context, store *membershipStore, roomDir string) (*relayMailboxHTTPHandler, func(), error) {
			if roomDir != room {
				return nil, nil, errRelayHostObservationDenied
			}
			defer snapshot.close()
			return prepareScopedWindowsInstalledRelay(ctx, store, root, room, owner, binding, genesis, *policy, &bootstrap, checkpoint)
		}, listener, standaloneRuntimeOptions{requireRelay: true, mediaTempDirectory: mediaTemp})
}

func preflightWindowsRelayDispatchCapabilities(snapshot *windowsRelayInstalledSnapshot, root, room string, owner *windows.SID,
	bootstrap *relayWindowsScopedBootstrap) error {
	binding := bootstrap.metadata.relayHostBinding
	payloadPath := filepath.Join(room, "relay-payload-"+binding.RelayID+"-"+binding.Generation)
	brokerPath := windowsRelayInstalledBrokerPath(root, room, binding)
	for _, entry := range []struct {
		path   string
		handle windows.Handle
	}{{payloadPath, bootstrap.payload}, {brokerPath, bootstrap.brokerDirectory}} {
		pin, err := openWindowsRelayPinnedObject(entry.path, true)
		if err != nil {
			return err
		}
		snapshot.handles = append(snapshot.handles, pin)
		if !sameWindowsRelayBrokerDirectory(windows.Handle(pin.Fd()), entry.handle) ||
			!windowsRelayCheckpointStageSecurity(entry.handle, owner, root) {
			return errRelayHostObservationDenied
		}
	}
	return nil
}

func pinWindowsRelayDispatchArtifacts(snapshot *windowsRelayInstalledSnapshot, root string,
	authorize func(windows.Handle, bool) bool) (_ *windowsRelayInstalledSnapshot, result error) {
	return pinWindowsRelayDispatchArtifactsForLaunch(snapshot, root, os.Getenv("PAWTALK_LIVEKIT_EXECUTABLE"), authorize)
}

func pinWindowsRelayDispatchArtifactsForLaunch(snapshot *windowsRelayInstalledSnapshot, root, liveKitExecutable string,
	authorize func(windows.Handle, bool) bool) (_ *windowsRelayInstalledSnapshot, result error) {
	var version string
	var manifest struct {
		SHA256 string `json:"sha256"`
	}
	if json.Unmarshal(snapshot.fields["version"], &version) != nil || !validWindowsRelayArtifactVersion(version) ||
		json.Unmarshal(snapshot.fields["windows"], &manifest) != nil || !validHexID(manifest.SHA256, 64) {
		return nil, errRelayHostObservationDenied
	}
	workDir := filepath.Join(root, "opt", "pawtalk-server", version)
	executable, err := os.Executable()
	if err != nil || !strings.EqualFold(executable, filepath.Join(workDir, "pawtalk-server.exe")) ||
		!strings.EqualFold(liveKitExecutable, filepath.Join(workDir, "livekit-server.exe")) {
		return nil, errRelayHostObservationDenied
	}
	artifacts := &windowsRelayInstalledSnapshot{}
	defer func() {
		if result != nil {
			artifacts.close()
		}
	}()
	record, err := artifacts.open(filepath.Join(workDir, "verified.json"), false, false, authorize)
	if err != nil {
		return nil, err
	}
	const manifestLimit = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(record, manifestLimit+1))
	var verified struct {
		SHA256 string            `json:"sha256"`
		Files  map[string]string `json:"files"`
	}
	if err != nil || len(data) > manifestLimit || json.Unmarshal(data, &verified) != nil || verified.SHA256 != manifest.SHA256 {
		return nil, errRelayHostObservationDenied
	}
	for _, name := range []string{"pawtalk-server.exe", "livekit-server.exe"} {
		file, err := artifacts.open(filepath.Join(workDir, name), false, false, authorize)
		if err != nil {
			return nil, err
		}
		const imageLimit = 512 << 20
		digest := sha256.New()
		n, err := io.Copy(digest, io.LimitReader(file, imageLimit+1))
		if err != nil || n == 0 || n > imageLimit || hex.EncodeToString(digest.Sum(nil)) != verified.Files[name] {
			return nil, errRelayHostObservationDenied
		}
	}
	return artifacts, nil
}

func validWindowsRelayArtifactVersion(version string) bool {
	return len(version) != 0 && len(version) <= 128 && version[0] >= '0' && version[0] <= '9' &&
		strings.IndexFunc(version, func(r rune) bool {
			return !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.-", r)
		}) < 0
}

type windowsRelayProtectedRoom struct {
	standalone *protectedSelfhostReady
	archive    string
}

func qualifyWindowsRelayProtectedRoom(ctx context.Context, room, path string, owner *windows.SID,
	bootstrap *relayWindowsScopedBootstrap) (windowsRelayProtectedRoom, error) {
	qualified := windowsRelayProtectedRoom{}
	db, err := openMembershipReadOnly(path)
	if err != nil {
		return qualified, err
	}
	defer db.Close()
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return qualified, err
	}
	switch version {
	case protectedStandaloneSchemaVersion:
		_, ready, err := readProtectedStandaloneStatus(ctx, db)
		if err != nil || ready == nil {
			return qualified, errRelayHostObservationDenied
		}
		qualified.standalone = ready
	case protectedDataSchemaVersion:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return qualified, err
		}
		activation, err := verifyProtectedActivation(ctx, tx, room)
		_ = tx.Rollback()
		if err != nil {
			return qualified, err
		}
		qualified.archive = activation.ArchiveSHA256
	default:
		return qualified, errRelayHostObservationDenied
	}
	binding := bootstrap.metadata.relayHostBinding
	store := &membershipStore{db: db}
	claimed, err := startupRelayAuthority(store, binding).hasRelayGenesis(ctx)
	if err != nil {
		return qualified, err
	}
	if !claimed {
		if bootstrap.metadata.Genesis == "" {
			return qualified, errRelayHostObservationDenied
		}
		// The later writer must authenticate and spend the one-time genesis
		// proof as part of the existing guarded bootstrap transaction.
		return qualified, ctx.Err()
	}
	transport, err := relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, owner)
	if err != nil {
		return qualified, err
	}
	defer windows.CloseHandle(transport.host)
	return qualified, verifyRelayStartupAuthority(ctx, store, binding, bootstrap.secret, time.Now, transport.observe)
}

func (qualified windowsRelayProtectedRoom) open(ctx context.Context, store *membershipStore, room string) (*protectedRuntime, error) {
	if qualified.standalone == nil {
		return openProtectedRuntime(ctx, store, room, qualified.archive)
	}
	_, ready, err := readProtectedStandaloneStatus(ctx, store.db)
	if err != nil || ready == nil || *ready != *qualified.standalone {
		return nil, errRelayHostObservationDenied
	}
	store.protectedBinding = ready.Binding
	return &protectedRuntime{store: store, serverID: ready.ServerID, cutoverDigest: ready.CutoverDigest,
		anchorDigest: ready.AnchorDigest, challenges: make(map[string]int64)}, nil
}
