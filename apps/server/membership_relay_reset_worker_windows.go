package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

// The private offline caller must hold the stopped Windows writer fence and
// supply the pinned, exact installed room. The host checks both retired
// namespaces again before every permission for the SQLite worker. The stock
// one-shot command first authenticates the Manager parent and exact installed
// bytes; interactive tokens cannot reach this writer.
func runWindowsRelayResetWorker(ctx context.Context, root, room, stateBinding string, volume windows.Handle,
	authorize func(windows.Handle, bool) bool, input io.Reader, output io.Writer) error {
	wire := relayResetWorkerPipe{input: bufio.NewReaderSize(input, relayResetWorkerLimit+1), output: output}
	config, secret, err := wire.configuration(ctx)
	if err != nil || !validHexID(config.RetirementDigest, 64) || !validHexID(stateBinding, 64) || authorize == nil {
		return errors.Join(errRelayResetWorkerProtocol, err)
	}
	defer clear(secret[:])
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, room, config.Binding.Project, authorize)
	if err != nil {
		return err
	}
	defer snapshot.close()
	if snapshot.digest != stateBinding || len(snapshot.handles) != 3 ||
		!sameWindowsRelayBrokerDirectory(volume, windows.Handle(snapshot.handles[1].Fd())) {
		return errRelayHostObservationDenied
	}
	if stateRestore := (filepath.Base(room) != config.Binding.Project); stateRestore != (config.RestoreOperation != "") {
		return errRelayHostObservationDenied
	}
	path := filepath.Join(room, membershipDatabaseFile)
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return errRelayServerAuthorityMismatch
		}
	}
	pin, err := openWindowsRelayResetDatabasePin(path)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(pin)
	if !authorize(pin, true) {
		return errRelayHostObservationDenied
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil ||
		(version != membershipSchemaVersion && version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion) {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	store := &membershipStore{db: db, now: time.Now}
	authority := startupRelayAuthority(store, config.Binding)
	if plan, negotiated := config.denyPolicyPlan(); negotiated {
		authority.protocol = plan.protocol()
		source, err := authority.stoppedDenyPolicySource(ctx, config, plan)
		if err != nil {
			return err
		}
		return wire.commitDenyPolicyReset(ctx, authority, config, plan, secret, source, time.Now)
	}
	planned, err := planRelayGenesis(ctx, authority.scope, config.Head.Operation)
	if err != nil || planned != config.Head {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	var source *relayResetSource
	if config.RestoreOperation != "" {
		restored, err := authority.inspectRestoredResetSource(ctx, config.Head)
		if err != nil {
			return err
		}
		source = &restored
	} else {
		previous := relaypolicy.FriendCodeScope{RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration}
		if _, err := authority.hasResetTarget(ctx, previous, config.Head); err != nil {
			return err
		}
	}
	return wire.commit(ctx, store, config, secret, source)
}

func openWindowsRelayResetDatabasePin(path string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	var resolved [32768]uint16
	length, pathErr := windows.GetFinalPathNameByHandle(handle, &resolved[0], uint32(len(resolved)), 0)
	if kind, err := windows.GetFileType(handle); err != nil || kind != windows.FILE_TYPE_DISK || pathErr != nil ||
		length == 0 || length >= uint32(len(resolved)) || !strings.EqualFold(windows.UTF16ToString(resolved[:length]), `\\?\`+path) ||
		windows.GetFileInformationByHandle(handle, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		windows.CloseHandle(handle)
		return 0, errRelayServerAuthorityMismatch
	}
	return handle, nil
}
