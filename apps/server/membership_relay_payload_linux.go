package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"pawtalk/server/internal/relaypolicy"
)

const relayPayloadDirectory = "relay-payload-v1"
const relayRetiredPayloadPrefix = relayPayloadDirectory + "-retired-"

var (
	errRelayPayloadUnavailable = errors.New("relay payload storage is unsafe or unavailable")
	errRelayPayloadBusy        = errors.New("relay payload storage is in use")
	errRelayGenerationRetired  = errors.New("relay payload generation is retired")
)

// A runtime holds this lease for its entire broker and attachment lifetime.
// Stop both users before releasing it. Retirement needs the same exclusive
// lease. Callers still need current authority for the exact logical scope.
type relayPayloadLease struct {
	mu   sync.RWMutex
	data *os.Root
	root *os.Root
	// Lock the mounted room directory, not a replaceable payload entry.
	lock                *os.File
	liveScope           string
	broker, attachments *os.File
	attachmentEffects   [64]sync.Mutex
}

type relayPayloadDirectories struct {
	broker      string
	attachments string
}

func acquireRelayPayloadLease(dataDir string) (*relayPayloadLease, error) {
	if !filepath.IsAbs(dataDir) {
		return nil, errRelayPayloadUnavailable
	}
	visible, err := os.Lstat(dataDir)
	if err != nil {
		return nil, err
	}
	if !visible.IsDir() {
		return nil, errRelayPayloadUnavailable
	}
	data, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	keepData := false
	defer func() {
		if !keepData {
			data.Close()
		}
	}()
	actual, err := data.Stat(".")
	if err != nil {
		return nil, err
	}
	if !os.SameFile(visible, actual) {
		return nil, errRelayPayloadUnavailable
	}
	lock, err := data.Open(".")
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errRelayPayloadBusy
		}
		return nil, err
	}
	root, err := openRelayPayloadRoot(data, relayPayloadDirectory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		lock.Close()
		return nil, err
	}
	keepData = true
	return &relayPayloadLease{data: data, root: root, lock: lock}, nil
}

// A reset retry must be able to distinguish an absent active root from a
// reopened one. Create the ordinary payload root only when a caller needs it.
func (lease *relayPayloadLease) preparePayloadRoot() error {
	if lease.root != nil {
		return nil
	}
	if err := ensureRelayPayloadDir(lease.data, relayPayloadDirectory); err != nil {
		return err
	}
	if err := syncRelayPayloadDir(lease.data, "."); err != nil {
		return err
	}
	root, err := openRelayPayloadRoot(lease.data, relayPayloadDirectory)
	if err != nil {
		return err
	}
	lease.root = root
	return nil
}

func (lease *relayPayloadLease) close() error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.data == nil {
		return nil
	}
	var liveErr error
	if lease.broker != nil {
		liveErr = errors.Join(lease.broker.Close(), lease.attachments.Close())
		lease.broker, lease.attachments = nil, nil
	}
	if lease.root != nil {
		liveErr = errors.Join(liveErr, lease.root.Close())
	}
	err := errors.Join(liveErr, lease.data.Close(), lease.lock.Close())
	lease.data, lease.root, lease.lock = nil, nil, nil
	return err
}

func (lease *relayPayloadLease) openGeneration(scope relaypolicy.FriendCodeScope) (relayPayloadDirectories, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	var empty relayPayloadDirectories
	name, err := relayPayloadScopeName(scope)
	if err != nil || lease.data == nil {
		return empty, errRelayPayloadUnavailable
	}
	if lease.liveScope != "" {
		if lease.liveScope != name {
			return empty, errRelayPayloadBusy
		}
		return lease.liveDirectories(), nil
	}
	if err := lease.preparePayloadRoot(); err != nil {
		return empty, err
	}
	generation, err := lease.openScopeRoot(name)
	if err != nil {
		return empty, err
	}
	defer generation.Close()
	active, retired, err := relayPayloadScopeState(generation)
	if err != nil {
		return empty, err
	}
	if retired {
		return empty, errRelayGenerationRetired
	}
	if !active {
		if err := ensureRelayPayloadDir(generation, "active"); err != nil {
			return empty, err
		}
	}
	payload, err := openRelayPayloadRoot(generation, "active")
	if err != nil {
		return empty, err
	}
	defer payload.Close()
	if err := requireRelayPayloadNames(payload, "broker", "attachments"); err != nil {
		return empty, err
	}
	for _, child := range []string{"broker", "attachments"} {
		if err := ensureRelayPayloadDir(payload, child); err != nil {
			return empty, err
		}
	}
	if err := syncRelayPayloadDir(payload, "."); err != nil {
		return empty, err
	}
	if err := syncRelayPayloadDir(generation, "."); err != nil {
		return empty, err
	}
	broker, err := openRelayPayloadHandle(payload, "broker")
	if err != nil {
		return empty, err
	}
	attachments, err := openRelayPayloadHandle(payload, "attachments")
	if err != nil {
		broker.Close()
		return empty, err
	}
	lease.liveScope, lease.broker, lease.attachments = name, broker, attachments
	return lease.liveDirectories(), nil
}

// retireRestoredPayload isolates all imported Relay payloads without selecting
// an old scope from the archive. The caller independently fences the volume
// and authorizes the reset before letting the new generation open payloads.
func (lease *relayPayloadLease) retireRestoredPayload(next relaypolicy.FriendCodeScope, operation string) error {
	return lease.checkRestoredPayloadRetirement(next, operation, false)
}

func (lease *relayPayloadLease) verifyRetiredRestoredPayload(next relaypolicy.FriendCodeScope, operation string) error {
	return lease.checkRestoredPayloadRetirement(next, operation, true)
}

func (lease *relayPayloadLease) checkRestoredPayloadRetirement(next relaypolicy.FriendCodeScope, operation string, verifyOnly bool) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	target, err := relayPayloadScopeName(next)
	if err != nil || !validHexID(operation, 64) || lease.data == nil {
		return errRelayPayloadUnavailable
	}
	if lease.liveScope != "" {
		return errRelayPayloadBusy
	}

	markerPrefix := relayRetiredPayloadPrefix + operation
	marker := markerPrefix + "-" + target
	if err := checkRelayRetirementMarkers(lease.data, markerPrefix, marker); err != nil {
		return err
	}
	active, err := relayPayloadDirExists(lease.data, relayPayloadDirectory)
	if err != nil {
		return err
	}
	retired, err := relayPayloadDirExists(lease.data, marker)
	if err != nil {
		return err
	}
	if retired {
		if active {
			return errRelayPayloadUnavailable
		}
		archived, err := openRelayPayloadRoot(lease.data, marker)
		if err != nil {
			return err
		}
		defer archived.Close()
		if err := requireAbsentRestoredPayloadGeneration(archived, next.GenerationID); err != nil {
			return err
		}
		return syncRelayPayloadDir(lease.data, ".")
	}
	if verifyOnly {
		return errRelayPayloadUnavailable
	}
	if !active {
		// Retire an empty root too, so a successful reset has the same durable
		// evidence whether or not the imported volume contained Relay files.
		if err := ensureRelayPayloadDir(lease.data, relayPayloadDirectory); err != nil {
			return err
		}
	}
	source, err := openRelayPayloadRoot(lease.data, relayPayloadDirectory)
	if err != nil {
		return err
	}
	defer source.Close()
	if err := requireAbsentRestoredPayloadGeneration(source, next.GenerationID); err != nil {
		return err
	}
	if err := lease.data.Rename(relayPayloadDirectory, marker); err != nil {
		return err
	}
	// Drop the former active descriptor even if syncing the rename fails.
	// An exact retry verifies the retired entry and repeats the same sync.
	if lease.root != nil {
		defer lease.root.Close()
		lease.root = nil
	}
	return syncRelayPayloadDir(lease.data, ".")
}

func checkRelayRetirementMarkers(room *os.Root, operationPrefix, expected string) error {
	return scanRelayPayloadNames(room, func(name string) error {
		if name != expected && strings.HasPrefix(name, operationPrefix) {
			return errRelayPayloadUnavailable
		}
		return nil
	})
}

func requireAbsentRestoredPayloadGeneration(root *os.Root, generation string) error {
	return scanRelayPayloadNames(root, func(name string) error {
		relayID, generationID, ok := strings.Cut(name, "-")
		if ok && generationID == generation && validHexID(relayID, 64) {
			return errRelayPayloadUnavailable
		}
		return nil
	})
}

func scanRelayPayloadNames(root *os.Root, check func(string) error) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	for {
		names, err := directory.Readdirnames(64)
		for _, name := range names {
			if err := check(name); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// retireGeneration preserves old bytes without retaining a usable active path.
// The caller must fence all old runtime users before acquiring the lease.
func (lease *relayPayloadLease) retireGeneration(previous, next relaypolicy.FriendCodeScope) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	oldName, oldErr := relayPayloadScopeName(previous)
	newName, newErr := relayPayloadScopeName(next)
	if oldErr != nil || newErr != nil || previous.GenerationID == next.GenerationID || lease.data == nil {
		return errRelayPayloadUnavailable
	}
	if lease.liveScope != "" {
		return errRelayPayloadBusy
	}
	if err := lease.preparePayloadRoot(); err != nil {
		return err
	}
	if err := lease.verifyPristineTarget(newName); err != nil {
		return err
	}
	generation, err := lease.openScopeRoot(oldName)
	if err != nil {
		return err
	}
	defer generation.Close()
	active, retired, err := relayPayloadScopeState(generation)
	if err != nil {
		return err
	}
	if active {
		err = generation.Rename("active", "retired")
	} else if !retired {
		err = ensureRelayPayloadDir(generation, "retired")
	}
	if err != nil {
		return err
	}
	// Also re-sync an observed retirement after a lost acknowledgement.
	return syncRelayPayloadDir(generation, ".")
}

// A reset already committed in SQLite must still find the previous filesystem
// retirement. An interrupted retry must not re-retire restored active data.
func (lease *relayPayloadLease) verifyRetiredGeneration(previous, next relaypolicy.FriendCodeScope) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	oldName, oldErr := relayPayloadScopeName(previous)
	newName, newErr := relayPayloadScopeName(next)
	if oldErr != nil || newErr != nil || previous.GenerationID == next.GenerationID || lease.root == nil {
		return errRelayPayloadUnavailable
	}
	if lease.liveScope != "" {
		return errRelayPayloadBusy
	}
	if err := lease.verifyPristineTarget(newName); err != nil {
		return err
	}
	generation, err := openRelayPayloadRoot(lease.root, oldName)
	if err != nil {
		return err
	}
	defer generation.Close()
	active, retired, err := relayPayloadScopeState(generation)
	if err != nil {
		return err
	}
	if active || !retired {
		return errRelayPayloadUnavailable
	}
	return syncRelayPayloadDir(generation, ".")
}

func (lease *relayPayloadLease) verifyPristineTarget(name string) error {
	return requireAbsentRelayPayloadPath(lease.root, name)
}

func requireAbsentRelayPayloadPath(root *os.Root, name string) error {
	// Any existing entry, including an empty directory or a symlink, makes
	// the proposed new namespace ineligible for this reset.
	if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errRelayPayloadUnavailable
	}
	return nil
}

func (lease *relayPayloadLease) openScopeRoot(name string) (*os.Root, error) {
	if err := ensureRelayPayloadDir(lease.root, name); err != nil {
		return nil, err
	}
	if err := syncRelayPayloadDir(lease.root, "."); err != nil {
		return nil, err
	}
	return openRelayPayloadRoot(lease.root, name)
}

func (lease *relayPayloadLease) liveDirectories() relayPayloadDirectories {
	// JetStream uses a directory path in the current process. Anchor both
	// paths to open descriptors for the lease lifetime, including after a
	// path replacement. They cannot be passed to child processes.
	const descriptorDir = "/proc/self/fd/"
	return relayPayloadDirectories{
		broker:      descriptorDir + strconv.FormatUint(uint64(lease.broker.Fd()), 10),
		attachments: descriptorDir + strconv.FormatUint(uint64(lease.attachments.Fd()), 10),
	}
}

func openRelayPayloadHandle(root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	status, err := file.Stat()
	if err != nil || !privateRelayPayloadDir(status) {
		file.Close()
		return nil, errRelayPayloadUnavailable
	}
	return file, nil
}

func openRelayPayloadRoot(root *os.Root, name string) (*os.Root, error) {
	expected, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !privateRelayPayloadDir(expected) {
		return nil, errRelayPayloadUnavailable
	}
	opened, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := opened.Stat(".")
	if err != nil || !os.SameFile(expected, actual) {
		opened.Close()
		return nil, errRelayPayloadUnavailable
	}
	return opened, nil
}

func relayPayloadScopeName(scope relaypolicy.FriendCodeScope) (string, error) {
	if !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) {
		return "", errRelayPayloadUnavailable
	}
	return scope.RelayID + "-" + scope.GenerationID, nil
}

func relayPayloadScopeState(root *os.Root) (active, retired bool, err error) {
	if err = requireRelayPayloadNames(root, "active", "retired"); err != nil {
		return false, false, err
	}
	if active, err = relayPayloadDirExists(root, "active"); err != nil {
		return false, false, err
	}
	if retired, err = relayPayloadDirExists(root, "retired"); err != nil {
		return false, false, err
	}
	if active && retired {
		return false, false, errRelayPayloadUnavailable
	}
	return active, retired, nil
}

func requireRelayPayloadNames(root *os.Root, left, right string) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	names, err := directory.Readdirnames(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, name := range names {
		if name != left && name != right {
			return errRelayPayloadUnavailable
		}
	}
	return nil
}

func ensureRelayPayloadDir(root *os.Root, name string) error {
	if err := root.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	present, err := relayPayloadDirExists(root, name)
	if err != nil {
		return err
	}
	if !present {
		return errRelayPayloadUnavailable
	}
	return nil
}

func relayPayloadDirExists(root *os.Root, name string) (bool, error) {
	status, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !privateRelayPayloadDir(status) {
		return false, errRelayPayloadUnavailable
	}
	return true, nil
}

func privateRelayPayloadDir(status os.FileInfo) bool {
	data, ok := status.Sys().(*syscall.Stat_t)
	return status.Mode() == os.ModeDir|0700 && ok && data.Uid == uint32(os.Geteuid())
}

func syncRelayPayloadDir(root *os.Root, path string) error {
	directory, err := root.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
