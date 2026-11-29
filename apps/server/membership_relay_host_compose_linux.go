package main

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const (
	relayComposeServerID   = 65532
	relayHostMountReadOnly = 1 // Linux statfs(2) ST_RDONLY
	relayCheckpointSocket  = "checkpoint.sock"
)

// Compose runs Server as a non-root user in an isolated PID namespace. The
// kernel maps the parent-namespace root Manager's PID to zero. Require the
// exact mapped root credentials here and proof of this launch's secret in
// queryRelayHostObservation and queryRelayHostTransition. The Manager checks
// the exact positive host PID of Server in its own namespace.
func newRelayComposeHostTransport(directory string) (relayHostUnixTransport, [32]byte, error) {
	dir, err := openRelayComposeHostDirectory(directory)
	if err != nil {
		return relayHostUnixTransport{}, [32]byte{}, err
	}
	defer syscall.Close(dir)
	transport, secret, err := relayComposeHostEndpoint(dir, "authority.sock")
	if err != nil {
		return relayHostUnixTransport{}, [32]byte{}, err
	}
	// The authority transport lives for the duration of the read-only mount.
	transport.path = filepath.Join(directory, "authority.sock")
	return transport, secret, nil
}

func openRelayComposeHostDirectory(directory string) (int, error) {
	if !filepath.IsAbs(directory) || os.Geteuid() != relayComposeServerID || os.Getegid() != relayComposeServerID {
		return -1, errRelayHostObservationDenied
	}
	dir, err := syscall.Open(directory, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, errRelayHostObservationDenied
	}
	var root syscall.Stat_t
	var mount syscall.Statfs_t
	if syscall.Fstat(dir, &root) != nil || !relayComposeNodeMatches(root, syscall.S_IFDIR|0750) ||
		syscall.Fstatfs(dir, &mount) != nil || mount.Flags&relayHostMountReadOnly == 0 {
		_ = syscall.Close(dir)
		return -1, errRelayHostObservationDenied
	}
	return dir, nil
}

// The caller owns dir and keeps it open while dialing the returned transport.
func relayComposeHostEndpoint(dir int, socketName string) (relayHostUnixTransport, [32]byte, error) {
	path := filepath.Join("/proc/self/fd", strconv.Itoa(dir), socketName)
	var endpoint syscall.Stat_t
	// The directory is read-only to Server and controlled by the host launcher.
	// Resolve endpoint metadata through the same directory opened for the key.
	if syscall.Lstat(path, &endpoint) != nil ||
		!relayComposeNodeMatches(endpoint, syscall.S_IFSOCK|0660) {
		return relayHostUnixTransport{}, [32]byte{}, errRelayHostObservationDenied
	}
	secret, err := readRelayComposeHostKey(dir)
	if err != nil {
		return relayHostUnixTransport{}, [32]byte{}, err
	}
	return relayHostUnixTransport{path: path, composeHost: true}, secret, nil
}

func relayComposeNodeMatches(node syscall.Stat_t, mode uint32) bool {
	return node.Uid == 0 && node.Gid == relayComposeServerID && node.Mode == mode
}

func readRelayComposeHostKey(dir int) ([32]byte, error) {
	var secret [32]byte
	fd, err := syscall.Openat(dir, "runtime.key",
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return secret, errRelayHostObservationDenied
	}
	file := os.NewFile(uintptr(fd), "runtime.key")
	defer file.Close()
	var status syscall.Stat_t
	if syscall.Fstat(fd, &status) != nil || !relayComposeNodeMatches(status, syscall.S_IFREG|0640) ||
		status.Size != int64(len(secret)) || status.Nlink != 1 {
		return secret, errRelayHostObservationDenied
	}
	if _, err := io.ReadFull(file, secret[:]); err != nil || secret == ([32]byte{}) {
		return [32]byte{}, errRelayHostObservationDenied
	}
	return secret, nil
}
