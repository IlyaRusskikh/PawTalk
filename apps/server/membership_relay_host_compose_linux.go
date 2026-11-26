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
)

// Compose runs Server as a non-root user in an isolated PID namespace. The
// kernel maps the parent-namespace root Manager's PID to zero. Require the
// exact mapped root credentials here and proof of this launch's secret in
// queryRelayHostObservation and queryRelayHostTransition. The Manager checks
// the exact positive host PID of Server in its own namespace.
func newRelayComposeHostTransport(directory string) (relayHostUnixTransport, [32]byte, error) {
	var empty [32]byte
	denied := relayHostUnixTransport{}
	if !filepath.IsAbs(directory) || os.Geteuid() != relayComposeServerID || os.Getegid() != relayComposeServerID {
		return denied, empty, errRelayHostObservationDenied
	}
	dir, err := syscall.Open(directory, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return denied, empty, errRelayHostObservationDenied
	}
	defer syscall.Close(dir)
	var root syscall.Stat_t
	var mount syscall.Statfs_t
	if syscall.Fstat(dir, &root) != nil || !relayComposeNodeMatches(root, syscall.S_IFDIR|0750) ||
		syscall.Fstatfs(dir, &mount) != nil || mount.Flags&relayHostMountReadOnly == 0 {
		return denied, empty, errRelayHostObservationDenied
	}
	var endpoint syscall.Stat_t
	socketName := "authority.sock"
	// The directory is read-only to Server and controlled by the host launcher.
	// Resolve endpoint metadata through the same directory opened for the key.
	if syscall.Lstat(filepath.Join("/proc/self/fd", strconv.Itoa(dir), socketName), &endpoint) != nil ||
		!relayComposeNodeMatches(endpoint, syscall.S_IFSOCK|0660) {
		return denied, empty, errRelayHostObservationDenied
	}
	secret, err := readRelayComposeHostKey(dir)
	if err != nil {
		return denied, empty, err
	}
	return relayHostUnixTransport{path: filepath.Join(directory, socketName), composeHost: true}, secret, nil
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
