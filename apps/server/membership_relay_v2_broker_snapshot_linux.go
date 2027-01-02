//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// The stopped verifier mounts the original volume read-only. Only a private
// tmpfs owned by this worker can hold the disposable NATS recovery copy.
func relayV2BrokerSnapshotParent(source string) (string, error) {
	var volume unix.Statfs_t
	if err := unix.Statfs(source, &volume); err != nil {
		return "", err
	}
	if volume.Flags&unix.ST_RDONLY == 0 {
		return filepath.Dir(source), nil
	}
	const scratch = "/run/pawtalk-broker-copy"
	var target unix.Statfs_t
	var owner unix.Stat_t
	if unix.Statfs(scratch, &target) != nil || target.Type != unix.TMPFS_MAGIC ||
		target.Flags&unix.ST_RDONLY != 0 || unix.Lstat(scratch, &owner) != nil ||
		owner.Mode != unix.S_IFDIR|0700 || owner.Uid != uint32(os.Geteuid()) {
		return "", errRelayV2BrokerSnapshot
	}
	return scratch, nil
}

func relayV2BrokerSnapshotSourcePinned(source, resolved string) bool {
	if source == resolved {
		return true
	}
	const prefix = "/proc/self/fd/"
	if !strings.HasPrefix(source, prefix) {
		return false
	}
	fd := strings.TrimPrefix(source, prefix)
	if len(fd) == 0 || fd[0] == '0' {
		return false
	}
	for _, digit := range fd {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func relayV2BrokerSnapshotDirectorySecure(parent, target string) bool {
	parentInfo, parentErr := os.Lstat(parent)
	targetInfo, targetErr := os.Lstat(target)
	return parentErr == nil && targetErr == nil && parentInfo.IsDir() && targetInfo.IsDir() &&
		parentInfo.Mode()&os.ModeSymlink == 0 && targetInfo.Mode()&os.ModeSymlink == 0 &&
		parentInfo.Mode().Perm()&0007 == 0 && targetInfo.Mode().Perm() == 0700
}
