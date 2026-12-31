//go:build linux

package main

import (
	"os"
	"strings"
)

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
